use std::cell::Cell;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::action::{ActionPipeline, ActionTransport};
use forge_connect::runner_report::{
    Authorization, Destination, Host, Outcome, OwnedAuthorization, PipelineOutcome, ReportError,
    RunnerReportTransport, Transport, publish, publish_via_pipeline,
};
use forge_connect::{ForgejoHttpResponse, TransportError};
use forge_core::action::{ActionActors, ActionClass, ActionKind, ActorRole, Grant};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Value, json};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BASE: &str = "cccccccccccccccccccccccccccccccccccccccc";
const WORKFLOW: &str = "sha256:workflow-digest";
const ENV: &str = "linux-x86_64";
const REPORTER: &str = "supremal-controller";
const LOGS: &str = "https://logs.example/build";
const CURRENT: Revision<'_> = Revision {
    commit: SHA,
    tree: TREE,
};

struct Db(PathBuf);

impl Db {
    fn new() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sup-runner-report-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("test.db")
    }

    fn open(&self) -> SqliteStore {
        SqliteStore::open(self.path()).unwrap()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Exchange {
    method: &'static str,
    url: String,
    auth: &'static str,
    body: Option<Value>,
    status: u16,
    response: Value,
}

struct Script(VecDeque<Exchange>);

impl Transport for Script {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        auth: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let expected = self.0.pop_front().expect("unexpected API request");
        assert_eq!(method, expected.method);
        assert_eq!(url, expected.url);
        assert_eq!(auth, expected.auth);
        assert_eq!(body, expected.body.as_ref());
        Ok(ForgejoHttpResponse {
            status: expected.status,
            body: expected.response.to_string(),
            total_count: None,
        })
    }
}

fn report(attempt: u32, conclusion: Conclusion, class: TrustClass) -> RunnerReport<'static> {
    RunnerReport::new(
        RunnerResult {
            tested: CURRENT,
            base: BASE,
            check: "build",
            workflow_digest: WORKFLOW,
            environment: ENV,
            reporter: REPORTER,
            attempt,
            conclusion,
            log_url: LOGS,
        },
        CURRENT,
        class,
    )
    .unwrap()
}

fn expected_summary(trust: &str, attempt: u32) -> String {
    format!(
        "tree={TREE} base={BASE} workflow_digest={WORKFLOW} environment={ENV} trust={trust} attempt={attempt} reporter={REPORTER}"
    )
}

#[test]
fn github_recovers_an_ambiguous_create_and_patches_the_same_app_run_on_new_attempt() {
    let db = Db::new();
    let origin = "https://api.github.com";
    let dest = Destination::new(Host::GitHub, origin, "Org/Repo").unwrap();
    let first = report(1, Conclusion::Failure, TrustClass::Trusted);
    let second = report(2, Conclusion::Success, TrustClass::Trusted);
    let stream = dest.stream_id(&first);
    assert_eq!(stream, dest.stream_id(&second));
    assert_ne!(
        stream,
        dest.stream_id(&report(1, Conclusion::Failure, TrustClass::Untrusted))
    );
    let base = format!("{origin}/repos/org/repo");
    let list = format!(
        "{base}/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
    );
    let checks = format!("{base}/check-runs");
    let mut exchanges = VecDeque::new();
    let output = |attempt| {
        json!({
            "title": "Supremal runner result", "summary": expected_summary("trusted", attempt),
        })
    };
    let existing = json!({"id": 17, "app": {"id": 42}, "external_id": stream, "status": "completed",
                         "conclusion": "failure", "details_url": LOGS, "output": output(1)});
    for (write, list_response) in [
        (
            Some((
                "POST",
                checks.clone(),
                json!({
                    "name": "supremal/trusted/build", "head_sha": SHA, "external_id": stream,
                    "status": "completed", "conclusion": "failure", "details_url": LOGS, "output": output(1),
                }),
                502,
            )),
            json!({"check_runs": [{"id": 16, "app": {"id": 41}, "external_id": stream}]}),
        ),
        (None, json!({"check_runs": [existing]})),
        (
            Some((
                "PATCH",
                format!("{checks}/17"),
                json!({
                    "name": "supremal/trusted/build", "status": "completed", "conclusion": "success",
                    "details_url": LOGS, "output": output(2),
                }),
                200,
            )),
            json!({"check_runs": [existing]}),
        ),
    ] {
        exchanges.extend([
            Exchange {
                method: "GET",
                url: format!("{origin}/app"),
                auth: "Bearer fixture.jwt.signature",
                body: None,
                status: 200,
                response: json!({"id": 42}),
            },
            Exchange {
                method: "POST",
                url: format!("{origin}/app/installations/5/access_tokens"),
                auth: "Bearer fixture.jwt.signature",
                body: Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
                status: 201,
                response: json!({"token": "fixture_installation"}),
            },
            Exchange {
                method: "GET",
                url: list.clone(),
                auth: "Bearer fixture_installation",
                body: None,
                status: 200,
                response: list_response,
            },
        ]);
        if let Some((method, url, body, status)) = write {
            exchanges.push_back(Exchange {
                method,
                url,
                auth: "Bearer fixture_installation",
                body: Some(body),
                status,
                response: json!({}),
            });
        }
    }
    let auth = || Authorization::GitHubApp {
        installation_id: 5,
        jwt: "fixture.jwt.signature",
    };
    let mut transport = Script(exchanges);
    let mut store = db.open();
    let error = publish(&mut store, &mut transport, &dest, auth(), &first).unwrap_err();
    assert!(error.to_string().contains("HTTP 502"));
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .tries,
        1
    );
    drop(store);
    let mut store = db.open();
    assert_eq!(
        publish(&mut store, &mut transport, &dest, auth(), &first).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .tries,
        2
    );
    assert_eq!(
        publish(&mut store, &mut transport, &dest, auth(), &second).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(&mut store, &mut transport, &dest, auth(), &second).unwrap(),
        Outcome::AlreadyDelivered
    );
    assert_eq!(
        publish(&mut store, &mut transport, &dest, auth(), &first).unwrap(),
        Outcome::Superseded
    );
    assert!(transport.0.is_empty());
}

#[test]
fn github_enterprise_server_origins_publish_check_runs_with_full_bindings() {
    let db = Db::new();
    let mut store = db.open();
    let dest_bare =
        Destination::new(Host::GitHub, "https://ghes.enterprise.example", "Org/Repo").unwrap();
    let dest_v3 = Destination::new(
        Host::GitHub,
        "https://ghes.enterprise.example/api/v3",
        "Org/Repo",
    )
    .unwrap();
    assert_eq!(dest_bare, dest_v3);
    assert_eq!(dest_bare.origin(), "https://ghes.enterprise.example/api/v3");

    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let stream = dest_bare.stream_id(&rep);
    let api = "https://ghes.enterprise.example/api/v3";
    let base = format!("{api}/repos/org/repo");
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!("{api}/app"),
            auth: "Bearer ghes.jwt.sig",
            body: None,
            status: 200,
            response: json!({"id": 99}),
        },
        Exchange {
            method: "POST",
            url: format!("{api}/app/installations/7/access_tokens"),
            auth: "Bearer ghes.jwt.sig",
            body: Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            status: 201,
            response: json!({"token": "ghes_install_token"}),
        },
        Exchange {
            method: "GET",
            url: format!(
                "{base}/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
            ),
            auth: "Bearer ghes_install_token",
            body: None,
            status: 200,
            response: json!({"check_runs": []}),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/check-runs"),
            auth: "Bearer ghes_install_token",
            body: Some(json!({
                "name": "supremal/trusted/build",
                "head_sha": SHA,
                "external_id": stream,
                "status": "completed",
                "conclusion": "success",
                "details_url": LOGS,
                "output": {
                    "title": "Supremal runner result",
                    "summary": expected_summary("trusted", 1),
                },
            })),
            status: 201,
            response: json!({"id": 100}),
        },
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest_bare,
            Authorization::GitHubApp {
                installation_id: 7,
                jwt: "ghes.jwt.sig",
            },
            &rep,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn status_hosts_use_the_correct_sha_namespace_and_reconcile_a_failed_response() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Failure, TrustClass::Untrusted);
    let origin = "https://forge.example";
    let name = "supremal/untrusted/build";
    for (host, repo, auth, key, state, base, list) in [
        (
            Host::GitLab,
            "group/sub/repo",
            "Bearer fixture",
            "name",
            "failed",
            format!("{origin}/api/v4/projects/group%2Fsub%2Frepo"),
            format!(
                "repository/commits/{SHA}/statuses?name=supremal%2Funtrusted%2Fbuild&order_by=id&sort=desc"
            ),
        ),
        (
            Host::Forgejo,
            "owner/repo",
            "token fixture",
            "context",
            "failure",
            format!("{origin}/api/v1/repos/owner/repo"),
            format!("commits/{SHA}/statuses?sort=highestindex&limit=50&page=1"),
        ),
    ] {
        let dest = Destination::new(host, origin, repo).unwrap();
        let auth_variant = || match host {
            Host::GitLab => Authorization::GitLabToken("fixture"),
            Host::Forgejo => Authorization::ForgejoToken("fixture"),
            Host::GitHub | Host::AzureDevOps => unreachable!(),
        };
        let summary = expected_summary("untrusted", 1);
        let mut transport = Script(VecDeque::from([
            Exchange {
                method: "GET",
                url: format!("{base}/{list}"),
                auth,
                body: None,
                status: 200,
                response: json!([]),
            },
            Exchange {
                method: "POST",
                url: format!("{base}/statuses/{SHA}"),
                auth,
                body: Some(
                    json!({key: name, "state": state, "description": summary, "target_url": LOGS}),
                ),
                status: 503,
                response: json!({}),
            },
            Exchange {
                method: "GET",
                url: format!("{base}/{list}"),
                auth,
                body: None,
                status: 200,
                response: json!([{key: name, "status": state, "description": summary, "target_url": LOGS}]),
            },
        ]));
        let stream = dest.stream_id(&report);
        let error =
            publish(&mut store, &mut transport, &dest, auth_variant(), &report).unwrap_err();
        assert!(error.to_string().contains("HTTP 503"));
        let state = store.latest_runner_delivery(&stream).unwrap().unwrap();
        assert!(!state.delivered);
        assert!(state.last_error.unwrap().contains("HTTP 503"));
        assert_eq!(
            publish(&mut store, &mut transport, &dest, auth_variant(), &report).unwrap(),
            Outcome::Delivered
        );
        assert_eq!(
            publish(&mut store, &mut transport, &dest, auth_variant(), &report).unwrap(),
            Outcome::AlreadyDelivered
        );
        assert!(transport.0.is_empty());
    }
}

#[test]
fn forgejo_reports_cancelled_as_non_error_warning_with_explicit_cancelled_marker() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://forgejo.example";
    let dest = Destination::new(Host::Forgejo, origin, "owner/repo").unwrap();
    let rep = report(1, Conclusion::Cancelled, TrustClass::Trusted);
    let base = format!("{origin}/api/v1/repos/owner/repo");
    let expected_desc = format!("{} conclusion=cancelled", expected_summary("trusted", 1));
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!("{base}/commits/{SHA}/statuses?sort=highestindex&limit=50&page=1"),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!([]),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "token fixture",
            body: Some(json!({
                "context": "supremal/trusted/build",
                "state": "warning",
                "description": expected_desc,
                "target_url": LOGS,
            })),
            status: 201,
            response: json!({}),
        },
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::ForgejoToken("fixture"),
            &rep,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn azure_devops_publishes_commit_statuses_with_full_bindings_and_idempotency() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://dev.azure.com";
    let dest = Destination::new(Host::AzureDevOps, origin, "my-org/my-project/my-repo").unwrap();
    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let cancelled = report(2, Conclusion::Cancelled, TrustClass::Trusted);
    let url = format!(
        "{origin}/my-org/my-project/_apis/git/repositories/my-repo/commits/{SHA}/statuses?api-version=7.1"
    );
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: url.clone(),
            auth: "Bearer az-token",
            body: None,
            status: 200,
            response: json!({"value": []}),
        },
        Exchange {
            method: "POST",
            url: url.clone(),
            auth: "Bearer az-token",
            body: Some(json!({
                "state": "succeeded",
                "description": expected_summary("trusted", 1),
                "targetUrl": LOGS,
                "context": {
                    "name": "supremal/trusted/build",
                    "genre": "supremal",
                },
            })),
            status: 200,
            response: json!({"id": 1}),
        },
        Exchange {
            method: "GET",
            url: url.clone(),
            auth: "Bearer az-token",
            body: None,
            status: 200,
            response: json!({"value": []}),
        },
        Exchange {
            method: "POST",
            url: url.clone(),
            auth: "Bearer az-token",
            body: Some(json!({
                "state": "notApplicable",
                "description": expected_summary("trusted", 2),
                "targetUrl": LOGS,
                "context": {
                    "name": "supremal/trusted/build",
                    "genre": "supremal",
                },
            })),
            status: 200,
            response: json!({"id": 2}),
        },
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::AzureDevOpsBearer("az-token"),
            &rep,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::AzureDevOpsBearer("az-token"),
            &cancelled,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn gitlab_sends_source_ref_when_reading_and_writing_commit_status() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Success, TrustClass::Trusted);
    let origin = "https://gitlab.example";
    let target = || Destination::new(Host::GitLab, origin, "123").unwrap();
    let dest = target().with_source_ref("feature/build+test").unwrap();
    assert_eq!(dest.stream_id(&report), target().stream_id(&report));
    assert_eq!(
        dest.stream_id(&report),
        target().with_source_ref("main").unwrap().stream_id(&report)
    );
    assert!(target().with_source_ref("").is_err());
    let base = format!("{origin}/api/v4/projects/123");
    let description = expected_summary("trusted", 1);
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbuild%2Btest"
            ),
            auth: "Bearer fixture",
            body: None,
            status: 200,
            response: json!([{"name": report.name(), "ref": "main", "status": "success",
                "description": description, "target_url": LOGS}]),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "Bearer fixture",
            body: Some(
                json!({"name": report.name(), "ref": "feature/build+test", "state": "success",
                "description": description, "target_url": LOGS}),
            ),
            status: 201,
            response: json!({}),
        },
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::GitLabToken("fixture"),
            &report
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn gitlab_changing_source_ref_does_not_allow_an_older_attempt_to_overwrite_a_newer_result() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(Host::GitLab, origin, "123").unwrap();
    let with_ref = Destination::new(Host::GitLab, origin, "123")
        .unwrap()
        .with_source_ref("main")
        .unwrap();
    let older = report(1, Conclusion::Failure, TrustClass::Trusted);
    let newer = report(2, Conclusion::Success, TrustClass::Trusted);
    let mut transport = Script(VecDeque::from([Exchange {
        method: "GET",
        url: format!(
            "{origin}/api/v4/projects/123/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc"
        ),
        auth: "Bearer fixture",
        body: None,
        status: 200,
        response: json!([{"name": newer.name(), "ref": "main", "status": "success",
                "description": expected_summary("trusted", 2), "target_url": LOGS}]),
    }]));
    let auth = || Authorization::GitLabToken("fixture");
    assert_eq!(
        publish(&mut store, &mut transport, &dest, auth(), &newer).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(&mut store, &mut transport, &with_ref, auth(), &older).unwrap(),
        Outcome::Superseded
    );
    assert_eq!(
        publish(&mut store, &mut transport, &with_ref, auth(), &newer).unwrap(),
        Outcome::AlreadyDelivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn gitlab_rejects_an_oversized_log_link_without_reserving_the_attempt() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(Host::GitLab, origin, "123").unwrap();
    let first = report(1, Conclusion::Success, TrustClass::Trusted).result();
    let limit = format!("{LOGS}/{}", "a".repeat(254 - LOGS.len()));
    let oversized = format!("{limit}a");
    let too_long = RunnerReport::new(
        RunnerResult {
            log_url: &oversized,
            ..first
        },
        CURRENT,
        TrustClass::Trusted,
    )
    .unwrap();
    let corrected = RunnerReport::new(
        RunnerResult {
            log_url: &limit,
            ..first
        },
        CURRENT,
        TrustClass::Trusted,
    )
    .unwrap();
    let stream = dest.stream_id(&too_long);
    assert_eq!(stream, dest.stream_id(&corrected));
    assert!(matches!(
        publish(
            &mut store,
            &mut Script(VecDeque::new()),
            &dest,
            Authorization::GitLabToken("fixture"),
            &too_long
        ),
        Err(ReportError::InvalidPayload(_))
    ));
    assert_eq!(store.latest_runner_delivery(&stream).unwrap(), None);
    let base = format!("{origin}/api/v4/projects/123");
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc"
            ),
            auth: "Bearer fixture",
            body: None,
            status: 200,
            response: json!([]),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "Bearer fixture",
            body: Some(json!({"name": corrected.name(), "state": "success",
                "description": expected_summary("trusted", 1), "target_url": limit})),
            status: 201,
            response: json!({}),
        },
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::GitLabToken("fixture"),
            &corrected
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .tries,
        1
    );
    assert!(transport.0.is_empty());
}

#[test]
fn rejects_wrong_auth_and_invalid_destinations_without_a_host_call() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Success, TrustClass::Protected);
    let mut transport = Script(VecDeque::new());
    let dest = Destination::new(Host::GitHub, "https://api.github.com", "org/repo").unwrap();
    let error = publish(
        &mut store,
        &mut transport,
        &dest,
        Authorization::GitLabToken("fixture"),
        &report,
    )
    .unwrap_err();
    assert!(error.to_string().contains("invalid credentials"));
    assert!(Destination::new(Host::GitHub, "http://ghes.example", "org/repo").is_err());
    assert!(Destination::new(Host::GitHub, "https://ghes.example/other", "org/repo").is_err());
    assert!(Destination::new(Host::GitLab, "https://forge.example", "org/../repo").is_err());
    assert!(Destination::new(Host::Forgejo, "https://user@forge.example", "org/repo").is_err());
    assert!(Destination::new(Host::AzureDevOps, "https://dev.azure.com", "only/two").is_err());
}

#[test]
fn pipeline_enforces_grants_revision_recheck_stop_fence_and_read_back() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://forgejo.example";
    let dest = Destination::new(Host::Forgejo, origin, "owner/repo").unwrap();
    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let actors = ActionActors {
        initiator: "operator".into(),
        agent: None,
        executor: "sup runner report".into(),
        account: "forgejo:owner".into(),
    };

    // 1. Without a valid grant, ActionPipeline refuses before any network call and logs refusal.
    let no_grant_adapter = RunnerReportTransport::new(
        &dest,
        &rep,
        "forgejo:owner",
        Script(VecDeque::new()),
        || panic!("credentials must not be loaded when grant is refused"),
        || Ok(format!("{SHA}:{TREE}")),
    );
    let refused =
        publish_via_pipeline(&mut store, &no_grant_adapter, actors.clone(), None, 1_000).unwrap();
    assert!(matches!(refused.outcome, PipelineOutcome::Refused(ref r) if r.contains("grant")));
    let refused_action = refused.action.unwrap();
    let logs = store.list_action_log(&refused_action.id).unwrap();
    assert!(logs.iter().any(|l| l.entry.state == "refused"));

    // 2. With a valid grant, revision change supersedes before any network call.
    let grant = Grant {
        id: "grant-rr-1".into(),
        actor: "operator".into(),
        repository: "owner/repo".into(),
        max_class: ActionClass::A1,
        kinds: vec![ActionKind::ReportRunnerResult],
        expires_at_ms: 10_000,
        rate_limit_count: 5,
        rate_limit_window_ms: 60_000,
        issued_by: "human".into(),
        issued_by_role: ActorRole::Human,
    };
    {
        let dummy = RunnerReportTransport::new(
            &dest,
            &rep,
            "forgejo:owner",
            Script(VecDeque::new()),
            || Ok(OwnedAuthorization::ForgejoToken("fixture".into())),
            || Ok(format!("{SHA}:{TREE}")),
        );
        ActionPipeline::new(&mut store, &dummy)
            .create_grant(&grant, 1_000)
            .unwrap();
    }
    let rep2 = report(2, Conclusion::Success, TrustClass::Trusted);
    let stale_adapter = RunnerReportTransport::new(
        &dest,
        &rep2,
        "forgejo:owner",
        Script(VecDeque::new()),
        || Ok(OwnedAuthorization::ForgejoToken("fixture".into())),
        || {
            Ok(
                "dddddddddddddddddddddddddddddddddddddddd:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                    .into(),
            )
        },
    );
    let superseded = publish_via_pipeline(
        &mut store,
        &stale_adapter,
        actors.clone(),
        Some("grant-rr-1".into()),
        1_500,
    )
    .unwrap();
    assert!(matches!(
        superseded.outcome,
        PipelineOutcome::SupersededAction(ref r) if r.contains("revision")
    ));

    // 3. With a valid grant and current revision, publishes once, and on HTTP 502 recovers via read-back.
    let rep3 = report(3, Conclusion::Success, TrustClass::Trusted);
    let base = format!("{origin}/api/v1/repos/owner/repo");
    let summary = expected_summary("trusted", 3);
    let fail_then_recover = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!("{base}/commits/{SHA}/statuses?sort=highestindex&limit=50&page=1"),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!([]),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "token fixture",
            body: Some(json!({
                "context": "supremal/trusted/build",
                "state": "success",
                "description": summary,
                "target_url": LOGS,
            })),
            status: 502,
            response: json!({}),
        },
        Exchange {
            method: "GET",
            url: format!("{base}/commits/{SHA}/statuses?sort=highestindex&limit=50&page=1"),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!([{
                "context": "supremal/trusted/build",
                "status": "success",
                "description": summary,
                "target_url": LOGS,
            }]),
        },
    ]));
    let checked = Cell::new(0usize);
    let live_adapter = RunnerReportTransport::new(
        &dest,
        &rep3,
        "forgejo:owner",
        fail_then_recover,
        || Ok(OwnedAuthorization::ForgejoToken("fixture".into())),
        || {
            checked.set(checked.get() + 1);
            Ok(format!("{SHA}:{TREE}"))
        },
    );
    let delivered = publish_via_pipeline(
        &mut store,
        &live_adapter,
        actors.clone(),
        Some("grant-rr-1".into()),
        2_000,
    )
    .unwrap();
    assert_eq!(delivered.outcome, PipelineOutcome::Delivered);
    assert!(checked.get() >= 1);
    let action = delivered.action.unwrap();
    let logs = store.list_action_log(&action.id).unwrap();
    assert!(logs.iter().any(|l| {
        l.entry.state == "confirmed"
            && l.entry.initiator == "operator"
            && l.entry.account == "forgejo:owner"
            && l.entry.grant_id.as_deref() == Some("grant-rr-1")
    }));

    // 4. Emergency stop blocks publish_via_pipeline with StoreError::AutomationStopped.
    SqliteStore::stop_at_path(&db.path(), 3_000, "operator", "incident")
        .unwrap()
        .unwrap();
    let rep4 = report(4, Conclusion::Success, TrustClass::Trusted);
    let stopped_adapter = RunnerReportTransport::new(
        &dest,
        &rep4,
        "forgejo:owner",
        Script(VecDeque::new()),
        || Ok(OwnedAuthorization::ForgejoToken("fixture".into())),
        || Ok(format!("{SHA}:{TREE}")),
    );
    let err = publish_via_pipeline(
        &mut store,
        &stopped_adapter,
        actors,
        Some("grant-rr-1".into()),
        3_500,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        forge_connect::action::ActionError::Store(StoreError::AutomationStopped)
    ));
    let _ = ActionTransport::read_revision(
        &stopped_adapter,
        "owner/repo",
        &format!("supremal/trusted/build:{SHA}"),
    )
    .unwrap();
}

#[test]
fn transport_errors_with_bearer_tokens_and_jwts_are_redacted_in_action_log_and_delivery_state() {
    struct LeakyTransport;
    impl Transport for LeakyTransport {
        fn request(
            &mut self,
            _method: &str,
            _url: &str,
            _authorization: &str,
            _body: Option<&Value>,
        ) -> Result<ForgejoHttpResponse, TransportError> {
            Err(TransportError::Failed(
                "upstream failed with Bearer secret_tok_999 and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig999"
                    .into(),
            ))
        }
    }

    let db = Db::new();
    let mut store = db.open();
    let dest = Destination::new(Host::Forgejo, "https://forgejo.example", "owner/repo").unwrap();
    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let grant = Grant {
        id: "grant-redact".into(),
        actor: "operator".into(),
        repository: "owner/repo".into(),
        max_class: ActionClass::A1,
        kinds: vec![ActionKind::ReportRunnerResult],
        expires_at_ms: 10_000,
        rate_limit_count: 5,
        rate_limit_window_ms: 60_000,
        issued_by: "human".into(),
        issued_by_role: ActorRole::Human,
    };
    let adapter = RunnerReportTransport::new(
        &dest,
        &rep,
        "forgejo:owner",
        LeakyTransport,
        || Ok(OwnedAuthorization::ForgejoToken("fixture".into())),
        || Ok(format!("{SHA}:{TREE}")),
    );
    ActionPipeline::new(&mut store, &adapter)
        .create_grant(&grant, 1_000)
        .unwrap();
    let actors = ActionActors {
        initiator: "operator".into(),
        agent: None,
        executor: "sup runner report".into(),
        account: "forgejo:owner".into(),
    };
    let res = publish_via_pipeline(
        &mut store,
        &adapter,
        actors,
        Some("grant-redact".into()),
        2_000,
    )
    .unwrap();
    match res.outcome {
        PipelineOutcome::Unconfirmed(reason) => {
            assert!(!reason.contains("secret_tok_999"), "{reason}");
            assert!(!reason.contains("sig999"), "{reason}");
            assert!(reason.contains("[REDACTED]"), "{reason}");
        }
        other => panic!("expected Unconfirmed, got {other:?}"),
    }
    let action = res.action.unwrap();
    let logs = store.list_action_log(&action.id).unwrap();
    for entry in logs {
        assert!(!entry.entry.detail.contains("secret_tok_999"));
        assert!(!entry.entry.detail.contains("sig999"));
    }
}
