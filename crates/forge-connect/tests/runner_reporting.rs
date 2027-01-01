use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use forge_connect::auth::SecretString;
use forge_connect::azure_devops::AzureCredential;
use forge_connect::runner_report::{
    Authorization, Destination, Outcome, ReportError, Transport, publish, publish_via_registry,
};
use forge_connect::{
    ActionResult, CapabilityKind, CapabilityReport, ChangedPage, Connector, ConnectorAction,
    ConnectorCapabilityEntry, ConnectorCapabilitySupport, ConnectorIdentity, ConnectorRecord,
    ConnectorRegistry, ConnectorScope, FetchOutcome, ForgeProvider, ForgejoHttpResponse,
    ListChangedRequest, RecordRef, TransportError,
};
use forge_core::action::ActionKind;
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::{RateBudgetRecord, SqliteStore};
use serde_json::{Value, json};

const NOW: i64 = 1_700_000_000_000;
const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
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

    fn open(&self) -> SqliteStore {
        SqliteStore::open(self.0.join("test.db")).unwrap()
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
    auth: String,
    body: Option<Value>,
    status: u16,
    response: Value,
}

#[derive(Clone)]
struct Script(Arc<Mutex<VecDeque<Exchange>>>);

impl Script {
    fn new(exchanges: impl Into<VecDeque<Exchange>>) -> Self {
        Self(Arc::new(Mutex::new(exchanges.into())))
    }

    fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }
}

impl Transport for Script {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        auth: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let expected = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .expect("unexpected API request");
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
            check: "build",
            attempt,
            conclusion,
            log_url: LOGS,
        },
        CURRENT,
        class,
    )
    .unwrap()
}

#[test]
fn github_recovers_an_ambiguous_create_and_patches_the_same_app_run_on_new_attempt() {
    let db = Db::new();
    let origin = "https://api.github.com";
    let dest = Destination::new(ForgeProvider::GitHub, origin, "Org/Repo").unwrap();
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
            "title": "Supremal runner result", "summary": format!("tree={TREE} trust=trusted attempt={attempt}"),
        })
    };
    let existing = json!({"id": 17, "app": {"id": 42}, "external_id": stream, "status": "completed",
                         "conclusion": "failure", "details_url": LOGS, "output": output(1)});
    let jwt = format!("fixture.{}.signature", "jwt");
    let install_tok = format!("fixture_{}", "installation");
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
                auth: format!("Bearer {jwt}"),
                body: None,
                status: 200,
                response: json!({"id": 42}),
            },
            Exchange {
                method: "POST",
                url: format!("{origin}/app/installations/5/access_tokens"),
                auth: format!("Bearer {jwt}"),
                body: Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
                status: 201,
                response: json!({"token": install_tok}),
            },
            Exchange {
                method: "GET",
                url: list.clone(),
                auth: format!("Bearer {install_tok}"),
                body: None,
                status: 200,
                response: list_response,
            },
        ]);
        if let Some((method, url, body, status)) = write {
            exchanges.push_back(Exchange {
                method,
                url,
                auth: format!("Bearer {install_tok}"),
                body: Some(body),
                status,
                response: json!({}),
            });
        }
    }
    let auth = || Authorization::GitHubApp {
        installation_id: 5,
        jwt: &jwt,
    };
    let transport = Script::new(exchanges);
    let mut store = db.open();
    let error = publish(&mut store, transport.clone(), &dest, auth(), &first, NOW).unwrap_err();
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
        publish(&mut store, transport.clone(), &dest, auth(), &first, NOW).unwrap(),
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
        publish(&mut store, transport.clone(), &dest, auth(), &second, NOW).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(&mut store, transport.clone(), &dest, auth(), &second, NOW).unwrap(),
        Outcome::AlreadyDelivered
    );
    assert_eq!(
        publish(&mut store, transport.clone(), &dest, auth(), &first, NOW).unwrap(),
        Outcome::Superseded
    );
    assert!(transport.is_empty());
    let budget = store
        .load_rate_budget("github", "api.github.com", dest.account())
        .unwrap()
        .expect("rate budget persisted");
    assert_eq!(budget.spent, 3);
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
            ForgeProvider::GitLab,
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
            ForgeProvider::Forgejo,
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
            ForgeProvider::GitLab => Authorization::GitLabToken("fixture"),
            ForgeProvider::Forgejo => Authorization::ForgejoToken("fixture"),
            ForgeProvider::GitHub | ForgeProvider::AzureDevOps => unreachable!(),
        };
        let summary = format!("tree={TREE} trust=untrusted attempt=1");
        let transport = Script::new([
            Exchange {
                method: "GET",
                url: format!("{base}/{list}"),
                auth: auth.to_owned(),
                body: None,
                status: 200,
                response: json!([]),
            },
            Exchange {
                method: "POST",
                url: format!("{base}/statuses/{SHA}"),
                auth: auth.to_owned(),
                body: Some(
                    json!({key: name, "state": state, "description": summary, "target_url": LOGS}),
                ),
                status: 503,
                response: json!({}),
            },
            Exchange {
                method: "GET",
                url: format!("{base}/{list}"),
                auth: auth.to_owned(),
                body: None,
                status: 200,
                response: json!([{key: name, "status": state, "description": summary, "target_url": LOGS}]),
            },
        ]);
        let stream = dest.stream_id(&report);
        let error = publish(
            &mut store,
            transport.clone(),
            &dest,
            auth_variant(),
            &report,
            NOW,
        )
        .unwrap_err();
        assert!(error.to_string().contains("HTTP 503"));
        let state = store.latest_runner_delivery(&stream).unwrap().unwrap();
        assert!(!state.delivered);
        assert!(state.last_error.unwrap().contains("HTTP 503"));
        assert_eq!(
            publish(
                &mut store,
                transport.clone(),
                &dest,
                auth_variant(),
                &report,
                NOW,
            )
            .unwrap(),
            Outcome::Delivered
        );
        assert_eq!(
            publish(
                &mut store,
                transport.clone(),
                &dest,
                auth_variant(),
                &report,
                NOW,
            )
            .unwrap(),
            Outcome::AlreadyDelivered
        );
        assert!(transport.is_empty());
    }
}

#[test]
fn azure_devops_reconciles_and_posts_commit_statuses_with_bearer_and_pat() {
    let db = Db::new();
    let mut store = db.open();
    let first = report(1, Conclusion::Failure, TrustClass::Trusted);
    let second = report(2, Conclusion::Success, TrustClass::Trusted);
    let dest = Destination::new(
        ForgeProvider::AzureDevOps,
        "https://dev.azure.com",
        "acme/Project One/repo",
    )
    .unwrap();
    let statuses_url = format!(
        "https://dev.azure.com/acme/Project%20One/_apis/git/repositories/repo/commits/{SHA}/statuses?api-version=7.1"
    );
    let bearer_val = format!("ado-bearer-{}", 77);
    let summary_1 = format!("tree={TREE} trust=trusted attempt=1");
    let summary_2 = format!("tree={TREE} trust=trusted attempt=2");
    let transport = Script::new([
        // Attempt 1: empty list -> POST fails 502
        Exchange {
            method: "GET",
            url: statuses_url.clone(),
            auth: format!("Bearer {bearer_val}"),
            body: None,
            status: 200,
            response: json!({"count": 0, "value": []}),
        },
        Exchange {
            method: "POST",
            url: statuses_url.clone(),
            auth: format!("Bearer {bearer_val}"),
            body: Some(json!({
                "state": "failed",
                "description": summary_1,
                "targetUrl": LOGS,
                "context": {"name": "supremal/trusted/build", "genre": "supremal"},
            })),
            status: 502,
            response: json!({}),
        },
        // Retry attempt 1: status is already present on Azure DevOps -> reconcile without POST
        Exchange {
            method: "GET",
            url: statuses_url.clone(),
            auth: format!("Bearer {bearer_val}"),
            body: None,
            status: 200,
            response: json!({
                "count": 1,
                "value": [{
                    "id": 9,
                    "state": "failed",
                    "description": summary_1,
                    "targetUrl": LOGS,
                    "context": {"name": "supremal/trusted/build", "genre": "supremal"},
                }]
            }),
        },
        // Attempt 2: existing status differs -> POST new succeeded status with PAT
        Exchange {
            method: "GET",
            url: statuses_url.clone(),
            auth: "Basic OnBhdC04OA==".to_owned(),
            body: None,
            status: 200,
            response: json!({
                "count": 1,
                "value": [{
                    "id": 9,
                    "state": "failed",
                    "description": summary_1,
                    "targetUrl": LOGS,
                    "context": {"name": "supremal/trusted/build", "genre": "supremal"},
                }]
            }),
        },
        Exchange {
            method: "POST",
            url: statuses_url,
            auth: "Basic OnBhdC04OA==".to_owned(),
            body: Some(json!({
                "state": "succeeded",
                "description": summary_2,
                "targetUrl": LOGS,
                "context": {"name": "supremal/trusted/build", "genre": "supremal"},
            })),
            status: 200,
            response: json!({"id": 10}),
        },
    ]);

    let bearer = || {
        Authorization::AzureDevOps(AzureCredential::Bearer(SecretString::new(
            bearer_val.clone(),
        )))
    };
    let pat = || {
        Authorization::AzureDevOps(AzureCredential::Pat(SecretString::new(format!(
            "pat-{}",
            88
        ))))
    };

    let err = publish(&mut store, transport.clone(), &dest, bearer(), &first, NOW).unwrap_err();
    assert!(err.to_string().contains("HTTP 502"));

    assert_eq!(
        publish(&mut store, transport.clone(), &dest, bearer(), &first, NOW).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(&mut store, transport.clone(), &dest, pat(), &second, NOW).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(&mut store, transport.clone(), &dest, pat(), &second, NOW).unwrap(),
        Outcome::AlreadyDelivered
    );
    assert_eq!(
        publish(&mut store, transport.clone(), &dest, pat(), &first, NOW).unwrap(),
        Outcome::Superseded
    );
    assert!(transport.is_empty());
}

#[test]
fn capability_preflight_and_rate_budget_block_writes_before_any_http_call() {
    struct RestrictedConnector;

    impl Connector for RestrictedConnector {
        fn id(&self) -> &str {
            "azure-devops"
        }

        fn identify(
            &mut self,
            _scope: &ConnectorScope,
            now_ms: i64,
        ) -> FetchOutcome<ConnectorIdentity> {
            FetchOutcome::Denied {
                message: "unused".to_owned(),
                fetched_at_ms: now_ms,
            }
        }

        fn list_changed(
            &mut self,
            _scope: &ConnectorScope,
            _request: &ListChangedRequest,
            now_ms: i64,
        ) -> FetchOutcome<ChangedPage> {
            FetchOutcome::Denied {
                message: "unused".to_owned(),
                fetched_at_ms: now_ms,
            }
        }

        fn read_one(
            &mut self,
            _scope: &ConnectorScope,
            _target: &RecordRef,
            now_ms: i64,
        ) -> FetchOutcome<ConnectorRecord> {
            FetchOutcome::Denied {
                message: "unused".to_owned(),
                fetched_at_ms: now_ms,
            }
        }

        fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
            CapabilityReport {
                scope: scope.clone(),
                entries: vec![ConnectorCapabilityEntry {
                    capability: CapabilityKind::Act(ActionKind::ReportRunnerResult),
                    support: ConnectorCapabilitySupport::Unsupported,
                    reason: "missing Azure DevOps status write scope".to_owned(),
                    missing_permissions: vec!["vso.code_status".to_owned()],
                }],
            }
        }

        fn act(&mut self, _scope: &ConnectorScope, _action: &ConnectorAction) -> ActionResult {
            panic!("act must not be called when capability preflight denies");
        }
    }

    let db = Db::new();
    let mut store = db.open();
    let dest = Destination::new(
        ForgeProvider::AzureDevOps,
        "https://dev.azure.com",
        "acme/proj/repo",
    )
    .unwrap();
    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let mut registry = ConnectorRegistry::default();
    registry.register(RestrictedConnector).unwrap();

    let err = publish_via_registry(&mut store, &mut registry, &dest, &rep, NOW).unwrap_err();
    assert!(matches!(err, ReportError::CapabilityDenied(_)));
    assert!(err.to_string().contains("vso.code_status"));

    // Exhaust local hourly rate budget and verify RateBudget blocks before any HTTP call.
    let key = dest.rate_budget_key();
    store
        .upsert_rate_budget(&RateBudgetRecord {
            provider: key.provider,
            instance: key.instance,
            account: key.account,
            hourly_limit: 100,
            window_start_ms: NOW,
            spent: 100,
            last_remaining: None,
            remote_limit: None,
            reset_at_ms: None,
            reset_at_raw: None,
            updated_at_ms: NOW,
        })
        .unwrap();
    let transport = Script::new([]);
    let err = publish(
        &mut store,
        transport.clone(),
        &dest,
        Authorization::AzureDevOps(AzureCredential::Bearer(SecretString::new(format!(
            "ado-tok-{}",
            99
        )))),
        &rep,
        NOW,
    )
    .unwrap_err();
    assert!(matches!(err, ReportError::RateLimited(_)));
    assert!(err.to_string().contains("rate budget exhausted"));
    assert!(transport.is_empty());
}

#[test]
fn gitlab_sends_source_ref_when_reading_and_writing_commit_status() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Success, TrustClass::Trusted);
    let origin = "https://gitlab.example";
    let target = || Destination::new(ForgeProvider::GitLab, origin, "123").unwrap();
    let dest = target().with_source_ref("feature/build+test").unwrap();
    assert_eq!(dest.stream_id(&report), target().stream_id(&report));
    assert_eq!(
        dest.stream_id(&report),
        target().with_source_ref("main").unwrap().stream_id(&report)
    );
    assert!(target().with_source_ref("").is_err());
    let base = format!("{origin}/api/v4/projects/123");
    let description = format!("tree={TREE} trust=trusted attempt=1");
    let transport = Script::new([
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbuild%2Btest"
            ),
            auth: "Bearer fixture".to_owned(),
            body: None,
            status: 200,
            response: json!([{"name": report.name(), "ref": "main", "status": "success",
                "description": description, "target_url": LOGS}]),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "Bearer fixture".to_owned(),
            body: Some(
                json!({"name": report.name(), "ref": "feature/build+test", "state": "success",
                "description": description, "target_url": LOGS}),
            ),
            status: 201,
            response: json!({}),
        },
    ]);
    assert_eq!(
        publish(
            &mut store,
            transport.clone(),
            &dest,
            Authorization::GitLabToken("fixture"),
            &report,
            NOW,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.is_empty());
}

#[test]
fn gitlab_changing_source_ref_does_not_allow_an_older_attempt_to_overwrite_a_newer_result() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(ForgeProvider::GitLab, origin, "123").unwrap();
    let with_ref = Destination::new(ForgeProvider::GitLab, origin, "123")
        .unwrap()
        .with_source_ref("main")
        .unwrap();
    let older = report(1, Conclusion::Failure, TrustClass::Trusted);
    let newer = report(2, Conclusion::Success, TrustClass::Trusted);
    let transport = Script::new([Exchange {
        method: "GET",
        url: format!(
            "{origin}/api/v4/projects/123/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc"
        ),
        auth: "Bearer fixture".to_owned(),
        body: None,
        status: 200,
        response: json!([{"name": newer.name(), "ref": "main", "status": "success",
                "description": format!("tree={TREE} trust=trusted attempt=2"), "target_url": LOGS}]),
    }]);
    let auth = || Authorization::GitLabToken("fixture");
    assert_eq!(
        publish(&mut store, transport.clone(), &dest, auth(), &newer, NOW).unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            transport.clone(),
            &with_ref,
            auth(),
            &older,
            NOW
        )
        .unwrap(),
        Outcome::Superseded
    );
    assert_eq!(
        publish(
            &mut store,
            transport.clone(),
            &with_ref,
            auth(),
            &newer,
            NOW
        )
        .unwrap(),
        Outcome::AlreadyDelivered
    );
    assert!(transport.is_empty());
}

#[test]
fn gitlab_rejects_an_oversized_log_link_without_reserving_the_attempt() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(ForgeProvider::GitLab, origin, "123").unwrap();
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
            Script::new([]),
            &dest,
            Authorization::GitLabToken("fixture"),
            &too_long,
            NOW,
        ),
        Err(ReportError::InvalidPayload(_))
    ));
    assert_eq!(store.latest_runner_delivery(&stream).unwrap(), None);
    let base = format!("{origin}/api/v4/projects/123");
    let transport = Script::new([
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc"
            ),
            auth: "Bearer fixture".to_owned(),
            body: None,
            status: 200,
            response: json!([]),
        },
        Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "Bearer fixture".to_owned(),
            body: Some(json!({"name": corrected.name(), "state": "success",
                "description": format!("tree={TREE} trust=trusted attempt=1"), "target_url": limit})),
            status: 201,
            response: json!({}),
        },
    ]);
    assert_eq!(
        publish(
            &mut store,
            transport.clone(),
            &dest,
            Authorization::GitLabToken("fixture"),
            &corrected,
            NOW,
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
    assert!(transport.is_empty());
}

#[test]
fn rejects_wrong_auth_and_invalid_destinations_without_a_host_call() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Success, TrustClass::Protected);
    let transport = Script::new([]);
    let dest =
        Destination::new(ForgeProvider::GitHub, "https://api.github.com", "org/repo").unwrap();
    let error = publish(
        &mut store,
        transport,
        &dest,
        Authorization::GitLabToken("fixture"),
        &report,
        NOW,
    )
    .unwrap_err();
    assert!(error.to_string().contains("invalid credentials"));
    assert!(Destination::new(ForgeProvider::GitHub, "https://forge.example", "org/repo").is_err());
    assert!(
        Destination::new(
            ForgeProvider::GitLab,
            "https://forge.example",
            "org/../repo"
        )
        .is_err()
    );
    assert!(
        Destination::new(
            ForgeProvider::Forgejo,
            "https://user@forge.example",
            "org/repo"
        )
        .is_err()
    );
    assert!(
        Destination::new(
            ForgeProvider::AzureDevOps,
            "http://dev.azure.com",
            "org/proj/repo"
        )
        .is_err()
    );
    assert!(
        Destination::new(
            ForgeProvider::AzureDevOps,
            "https://dev.azure.com",
            "org/repo"
        )
        .is_err()
    );
    assert!(
        Destination::new(
            ForgeProvider::AzureDevOps,
            "https://dev.azure.com",
            "org/proj/repo"
        )
        .is_ok()
    );
}
