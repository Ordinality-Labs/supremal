use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::runner_report::{
    Authorization, Destination, Host, Outcome, ReportError, Transport, publish,
};
use forge_connect::{ForgejoHttpResponse, TransportError};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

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
            "title": "Supremal runner result", "summary": format!("tree={TREE} trust=trusted attempt={attempt}"),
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
                "repository/commits/{SHA}/statuses?name=supremal%2Funtrusted%2Fbuild&order_by=id&sort=desc&per_page=100&page=1"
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
            Host::GitHub => unreachable!(),
        };
        let summary = format!("tree={TREE} trust=untrusted attempt=1");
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
    let description = format!("tree={TREE} trust=trusted attempt=1");
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbuild%2Btest&per_page=100&page=1"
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
            "{origin}/api/v4/projects/123/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&per_page=100&page=1"
        ),
        auth: "Bearer fixture",
        body: None,
        status: 200,
        response: json!([{"name": newer.name(), "ref": "main", "status": "success",
                "description": format!("tree={TREE} trust=trusted attempt=2"), "target_url": LOGS}]),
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
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&per_page=100&page=1"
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
                "description": format!("tree={TREE} trust=trusted attempt=1"), "target_url": limit})),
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
    assert!(Destination::new(Host::GitHub, "https://forge.example", "org/repo").is_err());
    assert!(Destination::new(Host::GitLab, "https://forge.example", "org/../repo").is_err());
    assert!(Destination::new(Host::Forgejo, "https://user@forge.example", "org/repo").is_err());
}

#[test]
fn gitlab_read_back_paginates_to_page_two_and_skips_duplicate_post() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(Host::GitLab, origin, "123")
        .unwrap()
        .with_source_ref("feature/busy")
        .unwrap();
    let report = report(1, Conclusion::Success, TrustClass::Trusted);
    let base = format!("{origin}/api/v4/projects/123");
    let description = format!("tree={TREE} trust=trusted attempt=1");
    let page_one: Vec<Value> = (0..100)
        .map(|i| {
            json!({
                "name": report.name(),
                "ref": format!("other-branch-{i}"),
                "status": "success",
                "description": description,
                "target_url": LOGS,
            })
        })
        .collect();
    let page_two = json!([{
        "name": report.name(),
        "ref": "feature/busy",
        "status": "success",
        "description": description,
        "target_url": LOGS,
    }]);
    let mut transport = Script(VecDeque::from([
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbusy&per_page=100&page=1"
            ),
            auth: "Bearer fixture",
            body: None,
            status: 200,
            response: Value::Array(page_one),
        },
        Exchange {
            method: "GET",
            url: format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbusy&per_page=100&page=2"
            ),
            auth: "Bearer fixture",
            body: None,
            status: 200,
            response: page_two,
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
