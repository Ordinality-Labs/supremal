use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::action::{ActionConditions, ActionError, ActionPipeline};
use forge_connect::runner_report::{
    Authorization, Destination, Host, Outcome, ReportError, RunnerReportAction,
    RunnerReportTransport, Transport, publish,
};
use forge_connect::{ForgejoHttpResponse, TransportError};
use forge_core::action::{ActionActors, ActionClass, ActionKind, ActorRole, Grant};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Value, json};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";
const TREE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LOGS: &str = "https://logs.example/build";
const TARGET_REF: &str = "refs/remotes/origin/proposal";
const NOW_MS: i64 = 1_700_000_000_000;
const GRANT_ID: &str = "grant-runner-report";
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
        let expected = self
            .0
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected API request: {method} {url}"));
        assert_eq!(method, expected.method, "url={url}");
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

fn actors(account: String) -> ActionActors {
    ActionActors {
        initiator: "controller".to_owned(),
        agent: None,
        executor: "sup-runner-report".to_owned(),
        account,
    }
}

fn seed_grant(store: &mut SqliteStore, repo: &str, rate_limit_count: u32) {
    let dummy_dest =
        Destination::new(Host::Forgejo, "https://forge.example", "owner/repo").unwrap();
    let dummy_report = report(1, Conclusion::Success, TrustClass::Trusted);
    let dummy_action = RunnerReportAction::new(&dummy_dest, &dummy_report, TARGET_REF).unwrap();
    let dummy_transport = RunnerReportTransport::new(
        Script(VecDeque::new()),
        &dummy_action,
        Authorization::ForgejoToken("fixture"),
        "forgejo:forge.example:token",
    );
    let grant = Grant {
        id: GRANT_ID.to_owned(),
        actor: "controller".to_owned(),
        repository: repo.to_owned(),
        max_class: ActionClass::A1,
        kinds: vec![ActionKind::ReportRunnerStatus],
        expires_at_ms: NOW_MS + 3_600_000,
        rate_limit_count,
        rate_limit_window_ms: 60_000,
        issued_by: "operator".to_owned(),
        issued_by_role: ActorRole::Human,
    };
    ActionPipeline::new(store, &dummy_transport)
        .create_grant(&grant, NOW_MS)
        .unwrap();
}

fn conditions(_: &forge_core::action::ActionPreview) -> Result<ActionConditions, TransportError> {
    Ok(ActionConditions {
        now_ms: NOW_MS,
        permission_allowed: true,
        policy_allowed: true,
    })
}

fn github_perm_and_rev(origin: &str, repo: &str, sha: &str) -> [Exchange; 3] {
    let repo_name = repo.split_once('/').unwrap().1;
    [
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
            body: Some(json!({"repositories": [repo_name], "permissions": {"checks": "write"}})),
            status: 201,
            response: json!({"token": "fixture_installation", "permissions": {"checks": "write"}}),
        },
        Exchange {
            method: "GET",
            url: format!("{origin}/repos/{repo}/git/ref/heads/proposal"),
            auth: "Bearer fixture_installation",
            body: None,
            status: 200,
            response: json!({"object": {"sha": sha}}),
        },
    ]
}

fn gitlab_perm_and_rev(
    origin: &str,
    encoded_repo: &str,
    ref_seg: &str,
    sha: &str,
) -> [Exchange; 2] {
    let base = format!("{origin}/api/v4/projects/{encoded_repo}");
    [
        Exchange {
            method: "GET",
            url: base.clone(),
            auth: "Bearer fixture",
            body: None,
            status: 200,
            response: json!({"id": 123, "permissions": {"project_access": {"access_level": 30}}}),
        },
        Exchange {
            method: "GET",
            url: format!("{base}/repository/commits/{ref_seg}"),
            auth: "Bearer fixture",
            body: None,
            status: 200,
            response: json!({"id": sha}),
        },
    ]
}

fn forgejo_perm_and_rev(origin: &str, repo: &str, sha: &str) -> [Exchange; 2] {
    let base = format!("{origin}/api/v1/repos/{repo}");
    [
        Exchange {
            method: "GET",
            url: base.clone(),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!({"permissions": {"push": true, "admin": false}}),
        },
        Exchange {
            method: "GET",
            url: format!("{base}/git/commits/proposal"),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!({"sha": sha}),
        },
    ]
}

#[test]
fn github_recovers_an_ambiguous_create_via_read_back_and_patches_on_new_attempt() {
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
    let output = |attempt| {
        json!({
            "title": "Supremal runner result",
            "summary": format!("tree={TREE} trust=trusted attempt={attempt}"),
        })
    };
    let existing = json!({
        "id": 17, "app": {"id": 42}, "external_id": stream, "status": "completed",
        "conclusion": "failure", "details_url": LOGS, "output": output(1)
    });

    let mut exchanges = VecDeque::new();
    // Attempt 1: permission_allowed + read_revision + send (list -> POST 502)
    // -> Unconfirmed -> read_effect_applied (list -> sees existing) -> Confirmed!
    exchanges.extend(github_perm_and_rev(origin, "org/repo", SHA));
    exchanges.push_back(Exchange {
        method: "GET",
        url: list.clone(),
        auth: "Bearer fixture_installation",
        body: None,
        status: 200,
        response: json!({"check_runs": [{"id": 16, "app": {"id": 41}, "external_id": stream}]}),
    });
    exchanges.push_back(Exchange {
        method: "POST",
        url: checks.clone(),
        auth: "Bearer fixture_installation",
        body: Some(json!({
            "name": "supremal/trusted/build", "head_sha": SHA, "external_id": stream,
            "status": "completed", "conclusion": "failure", "details_url": LOGS, "output": output(1),
        })),
        status: 502,
        response: json!({}),
    });
    exchanges.push_back(Exchange {
        method: "GET",
        url: list.clone(),
        auth: "Bearer fixture_installation",
        body: None,
        status: 200,
        response: json!({"check_runs": [existing]}),
    });
    // Attempt 2: permission_allowed + read_revision + send (list -> PATCH 200) -> Confirmed!
    exchanges.extend(github_perm_and_rev(origin, "org/repo", SHA));
    exchanges.push_back(Exchange {
        method: "GET",
        url: list.clone(),
        auth: "Bearer fixture_installation",
        body: None,
        status: 200,
        response: json!({"check_runs": [existing]}),
    });
    exchanges.push_back(Exchange {
        method: "PATCH",
        url: format!("{checks}/17"),
        auth: "Bearer fixture_installation",
        body: Some(json!({
            "name": "supremal/trusted/build", "status": "completed", "conclusion": "success",
            "details_url": LOGS, "output": output(2),
        })),
        status: 200,
        response: json!({}),
    });

    let auth = Authorization::GitHubApp {
        installation_id: 5,
        jwt: "fixture.jwt.signature",
    };
    let mut transport = Script(exchanges);
    let mut store = db.open();
    seed_grant(&mut store, dest.repository(), 10);

    let first_action = RunnerReportAction::new(&dest, &first, TARGET_REF).unwrap();
    let first_req = first_action
        .request(actors(first_action.default_account(auth)), GRANT_ID)
        .unwrap();
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &first_action,
            auth,
            &first_req,
            conditions
        )
        .unwrap(),
        Outcome::Delivered
    );
    let action_record = store.get_action(&first_req.id).unwrap().unwrap();
    assert_eq!(action_record.state, "confirmed");
    let log = store.list_action_log(&first_req.id).unwrap();
    let states: Vec<&str> = log.iter().map(|e| e.entry.state.as_str()).collect();
    assert_eq!(
        states,
        vec![
            "drafted",
            "previewed",
            "approved",
            "sending",
            "unconfirmed",
            "confirmed"
        ]
    );
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .action_id,
        Some(first_req.id.clone())
    );

    let second_action = RunnerReportAction::new(&dest, &second, TARGET_REF).unwrap();
    let second_req = second_action
        .request(actors(second_action.default_account(auth)), GRANT_ID)
        .unwrap();
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &second_action,
            auth,
            &second_req,
            conditions
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &second_action,
            auth,
            &second_req,
            conditions
        )
        .unwrap(),
        Outcome::AlreadyDelivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &first_action,
            auth,
            &first_req,
            conditions
        )
        .unwrap(),
        Outcome::Superseded
    );
    assert!(transport.0.is_empty());
}

#[test]
fn failed_sends_recover_from_unconfirmed_and_stop_after_two_sending_attempts() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://forge.example";
    let dest = Destination::new(Host::Forgejo, origin, "owner/repo").unwrap();
    seed_grant(&mut store, dest.repository(), 10);

    let rep = report(1, Conclusion::Failure, TrustClass::Untrusted);
    let action = RunnerReportAction::new(&dest, &rep, TARGET_REF).unwrap();
    let auth = Authorization::ForgejoToken("fixture");
    let req = action
        .request(actors(action.default_account(auth)), GRANT_ID)
        .unwrap();

    let base = format!("{origin}/api/v1/repos/owner/repo");
    let list = format!("{base}/commits/{SHA}/statuses?sort=highestindex&limit=50&page=1");
    let summary = format!("tree={TREE} trust=untrusted attempt=1");
    let post_body = json!({
        "context": "supremal/untrusted/build",
        "state": "failure",
        "description": summary,
        "target_url": LOGS,
    });

    // Send 1 fails (503), read-back returns absent -> NotSent -> can_retry() true ->
    // Send 2 fails (503), read-back returns absent -> NotSent -> can_retry() false -> stops!
    let mut exchanges = VecDeque::new();
    for _ in 0..2 {
        exchanges.extend(forgejo_perm_and_rev(origin, "owner/repo", SHA));
        exchanges.push_back(Exchange {
            method: "GET",
            url: list.clone(),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!([]),
        });
        exchanges.push_back(Exchange {
            method: "POST",
            url: format!("{base}/statuses/{SHA}"),
            auth: "token fixture",
            body: Some(post_body.clone()),
            status: 503,
            response: json!({}),
        });
        exchanges.push_back(Exchange {
            method: "GET",
            url: list.clone(),
            auth: "token fixture",
            body: None,
            status: 200,
            response: json!([]),
        });
    }

    let mut transport = Script(exchanges);
    let err = publish(&mut store, &mut transport, &action, auth, &req, conditions).unwrap_err();
    assert!(matches!(err, ReportError::Unconfirmed(_)), "{err:?}");
    assert!(transport.0.is_empty());

    let record = store.get_action(&req.id).unwrap().unwrap();
    assert_eq!(record.state, "not_sent");
    let sending_count = store
        .list_action_log(&req.id)
        .unwrap()
        .iter()
        .filter(|e| e.entry.state == "sending")
        .count();
    assert_eq!(sending_count, 2);

    // Repeating publish makes ZERO host calls because can_retry() is exhausted.
    let mut empty_transport = Script(VecDeque::new());
    let err = publish(
        &mut store,
        &mut empty_transport,
        &action,
        auth,
        &req,
        conditions,
    )
    .unwrap_err();
    assert!(matches!(err, ReportError::Unconfirmed(_)), "{err:?}");
}

#[test]
fn unconfirmed_action_recovers_on_subsequent_retry_via_read_back() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://forge.example";
    let dest = Destination::new(Host::Forgejo, origin, "owner/repo").unwrap();
    seed_grant(&mut store, dest.repository(), 10);

    let rep = report(1, Conclusion::Failure, TrustClass::Untrusted);
    let action = RunnerReportAction::new(&dest, &rep, TARGET_REF).unwrap();
    let auth = Authorization::ForgejoToken("fixture");
    let req = action
        .request(actors(action.default_account(auth)), GRANT_ID)
        .unwrap();

    let base = format!("{origin}/api/v1/repos/owner/repo");
    let list = format!("{base}/commits/{SHA}/statuses?sort=highestindex&limit=50&page=1");
    let summary = format!("tree={TREE} trust=untrusted attempt=1");

    // First call: send returns 503 AND read-back fails (503) -> stays Unconfirmed.
    let mut exchanges = VecDeque::new();
    exchanges.extend(forgejo_perm_and_rev(origin, "owner/repo", SHA));
    exchanges.push_back(Exchange {
        method: "GET",
        url: list.clone(),
        auth: "token fixture",
        body: None,
        status: 200,
        response: json!([]),
    });
    exchanges.push_back(Exchange {
        method: "POST",
        url: format!("{base}/statuses/{SHA}"),
        auth: "token fixture",
        body: Some(json!({
            "context": "supremal/untrusted/build",
            "state": "failure",
            "description": summary,
            "target_url": LOGS,
        })),
        status: 503,
        response: json!({}),
    });
    exchanges.push_back(Exchange {
        method: "GET",
        url: list.clone(),
        auth: "token fixture",
        body: None,
        status: 503,
        response: json!({}),
    });
    let mut transport = Script(exchanges);
    let err = publish(&mut store, &mut transport, &action, auth, &req, conditions).unwrap_err();
    assert!(matches!(err, ReportError::Unconfirmed(_)), "{err:?}");
    assert_eq!(
        store.get_action(&req.id).unwrap().unwrap().state,
        "unconfirmed"
    );

    // Retry after restart: read-back finds status on host -> Confirmed without re-sending!
    let mut recovery_transport = Script(VecDeque::from([Exchange {
        method: "GET",
        url: list,
        auth: "token fixture",
        body: None,
        status: 200,
        response: json!([{
            "context": "supremal/untrusted/build",
            "status": "failure",
            "description": summary,
            "target_url": LOGS,
        }]),
    }]));
    assert_eq!(
        publish(
            &mut store,
            &mut recovery_transport,
            &action,
            auth,
            &req,
            conditions
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        store.get_action(&req.id).unwrap().unwrap().state,
        "confirmed"
    );
    assert_eq!(
        publish(
            &mut store,
            &mut Script(VecDeque::new()),
            &action,
            auth,
            &req,
            conditions
        )
        .unwrap(),
        Outcome::AlreadyDelivered
    );
}

#[test]
fn gitlab_paginates_commit_statuses_during_reconciliation_and_read_back() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(Host::GitLab, origin, "group/sub/repo")
        .unwrap()
        .with_source_ref("feature/build+test")
        .unwrap();
    seed_grant(&mut store, dest.repository(), 10);

    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let action = RunnerReportAction::new(&dest, &rep, TARGET_REF).unwrap();
    let auth = Authorization::GitLabToken("fixture");
    let req = action
        .request(actors(action.default_account(auth)), GRANT_ID)
        .unwrap();

    let base = format!("{origin}/api/v4/projects/group%2Fsub%2Frepo");
    let description = format!("tree={TREE} trust=trusted attempt=1");
    let page1_items: Vec<Value> = (0..100)
        .map(|i| {
            json!({
                "name": format!("other/check-{i}"),
                "ref": "main",
                "status": "success",
                "description": "other",
                "target_url": LOGS,
            })
        })
        .collect();
    let page2_items = json!([{
        "name": rep.name(),
        "ref": "feature/build+test",
        "status": "success",
        "description": description,
        "target_url": LOGS,
    }]);

    let mut exchanges = VecDeque::new();
    exchanges.extend(gitlab_perm_and_rev(
        origin,
        "group%2Fsub%2Frepo",
        "feature%2Fbuild%2Btest",
        SHA,
    ));
    exchanges.push_back(Exchange {
        method: "GET",
        url: format!(
            "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbuild%2Btest&per_page=100&page=1"
        ),
        auth: "Bearer fixture",
        body: None,
        status: 200,
        response: Value::Array(page1_items),
    });
    exchanges.push_back(Exchange {
        method: "GET",
        url: format!(
            "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbuild%2Btest&per_page=100&page=2"
        ),
        auth: "Bearer fixture",
        body: None,
        status: 200,
        response: page2_items,
    });

    let mut transport = Script(exchanges);
    // Matching status on page 2 is detected without issuing a duplicate POST!
    assert_eq!(
        publish(&mut store, &mut transport, &action, auth, &req, conditions).unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn grant_denial_and_rate_limiting_block_before_contacting_host() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://forge.example";
    let dest = Destination::new(Host::Forgejo, origin, "owner/repo").unwrap();
    let auth = Authorization::ForgejoToken("fixture");

    // 1. No grant in store -> Refused before any host request.
    let rep1 = report(1, Conclusion::Success, TrustClass::Trusted);
    let action1 = RunnerReportAction::new(&dest, &rep1, TARGET_REF).unwrap();
    let req1 = action1
        .request(actors(action1.default_account(auth)), "missing-grant")
        .unwrap();
    let err = publish(
        &mut store,
        &mut Script(VecDeque::new()),
        &action1,
        auth,
        &req1,
        conditions,
    )
    .unwrap_err();
    assert!(
        matches!(&err, ReportError::Refused(msg) if msg.contains("no matching unexpired grant")),
        "{err:?}"
    );
    assert_eq!(
        store.get_action(&req1.id).unwrap().unwrap().state,
        "refused"
    );

    // 2. Grant with rate_limit_count = 1 allows attempt 2, then rate-limits attempt 3.
    seed_grant(&mut store, dest.repository(), 1);
    let rep2 = report(2, Conclusion::Success, TrustClass::Trusted);
    let action2 = RunnerReportAction::new(&dest, &rep2, TARGET_REF).unwrap();
    let req2 = action2
        .request(actors(action2.default_account(auth)), GRANT_ID)
        .unwrap();
    let base = format!("{origin}/api/v1/repos/owner/repo");
    let mut exchanges = VecDeque::new();
    exchanges.extend(forgejo_perm_and_rev(origin, "owner/repo", SHA));
    exchanges.push_back(Exchange {
        method: "GET",
        url: format!("{base}/commits/{SHA}/statuses?sort=highestindex&limit=50&page=1"),
        auth: "token fixture",
        body: None,
        status: 200,
        response: json!([]),
    });
    exchanges.push_back(Exchange {
        method: "POST",
        url: format!("{base}/statuses/{SHA}"),
        auth: "token fixture",
        body: Some(json!({
            "context": "supremal/trusted/build",
            "state": "success",
            "description": format!("tree={TREE} trust=trusted attempt=2"),
            "target_url": LOGS,
        })),
        status: 201,
        response: json!({}),
    });
    let mut transport = Script(exchanges);
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &action2,
            auth,
            &req2,
            conditions
        )
        .unwrap(),
        Outcome::Delivered
    );

    let rep3 = report(3, Conclusion::Failure, TrustClass::Trusted);
    let action3 = RunnerReportAction::new(&dest, &rep3, TARGET_REF).unwrap();
    let req3 = action3
        .request(actors(action3.default_account(auth)), GRANT_ID)
        .unwrap();
    let err = publish(
        &mut store,
        &mut Script(VecDeque::new()),
        &action3,
        auth,
        &req3,
        conditions,
    )
    .unwrap_err();
    assert!(
        matches!(&err, ReportError::Refused(msg) if msg.contains("rate limit")),
        "{err:?}"
    );
    assert_eq!(
        store.get_action(&req3.id).unwrap().unwrap().state,
        "refused"
    );
}

#[test]
fn automation_stop_blocks_runner_reporting_before_host_calls() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://forge.example";
    let dest = Destination::new(Host::Forgejo, origin, "owner/repo").unwrap();
    seed_grant(&mut store, dest.repository(), 10);
    drop(store);
    SqliteStore::stop_at_path(&db.0.join("test.db"), NOW_MS, "operator", "incident")
        .unwrap()
        .unwrap();
    let mut store = db.open();

    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let action = RunnerReportAction::new(&dest, &rep, TARGET_REF).unwrap();
    let auth = Authorization::ForgejoToken("fixture");
    let req = action
        .request(actors(action.default_account(auth)), GRANT_ID)
        .unwrap();
    let err = publish(
        &mut store,
        &mut Script(VecDeque::new()),
        &action,
        auth,
        &req,
        conditions,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ReportError::Action(ActionError::Store(StoreError::AutomationStopped))
        ),
        "{err:?}"
    );
}

#[test]
fn live_revision_mismatch_and_revoked_permissions_supersede_without_writing() {
    let db = Db::new();
    let mut store = db.open();

    // 1. GitHub live revision mismatch -> Superseded("target revision changed")
    let gh_origin = "https://api.github.com";
    let gh_dest = Destination::new(Host::GitHub, gh_origin, "org/repo").unwrap();
    seed_grant(&mut store, gh_dest.repository(), 10);
    let rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let gh_action = RunnerReportAction::new(&gh_dest, &rep, TARGET_REF).unwrap();
    let gh_auth = Authorization::GitHubApp {
        installation_id: 5,
        jwt: "fixture.jwt.signature",
    };
    let gh_req = gh_action
        .request(actors(gh_action.default_account(gh_auth)), GRANT_ID)
        .unwrap();
    let mut gh_transport = Script(VecDeque::from(github_perm_and_rev(
        gh_origin, "org/repo", OTHER_SHA,
    )));
    assert_eq!(
        publish(
            &mut store,
            &mut gh_transport,
            &gh_action,
            gh_auth,
            &gh_req,
            conditions
        )
        .unwrap(),
        Outcome::Superseded
    );
    let rec = store.get_action(&gh_req.id).unwrap().unwrap();
    assert_eq!(rec.state, "superseded");
    assert_eq!(rec.outcome.as_deref(), Some("target revision changed"));
    assert!(gh_transport.0.is_empty());

    // 2. GitLab revoked permission (access_level 20 < 30) -> Superseded("live permission denied")
    let gl_origin = "https://gitlab.example";
    let gl_dest = Destination::new(Host::GitLab, gl_origin, "123").unwrap();
    let gl_grant = Grant {
        id: "grant-gl".to_owned(),
        actor: "controller".to_owned(),
        repository: "123".to_owned(),
        max_class: ActionClass::A1,
        kinds: vec![ActionKind::ReportRunnerStatus],
        expires_at_ms: NOW_MS + 3_600_000,
        rate_limit_count: 10,
        rate_limit_window_ms: 60_000,
        issued_by: "operator".to_owned(),
        issued_by_role: ActorRole::Human,
    };
    let gl_action = RunnerReportAction::new(&gl_dest, &rep, TARGET_REF).unwrap();
    let gl_auth = Authorization::GitLabToken("fixture");
    let gl_req = gl_action
        .request(actors(gl_action.default_account(gl_auth)), "grant-gl")
        .unwrap();
    let gl_transport_dummy = RunnerReportTransport::new(
        Script(VecDeque::new()),
        &gl_action,
        gl_auth,
        &gl_req.preview.account,
    );
    ActionPipeline::new(&mut store, &gl_transport_dummy)
        .create_grant(&gl_grant, NOW_MS)
        .unwrap();
    let mut gl_transport = Script(VecDeque::from([Exchange {
        method: "GET",
        url: format!("{gl_origin}/api/v4/projects/123"),
        auth: "Bearer fixture",
        body: None,
        status: 200,
        response: json!({"id": 123, "permissions": {"project_access": {"access_level": 20}}}),
    }]));
    assert_eq!(
        publish(
            &mut store,
            &mut gl_transport,
            &gl_action,
            gl_auth,
            &gl_req,
            conditions
        )
        .unwrap(),
        Outcome::Superseded
    );
    let rec = store.get_action(&gl_req.id).unwrap().unwrap();
    assert_eq!(rec.state, "superseded");
    assert_eq!(rec.outcome.as_deref(), Some("live permission denied"));
    assert!(gl_transport.0.is_empty());
}

#[test]
fn gitlab_rejects_oversized_log_url_and_conflicting_attempt_payloads_fail_closed() {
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
    assert!(matches!(
        RunnerReportAction::new(&dest, &too_long, TARGET_REF),
        Err(ReportError::InvalidPayload(_))
    ));
    assert_eq!(
        store
            .latest_runner_delivery(&dest.stream_id(&too_long))
            .unwrap(),
        None
    );

    // Conflicting payload for the same attempt fails closed.
    seed_grant(&mut store, dest.repository(), 10);
    let ok_rep = report(1, Conclusion::Success, TrustClass::Trusted);
    let conflict_rep = report(1, Conclusion::Failure, TrustClass::Trusted);
    let ok_action = RunnerReportAction::new(&dest, &ok_rep, TARGET_REF).unwrap();
    let conflict_action = RunnerReportAction::new(&dest, &conflict_rep, TARGET_REF).unwrap();
    let auth = Authorization::GitLabToken("fixture");
    let ok_req = ok_action
        .request(actors(ok_action.default_account(auth)), GRANT_ID)
        .unwrap();
    let conflict_req = conflict_action
        .request(actors(conflict_action.default_account(auth)), GRANT_ID)
        .unwrap();

    let base = format!("{origin}/api/v4/projects/123");
    let mut exchanges = VecDeque::new();
    exchanges.extend(gitlab_perm_and_rev(origin, "123", "proposal", SHA));
    exchanges.push_back(Exchange {
        method: "GET",
        url: format!(
            "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&per_page=100&page=1"
        ),
        auth: "Bearer fixture",
        body: None,
        status: 200,
        response: json!([]),
    });
    exchanges.push_back(Exchange {
        method: "POST",
        url: format!("{base}/statuses/{SHA}"),
        auth: "Bearer fixture",
        body: Some(json!({
            "name": "supremal/trusted/build",
            "state": "success",
            "description": format!("tree={TREE} trust=trusted attempt=1"),
            "target_url": LOGS,
        })),
        status: 201,
        response: json!({}),
    });
    let mut transport = Script(exchanges);
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &ok_action,
            auth,
            &ok_req,
            conditions
        )
        .unwrap(),
        Outcome::Delivered
    );
    let err = publish(
        &mut store,
        &mut Script(VecDeque::new()),
        &conflict_action,
        auth,
        &conflict_req,
        conditions,
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("runner attempt already has a different result"),
        "{err}"
    );
}

#[test]
fn rejects_wrong_auth_missing_grant_id_and_invalid_destinations() {
    let db = Db::new();
    let mut store = db.open();
    let rep = report(1, Conclusion::Success, TrustClass::Protected);
    let dest = Destination::new(Host::GitHub, "https://api.github.com", "org/repo").unwrap();
    seed_grant(&mut store, dest.repository(), 10);
    let action = RunnerReportAction::new(&dest, &rep, TARGET_REF).unwrap();
    let auth = Authorization::GitLabToken("fixture");
    assert!(
        action
            .request(actors(action.default_account(auth)), "")
            .is_err()
    );
    let req = action
        .request(actors(action.default_account(auth)), GRANT_ID)
        .unwrap();
    let err = publish(
        &mut store,
        &mut Script(VecDeque::new()),
        &action,
        auth,
        &req,
        conditions,
    )
    .unwrap_err();
    assert!(err.to_string().contains("invalid credentials"), "{err}");
    assert!(Destination::new(Host::GitHub, "https://forge.example", "org/repo").is_err());
    assert!(Destination::new(Host::GitLab, "https://forge.example", "org/../repo").is_err());
    assert!(Destination::new(Host::Forgejo, "https://user@forge.example", "org/repo").is_err());
}
