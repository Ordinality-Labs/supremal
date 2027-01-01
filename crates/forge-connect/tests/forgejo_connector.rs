use std::collections::VecDeque;
use std::fmt::Debug;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;

use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ForgejoAction, ForgejoActionTransport,
    ForgejoSubject,
};
use forge_connect::stop::stop_with_read_back;
use forge_connect::{
    CapabilitySupport, CommentSide, CurlForgejoTransport, FetchOutcome, ForgeFlavor,
    ForgejoConnector, ForgejoHttpResponse, ForgejoHttpTransport, HostIdentity, RevisionRecord,
    TransportError, detect_flavor, with_offline_fallback,
};
use forge_core::action::{
    ActionActors, ActionClass, ActionKind, ActionPreview, ActionState, ActorRole, Grant,
    HumanApproval,
};
use forge_store::SqliteStore;
use serde_json::{Value, json};

const BASE: &str = "https://forge.example/forge";
const REPO: &str = "/repos/integration/connector-lifecycle";
const PULL: &str = "/repos/integration/connector-lifecycle/pulls/7";
const ISSUES: &str = "/repos/integration/connector-lifecycle/issues/7/comments";
const OWNER: &str = "integration";
const NAME: &str = "connector-lifecycle";
const NOW: i64 = 2_000;

#[derive(Default)]
struct MockTransport(VecDeque<Request>);

struct Request {
    method: &'static str,
    path: String,
    body: Option<Value>,
    response: Result<ForgejoHttpResponse, TransportError>,
}

impl MockTransport {
    fn get(&mut self, path: impl Into<String>, value: Value, count: Option<u64>) {
        self.reply("GET", path, None, 200, value.to_string(), count);
    }

    fn page(&mut self, path: &str, page: u32, value: Value, count: u64) {
        self.get(format!("{path}?page={page}&limit=50"), value, Some(count));
    }

    fn post(&mut self, path: impl Into<String>, body: Value, status: u16, response: Option<Value>) {
        self.reply(
            "POST",
            path,
            Some(body),
            status,
            response.map(|v| v.to_string()).unwrap_or_default(),
            None,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn reply(
        &mut self,
        method: &'static str,
        path: impl Into<String>,
        body: Option<Value>,
        status: u16,
        response: String,
        total_count: Option<u64>,
    ) {
        self.0.push_back(Request {
            method,
            path: path.into(),
            body,
            response: Ok(ForgejoHttpResponse {
                status,
                body: response,
                total_count,
            }),
        });
    }
}

impl Drop for MockTransport {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.0.is_empty(), "mock requests not consumed");
        }
    }
}

impl ForgejoHttpTransport for MockTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let expected = self.0.pop_front().expect("unexpected request");
        assert_eq!(expected.method, method);
        assert_eq!(format!("{BASE}/api/v1{}", expected.path), url);
        assert_eq!(expected.body.as_ref(), body);
        expected.response
    }
}

fn connect(transport: MockTransport, authenticated: bool) -> ForgejoConnector<MockTransport> {
    ForgejoConnector::new(
        transport,
        &format!("{BASE}/"),
        ForgeFlavor::Gitea,
        authenticated,
    )
    .expect("valid URL")
}

fn complete<T: Debug>(outcome: FetchOutcome<T>) -> T {
    match outcome {
        FetchOutcome::Complete {
            value,
            fetched_at_ms,
        } => {
            assert_eq!(fetched_at_ms, NOW);
            value
        }
        other => panic!("expected complete outcome, got {other:?}"),
    }
}

fn partial<T: Debug>(outcome: FetchOutcome<T>, expected: &str) -> T {
    match outcome {
        FetchOutcome::Partial {
            value,
            reason,
            fetched_at_ms,
        } => {
            assert!(reason.contains(expected), "{reason}");
            assert_eq!(fetched_at_ms, NOW);
            value
        }
        other => panic!("expected partial outcome, got {other:?}"),
    }
}

fn repo_json() -> Value {
    json!({
        "id": 141, "full_name": format!("{OWNER}/{NAME}"), "owner": {"login": OWNER}, "name": NAME,
        "default_branch": "main", "html_url": BASE, "clone_url": format!("{BASE}.git"),
        "private": true, "archived": false,
        "permissions": {"admin": true, "push": true, "pull": true}
    })
}

fn user_json() -> Value {
    json!({"id": 3, "login": OWNER})
}

fn test_identity() -> HostIdentity {
    HostIdentity {
        flavor: ForgeFlavor::Forgejo,
        version: "10.0.3+forgejo".to_owned(),
        base_url: BASE.to_owned(),
        user_id: Some(3),
        login: Some(OWNER.to_owned()),
    }
}

fn test_actors(account: &str) -> ActionActors {
    ActionActors {
        initiator: "maintainer".to_owned(),
        agent: Some("forgejo-agent".to_owned()),
        executor: "supremal".to_owned(),
        account: account.to_owned(),
    }
}

fn test_grant(id: &str, max_class: ActionClass, kinds: Vec<ActionKind>, rate_limit: u32) -> Grant {
    Grant {
        id: id.to_owned(),
        actor: "forgejo-agent".to_owned(),
        repository: format!("{OWNER}/{NAME}"),
        max_class,
        kinds,
        expires_at_ms: NOW + 60_000,
        rate_limit_count: rate_limit,
        rate_limit_window_ms: 60_000,
        issued_by: "maintainer".to_owned(),
        issued_by_role: ActorRole::Human,
    }
}

fn allow_conditions(_: &ActionPreview) -> Result<ActionConditions, TransportError> {
    Ok(ActionConditions {
        now_ms: NOW,
        permission_allowed: true,
        policy_allowed: true,
    })
}

fn action_request(
    id: &str,
    preview: ActionPreview,
    grant_id: Option<&str>,
    approval: Option<HumanApproval>,
) -> ActionRequest {
    let actors = test_actors(&preview.account);
    ActionRequest {
        id: id.to_owned(),
        preview,
        actors,
        grant_id: grant_id.map(str::to_owned),
        approval,
    }
}

fn human_approval(preview: &ActionPreview) -> HumanApproval {
    HumanApproval {
        approver: "maintainer".to_owned(),
        approver_role: ActorRole::Human,
        approved_at_ms: NOW,
        preview: preview.clone(),
    }
}

struct TempStore {
    root: PathBuf,
    path: PathBuf,
    store: Option<SqliteStore>,
}

impl TempStore {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root =
            std::env::temp_dir().join(format!("sup-forgejo-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("store.db");
        let store = SqliteStore::open(&path).expect("open temp store");
        Self {
            root,
            path,
            store: Some(store),
        }
    }

    fn store(&mut self) -> &mut SqliteStore {
        self.store.as_mut().expect("store still open")
    }
}

impl std::ops::Deref for TempStore {
    type Target = SqliteStore;

    fn deref(&self) -> &Self::Target {
        self.store.as_ref().expect("store still open")
    }
}

impl std::ops::DerefMut for TempStore {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.store.as_mut().expect("store still open")
    }
}

impl Drop for TempStore {
    fn drop(&mut self) {
        self.store.take();
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn queue_preflight(http: &mut MockTransport, pull_sha: &str) {
    // permission_allowed: GET /user + GET /repos/{owner}/{repo}
    http.get("/user", user_json(), None);
    http.get(REPO, repo_json(), None);
    // read_revision: GET /user + GET /pulls/7
    http.get("/user", user_json(), None);
    http.get(PULL, pull_json(pull_sha, "open", false), None);
}

fn pull_json(sha: &str, state: &str, merged: bool) -> Value {
    json!({
        "id": 173, "number": 7, "title": "Changes", "state": state, "merged": merged,
        "html_url": BASE, "head": {"sha": sha}, "base": {"ref": "main"}, "updated_at": "2026-01-02T03:04:05Z"
    })
}

fn status_json(status: &str) -> Value {
    json!({"context": "supremal/test", "status": status, "description": "Test status", "created_at": "2026-01-02T03:04:05Z"})
}

fn reviews_path() -> String {
    format!("{PULL}/reviews")
}

fn review_json() -> Value {
    json!({
        "id": 5, "user": {"login": OWNER}, "state": "COMMENT", "body": "review comment", "commit_id": "new",
        "submitted_at": "2026-01-02T03:04:05Z", "dismissed": false, "stale": true
    })
}

#[test]
fn identifies_flavor_and_account_and_declares_support_without_requesting_actions() {
    assert_eq!(detect_flavor("10.0.3+forgejo"), ForgeFlavor::Forgejo);
    assert_eq!(detect_flavor("10.0.3+gitea-1.22.0"), ForgeFlavor::Forgejo);
    assert_eq!(
        detect_flavor("Forgejo 10.0.3+gitea-1.22.0"),
        ForgeFlavor::Forgejo
    );
    assert_eq!(detect_flavor("1.23.8"), ForgeFlavor::Gitea);

    let mut http = MockTransport::default();
    http.get("/version", json!({"version": "10.0.3+forgejo"}), None);
    http.get("/user", json!({"id": 3, "login": OWNER}), None);
    let mut connector = connect(http, true);
    let identity = complete(connector.identify(NOW));
    assert_eq!(identity.flavor, ForgeFlavor::Forgejo);
    assert_eq!(identity.version, "10.0.3+forgejo");
    assert_eq!(identity.base_url, BASE);
    assert_eq!(identity.user_id, Some(3));
    assert_eq!(identity.login.as_deref(), Some(OWNER));
    let capabilities = connector.capabilities();
    assert_eq!(capabilities.flavor, ForgeFlavor::Forgejo);
    assert_eq!(
        capabilities
            .entries
            .iter()
            .filter(|entry| entry.support == CapabilitySupport::Native)
            .count(),
        9
    );
    assert_eq!(connector.unsupported_actions().len(), 3);
    for name in ["merge_queue", "merge_queue_pause", "merge_queue_resume"] {
        let entry = capabilities
            .entries
            .iter()
            .find(|entry| entry.name == name)
            .unwrap();
        assert_eq!(entry.support, CapabilitySupport::Unsupported);
        let error = connector.check_action_supported(name).unwrap_err();
        assert_eq!(error.action, name);
        assert_eq!(Some(error.reason.as_str()), entry.reason.as_deref());
        assert!(
            error
                .reason
                .contains("rehearse and judge the trunk locally")
        );
    }
    assert!(
        connector
            .check_action_supported("merge_pull_request")
            .is_ok()
    );
    assert!(connector.check_action_supported("unknown").is_err());

    let mut http = MockTransport::default();
    http.get("/version", json!({"version": "1.23.8"}), None);
    let identity = complete(connect(http, false).identify(NOW));
    assert_eq!(identity.flavor, ForgeFlavor::Gitea);
    assert!(identity.login.is_none());
    assert!(identity.user_id.is_none());
}

#[test]
fn distinguishes_api_errors_empty_pages_and_offline_cache() {
    let mut http = MockTransport::default();
    for status in [401, 403, 404, 429, 500] {
        http.reply(
            "GET",
            REPO,
            None,
            status,
            "not necessarily JSON".to_owned(),
            None,
        );
    }
    http.get(
        format!("{REPO}/pulls?state=closed&page=1&limit=50"),
        json!([]),
        Some(0),
    );
    http.reply("GET", REPO, None, 200, "{".to_owned(), None);
    http.0.push_back(Request {
        method: "GET",
        path: REPO.to_owned(),
        body: None,
        response: Err(TransportError::Offline("DNS unavailable".to_owned())),
    });
    let mut connector = connect(http, true);

    for expected in ["denied", "denied", "deleted", "rate_limited", "denied"] {
        assert_eq!(connector.get_repository(OWNER, NAME, NOW).kind(), expected);
    }
    assert_eq!(
        connector.list_pull_requests(OWNER, NAME, "closed", 1, 50, NOW),
        FetchOutcome::Empty { fetched_at_ms: NOW }
    );
    assert!(
        matches!(connector.get_repository(OWNER, NAME, NOW), FetchOutcome::Denied { message, .. } if message.contains("JSON"))
    );

    let mut http = MockTransport::default();
    http.get(REPO, repo_json(), None);
    let cached = complete(connect(http, true).get_repository(OWNER, NAME, NOW));
    let offline = connector.get_repository(OWNER, NAME, NOW);
    assert_eq!(
        with_offline_fallback(offline, Some((cached.clone(), NOW - 600)), NOW),
        FetchOutcome::Stale {
            value: cached,
            age_ms: 600,
            reason: "offline: DNS unavailable".to_owned()
        }
    );
}

#[test]
fn reports_truncated_or_malformed_lists_and_failed_trunk_checks() {
    let mut http = MockTransport::default();
    http.get(
        format!("{REPO}/pulls?state=open&page=1&limit=2"),
        json!([pull_json("new", "unexpected", false), {"state": "open"}]),
        Some(4),
    );
    http.get(
        format!("{REPO}/pulls?state=open&page=2&limit=2"),
        json!([pull_json("new", "open", false)]),
        Some(3),
    );
    http.get(
        format!("{REPO}/branches/refs%2Fspecial"),
        json!({"commit":{"id": "tip", "timestamp": "date"}}),
        None,
    );
    http.reply(
        "GET",
        format!("{REPO}/commits/tip/status?page=1&limit=50"),
        None,
        403,
        String::new(),
        None,
    );
    http.page(
        &format!("{REPO}/commits/tip/status"),
        1,
        json!({"statuses": [status_json("future-state")], "total_count": 1}),
        2,
    );
    http.page(
        &format!("{REPO}/commits/tip/status"),
        2,
        json!({"statuses": []}),
        2,
    );
    http.get(
        format!("{REPO}/commits/no-checks/status?page=1&limit=50"),
        json!({"statuses": null, "total_count": 0}),
        None,
    );
    let mut connector = connect(http, false);

    let pulls = partial(
        connector.list_pull_requests(OWNER, NAME, "open", 1, 2, NOW),
        "malformed",
    );
    assert_eq!(pulls.len(), 1);
    assert_eq!(pulls[0].state, "unexpected");
    assert!(!pulls[0].checks_complete);
    assert_eq!(
        partial(
            connector.list_pull_requests(OWNER, NAME, "open", 2, 2, NOW),
            "paginated"
        )
        .len(),
        1
    );
    let tip = partial(
        connector.get_trunk_tip(OWNER, NAME, "refs/special", NOW),
        "403",
    );
    assert_eq!(tip.oid, "tip");
    assert_eq!(tip.committed_at.as_deref(), Some("date"));
    assert!(!tip.checks_complete);
    let statuses = partial(
        connector.get_commit_statuses(OWNER, NAME, "tip", NOW),
        "fewer records",
    );
    assert_eq!(statuses[0].status.as_deref(), Some("future-state"));
    assert!(statuses[0].conclusion.is_none());
    assert_eq!(
        connector
            .get_commit_statuses(OWNER, NAME, "no-checks", NOW)
            .kind(),
        "empty"
    );
}

#[test]
fn revisions_keep_force_pushed_heads_and_distinguish_ancestors() {
    let path = format!("{PULL}/commits");
    let mut http = MockTransport::default();
    http.page(
        &path,
        1,
        json!([{"sha": "new", "commit": {"committer": {"date": "date"}}}]),
        2,
    );
    http.page(&path, 2, json!([{"sha": "ancestor"}]), 2);
    http.get(PULL, pull_json("new", "open", false), None);
    http.page(
        &format!("{REPO}/commits/new/status"),
        1,
        json!({"statuses": [status_json("pending")]}),
        1,
    );
    http.get(
        format!("{REPO}/compare/new...old?verification=false&files=false"),
        json!({"total_commits": 1}),
        None,
    );
    http.page(&path, 1, json!([{"sha": "new"}, {"sha": "unknown"}]), 2);
    http.reply("GET", PULL, None, 403, String::new(), None);
    http.page(
        &path,
        1,
        json!([{"sha": "next"}, {"sha": "new"}, {"sha": "ancestor"}]),
        3,
    );
    http.get(PULL, pull_json("next", "open", false), None);
    http.page(
        &format!("{REPO}/commits/next/status"),
        1,
        json!({"statuses": []}),
        0,
    );
    http.page(&path, 1, json!([{"sha": "on-top-of-next"}]), 1);
    http.get(PULL, pull_json("on-top-of-next", "open", false), None);
    http.page(
        &format!("{REPO}/commits/on-top-of-next/status"),
        1,
        json!({"statuses": []}),
        0,
    );
    let compare_path = "compare/on-top-of-next...next?verification=false&files=false";
    http.get(
        format!("{REPO}/{compare_path}"),
        json!({"total_commits": 0}),
        None,
    );
    http.page(&path, 1, json!([{"sha": "on-top-of-next"}]), 1);
    http.get(PULL, pull_json("on-top-of-next", "open", false), None);
    http.page(
        &format!("{REPO}/commits/on-top-of-next/status"),
        1,
        json!({"statuses": []}),
        0,
    );
    http.reply(
        "GET",
        format!("{REPO}/{compare_path}"),
        None,
        404,
        String::new(),
        None,
    );
    http.page(&path, 1, json!([]), 0);
    let mut connector = connect(http, true);
    let old = RevisionRecord {
        oid: "old".to_owned(),
        committed_at: None,
        replaced_by: None,
        checks: vec![forge_connect::CheckEntry {
            name: "old check".to_owned(),
            title: None,
            status: Some("success".to_owned()),
            conclusion: None,
            started_at: None,
            completed_at: None,
        }],
        checks_complete: true,
    };
    let revisions = complete(connector.list_pull_request_revisions(
        OWNER,
        NAME,
        7,
        std::slice::from_ref(&old),
        NOW,
    ));
    assert_eq!(revisions.len(), 3);
    let replaced = revisions
        .iter()
        .find(|revision| revision.oid == "old")
        .unwrap();
    assert_eq!(replaced.replaced_by.as_deref(), Some("new"));
    assert_eq!(replaced.checks, old.checks);
    let head = revisions.last().unwrap();
    assert_eq!(head.oid, "new");
    assert_eq!(head.committed_at.as_deref(), Some("date"));
    assert_eq!(head.checks[0].status.as_deref(), Some("pending"));
    let revisions = partial(
        connector.list_pull_request_revisions(OWNER, NAME, 7, &revisions, NOW),
        "403",
    );
    assert_eq!(revisions.last().unwrap().oid, "new");
    let revisions =
        complete(connector.list_pull_request_revisions(OWNER, NAME, 7, &revisions, NOW));
    assert_eq!(revisions.last().unwrap().oid, "next");
    let ancestor = revisions
        .iter()
        .find(|revision| revision.oid == "new")
        .unwrap();
    assert!(ancestor.replaced_by.is_none());
    assert!(ancestor.checks_complete);
    let fast_forward =
        complete(connector.list_pull_request_revisions(OWNER, NAME, 7, &revisions, NOW));
    assert_eq!(fast_forward.last().unwrap().oid, "on-top-of-next");
    let incomplete = partial(
        connector.list_pull_request_revisions(OWNER, NAME, 7, &revisions, NOW),
        "404",
    );
    for observed in [fast_forward, incomplete] {
        let old_head = observed.iter().find(|commit| commit.oid == "next").unwrap();
        assert!(old_head.replaced_by.is_none());
    }
    assert_eq!(
        connector
            .list_pull_request_revisions(OWNER, NAME, 7, &[], NOW)
            .kind(),
        "empty"
    );
}

#[test]
fn comments_include_inline_locations_and_flag_failed_secondary_reads() {
    let issue = json!({"id": 14, "body": "issue comment", "user": {"login": OWNER}});
    let inline = json!({"id": 15, "body": "inline", "user": {"login": OWNER}, "path": "README.md",
        "position": 0, "original_position": 12, "commit_id": "new"});
    let added = json!({"id": 16, "body": "new line", "path": "README.md", "position": 12, "original_position": 0});
    let mut http = MockTransport::default();
    let reviews = reviews_path();
    let inline_path = format!("{reviews}/5/comments");
    http.page(ISSUES, 1, json!([issue]), 1);
    http.page(&reviews, 1, json!([review_json()]), 1);
    http.get(&inline_path, json!([inline, added]), None);
    http.page(ISSUES, 1, json!([issue]), 1);
    http.page(&reviews, 1, json!([review_json()]), 1);
    http.reply("GET", inline_path, None, 404, String::new(), None);
    http.page(ISSUES, 1, json!([]), 0);
    http.page(&reviews, 1, json!([]), 0);
    let mut connector = connect(http, false);

    let comments = complete(connector.list_comments(OWNER, NAME, 7, NOW));
    assert_eq!(comments.len(), 3);
    assert!(!comments[0].is_inline);
    assert!(comments[0].line.is_none());
    assert!(comments[0].side.is_none());
    assert!(comments[1].is_inline);
    assert_eq!(comments[1].path.as_deref(), Some("README.md"));
    assert_eq!(comments[1].line, Some(12));
    assert_eq!(comments[1].side, Some(CommentSide::Old));
    assert_eq!(comments[1].commit_id.as_deref(), Some("new"));
    assert_eq!(comments[2].line, Some(12));
    assert_eq!(comments[2].side, Some(CommentSide::New));
    assert_eq!(
        partial(connector.list_comments(OWNER, NAME, 7, NOW), "404").len(),
        1
    );
    assert_eq!(connector.list_comments(OWNER, NAME, 7, NOW).kind(), "empty");
}

#[test]
fn reviews_complete_after_hidden_pages_without_hiding_real_failures() {
    let mut http = MockTransport::default();
    let path = reviews_path();
    http.page(&path, 1, json!([]), 52);
    http.page(&path, 2, json!([review_json()]), 52);
    http.page(&path, 3, json!([]), 52);
    http.page(&path, 1, json!([]), 1);
    http.page(&path, 1, json!([review_json()]), 2);
    http.reply(
        "GET",
        format!("{path}?page=2&limit=50"),
        None,
        503,
        String::new(),
        None,
    );
    let mut connector = connect(http, true);
    assert_eq!(
        complete(connector.list_reviews(OWNER, NAME, 7, NOW)).len(),
        1
    );
    assert_eq!(connector.list_reviews(OWNER, NAME, 7, NOW).kind(), "empty");
    assert_eq!(
        partial(connector.list_reviews(OWNER, NAME, 7, NOW), "503").len(),
        1
    );
}

#[test]
fn mock_open_to_merged_lifecycle() {
    let mut http = MockTransport::default();
    http.get("/version", json!({"version": "10.0.3+forgejo"}), None);
    http.get("/user", user_json(), None);
    http.get(REPO, repo_json(), None);
    http.get(
        format!("{REPO}/branches/main"),
        json!({"commit":{"id":"old"}}),
        None,
    );
    http.page(
        &format!("{REPO}/commits/old/status"),
        1,
        json!({"statuses": []}),
        0,
    );
    http.get(
        format!("{REPO}/pulls?state=open&page=1&limit=20"),
        json!([pull_json("new", "open", false)]),
        Some(1),
    );
    // 1. CreateCommitStatus through ActionPipeline
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        format!("{REPO}/statuses/new"),
        json!({"context": "supremal/test", "state": "success", "description": "Test status"}),
        201,
        Some(status_json("success")),
    );
    // 2. Comment through ActionPipeline
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        ISSUES,
        json!({"body": "issue comment"}),
        201,
        Some(json!({"id": 14, "body": "issue comment", "user": {"login": OWNER}})),
    );
    // 3. ReviewComment through ActionPipeline (always sends commit_id)
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        reviews_path(),
        json!({"event": "COMMENT", "body": "review comment", "commit_id": "new"}),
        201,
        Some(review_json()),
    );
    // Read PR and reviews
    http.get(PULL, pull_json("new", "open", false), None);
    http.page(
        &format!("{REPO}/commits/new/status"),
        1,
        json!({"statuses": [status_json("success")]}),
        1,
    );
    http.page(&reviews_path(), 1, json!([review_json()]), 1);
    // 4a. Stale merge is superseded before any POST is sent
    queue_preflight(&mut http, "new");
    // 4b. Approved merge with matching head SHA sends POST with head_commit_id
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        format!("{PULL}/merge"),
        json!({"Do": "merge", "head_commit_id": "new"}),
        204,
        None,
    );
    // Read merged PR
    http.get(PULL, pull_json("new", "closed", true), None);
    http.page(
        &format!("{REPO}/commits/new/status"),
        1,
        json!({"statuses": [status_json("success")]}),
        1,
    );

    let mut connector = connect(http, true);
    let identity = complete(connector.identify(NOW));
    let transport = ForgejoActionTransport::new(connector, identity).expect("verified transport");
    let account = transport.account().to_owned();
    let repo_full = format!("{OWNER}/{NAME}");
    let pr_subject = ForgejoSubject::PullRequest(7);

    let repo = complete(
        transport
            .with_connector(|c| c.get_repository(OWNER, NAME, NOW))
            .unwrap(),
    );
    assert_eq!(repo.owner, OWNER);
    assert_eq!(repo.provider_id, "141");
    assert!(repo.private);
    let trunk = complete(
        transport
            .with_connector(|c| c.get_trunk_tip(OWNER, NAME, &repo.default_branch, NOW))
            .unwrap(),
    );
    assert_eq!(trunk.oid, "old");
    assert!(trunk.checks_complete);
    assert_eq!(
        complete(
            transport
                .with_connector(|c| c.list_pull_requests(OWNER, NAME, "open", 1, 20, NOW))
                .unwrap()
        )[0]
        .number,
        7
    );

    let mut store = TempStore::new("lifecycle");
    let grant = test_grant(
        "grant-lifecycle",
        ActionClass::A3,
        vec![
            ActionKind::CreateCommitStatus,
            ActionKind::Comment,
            ActionKind::Merge,
        ],
        10,
    );
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&grant, NOW)
        .unwrap();

    // 1. CreateCommitStatus
    let status_preview = ForgejoAction::CreateCommitStatus {
        context: "supremal/test".to_owned(),
        state: "success".to_owned(),
        description: "Test status".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-status")
    .unwrap();
    let status_record = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-status", status_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(status_record.state, ActionState::Confirmed.as_str());

    // 2. Comment
    let comment_preview = ForgejoAction::Comment {
        body: "issue comment".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-comment")
    .unwrap();
    let comment_record = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-comment", comment_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(comment_record.state, ActionState::Confirmed.as_str());

    // 3. ReviewComment
    let review_preview = ForgejoAction::ReviewComment {
        body: "review comment".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-review")
    .unwrap();
    let review_record = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-review", review_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(review_record.state, ActionState::Confirmed.as_str());

    let open = complete(
        transport
            .with_connector(|c| c.get_pull_request(OWNER, NAME, 7, NOW))
            .unwrap(),
    );
    assert_eq!(open.state, "open");
    assert_eq!(open.checks[0].name, "supremal/test");
    assert_eq!(open.checks[0].status.as_deref(), Some("success"));
    assert_eq!(open.revisions[0].oid, "new");
    assert_eq!(open.revisions[0].checks, open.checks);
    let reviews = complete(
        transport
            .with_connector(|c| c.list_reviews(OWNER, NAME, 7, NOW))
            .unwrap(),
    );
    assert_eq!(reviews[0].state, "COMMENT");
    assert_eq!(reviews[0].stale, Some(true));
    assert_eq!(reviews[0].dismissed, Some(false));

    // 4a. Merge without A3 HumanApproval is refused before hitting the host
    let unapproved_merge = ForgejoAction::Merge {
        method: "merge".to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        "new",
        "k-merge-no-approval",
    )
    .unwrap();
    let refused = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request(
                "act-merge-unapproved",
                unapproved_merge,
                Some(&grant.id),
                None,
            ),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(refused.state, ActionState::Refused.as_str());
    assert!(
        refused
            .outcome
            .as_deref()
            .is_some_and(|msg| msg.contains("approval"))
    );

    // 4b. Merge with stale expected_revision is superseded when live PR head is "new"
    let stale_merge = ForgejoAction::Merge {
        method: "merge".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "stale", "k-merge-stale")
    .unwrap();
    let stale_approval = human_approval(&stale_merge);
    let superseded = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request(
                "act-merge-stale",
                stale_merge,
                Some(&grant.id),
                Some(stale_approval),
            ),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(superseded.state, ActionState::Superseded.as_str());
    assert!(
        superseded
            .outcome
            .as_deref()
            .is_some_and(|msg| msg.contains("revision"))
    );

    // 4c. Approved merge with matching head SHA succeeds
    let merge_preview = ForgejoAction::Merge {
        method: "merge".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-merge-ok")
    .unwrap();
    let approval = human_approval(&merge_preview);
    let merged = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request(
                "act-merge-ok",
                merge_preview,
                Some(&grant.id),
                Some(approval),
            ),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(merged.state, ActionState::Confirmed.as_str());
    assert!(
        store
            .list_action_log("act-merge-ok")
            .unwrap()
            .iter()
            .any(|entry| entry.entry.state == ActionState::Confirmed.as_str())
    );

    assert_eq!(
        complete(
            transport
                .with_connector(|c| c.get_pull_request(OWNER, NAME, 7, NOW))
                .unwrap()
        )
        .state,
        "merged"
    );
}

#[test]
fn forgejo_action_pipeline_enforces_grants_reviews_rate_limits_and_permissions() {
    let mut http = MockTransport::default();
    // ApproveReview
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        reviews_path(),
        json!({"event": "APPROVED", "body": "LGTM", "commit_id": "new"}),
        201,
        Some(json!({
            "id": 9, "user": {"login": OWNER}, "state": "APPROVED", "body": "LGTM", "commit_id": "new"
        })),
    );
    // RequestChanges
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        reviews_path(),
        json!({"event": "REQUEST_CHANGES", "body": "Please fix", "commit_id": "new"}),
        201,
        Some(json!({
            "id": 10, "user": {"login": OWNER}, "state": "REQUEST_CHANGES", "body": "Please fix", "commit_id": "new"
        })),
    );
    // Archived repo permission check -> Superseded
    http.get("/user", user_json(), None);
    let mut archived = repo_json();
    archived["archived"] = json!(true);
    http.get(REPO, archived, None);

    let connector =
        ForgejoConnector::new(http, &format!("{BASE}/"), ForgeFlavor::Forgejo, true).unwrap();
    let transport = ForgejoActionTransport::new(connector, test_identity()).unwrap();
    let account = transport.account().to_owned();
    let repo_full = format!("{OWNER}/{NAME}");
    let pr_subject = ForgejoSubject::PullRequest(7);

    let mut store = TempStore::new("grants");
    // Grant with rate limit of 2 covering ApproveReview and RequestChanges (NOT CreateCommitStatus)
    let grant = test_grant(
        "grant-reviews",
        ActionClass::A1,
        vec![ActionKind::ApproveReview, ActionKind::RequestChanges],
        2,
    );
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&grant, NOW)
        .unwrap();

    // Commit status refused because grant does not include CreateCommitStatus
    let status_preview = ForgejoAction::CreateCommitStatus {
        context: "ci/check".to_owned(),
        state: "success".to_owned(),
        description: "ok".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-no-grant")
    .unwrap();
    let refused_status = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-no-grant", status_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(refused_status.state, ActionState::Refused.as_str());

    // ApproveReview succeeds (1/2 of rate limit)
    let approve_preview = ForgejoAction::ApproveReview {
        body: "LGTM".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-approve")
    .unwrap();
    let approved = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-approve", approve_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(approved.state, ActionState::Confirmed.as_str());

    // RequestChanges succeeds (2/2 of rate limit)
    let changes_preview = ForgejoAction::RequestChanges {
        body: "Please fix".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-changes")
    .unwrap();
    let requested = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-changes", changes_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(requested.state, ActionState::Confirmed.as_str());

    // Third review refused by rate limit
    let rate_limited_preview = ForgejoAction::ApproveReview {
        body: "again".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-rate-limit")
    .unwrap();
    let limited = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-limit", rate_limited_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(limited.state, ActionState::Refused.as_str());
    assert!(
        limited
            .outcome
            .as_deref()
            .is_some_and(|msg| msg.contains("rate limit"))
    );

    // Separate grant for archived permission check
    let perm_grant = test_grant("grant-perm", ActionClass::A1, vec![ActionKind::Comment], 5);
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&perm_grant, NOW)
        .unwrap();
    let comment_preview = ForgejoAction::Comment {
        body: "archived check".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-archived")
    .unwrap();
    let superseded = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-archived", comment_preview, Some(&perm_grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(superseded.state, ActionState::Superseded.as_str());
    assert!(
        superseded
            .outcome
            .as_deref()
            .is_some_and(|msg| msg.contains("permission"))
    );
}

#[test]
fn forgejo_action_pipeline_recovers_interrupted_sends_via_read_back() {
    let mut http = MockTransport::default();

    // Case 1: Comment POST drops connection, but effect landed on host -> Confirmed without duplicate POST
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.0.push_back(Request {
        method: "POST",
        path: ISSUES.to_owned(),
        body: Some(json!({"body": "dropped reply"})),
        response: Err(TransportError::Offline("connection reset".to_owned())),
    });
    // read_effect_applied: GET /user + GET /issues/7/comments?page=1&limit=50 (contains comment!)
    http.get("/user", user_json(), None);
    http.page(
        ISSUES,
        1,
        json!([{"id": 44, "body": "dropped reply", "user": {"login": OWNER}}]),
        1,
    );

    // Case 2: Commit status POST drops connection, read-back proves absence -> NotSent -> single retry -> Confirmed
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.0.push_back(Request {
        method: "POST",
        path: format!("{REPO}/statuses/new"),
        body: Some(json!({
            "context": "supremal/retry", "state": "success", "description": "Retryable"
        })),
        response: Err(TransportError::Offline("timeout".to_owned())),
    });
    // read_effect_applied: GET /user + empty status list -> NotSent
    http.get("/user", user_json(), None);
    http.page(
        &format!("{REPO}/commits/new/status"),
        1,
        json!({"statuses": []}),
        0,
    );
    // Automatic single retry from NotSent: preflight + POST succeeds
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.post(
        format!("{REPO}/statuses/new"),
        json!({"context": "supremal/retry", "state": "success", "description": "Retryable"}),
        201,
        Some(json!({
            "context": "supremal/retry", "status": "success", "description": "Retryable"
        })),
    );

    // Case 3: Merge POST drops connection, read-back returns ambiguous state (closed without merged flag) -> stays Unconfirmed
    queue_preflight(&mut http, "new");
    http.get("/user", user_json(), None);
    http.0.push_back(Request {
        method: "POST",
        path: format!("{PULL}/merge"),
        body: Some(json!({"Do": "merge", "head_commit_id": "new"})),
        response: Err(TransportError::Offline("connection lost".to_owned())),
    });
    // read_effect_applied: GET /user + PR missing merged flag -> fails closed -> stays Unconfirmed
    http.get("/user", user_json(), None);
    http.get(
        PULL,
        json!({"id": 173, "number": 7, "state": "closed", "head": {"sha": "new"}}),
        None,
    );

    let connector =
        ForgejoConnector::new(http, &format!("{BASE}/"), ForgeFlavor::Forgejo, true).unwrap();
    let transport = ForgejoActionTransport::new(connector, test_identity()).unwrap();
    let account = transport.account().to_owned();
    let repo_full = format!("{OWNER}/{NAME}");
    let pr_subject = ForgejoSubject::PullRequest(7);

    let mut store = TempStore::new("recovery");
    let grant = test_grant(
        "grant-recovery",
        ActionClass::A3,
        vec![
            ActionKind::Comment,
            ActionKind::CreateCommitStatus,
            ActionKind::Merge,
        ],
        10,
    );
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&grant, NOW)
        .unwrap();

    // Case 1
    let c_preview = ForgejoAction::Comment {
        body: "dropped reply".to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        "new",
        "k-recover-confirmed",
    )
    .unwrap();
    let c_rec = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-recover-confirmed", c_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(c_rec.state, ActionState::Confirmed.as_str());
    assert_eq!(
        c_rec.outcome.as_deref(),
        Some("effect confirmed by read-back")
    );

    // Case 2
    let s_preview = ForgejoAction::CreateCommitStatus {
        context: "supremal/retry".to_owned(),
        state: "success".to_owned(),
        description: "Retryable".to_owned(),
    }
    .preview(&account, &repo_full, &pr_subject, "new", "k-recover-retry")
    .unwrap();
    let s_rec = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("act-recover-retry", s_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(s_rec.state, ActionState::Confirmed.as_str());
    let log = store.list_action_log("act-recover-retry").unwrap();
    assert!(
        log.iter()
            .any(|entry| entry.entry.state == ActionState::NotSent.as_str())
    );

    // Case 3
    let m_preview = ForgejoAction::Merge {
        method: "merge".to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        "new",
        "k-recover-ambiguous",
    )
    .unwrap();
    let m_approval = human_approval(&m_preview);
    let m_rec = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request(
                "act-recover-ambiguous",
                m_preview,
                Some(&grant.id),
                Some(m_approval),
            ),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(m_rec.state, ActionState::Unconfirmed.as_str());
}

#[test]
fn forgejo_curl_transport_aborts_in_flight_write_when_automation_stops() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let (post_started_tx, post_started_rx) = mpsc::channel();
    let (release_server_tx, release_server_rx) = mpsc::channel::<()>();

    let server = thread::spawn(move || {
        // Respond to: 1) /user (perm), 2) /repos/... (perm), 3) /user (rev), 4) /pulls/7 (rev), 5) /user (send), 6) POST /issues/7/comments (hangs until stop!)
        for step in 0..6 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            if step == 5 {
                let _ = post_started_tx.send(());
                let _ = release_server_rx.recv();
                return;
            }
            let body = match step {
                0 | 2 | 4 => user_json().to_string(),
                1 => repo_json().to_string(),
                3 => pull_json("new", "open", false).to_string(),
                _ => unreachable!(),
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });

    let mut temp = TempStore::new("stop-fence");
    let db_path = temp.path.clone();
    let store = temp.store();

    let curl = CurlForgejoTransport::new(Some(format!("token-{}", std::process::id()))).unwrap();
    let connector = ForgejoConnector::new(curl, &base_url, ForgeFlavor::Forgejo, true).unwrap();
    let identity = HostIdentity {
        flavor: ForgeFlavor::Forgejo,
        version: "10.0.3+forgejo".to_owned(),
        base_url: base_url.clone(),
        user_id: Some(3),
        login: Some(OWNER.to_owned()),
    };
    let transport = ForgejoActionTransport::new(connector, identity).unwrap();
    let account = transport.account().to_owned();
    let grant = test_grant("grant-stop", ActionClass::A1, vec![ActionKind::Comment], 5);
    ActionPipeline::new(store, &transport)
        .create_grant(&grant, NOW)
        .unwrap();

    let db_path_stopper = db_path.clone();
    let stopper = thread::spawn(move || {
        post_started_rx.recv().unwrap();
        let _ =
            stop_with_read_back(&db_path_stopper, NOW + 1, "operator stop", |_| Ok(false)).unwrap();
    });

    let preview = ForgejoAction::Comment {
        body: "in-flight write".to_owned(),
    }
    .preview(
        &account,
        &format!("{OWNER}/{NAME}"),
        &ForgejoSubject::PullRequest(7),
        "new",
        "k-stop-fence",
    )
    .unwrap();
    let record = ActionPipeline::new(store, &transport)
        .execute(
            &action_request("act-stop-fence", preview, Some(&grant.id), None),
            allow_conditions,
        )
        .unwrap();
    assert_eq!(record.state, ActionState::Unconfirmed.as_str());
    assert!(
        record
            .outcome
            .as_deref()
            .is_some_and(|msg| msg.contains("unconfirmed"))
    );

    stopper.join().unwrap();
    let _ = release_server_tx.send(());
    server.join().unwrap();
}

#[test]
#[ignore = "requires disposable Forgejo and FORGEJO_TEST_URL / FORGEJO_TEST_TOKEN"]
fn live_forgejo_open_to_merged_lifecycle() {
    live_lifecycle("FORGEJO", ForgeFlavor::Forgejo);
}

#[test]
#[ignore = "requires disposable Gitea and GITEA_TEST_URL / GITEA_TEST_TOKEN"]
fn live_gitea_connector_suite() {
    live_lifecycle("GITEA", ForgeFlavor::Gitea);
}

fn live_lifecycle(prefix: &str, flavor: ForgeFlavor) {
    let url = std::env::var(format!("{prefix}_TEST_URL"))
        .expect("run with scripts/forgejo_gitea_test_env.sh");
    let token = std::env::var(format!("{prefix}_TEST_TOKEN")).expect("missing fixture token");
    let url = url.trim_end_matches('/');
    let mut raw = CurlForgejoTransport::new(Some(token.clone())).expect("valid fixture credential");
    let transport = CurlForgejoTransport::new(Some(token)).expect("valid fixture credential");
    let mut connector =
        ForgejoConnector::new(transport, url, ForgeFlavor::Gitea, true).expect("valid fixture URL");
    let identity = complete(connector.identify(NOW));
    assert_eq!(identity.flavor, flavor);
    assert_eq!(identity.login.as_deref(), Some(OWNER));
    assert_eq!(connector.capabilities().flavor, flavor);
    for action in ["merge_queue", "merge_queue_pause", "merge_queue_resume"] {
        assert!(connector.check_action_supported(action).is_err());
    }

    let repo = complete(connector.get_repository(OWNER, NAME, NOW));
    let trunk = complete(connector.get_trunk_tip(OWNER, NAME, &repo.default_branch, NOW));
    let branch = format!("lifecycle-{}", &trunk.oid[..12]);
    fixture_post(
        &mut raw,
        url,
        &format!("{REPO}/branches"),
        &json!({"new_branch_name": branch, "old_branch_name": repo.default_branch}),
    );
    let path = format!("{branch}.txt");
    fixture_post(
        &mut raw,
        url,
        &format!("{REPO}/contents/{path}"),
        &json!({"branch": branch, "content": "U3VwcmVtYWwK", "message": "Exercise connector"}),
    );
    let opened = fixture_post(
        &mut raw,
        url,
        &format!("{REPO}/pulls"),
        &json!({"base": repo.default_branch, "head": branch, "title": "Exercise connector"}),
    );
    let number = opened["number"].as_u64().expect("created pull number");
    let sha = opened["head"]["sha"].as_str().expect("created head SHA");

    let transport = ForgejoActionTransport::new(connector, identity).expect("verified transport");
    let account = transport.account().to_owned();
    let repo_full = format!("{OWNER}/{NAME}");
    let pr_subject = ForgejoSubject::PullRequest(number);

    let mut store = TempStore::new(&format!("live-{prefix}"));
    let grant = test_grant(
        &format!("grant-live-{prefix}"),
        ActionClass::A3,
        vec![
            ActionKind::CreateCommitStatus,
            ActionKind::Comment,
            ActionKind::Merge,
        ],
        10 + MERGE_405_MAX_ATTEMPTS as u32,
    );
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&grant, NOW)
        .expect("persist grant");

    let status_preview = ForgejoAction::CreateCommitStatus {
        context: "supremal/test".to_owned(),
        state: "success".to_owned(),
        description: "Integration test".to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        sha,
        &format!("live-status-{number}"),
    )
    .expect("status preview");
    let status_rec = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("live-status", status_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .expect("status action");
    assert_eq!(status_rec.state, ActionState::Confirmed.as_str());

    let text = "A comment with \"quotes\", a \\ and\nanother line.";
    let comment_preview = ForgejoAction::Comment {
        body: text.to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        sha,
        &format!("live-comment-{number}"),
    )
    .expect("comment preview");
    let comment_rec = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("live-comment", comment_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .expect("comment action");
    assert_eq!(comment_rec.state, ActionState::Confirmed.as_str());

    let review_body = "Review from integration test";
    let review_preview = ForgejoAction::ReviewComment {
        body: review_body.to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        sha,
        &format!("live-review-{number}"),
    )
    .expect("review preview");
    let review_rec = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("live-review", review_preview, Some(&grant.id), None),
            allow_conditions,
        )
        .expect("review action");
    assert_eq!(review_rec.state, ActionState::Confirmed.as_str());

    let inline = fixture_post(
        &mut raw,
        url,
        &format!("{REPO}/pulls/{number}/reviews"),
        &json!({"event": "COMMENT", "commit_id": sha, "comments": [{"path": path, "new_position": 1, "body": "Inline review comment"}]}),
    );
    let inline_id = inline["id"].as_u64().expect("created inline review ID");

    let open = complete(
        transport
            .with_connector(|c| c.get_pull_request(OWNER, NAME, number, NOW))
            .unwrap(),
    );
    assert_eq!(open.state, "open");
    assert_eq!(open.head_oid.as_deref(), Some(sha));
    assert_eq!(open.checks[0].status.as_deref(), Some("success"));
    assert!(open.checks_complete);
    let pulls = complete(
        transport
            .with_connector(|c| c.list_pull_requests(OWNER, NAME, "open", 1, 50, NOW))
            .unwrap(),
    );
    assert!(pulls.iter().any(|pr| pr.number == number));
    let revisions = complete(
        transport
            .with_connector(|c| {
                c.list_pull_request_revisions(OWNER, NAME, number, &open.revisions, NOW)
            })
            .unwrap(),
    );
    assert_eq!(revisions.last().unwrap().oid, sha);
    assert_eq!(revisions.last().unwrap().checks, open.checks);
    let old_head = RevisionRecord {
        oid: trunk.oid.clone(),
        committed_at: trunk.committed_at,
        replaced_by: None,
        checks: trunk.checks,
        checks_complete: trunk.checks_complete,
    };
    let with_ancestor = complete(
        transport
            .with_connector(|c| {
                c.list_pull_request_revisions(
                    OWNER,
                    NAME,
                    number,
                    std::slice::from_ref(&old_head),
                    NOW,
                )
            })
            .unwrap(),
    );
    assert!(with_ancestor.contains(&old_head));
    assert_eq!(
        complete(
            transport
                .with_connector(|c| c.get_commit_statuses(OWNER, NAME, sha, NOW))
                .unwrap()
        ),
        open.checks
    );
    let reviews = complete(
        transport
            .with_connector(|c| c.list_reviews(OWNER, NAME, number, NOW))
            .unwrap(),
    );
    assert!(
        reviews
            .iter()
            .any(|item| item.body == review_body && item.commit_id.as_deref() == Some(sha))
    );
    assert!(reviews.iter().any(|item| item.id == inline_id));
    let comments = complete(
        transport
            .with_connector(|c| c.list_comments(OWNER, NAME, number, NOW))
            .unwrap(),
    );
    assert!(
        comments
            .iter()
            .any(|item| item.body == text && !item.is_inline)
    );
    assert!(comments.iter().any(|item| item.is_inline
        && item.path.as_deref() == Some(&path)
        && item.line == Some(1)
        && item.side == Some(CommentSide::New)));

    wait_for_fixture_mergeable(&mut raw, url, number, sha);

    // Merge without HumanApproval must be refused
    let unapproved = ForgejoAction::Merge {
        method: "merge".to_owned(),
    }
    .preview(
        &account,
        &repo_full,
        &pr_subject,
        sha,
        &format!("live-merge-unapproved-{number}"),
    )
    .expect("merge preview");
    let refused = ActionPipeline::new(&mut store, &transport)
        .execute(
            &action_request("live-merge-unapproved", unapproved, Some(&grant.id), None),
            allow_conditions,
        )
        .expect("unapproved merge");
    assert_eq!(refused.state, ActionState::Refused.as_str());

    // Merge with HumanApproval succeeds (retrying transient HTTP 405s from disposable forges)
    merge_fixture_pull_request(
        &mut store, &transport, &grant.id, &mut raw, url, number, sha,
    );
    assert_eq!(
        complete(
            transport
                .with_connector(|c| c.get_pull_request(OWNER, NAME, number, NOW))
                .unwrap()
        )
        .state,
        "merged"
    );
    let trunk_after = complete(
        transport
            .with_connector(|c| c.get_trunk_tip(OWNER, NAME, &repo.default_branch, NOW))
            .unwrap(),
    );
    assert_ne!(trunk_after.oid, trunk.oid);
}

const MERGE_405_MAX_ATTEMPTS: usize = 20;

fn is_transient_merge_405(err: &str) -> bool {
    err == "transport error: Forgejo/Gitea API returned HTTP 405"
}

fn last_unconfirmed_detail(store: &SqliteStore, action_id: &str) -> Option<String> {
    store
        .list_action_log(action_id)
        .ok()?
        .into_iter()
        .rev()
        .find(|entry| entry.entry.state == ActionState::Unconfirmed.as_str())
        .map(|entry| entry.entry.detail)
}

#[allow(clippy::too_many_arguments)]
fn merge_pull_request_with_retry<T: ForgejoHttpTransport>(
    store: &mut SqliteStore,
    transport: &ForgejoActionTransport<T>,
    grant_id: &str,
    number: u64,
    expected_head_sha: &str,
    max_attempts: usize,
    mut wait_ready: impl FnMut(),
    mut sleep: impl FnMut(),
) -> Result<(), (usize, String)> {
    assert!(max_attempts > 0, "max_attempts must be at least 1");
    let account = transport.account().to_owned();
    let repo_full = format!("{OWNER}/{NAME}");
    let pr_subject = ForgejoSubject::PullRequest(number);
    for attempt in 1..=max_attempts {
        let preview = ForgejoAction::Merge {
            method: "merge".to_owned(),
        }
        .preview(
            &account,
            &repo_full,
            &pr_subject,
            expected_head_sha,
            &format!("live-merge-{number}-attempt-{attempt}"),
        )
        .expect("merge preview");
        let approval = human_approval(&preview);
        let action_id = format!("live-merge-{number}-attempt-{attempt}");
        let record = ActionPipeline::new(store, transport)
            .execute(
                &action_request(&action_id, preview, Some(grant_id), Some(approval)),
                allow_conditions,
            )
            .map_err(|err| (attempt, err.to_string()))?;
        if record.state == ActionState::Confirmed.as_str() {
            return Ok(());
        }
        let detail = last_unconfirmed_detail(store, &action_id)
            .or(record.outcome)
            .unwrap_or_else(|| format!("unexpected merge state: {}", record.state));
        if is_transient_merge_405(&detail) && attempt < max_attempts {
            sleep();
            wait_ready();
            continue;
        }
        return Err((attempt, detail));
    }
    unreachable!("merge retry loop always returns on the final attempt")
}

#[allow(
    clippy::disallowed_methods,
    reason = "wait between retries when the disposable forge returns transient HTTP 405 during merge"
)]
#[allow(clippy::too_many_arguments)]
fn merge_fixture_pull_request<T: ForgejoHttpTransport>(
    store: &mut SqliteStore,
    transport: &ForgejoActionTransport<T>,
    grant_id: &str,
    raw: &mut T,
    url: &str,
    number: u64,
    sha: &str,
) {
    if let Err((attempts, err)) = merge_pull_request_with_retry(
        store,
        transport,
        grant_id,
        number,
        sha,
        MERGE_405_MAX_ATTEMPTS,
        || wait_for_fixture_mergeable(raw, url, number, sha),
        || std::thread::sleep(std::time::Duration::from_millis(250)),
    ) {
        panic!("PR {number} merge failed after {attempts} attempt(s): {err}");
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "wait for the disposable forge's background PR check"
)]
fn wait_for_fixture_mergeable<T: ForgejoHttpTransport>(
    transport: &mut T,
    url: &str,
    number: u64,
    sha: &str,
) {
    wait_for_fixture_mergeable_with_sleep(transport, url, number, sha, 40, || {
        std::thread::sleep(std::time::Duration::from_millis(250));
    });
}

fn wait_for_fixture_mergeable_with_sleep<T: ForgejoHttpTransport>(
    transport: &mut T,
    url: &str,
    number: u64,
    sha: &str,
    max_attempts: usize,
    mut sleep: impl FnMut(),
) {
    let pull_path = format!("{url}/api/v1{REPO}/pulls/{number}");
    let status_path = format!("{url}/api/v1{REPO}/commits/{sha}/status");
    for attempt in 0..max_attempts {
        let response = transport
            .request("GET", &pull_path, None)
            .expect("fixture merge readiness");
        assert_eq!(response.status, 200, "could not read fixture PR");
        let pull: Value = serde_json::from_str(&response.body).expect("fixture PR JSON");
        assert_eq!(
            pull["head"]["sha"].as_str(),
            Some(sha),
            "fixture head changed"
        );
        let mergeable = match pull["mergeable"].as_bool() {
            Some(flag) => flag,
            None => panic!("fixture PR has no mergeable flag"),
        };
        let is_open = pull["state"].as_str() == Some("open");
        if is_open && mergeable && fixture_status_is_success(transport, &status_path) {
            return;
        }
        if attempt + 1 < max_attempts {
            sleep();
        }
    }
    panic!("PR {number} did not become open, mergeable, and pass supremal/test");
}

fn fixture_status_is_success<T: ForgejoHttpTransport>(
    transport: &mut T,
    status_path: &str,
) -> bool {
    let response = transport
        .request("GET", status_path, None)
        .expect("fixture commit status readiness");
    assert_eq!(response.status, 200, "could not read fixture commit status");
    let combined: Value = serde_json::from_str(&response.body).expect("fixture commit status JSON");
    combined["statuses"].as_array().is_some_and(|statuses| {
        statuses.iter().any(|entry| {
            entry["context"].as_str() == Some("supremal/test")
                && entry["status"].as_str() == Some("success")
        })
    })
}

fn fixture_post(
    transport: &mut CurlForgejoTransport,
    url: &str,
    path: &str,
    body: &Value,
) -> Value {
    let response = transport
        .request("POST", &format!("{url}/api/v1{path}"), Some(body))
        .expect("fixture write transport");
    assert!(
        (200..300).contains(&response.status),
        "{path}: HTTP {} {}",
        response.status,
        response.body
    );
    serde_json::from_str(&response.body).expect("fixture JSON")
}

fn queue_failed_merge_attempt(http: &mut MockTransport, payload: &Value, status: u16) {
    // ActionPipeline retries a NotSent action once internally (2 Sending attempts total).
    for _ in 0..2 {
        queue_preflight(http, "new");
        http.get("/user", user_json(), None);
        http.post(format!("{PULL}/merge"), payload.clone(), status, None);
        // read_effect_applied confirms PR is still open / not merged
        http.get("/user", user_json(), None);
        http.get(PULL, pull_json("new", "open", false), None);
    }
}

fn queue_successful_merge_attempt(http: &mut MockTransport, payload: &Value) {
    queue_preflight(http, "new");
    http.get("/user", user_json(), None);
    http.post(format!("{PULL}/merge"), payload.clone(), 204, None);
}

#[test]
fn merge_retry_recovers_from_transient_http_405() {
    let mut http = MockTransport::default();
    let payload = json!({"Do": "merge", "head_commit_id": "new"});
    queue_failed_merge_attempt(&mut http, &payload, 405);
    queue_failed_merge_attempt(&mut http, &payload, 405);
    queue_successful_merge_attempt(&mut http, &payload);
    let connector = ForgejoConnector::new(http, &format!("{BASE}/"), ForgeFlavor::Forgejo, true)
        .expect("valid URL");
    let transport =
        ForgejoActionTransport::new(connector, test_identity()).expect("verified transport");
    let mut store = TempStore::new("merge-retry-405-ok");
    let grant = test_grant(
        "grant-merge-405-ok",
        ActionClass::A3,
        vec![ActionKind::Merge],
        10,
    );
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&grant, NOW)
        .expect("persist grant");

    let mut readiness_checks = 0;
    let mut sleeps = 0;
    let result = merge_pull_request_with_retry(
        &mut store,
        &transport,
        &grant.id,
        7,
        "new",
        5,
        || readiness_checks += 1,
        || sleeps += 1,
    );

    assert!(
        result.is_ok(),
        "expected transient 405 recovery: {result:?}"
    );
    assert_eq!(sleeps, 2);
    assert_eq!(readiness_checks, 2);
}

#[test]
fn merge_retry_fails_immediately_on_http_409_and_403() {
    for status in [409_u16, 403_u16] {
        let mut http = MockTransport::default();
        let payload = json!({"Do": "merge", "head_commit_id": "new"});
        queue_failed_merge_attempt(&mut http, &payload, status);
        let connector =
            ForgejoConnector::new(http, &format!("{BASE}/"), ForgeFlavor::Forgejo, true)
                .expect("valid URL");
        let transport =
            ForgejoActionTransport::new(connector, test_identity()).expect("verified transport");
        let mut store = TempStore::new(&format!("merge-retry-{status}"));
        let grant = test_grant(
            &format!("grant-merge-{status}"),
            ActionClass::A3,
            vec![ActionKind::Merge],
            10,
        );
        ActionPipeline::new(&mut store, &transport)
            .create_grant(&grant, NOW)
            .expect("persist grant");

        let mut readiness_checks = 0;
        let mut sleeps = 0;
        let err = merge_pull_request_with_retry(
            &mut store,
            &transport,
            &grant.id,
            7,
            "new",
            5,
            || readiness_checks += 1,
            || sleeps += 1,
        )
        .expect_err("non-405 HTTP error should fail immediately");

        assert_eq!(err.0, 1);
        assert_eq!(
            err.1,
            format!("transport error: Forgejo/Gitea API returned HTTP {status}")
        );
        assert_eq!(sleeps, 0);
        assert_eq!(readiness_checks, 0);
    }
}

#[test]
fn merge_retry_stops_at_retry_limit_on_persistent_http_405() {
    let mut http = MockTransport::default();
    let payload = json!({"Do": "merge", "head_commit_id": "new"});
    for _ in 0..3 {
        queue_failed_merge_attempt(&mut http, &payload, 405);
    }
    let connector = ForgejoConnector::new(http, &format!("{BASE}/"), ForgeFlavor::Forgejo, true)
        .expect("valid URL");
    let transport =
        ForgejoActionTransport::new(connector, test_identity()).expect("verified transport");
    let mut store = TempStore::new("merge-retry-405-limit");
    let grant = test_grant(
        "grant-merge-405-limit",
        ActionClass::A3,
        vec![ActionKind::Merge],
        10,
    );
    ActionPipeline::new(&mut store, &transport)
        .create_grant(&grant, NOW)
        .expect("persist grant");

    let mut readiness_checks = 0;
    let mut sleeps = 0;
    let err = merge_pull_request_with_retry(
        &mut store,
        &transport,
        &grant.id,
        7,
        "new",
        3,
        || readiness_checks += 1,
        || sleeps += 1,
    )
    .expect_err("persistent 405 should fail after exhausting retry budget");

    assert_eq!(err.0, 3);
    assert_eq!(
        err.1,
        "transport error: Forgejo/Gitea API returned HTTP 405"
    );
    assert_eq!(sleeps, 2);
    assert_eq!(readiness_checks, 2);
}

#[test]
fn wait_for_fixture_mergeable_checks_open_state_mergeable_and_commit_status() {
    let mut http = MockTransport::default();
    let mut pull_not_mergeable = pull_json("new", "open", false);
    pull_not_mergeable["mergeable"] = json!(false);
    http.get(PULL, pull_not_mergeable, None);

    let mut pull_not_open = pull_json("new", "closed", false);
    pull_not_open["mergeable"] = json!(true);
    http.get(PULL, pull_not_open, None);

    let mut pull_ready = pull_json("new", "open", false);
    pull_ready["mergeable"] = json!(true);
    http.get(PULL, pull_ready.clone(), None);
    http.get(
        format!("{REPO}/commits/new/status"),
        json!({"statuses": [status_json("pending")]}),
        None,
    );

    http.get(PULL, pull_ready, None);
    http.get(
        format!("{REPO}/commits/new/status"),
        json!({"statuses": [status_json("success")]}),
        None,
    );

    let mut sleeps = 0;
    wait_for_fixture_mergeable_with_sleep(&mut http, BASE, 7, "new", 5, || sleeps += 1);
    assert_eq!(sleeps, 3);
}
