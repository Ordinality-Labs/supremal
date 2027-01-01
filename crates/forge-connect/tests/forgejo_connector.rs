use std::collections::VecDeque;
use std::fmt::Debug;

use forge_connect::{
    CapabilitySupport, CommentSide, FetchOutcome, ForgeFlavor, ForgejoConnector,
    ForgejoHttpResponse, ForgejoHttpTransport, RevisionRecord, TransportError, detect_flavor,
    with_offline_fallback,
};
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
        "private": true, "archived": false
    })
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
        "id": 5, "user": {"login": "reviewer"}, "state": "COMMENT", "body": "review comment", "commit_id": "new",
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
    http.post(
        format!("{REPO}/statuses/new"),
        json!({"context": "supremal/test", "state": "success", "description": "Test status"}),
        201,
        Some(status_json("success")),
    );
    http.post(
        ISSUES,
        json!({"body": "issue comment"}),
        201,
        Some(json!({"id": 14, "body": "issue comment"})),
    );
    http.post(
        reviews_path(),
        json!({"event": "COMMENT", "body": "review comment"}),
        201,
        Some(review_json()),
    );
    http.get(PULL, pull_json("new", "open", false), None);
    http.page(
        &format!("{REPO}/commits/new/status"),
        1,
        json!({"statuses": [status_json("success")]}),
        1,
    );
    http.page(&reviews_path(), 1, json!([review_json()]), 1);
    http.post(
        format!("{PULL}/merge"),
        json!({"Do": "merge", "head_commit_id": "stale"}),
        409,
        None,
    );
    http.post(
        format!("{PULL}/merge"),
        json!({"Do": "merge", "head_commit_id": "new"}),
        204,
        None,
    );
    http.get(PULL, pull_json("new", "closed", true), None);
    http.page(
        &format!("{REPO}/commits/new/status"),
        1,
        json!({"statuses": [status_json("success")]}),
        1,
    );
    let mut connector = connect(http, true);

    let repo = complete(connector.get_repository(OWNER, NAME, NOW));
    assert_eq!(repo.owner, OWNER);
    assert_eq!(repo.provider_id, "141");
    assert!(repo.private);
    let trunk = complete(connector.get_trunk_tip(OWNER, NAME, &repo.default_branch, NOW));
    assert_eq!(trunk.oid, "old");
    assert!(trunk.checks_complete);
    assert_eq!(
        complete(connector.list_pull_requests(OWNER, NAME, "open", 1, 20, NOW))[0].number,
        7
    );
    let status = connector
        .create_commit_status(
            OWNER,
            NAME,
            "new",
            "supremal/test",
            "success",
            "Test status",
        )
        .unwrap();
    assert_eq!(
        connector
            .create_comment(OWNER, NAME, 7, "issue comment")
            .unwrap()
            .id,
        14
    );
    assert_eq!(
        connector
            .submit_review(OWNER, NAME, 7, "COMMENT", "review comment", None)
            .unwrap()
            .id,
        5
    );
    let open = complete(connector.get_pull_request(OWNER, NAME, 7, NOW));
    assert_eq!(open.state, "open");
    assert_eq!(open.checks, [status]);
    assert_eq!(open.revisions[0].oid, "new");
    assert_eq!(open.revisions[0].checks, open.checks);
    let reviews = complete(connector.list_reviews(OWNER, NAME, 7, NOW));
    assert_eq!(reviews[0].state, "COMMENT");
    assert_eq!(reviews[0].stale, Some(true));
    assert_eq!(reviews[0].dismissed, Some(false));
    assert!(
        matches!(connector.merge_pull_request(OWNER, NAME, 7, "merge", Some("stale")), Err(TransportError::Failed(message)) if message.contains("409"))
    );
    connector
        .merge_pull_request(OWNER, NAME, 7, "merge", Some("new"))
        .unwrap();
    assert_eq!(
        complete(connector.get_pull_request(OWNER, NAME, 7, NOW)).state,
        "merged"
    );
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
    let mut raw = LoopbackFixtureTransport::new(token.clone());
    let transport = LoopbackFixtureTransport::new(token);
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

    connector
        .create_commit_status(
            OWNER,
            NAME,
            sha,
            "supremal/test",
            "success",
            "Integration test",
        )
        .unwrap();
    let text = "A comment with \"quotes\", a \\ and\nanother line.";
    connector.create_comment(OWNER, NAME, number, text).unwrap();
    let review = connector
        .submit_review(
            OWNER,
            NAME,
            number,
            "COMMENT",
            "Review from integration test",
            Some(sha),
        )
        .unwrap();
    let inline = fixture_post(
        &mut raw,
        url,
        &format!("{REPO}/pulls/{number}/reviews"),
        &json!({"event": "COMMENT", "commit_id": sha, "comments": [{"path": path, "new_position": 1, "body": "Inline review comment"}]}),
    );
    let inline_id = inline["id"].as_u64().expect("created inline review ID");

    let open = complete(connector.get_pull_request(OWNER, NAME, number, NOW));
    assert_eq!(open.state, "open");
    assert_eq!(open.head_oid.as_deref(), Some(sha));
    assert_eq!(open.checks[0].status.as_deref(), Some("success"));
    assert!(open.checks_complete);
    let pulls = complete(connector.list_pull_requests(OWNER, NAME, "open", 1, 50, NOW));
    assert!(pulls.iter().any(|pr| pr.number == number));
    let revisions =
        complete(connector.list_pull_request_revisions(OWNER, NAME, number, &open.revisions, NOW));
    assert_eq!(revisions.last().unwrap().oid, sha);
    assert_eq!(revisions.last().unwrap().checks, open.checks);
    let old_head = RevisionRecord {
        oid: trunk.oid.clone(),
        committed_at: trunk.committed_at,
        replaced_by: None,
        checks: trunk.checks,
        checks_complete: trunk.checks_complete,
    };
    let with_ancestor = complete(connector.list_pull_request_revisions(
        OWNER,
        NAME,
        number,
        std::slice::from_ref(&old_head),
        NOW,
    ));
    assert!(with_ancestor.contains(&old_head));
    assert_eq!(
        complete(connector.get_commit_statuses(OWNER, NAME, sha, NOW)),
        open.checks
    );
    let reviews = complete(connector.list_reviews(OWNER, NAME, number, NOW));
    assert!(
        reviews
            .iter()
            .any(|item| item.id == review.id && item.body == review.body)
    );
    assert!(reviews.iter().any(|item| item.id == inline_id));
    let comments = complete(connector.list_comments(OWNER, NAME, number, NOW));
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
    merge_fixture_pull_request(&mut connector, &mut raw, url, number, sha);
    assert_eq!(
        complete(connector.get_pull_request(OWNER, NAME, number, NOW)).state,
        "merged"
    );
    let trunk_after = complete(connector.get_trunk_tip(OWNER, NAME, &repo.default_branch, NOW));
    assert_ne!(trunk_after.oid, trunk.oid);
}

const MERGE_405_MAX_ATTEMPTS: usize = 20;

fn is_transient_merge_405(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::Failed(message) if message == "Forgejo/Gitea API returned HTTP 405"
    )
}

fn merge_pull_request_with_retry<T: ForgejoHttpTransport>(
    connector: &mut ForgejoConnector<T>,
    number: u64,
    expected_head_sha: Option<&str>,
    max_attempts: usize,
    mut wait_ready: impl FnMut(),
    mut sleep: impl FnMut(),
) -> Result<(), (usize, TransportError)> {
    assert!(max_attempts > 0, "max_attempts must be at least 1");
    for attempt in 1..=max_attempts {
        match connector.merge_pull_request(OWNER, NAME, number, "merge", expected_head_sha) {
            Ok(()) => return Ok(()),
            Err(err) if is_transient_merge_405(&err) && attempt < max_attempts => {
                sleep();
                wait_ready();
            }
            Err(err) => return Err((attempt, err)),
        }
    }
    unreachable!("merge retry loop always returns on the final attempt")
}

#[allow(
    clippy::disallowed_methods,
    reason = "wait between retries when the disposable forge returns transient HTTP 405 during merge"
)]
fn merge_fixture_pull_request<T: ForgejoHttpTransport>(
    connector: &mut ForgejoConnector<T>,
    raw: &mut T,
    url: &str,
    number: u64,
    sha: &str,
) {
    if let Err((attempts, err)) = merge_pull_request_with_retry(
        connector,
        number,
        Some(sha),
        MERGE_405_MAX_ATTEMPTS,
        || wait_for_fixture_mergeable(raw, url, number, sha),
        || std::thread::sleep(std::time::Duration::from_millis(250)),
    ) {
        panic!("PR {number} merge failed after {attempts} attempt(s): {err:?}");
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
    transport: &mut impl ForgejoHttpTransport,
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

struct LoopbackFixtureTransport {
    token: String,
}

impl LoopbackFixtureTransport {
    fn new(token: String) -> Self {
        assert!(
            !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"')),
            "invalid fixture credential"
        );
        Self { token }
    }
}

impl ForgejoHttpTransport for LoopbackFixtureTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        use std::io::Write;
        use std::process::{Command, Stdio};

        assert!(
            url.starts_with("http://127.0.0.1:") || url.starts_with("https://"),
            "live fixture transport only accepts loopback HTTP or HTTPS URLs: {url}"
        );
        let mut child = Command::new("curl")
            .args([
                "--disable",
                "--silent",
                "--globoff",
                "--proto",
                "=http,https",
                "--connect-timeout",
                "5",
                "--max-time",
                "30",
                "--max-filesize",
                "16777216",
                "--include",
                "--suppress-connect-headers",
                "-K",
                "-",
                "--header",
                "Accept: application/json",
                "--request",
                method,
                "--url",
                url,
            ])
            .env_remove("SSLKEYLOGFILE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| TransportError::Failed("could not start curl".to_owned()))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| TransportError::Failed("missing curl stdin".to_owned()))?;
        writeln!(stdin, "header = \"Authorization: token {}\"", self.token)
            .map_err(|_| TransportError::Failed("could not configure curl".to_owned()))?;
        if let Some(body) = body {
            let escaped = body.to_string().replace('\\', "\\\\").replace('"', "\\\"");
            writeln!(
                stdin,
                "header = \"Content-Type: application/json\"\ndata-binary = \"{escaped}\""
            )
            .map_err(|_| TransportError::Failed("could not configure curl body".to_owned()))?;
        }
        drop(stdin);
        let output = child
            .wait_with_output()
            .map_err(|_| TransportError::Failed("could not wait for curl".to_owned()))?;
        if !output.status.success() {
            return Err(TransportError::Failed(format!(
                "curl exit {:?}",
                output.status.code()
            )));
        }
        let mut response = std::str::from_utf8(&output.stdout)
            .map_err(|_| TransportError::Failed("non-UTF-8 HTTP response".to_owned()))?;
        while let Some((header, body)) = response.split_once("\r\n\r\n") {
            let mut lines = header.split("\r\n");
            let status = lines
                .next()
                .and_then(|line| {
                    let mut parts = line.split_ascii_whitespace();
                    parts.next()?.starts_with("HTTP/").then_some(())?;
                    parts.next()?.parse::<u16>().ok()
                })
                .ok_or_else(|| TransportError::Failed("missing HTTP status".to_owned()))?;
            if status < 200 {
                response = body;
                continue;
            }
            let total_count = lines
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("x-total-count"))
                .and_then(|(_, count)| count.trim().parse().ok());
            return Ok(ForgejoHttpResponse {
                status,
                body: body.to_owned(),
                total_count,
            });
        }
        Err(TransportError::Failed(
            "missing HTTP response headers".to_owned(),
        ))
    }
}

#[test]
fn merge_retry_recovers_from_transient_http_405() {
    let mut http = MockTransport::default();
    let payload = json!({"Do": "merge", "head_commit_id": "new"});
    http.post(format!("{PULL}/merge"), payload.clone(), 405, None);
    http.post(format!("{PULL}/merge"), payload.clone(), 405, None);
    http.post(format!("{PULL}/merge"), payload, 204, None);
    let mut connector = connect(http, true);

    let mut readiness_checks = 0;
    let mut sleeps = 0;
    let result = merge_pull_request_with_retry(
        &mut connector,
        7,
        Some("new"),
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
        http.post(
            format!("{PULL}/merge"),
            json!({"Do": "merge", "head_commit_id": "new"}),
            status,
            None,
        );
        let mut connector = connect(http, true);

        let mut readiness_checks = 0;
        let mut sleeps = 0;
        let err = merge_pull_request_with_retry(
            &mut connector,
            7,
            Some("new"),
            5,
            || readiness_checks += 1,
            || sleeps += 1,
        )
        .expect_err("non-405 HTTP error should fail immediately");

        assert_eq!(err.0, 1);
        assert_eq!(
            err.1,
            TransportError::Failed(format!("Forgejo/Gitea API returned HTTP {status}"))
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
        http.post(format!("{PULL}/merge"), payload.clone(), 405, None);
    }
    let mut connector = connect(http, true);

    let mut readiness_checks = 0;
    let mut sleeps = 0;
    let err = merge_pull_request_with_retry(
        &mut connector,
        7,
        Some("new"),
        3,
        || readiness_checks += 1,
        || sleeps += 1,
    )
    .expect_err("persistent 405 should fail after exhausting retry budget");

    assert_eq!(err.0, 3);
    assert_eq!(
        err.1,
        TransportError::Failed("Forgejo/Gitea API returned HTTP 405".to_owned())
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
