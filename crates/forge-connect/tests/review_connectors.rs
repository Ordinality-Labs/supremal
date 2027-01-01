use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use forge_connect::action::{ActionConditions, ActionRequest, Dispatch};
use forge_connect::forgejo::{ForgejoHttpResponse, ForgejoHttpTransport};
use forge_connect::gitlab::{GitLabHttpResponse, GitLabHttpTransport};
use forge_connect::review::{
    ForgejoReviewInboxSource, ForgejoReviewTransport, GitHubReviewApi, GitHubReviewInboxSource,
    GitHubReviewTransport, GitLabReviewInboxSource, GitLabReviewTransport, ReviewAction,
    ReviewExecution, sync_review_inbox,
};
use forge_connect::{FetchOutcome, GraphQlTransport, RateBudget, TransportError};
use forge_core::action::{ActionActors, ActionClass, ActionKind, ActionState, ActorRole, Grant};
use forge_core::review::{ReviewAccount, ReviewTarget};
use forge_store::{GrantRecord, SqliteStore};
use serde_json::{Value, json};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_db(label: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "supremal-review-connectors-{label}-{}-{id}.db",
        std::process::id()
    ))
}

fn cleanup(path: &Path) {
    for suffix in ["", "-wal", "-shm", ".writer.lock"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let _ = std::fs::remove_file(p);
    }
}

fn save_grant(store: &mut SqliteStore, grant: &Grant) {
    store
        .save_grant(&GrantRecord {
            id: grant.id.clone(),
            actor: grant.actor.clone(),
            repository: grant.repository.clone(),
            max_class: grant.max_class.as_str().to_owned(),
            kinds: grant
                .kinds
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(","),
            expires_at_ms: grant.expires_at_ms,
            rate_limit_count: grant.rate_limit_count,
            rate_limit_window_ms: grant.rate_limit_window_ms,
            issued_by: grant.issued_by.clone(),
            created_at_ms: 0,
        })
        .unwrap();
}

fn action_request(
    id: &str,
    target: &ReviewTarget,
    action: &ReviewAction,
    revision: &str,
    key: &str,
    grant_id: Option<&str>,
) -> ActionRequest {
    let preview = action.preview(target, revision, key).unwrap();
    ActionRequest {
        id: id.to_owned(),
        preview,
        actors: ActionActors {
            initiator: "reviewer".to_owned(),
            agent: None,
            executor: "sup".to_owned(),
            account: target.source.account.clone(),
        },
        grant_id: grant_id.map(str::to_owned),
        approval: None,
    }
}

struct MockGraphQl(VecDeque<Result<String, TransportError>>);

impl GraphQlTransport for MockGraphQl {
    fn execute(&mut self, _query: &str) -> Result<String, TransportError> {
        self.0
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Failed("unexpected GraphQL call".into())))
    }
}

#[derive(Default)]
struct MockGitHubState {
    revision: String,
    comments: Vec<Value>,
    reviews: Vec<Value>,
    resolved_threads: Vec<String>,
    writes: usize,
}

struct MockGitHubApi(Arc<Mutex<MockGitHubState>>);

impl GitHubReviewApi for MockGitHubApi {
    fn get(&self, endpoint: &str) -> Result<Value, TransportError> {
        let state = self.0.lock().unwrap();
        if endpoint.ends_with("/pulls/42") {
            Ok(json!({"head": {"sha": state.revision}}))
        } else if endpoint == "repos/owner/repo" {
            Ok(json!({"permissions": {"pull": true, "push": true}}))
        } else if endpoint.ends_with("/issues/42/comments") {
            Ok(Value::Array(state.comments.clone()))
        } else if endpoint.ends_with("/pulls/42/reviews") {
            Ok(Value::Array(state.reviews.clone()))
        } else {
            Err(TransportError::Failed(format!("unexpected GET {endpoint}")))
        }
    }

    fn post(
        &self,
        endpoint: &str,
        payload: &Value,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError> {
        let write = || {
            let mut state = self.0.lock().unwrap();
            state.writes += 1;
            if endpoint.ends_with("/issues/42/comments") {
                state.comments.push(payload.clone());
                Ok(json!({"id": 100}))
            } else if endpoint.ends_with("/pulls/42/reviews") {
                let event = payload["event"].as_str().unwrap_or("");
                let mapped = match event {
                    "APPROVE" => "APPROVED",
                    "REQUEST_CHANGES" => "CHANGES_REQUESTED",
                    other => other,
                };
                state.reviews.push(json!({
                    "state": mapped,
                    "commit_id": payload["commit_id"],
                    "body": payload["body"],
                }));
                Ok(json!({"id": 200}))
            } else {
                Err(TransportError::Failed(format!(
                    "unexpected POST {endpoint}"
                )))
            }
        };
        match dispatch {
            Some(d) => d.start(write),
            None => write(),
        }
    }

    fn graphql(
        &self,
        _query: &str,
        variables: &Value,
        dispatch: Option<Dispatch<'_>>,
    ) -> Result<Value, TransportError> {
        let id = variables["id"].as_str().unwrap_or("").to_owned();
        if let Some(d) = dispatch {
            d.start(|| {
                let mut state = self.0.lock().unwrap();
                state.writes += 1;
                state.resolved_threads.push(id.clone());
                Ok(json!({"data": {"resolveReviewThread": {"thread": {"id": id, "isResolved": true}}}}))
            })
        } else {
            let state = self.0.lock().unwrap();
            let resolved = state.resolved_threads.contains(&id);
            Ok(json!({"data": {"node": {"isResolved": resolved}}}))
        }
    }
}

#[test]
fn github_review_inbox_sync_and_preserves_items_on_failure() {
    let db = temp_db("github-sync");
    let mut store = SqliteStore::open(&db).unwrap();
    let account = ReviewAccount {
        provider: "github".to_owned(),
        instance: "github.com".to_owned(),
        account: "alice".to_owned(),
    };
    let payload = json!({
        "data": {
            "search": {
                "nodes": [{
                    "number": 42,
                    "title": "Fix rebase diff",
                    "headRefOid": "abc123",
                    "baseRefOid": "base00",
                    "reviewDecision": "REVIEW_REQUIRED",
                    "repository": { "nameWithOwner": "owner/repo" },
                    "reviews": { "nodes": [{ "author": { "login": "bob" }, "state": "COMMENTED" }] },
                    "reviewThreads": { "nodes": [{ "isResolved": true }] }
                }]
            },
            "rateLimit": { "remaining": 4999, "limit": 5000, "cost": 1, "resetAt": "2027-01-01T12:00:00Z" }
        }
    })
    .to_string();
    let transport = MockGraphQl(VecDeque::from([
        Ok(payload),
        Err(TransportError::Offline("network down".into())),
    ]));
    let mut source =
        GitHubReviewInboxSource::new(account, transport, RateBudget::default_at(1000), 1000);

    let first = sync_review_inbox(&mut store, &mut source).unwrap();
    assert!(matches!(first, FetchOutcome::Complete { .. }));
    let items = store.list_review_items().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].id, "owner/repo#pull/42");
    assert_eq!(items[0].facts.supremal_saw.revision, "abc123");

    // Failed fetch must not delete existing review_items rows.
    let second = sync_review_inbox(&mut store, &mut source).unwrap();
    assert!(!second.is_complete());
    assert_eq!(store.list_review_items().unwrap().len(), 1);

    drop(store);
    cleanup(&db);
}

#[test]
fn github_review_transport_verifies_revision_and_executes_idempotently() {
    let db = temp_db("github-transport");
    let mut store = SqliteStore::open(&db).unwrap();
    let account = ReviewAccount {
        provider: "github".to_owned(),
        instance: "github.com".to_owned(),
        account: "alice".to_owned(),
    };
    let target = ReviewTarget {
        source: account.clone(),
        repository: "owner/repo".to_owned(),
        change: "pull/42".to_owned(),
    };
    let grant_repo = json!(["github", "github.com", "owner/repo"]).to_string();
    save_grant(
        &mut store,
        &Grant {
            id: "g-gh".to_owned(),
            actor: "reviewer".to_owned(),
            repository: grant_repo,
            max_class: ActionClass::A2,
            kinds: vec![
                ActionKind::Comment,
                ActionKind::ApproveReview,
                ActionKind::ResolveThread,
            ],
            expires_at_ms: 100_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 60_000,
            issued_by: "human".to_owned(),
            issued_by_role: ActorRole::Human,
        },
    );

    let state = Arc::new(Mutex::new(MockGitHubState {
        revision: "sha-v1".to_owned(),
        ..Default::default()
    }));
    let transport = GitHubReviewTransport::new(account, MockGitHubApi(Arc::clone(&state)));

    let approve = ReviewAction::Approve;
    let exec = ReviewExecution {
        target: &target,
        action: &approve,
        draft_id: None,
    };

    // Stale revision is refused before any write.
    let stale_req = action_request(
        "act-stale",
        &target,
        &approve,
        "sha-old",
        "key-stale",
        Some("g-gh"),
    );
    let stale_record = exec
        .execute(&mut store, &transport, &stale_req, |_| {
            Ok(ActionConditions {
                now_ms: 1_000,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    assert_eq!(stale_record.state, ActionState::Superseded.as_str());
    assert_eq!(state.lock().unwrap().writes, 0);

    // Matching revision confirms and replays idempotently without a second write.
    let ok_req = action_request(
        "act-ok",
        &target,
        &approve,
        "sha-v1",
        "key-ok",
        Some("g-gh"),
    );
    let confirmed = exec
        .execute(&mut store, &transport, &ok_req, |_| {
            Ok(ActionConditions {
                now_ms: 1_000,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    assert_eq!(confirmed.state, ActionState::Confirmed.as_str());
    assert_eq!(state.lock().unwrap().writes, 1);

    let replayed = exec
        .execute(&mut store, &transport, &ok_req, |_| {
            Ok(ActionConditions {
                now_ms: 2_000,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    assert_eq!(replayed.state, ActionState::Confirmed.as_str());
    assert_eq!(state.lock().unwrap().writes, 1);

    // Resolve thread also works through GraphQL.
    let resolve = ReviewAction::ResolveThread {
        thread: "PRRT_123".to_owned(),
    };
    let resolve_exec = ReviewExecution {
        target: &target,
        action: &resolve,
        draft_id: None,
    };
    let resolve_req = action_request(
        "act-resolve",
        &target,
        &resolve,
        "sha-v1",
        "key-resolve",
        Some("g-gh"),
    );
    let resolved = resolve_exec
        .execute(&mut store, &transport, &resolve_req, |_| {
            Ok(ActionConditions {
                now_ms: 3_000,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    assert_eq!(resolved.state, ActionState::Confirmed.as_str());
    assert_eq!(state.lock().unwrap().resolved_threads, vec!["PRRT_123"]);

    drop(store);
    cleanup(&db);
}

#[derive(Default)]
struct MockGitLab {
    writes: usize,
    approved: bool,
    notes: Vec<Value>,
}

#[derive(Clone, Default)]
struct SharedGitLab(Arc<Mutex<MockGitLab>>);

impl GitLabHttpTransport for SharedGitLab {
    fn get(&mut self, url: &str) -> Result<GitLabHttpResponse, TransportError> {
        let state = self.0.lock().unwrap();
        let body = if url.contains("/api/v4/merge_requests?") {
            json!([{
                "iid": 7,
                "title": "GitLab MR",
                "sha": "gl-sha-1",
                "references": { "full": "group/proj!7" },
                "diff_refs": { "base_sha": "gl-base", "head_sha": "gl-sha-1" },
                "detailed_merge_status": "mergeable",
                "blocking_discussions_resolved": true
            }])
            .to_string()
        } else if url.ends_with("/merge_requests/7") {
            json!({"sha": "gl-sha-1"}).to_string()
        } else if url.ends_with("/projects/group%2Fproj") {
            json!({"permissions": {"project_access": {"access_level": 30}}}).to_string()
        } else if url.ends_with("/merge_requests/7/approvals") {
            json!({
                "sha": "gl-sha-1",
                "approved_by": if state.approved { vec![json!({"user": {"username": "alice"}})] } else { vec![] }
            })
            .to_string()
        } else if url.ends_with("/merge_requests/7/notes") {
            Value::Array(state.notes.clone()).to_string()
        } else {
            return Err(TransportError::Failed(format!(
                "unexpected GitLab GET {url}"
            )));
        };
        Ok(GitLabHttpResponse {
            status: 200,
            body,
            next_page: None,
            location: None,
        })
    }

    fn post(&mut self, url: &str, body: &str) -> Result<GitLabHttpResponse, TransportError> {
        let mut state = self.0.lock().unwrap();
        state.writes += 1;
        if url.ends_with("/approve") {
            state.approved = true;
            return Ok(GitLabHttpResponse {
                status: 201,
                body: json!({"approved": true}).to_string(),
                next_page: None,
                location: None,
            });
        }
        if url.ends_with("/notes") {
            state.notes.push(serde_json::from_str(body).unwrap());
            return Ok(GitLabHttpResponse {
                status: 201,
                body: json!({"id": 1}).to_string(),
                next_page: None,
                location: None,
            });
        }
        Err(TransportError::Failed(format!(
            "unexpected GitLab POST {url}"
        )))
    }
}

#[test]
fn gitlab_review_inbox_and_transport_execute_actions() {
    let db = temp_db("gitlab-review");
    let mut store = SqliteStore::open(&db).unwrap();
    let account = ReviewAccount {
        provider: "gitlab".to_owned(),
        instance: "gitlab.example".to_owned(),
        account: "alice".to_owned(),
    };
    let mock = SharedGitLab::default();
    let mut source = GitLabReviewInboxSource::new(
        account.clone(),
        "https://gitlab.example",
        mock.clone(),
        1000,
    );
    let outcome = sync_review_inbox(&mut store, &mut source).unwrap();
    assert!(matches!(outcome, FetchOutcome::Complete { .. }));
    assert_eq!(store.list_review_items().unwrap()[0].id, "group/proj#mr/7");

    let target = ReviewTarget {
        source: account.clone(),
        repository: "group/proj".to_owned(),
        change: "mr/7".to_owned(),
    };
    save_grant(
        &mut store,
        &Grant {
            id: "g-gl".to_owned(),
            actor: "reviewer".to_owned(),
            repository: json!(["gitlab", "gitlab.example", "group/proj"]).to_string(),
            max_class: ActionClass::A2,
            kinds: vec![ActionKind::ApproveReview],
            expires_at_ms: 100_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 60_000,
            issued_by: "human".to_owned(),
            issued_by_role: ActorRole::Human,
        },
    );
    let transport = GitLabReviewTransport::new(account, "https://gitlab.example", mock.clone());
    let action = ReviewAction::Approve;
    let exec = ReviewExecution {
        target: &target,
        action: &action,
        draft_id: None,
    };
    let req = action_request(
        "gl-1",
        &target,
        &action,
        "gl-sha-1",
        "gl-key-1",
        Some("g-gl"),
    );
    let rec = exec
        .execute(&mut store, &transport, &req, |_| {
            Ok(ActionConditions {
                now_ms: 1_000,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    assert_eq!(rec.state, ActionState::Confirmed.as_str());
    assert!(mock.0.lock().unwrap().approved);

    drop(store);
    cleanup(&db);
}

#[derive(Default)]
struct MockForgejo {
    writes: usize,
    comments: Vec<Value>,
}

#[derive(Clone, Default)]
struct SharedForgejo(Arc<Mutex<MockForgejo>>);

impl ForgejoHttpTransport for SharedForgejo {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let mut state = self.0.lock().unwrap();
        let resp_body = match method {
            "GET" if url.contains("/api/v1/repos/issues/search") => json!([{
                "number": 9,
                "title": "Forgejo PR",
                "state": "open",
                "repository": { "full_name": "org/app" },
                "head": { "sha": "fj-sha-1" },
                "base": { "sha": "fj-base" }
            }])
            .to_string(),
            "GET" if url.ends_with("/repos/org/app/pulls/9") => {
                json!({"head": {"sha": "fj-sha-1"}}).to_string()
            }
            "GET" if url.ends_with("/repos/org/app") => {
                json!({"permissions": {"pull": true, "push": true}}).to_string()
            }
            "GET" if url.ends_with("/repos/org/app/issues/9/comments") => {
                Value::Array(state.comments.clone()).to_string()
            }
            "POST" if url.ends_with("/repos/org/app/issues/9/comments") => {
                state.writes += 1;
                state.comments.push(body.unwrap().clone());
                json!({"id": 1}).to_string()
            }
            _ => {
                return Err(TransportError::Failed(format!(
                    "unexpected Forgejo {method} {url}"
                )));
            }
        };
        Ok(ForgejoHttpResponse {
            status: 200,
            body: resp_body,
            total_count: None,
        })
    }
}

#[test]
fn forgejo_review_inbox_and_transport_execute_actions() {
    let db = temp_db("forgejo-review");
    let mut store = SqliteStore::open(&db).unwrap();
    let account = ReviewAccount {
        provider: "forgejo".to_owned(),
        instance: "codeberg.org".to_owned(),
        account: "alice".to_owned(),
    };
    let mock = SharedForgejo::default();
    let mut source =
        ForgejoReviewInboxSource::new(account.clone(), "https://codeberg.org", mock.clone(), 1000);
    let outcome = sync_review_inbox(&mut store, &mut source).unwrap();
    assert!(matches!(outcome, FetchOutcome::Complete { .. }));
    assert_eq!(store.list_review_items().unwrap()[0].id, "org/app#pull/9");

    let target = ReviewTarget {
        source: account.clone(),
        repository: "org/app".to_owned(),
        change: "pull/9".to_owned(),
    };
    save_grant(
        &mut store,
        &Grant {
            id: "g-fj".to_owned(),
            actor: "reviewer".to_owned(),
            repository: json!(["forgejo", "codeberg.org", "org/app"]).to_string(),
            max_class: ActionClass::A1,
            kinds: vec![ActionKind::Comment],
            expires_at_ms: 100_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 60_000,
            issued_by: "human".to_owned(),
            issued_by_role: ActorRole::Human,
        },
    );
    let transport = ForgejoReviewTransport::new(account, "https://codeberg.org", mock.clone());
    let action = ReviewAction::Comment {
        body: "Looks good!".to_owned(),
    };
    let exec = ReviewExecution {
        target: &target,
        action: &action,
        draft_id: None,
    };
    let req = action_request(
        "fj-1",
        &target,
        &action,
        "fj-sha-1",
        "fj-key-1",
        Some("g-fj"),
    );
    let rec = exec
        .execute(&mut store, &transport, &req, |_| {
            Ok(ActionConditions {
                now_ms: 1_000,
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .unwrap();
    assert_eq!(rec.state, ActionState::Confirmed.as_str());
    assert_eq!(mock.0.lock().unwrap().writes, 1);

    drop(store);
    cleanup(&db);
}
