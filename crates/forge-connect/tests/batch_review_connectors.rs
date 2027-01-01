use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use forge_connect::TransportError;
use forge_connect::action::github_batch_review_payload;
use forge_connect::contract::ConnectorScope;
use forge_connect::forgejo::{
    ForgeFlavor, ForgejoConnector, ForgejoHttpResponse, ForgejoHttpTransport,
};
use forge_connect::gitlab::{GitLabConnector, GitLabHttpResponse, GitLabHttpTransport};
use forge_core::diff::CommentSide;
use forge_core::review::{ReviewDraftComment, ReviewVerdict};
use serde_json::{Value, json};

fn sample_comments() -> Vec<ReviewDraftComment> {
    vec![
        ReviewDraftComment {
            id: "file-1".into(),
            path: "crates/forge-core/src/review.rs".into(),
            start_line: None,
            line: None,
            side: None,
            body: "File-level note".into(),
        },
        ReviewDraftComment {
            id: "range-1".into(),
            path: "crates/forge-core/src/review.rs".into(),
            start_line: Some(144),
            line: Some(152),
            side: Some(CommentSide::New),
            body: "Range note".into(),
        },
    ]
}

type RecordedRequests = Rc<RefCell<Vec<(String, String, Option<String>)>>>;

struct MockForgejoTransport {
    requests: RecordedRequests,
    responses: VecDeque<ForgejoHttpResponse>,
}

impl ForgejoHttpTransport for MockForgejoTransport {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        self.requests
            .borrow_mut()
            .push((method.into(), url.into(), body.map(Value::to_string)));
        Ok(self.responses.pop_front().expect("mock Forgejo response"))
    }
}

#[test]
fn forgejo_submits_batch_review_in_one_request_and_falls_back_deterministically() {
    let review_json = json!({
        "id": 99,
        "state": "REQUEST_CHANGES",
        "body": "Summary",
        "commit_id": "sha-1",
        "submitted_at": "2027-01-01T00:00:00Z",
        "user": { "login": "alice" }
    })
    .to_string();

    // Atomic batch path
    let recorded = Rc::new(RefCell::new(Vec::new()));
    let transport = MockForgejoTransport {
        requests: Rc::clone(&recorded),
        responses: VecDeque::from([ForgejoHttpResponse {
            status: 200,
            body: review_json.clone(),
            total_count: None,
        }]),
    };
    let mut connector = ForgejoConnector::new(
        transport,
        "https://forge.example",
        ForgeFlavor::Forgejo,
        true,
    )
    .unwrap();
    let record = connector
        .submit_batch_review(
            "org",
            "repo",
            7,
            ReviewVerdict::RequestChanges,
            "Summary",
            &sample_comments(),
            Some("sha-1"),
        )
        .unwrap();
    assert_eq!(record.id, 99);
    let requests = recorded.borrow();
    assert_eq!(requests.len(), 1);
    let payload: Value = serde_json::from_str(requests[0].2.as_deref().unwrap()).unwrap();
    assert_eq!(payload["event"], "REQUEST_CHANGES");
    assert_eq!(payload["commit_id"], "sha-1");
    assert!(
        payload["body"]
            .as_str()
            .unwrap()
            .contains("[file: crates/forge-core/src/review.rs]")
    );
    assert_eq!(payload["comments"].as_array().unwrap().len(), 1);
    assert_eq!(payload["comments"][0]["new_position"], 152);

    // Deterministic fallback when batch inline comments return HTTP 422
    let comment_json = json!({
        "id": 101,
        "body": "fallback",
        "created_at": "2027-01-01T00:00:00Z",
        "user": { "login": "alice" }
    })
    .to_string();
    let fallback_recorded = Rc::new(RefCell::new(Vec::new()));
    let fallback_transport = MockForgejoTransport {
        requests: Rc::clone(&fallback_recorded),
        responses: VecDeque::from([
            ForgejoHttpResponse {
                status: 422,
                body: "{\"message\":\"unsupported\"}".into(),
                total_count: None,
            },
            ForgejoHttpResponse {
                status: 200,
                body: review_json,
                total_count: None,
            },
            ForgejoHttpResponse {
                status: 201,
                body: comment_json,
                total_count: None,
            },
        ]),
    };
    let mut connector = ForgejoConnector::new(
        fallback_transport,
        "https://forge.example",
        ForgeFlavor::Forgejo,
        true,
    )
    .unwrap();
    let record = connector
        .submit_batch_review(
            "org",
            "repo",
            7,
            ReviewVerdict::RequestChanges,
            "Summary",
            &sample_comments(),
            Some("sha-1"),
        )
        .unwrap();
    assert_eq!(record.id, 99);
    let fallback_requests = fallback_recorded.borrow();
    assert_eq!(fallback_requests.len(), 3);
    assert!(fallback_requests[2].1.ends_with("/issues/7/comments"));
}

#[test]
fn github_batch_review_payload_includes_file_and_multiline_range_comments() {
    let payload = github_batch_review_payload(
        ReviewVerdict::Approve,
        "Looks good",
        &sample_comments(),
        Some("head-sha"),
    );
    assert_eq!(payload["event"], "APPROVE");
    assert_eq!(payload["body"], "Looks good");
    assert_eq!(payload["commit_id"], "head-sha");
    let comments = payload["comments"].as_array().unwrap();
    assert_eq!(comments.len(), 2);
    assert_eq!(comments[0]["subject_type"], "file");
    assert_eq!(comments[1]["start_line"], 144);
    assert_eq!(comments[1]["line"], 152);
    assert_eq!(comments[1]["side"], "RIGHT");
    assert_eq!(comments[1]["start_side"], "RIGHT");
}

struct MockGitLabTransport {
    posts: Rc<RefCell<Vec<(String, String)>>>,
    responses: VecDeque<GitLabHttpResponse>,
}

impl GitLabHttpTransport for MockGitLabTransport {
    fn get(&mut self, _url: &str) -> Result<GitLabHttpResponse, TransportError> {
        unreachable!("GET not expected in batch review test")
    }

    fn post(&mut self, url: &str, body: &str) -> Result<GitLabHttpResponse, TransportError> {
        self.posts.borrow_mut().push((url.into(), body.into()));
        Ok(self.responses.pop_front().expect("mock GitLab response"))
    }
}

#[test]
fn gitlab_batch_review_uses_draft_notes_and_falls_back_when_unavailable() {
    let scope = ConnectorScope {
        host: "https://gitlab.example".into(),
        account: None,
        repository: Some("group/project".into()),
    };
    let ok = |status| GitLabHttpResponse {
        status,
        body: "{}".into(),
        next_page: None,
        location: None,
    };

    // Atomic draft_notes + bulk_publish + summary note + approve
    let posts = Rc::new(RefCell::new(Vec::new()));
    let transport = MockGitLabTransport {
        posts: Rc::clone(&posts),
        responses: VecDeque::from([ok(201), ok(201), ok(204), ok(201), ok(201)]),
    };
    let mut connector = GitLabConnector::new(transport, "https://gitlab.example", None).unwrap();
    let result = connector
        .submit_batch_review(
            &scope,
            12,
            ReviewVerdict::Approve,
            "LGTM",
            &sample_comments(),
            Some("head-sha"),
        )
        .unwrap();
    assert_eq!(result["fallback"], false);
    assert_eq!(result["comments_submitted"], 2);
    assert!(posts.borrow()[2].0.ends_with("/draft_notes/bulk_publish"));

    // Deterministic fallback when draft_notes returns 404
    let fallback_posts = Rc::new(RefCell::new(Vec::new()));
    let transport = MockGitLabTransport {
        posts: Rc::clone(&fallback_posts),
        responses: VecDeque::from([ok(404), ok(201), ok(201), ok(201)]),
    };
    let mut connector = GitLabConnector::new(transport, "https://gitlab.example", None).unwrap();
    let result = connector
        .submit_batch_review(
            &scope,
            12,
            ReviewVerdict::Comment,
            "Summary",
            &sample_comments(),
            Some("head-sha"),
        )
        .unwrap();
    assert_eq!(result["fallback"], true);
    assert_eq!(result["comments_submitted"], 2);
    assert!(fallback_posts.borrow()[1].0.ends_with("/discussions"));
}
