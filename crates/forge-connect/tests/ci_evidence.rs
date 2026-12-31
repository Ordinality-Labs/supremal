use std::collections::BTreeSet;

use forge_connect::ci_evidence::CommitObject;
use forge_connect::github::{
    VerifiedRun, bind_check_run, resolve_merge_group, resolve_pull_request_test_merge,
};
use forge_connect::mergify::resolve_batch_candidate;
use forge_connect::{
    ActingAccount, ConnectorScope, FetchOutcome, GitHubConnector, GraphQlTransport, RateBudget,
    TransportError,
};
use forge_core::ci_evidence::ReporterTrust;
use serde_json::{Value, json};

const BASE: &str = "1111111111111111111111111111111111111111";
const HEAD: &str = "2222222222222222222222222222222222222222";
const MERGE: &str = "3333333333333333333333333333333333333333";
const TREE: &str = "4444444444444444444444444444444444444444";

fn merge_object() -> CommitObject {
    CommitObject {
        oid: MERGE.into(),
        tree: Some(TREE.into()),
        parents: vec![BASE.into(), HEAD.into()],
    }
}

#[test]
fn pr_test_merge_is_pinned_to_its_checkout_and_original_parents() {
    let event =
        json!({"number": 6, "pull_request": {"base": {"sha": BASE}, "head": {"sha": HEAD}}});
    let object = merge_object();
    let reference = "refs/pull/6/merge";
    let candidate = resolve_pull_request_test_merge(&event, reference, MERGE, Some(&object));
    assert_eq!(candidate.commit.as_deref(), Some(MERGE));
    assert_eq!(candidate.tree.as_deref(), Some(TREE));
    assert_eq!(candidate.base.as_deref(), Some(BASE));
    for result in [
        resolve_pull_request_test_merge(&event, reference, HEAD, Some(&object)),
        resolve_pull_request_test_merge(&event, "refs/pull/7/merge", MERGE, Some(&object)),
        resolve_pull_request_test_merge(&event, reference, MERGE, None),
    ] {
        assert!(result.tree.is_none());
    }
    let wrong_parent = CommitObject {
        parents: vec![MERGE.into(), HEAD.into()],
        ..object
    };
    assert!(
        resolve_pull_request_test_merge(&event, reference, MERGE, Some(&wrong_parent))
            .tree
            .is_none()
    );
}

#[test]
fn merge_group_uses_event_base_and_rejects_another_checkout() {
    let group = json!({"merge_group": {"head_sha": MERGE, "base_sha": BASE}});
    let object = merge_object();
    let candidate = resolve_merge_group(&group, MERGE, Some(&object));
    assert_eq!(candidate.tree.as_deref(), Some(TREE));
    assert_eq!(candidate.base.as_deref(), Some(BASE));
    assert!(
        resolve_merge_group(&group, HEAD, Some(&object))
            .tree
            .is_none()
    );
    assert!(resolve_merge_group(&group, MERGE, None).tree.is_none());
}

#[test]
fn mergify_draft_test_merge_uses_the_actual_checkout_tree_even_when_it_differs() {
    let object = merge_object();
    let candidate = resolve_batch_candidate(Some(HEAD), Some(BASE), MERGE, Some(&object));
    assert_eq!(candidate.commit.as_deref(), Some(MERGE));
    assert_eq!(candidate.tree.as_deref(), Some(TREE));
    assert_eq!(candidate.base.as_deref(), Some(BASE));
    assert!(
        resolve_batch_candidate(Some(HEAD), Some(TREE), MERGE, Some(&object))
            .tree
            .is_none()
    );
    assert!(
        resolve_batch_candidate(Some(HEAD), None, MERGE, None)
            .tree
            .is_none()
    );
    assert!(
        resolve_batch_candidate(Some(HEAD), Some(BASE), HEAD, Some(&object))
            .tree
            .is_none()
    );
}

#[test]
fn native_check_head_is_not_checkout_proof_and_proof_cannot_cross_runs() {
    let group = json!({"merge_group": {"head_sha": MERGE, "base_sha": BASE}});
    let candidate = resolve_merge_group(&group, MERGE, Some(&merge_object()));
    let run = json!({"id": 5, "name": "test", "conclusion": "success", "head_sha": HEAD,
        "app": {"id": 15368}, "trusted": true, "run_attempt": 99});
    let proof = VerifiedRun {
        check_run_id: 5,
        checkout_sha: MERGE,
        workflow_digest: Some("sha256:digest"),
        environment: Some("linux-image-v1"),
        attempt: Some(2),
    };
    let trusted = ReporterTrust::Trusted;
    let result = bind_check_run(candidate.clone(), &run, Some(&proof), trusted);
    assert_eq!(result.binding.commit.as_deref(), Some(MERGE));
    assert_eq!(result.binding.reporter.as_deref(), Some("github-app:15368"));
    assert_eq!(result.attempt, Some(2));
    assert!(result.compare(&result.binding).satisfies());
    let another_run = VerifiedRun {
        check_run_id: 6,
        ..proof
    };
    let other_checkout = VerifiedRun {
        checkout_sha: HEAD,
        ..proof
    };
    for proof in [None, Some(&another_run), Some(&other_checkout)] {
        let incomplete = bind_check_run(candidate.clone(), &run, proof, trusted);
        assert!(incomplete.binding.tree.is_none());
        assert!(!incomplete.compare(&result.binding).satisfies());
    }
    let untrusted = bind_check_run(candidate, &run, Some(&proof), ReporterTrust::Untrusted);
    assert!(!untrusted.compare(&result.binding).satisfies());
    let unknown = bind_check_run(
        Default::default(),
        &json!({"conclusion": "future-status"}),
        None,
        ReporterTrust::Unknown,
    );
    assert_eq!(unknown.conclusion.as_deref(), Some("future-status"));
}

#[test]
fn replay_fifty_recorded_rejected_mergify_batches() {
    let records: Value = serde_json::from_str(include_str!(
        "../../../fixtures/ordinality-2026-12-28/rejected-ci-trees.json"
    ))
    .unwrap();
    let mut batches = BTreeSet::new();
    let mut runs = BTreeSet::new();
    for row in records.as_array().unwrap() {
        let number = row[0].as_u64().unwrap();
        let base = row[1].as_str().unwrap();
        let draft = row[2].as_str().unwrap();
        assert!(batches.insert(number));
        assert!(runs.insert(row[4].as_u64().unwrap()));
        assert_eq!(row[6], "failure");
        let checkout = row[7].as_str().unwrap();
        assert_ne!(checkout, draft);
        let object = CommitObject {
            oid: checkout.into(),
            tree: Some(row[8].as_str().unwrap().into()),
            parents: vec![base.into(), draft.into()],
        };
        let candidate = resolve_batch_candidate(Some(draft), Some(base), checkout, Some(&object));
        assert_eq!(
            candidate.tree.as_deref(),
            row[9].as_str(),
            "batch #{number}"
        );
        assert_eq!(row[3], row[9], "draft tree for batch #{number}");
        assert_eq!(candidate.base.as_deref(), Some(base));
        assert!(
            resolve_batch_candidate(Some(draft), Some(base), HEAD, Some(&object))
                .tree
                .is_none()
        );
    }
    assert_eq!(batches.len(), 50);
}

struct CommitReply(Value);

impl GraphQlTransport for CommitReply {
    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        assert!(query.contains("viewer { id databaseId login }"));
        assert_eq!(query.matches("viewer").count(), 1, "{query}");
        assert!(query.contains(&format!("object(expression:\"{MERGE}\")")));
        Ok(self.0.to_string())
    }
}

#[test]
fn commit_lookup_checks_the_exact_object_and_reports_missing_data() {
    let scope = ConnectorScope {
        host: "github.com".into(),
        account: None,
        repository: Some("owner/repo".into()),
    };
    let fetch = |object: Value| {
        let mut connector = GitHubConnector::new(
            CommitReply(json!({"data": {
                "repository": {"object": object}
            }})),
            RateBudget::default_at(0),
            ActingAccount::new("github", "github.com", "account").unwrap(),
        );
        assert!(matches!(
            connector.fetch_ci_commit(&scope, "refs/pull/6/merge", 0),
            FetchOutcome::Denied { .. }
        ));
        connector.fetch_ci_commit(&scope, MERGE, 0)
    };
    assert_eq!(
        fetch(json!({"oid": MERGE, "tree": {"oid": TREE}, "parents": {
            "nodes": [{"oid": BASE}, {"oid": HEAD}]
        }})),
        FetchOutcome::Complete {
            value: merge_object(),
            fetched_at_ms: 0
        }
    );
    assert!(matches!(fetch(Value::Null), FetchOutcome::Empty { .. }));
    assert!(matches!(
        fetch(json!({"oid": HEAD})),
        FetchOutcome::Denied { .. }
    ));
    assert!(matches!(
        fetch(json!({"oid": MERGE})),
        FetchOutcome::Partial { .. }
    ));
}
