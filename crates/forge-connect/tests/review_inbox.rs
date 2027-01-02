use std::cell::RefCell;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};
use forge_connect::review::{
    ReviewAction, ReviewExecution, ReviewInboxSource, ReviewTransport, sync_review_inbox,
};
use forge_connect::{FetchOutcome, TransportError};
use forge_core::action::{ActionActors, ActionClass, ActionPreview, ActionState, ActorRole, Grant};
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewDraft, ReviewInboxItem,
    ReviewItemKind, ReviewTarget, SupremalSaw,
};
use forge_store::SqliteStore;

struct Database(PathBuf);

impl Database {
    fn new() -> Self {
        static INDEX: AtomicUsize = AtomicUsize::new(0);
        Self(std::env::temp_dir().join(format!(
            "sup-review-{}-{}",
            std::process::id(),
            INDEX.fetch_add(1, Ordering::Relaxed)
        )))
    }

    fn open(&self) -> SqliteStore {
        SqliteStore::open(self.0.join("sup.db")).unwrap()
    }
}

impl Drop for Database {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn target(instance: &str, account: &str) -> ReviewTarget {
    ReviewTarget {
        source: ReviewAccount {
            provider: "forge".into(),
            instance: instance.into(),
            account: account.into(),
        },
        repository: "owner/repo".into(),
        change: "42".into(),
    }
}

fn item(target: &ReviewTarget, id: &str, kind: ReviewItemKind) -> ReviewInboxItem {
    ReviewInboxItem {
        id: id.into(),
        kind,
        target: target.clone(),
        title: format!("review {id}"),
        facts: FourFacts {
            host_says: HostSays {
                approval_state: None,
                approval_rules: None,
            },
            supremal_saw: SupremalSaw {
                revision: "abc".into(),
                trunk: None,
                rehearsal: None,
                observed_at_ms: 10,
            },
            proof_verifies: ProofVerifies::NotRequired,
            allowed_now: AllowedNow { actions: vec![] },
        },
        approvals: vec![],
    }
}

struct Inbox(ReviewAccount, FetchOutcome<Vec<ReviewInboxItem>>);

impl ReviewInboxSource for Inbox {
    fn account(&self) -> &ReviewAccount {
        &self.0
    }

    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>> {
        self.1.clone()
    }
}

#[test]
fn each_host_account_keeps_its_own_review_requests_and_inbox_snapshot() {
    let db = Database::new();
    let mut store = db.open();
    assert!(store.list_review_items().unwrap().is_empty());
    let alice = target("forge-a.example", "alice");
    let bob = target("forge-b.example", "bob");
    let alice_request = item(&alice, "42", ReviewItemKind::ReviewRequest);
    let bob_request = item(&bob, "42", ReviewItemKind::ReviewRequest);
    let thread = item(&bob, "thread", ReviewItemKind::OpenThread);
    let mention = item(&alice, "mention", ReviewItemKind::Mention);
    let mut host_a = Inbox(
        alice.source.clone(),
        FetchOutcome::Complete {
            value: vec![mention.clone(), alice_request.clone()],
            fetched_at_ms: 10,
        },
    );
    let mut host_b = Inbox(
        bob.source.clone(),
        FetchOutcome::Complete {
            value: vec![thread.clone(), bob_request.clone()],
            fetched_at_ms: 10,
        },
    );
    sync_review_inbox(&mut store, &mut host_b).unwrap();
    sync_review_inbox(&mut store, &mut host_a).unwrap();
    assert_eq!(
        store.list_review_items().unwrap(),
        [alice_request, bob_request.clone(), thread.clone(), mention]
    );
    host_a.1 = FetchOutcome::Empty { fetched_at_ms: 11 };
    host_b.1 = FetchOutcome::Partial {
        value: vec![],
        reason: "incomplete page".into(),
        fetched_at_ms: 11,
    };
    sync_review_inbox(&mut store, &mut host_a).unwrap();
    sync_review_inbox(&mut store, &mut host_b).unwrap();
    assert_eq!(
        store.list_review_items().unwrap(),
        [bob_request.clone(), thread.clone()]
    );
    host_a.1 = FetchOutcome::Complete {
        value: vec![thread.clone()],
        fetched_at_ms: 12,
    };
    assert!(sync_review_inbox(&mut store, &mut host_a).is_err());
    assert_eq!(store.list_review_items().unwrap(), [bob_request, thread]);
}

type Sent = (ReviewTarget, ReviewAction, String);

struct Host {
    source: ReviewAccount,
    revision: &'static str,
    sent: RefCell<Vec<Sent>>,
    lose_response: bool,
}

impl ReviewTransport for Host {
    fn account(&self) -> &ReviewAccount {
        &self.source
    }

    fn read_revision(&self, target: &ReviewTarget) -> Result<String, TransportError> {
        assert_eq!(target.source, self.source);
        Ok(self.revision.into())
    }

    fn permission_allowed(
        &self,
        target: &ReviewTarget,
        _: &ReviewAction,
    ) -> Result<bool, TransportError> {
        assert_eq!(target.source, self.source);
        Ok(true)
    }

    fn read_effect_applied(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
    ) -> Result<bool, TransportError> {
        Ok(self.sent.borrow().contains(&(
            target.clone(),
            action.clone(),
            preview.idempotency_key.clone(),
        )))
    }

    fn send(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        assert_eq!(self.source, target.source);
        assert_eq!(self.source.account, preview.account);
        dispatch.start(|| {
            self.sent.borrow_mut().push((
                target.clone(),
                action.clone(),
                preview.idempotency_key.clone(),
            ));
            if self.lose_response {
                Err(TransportError::Offline("response lost".into()))
            } else {
                Ok("confirmed by host".into())
            }
        })
    }
}

fn actions() -> [ReviewAction; 5] {
    [
        ReviewAction::Comment {
            body: "local draft".into(),
        },
        ReviewAction::Reply {
            thread: "thread".into(),
            body: "reply".into(),
        },
        ReviewAction::ResolveThread {
            thread: "thread".into(),
        },
        ReviewAction::Approve,
        ReviewAction::RequestChanges {
            body: "please change the example".into(),
        },
    ]
}

struct GrantOnlyTransport;

impl ActionTransport for GrantOnlyTransport {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        unreachable!()
    }

    fn read_effect_applied(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        unreachable!()
    }

    fn send(&self, _: &ActionPreview, _: Dispatch<'_>) -> Result<String, TransportError> {
        unreachable!()
    }
}

fn install(store: &mut SqliteStore, preview: &ActionPreview) {
    ActionPipeline::new(store, &GrantOnlyTransport)
        .create_grant(
            &Grant {
                id: "review".into(),
                actor: "human".into(),
                repository: preview.target.repository.clone(),
                max_class: ActionClass::A1,
                kinds: actions().iter().map(ReviewAction::kind).collect(),
                expires_at_ms: 100,
                rate_limit_count: 10,
                rate_limit_window_ms: 50,
                issued_by: "human".into(),
                issued_by_role: ActorRole::Human,
            },
            10,
        )
        .unwrap();
}

fn conditions(_: &ActionPreview) -> Result<ActionConditions, TransportError> {
    Ok(ActionConditions {
        now_ms: 10,
        permission_allowed: true,
        policy_allowed: true,
    })
}

fn request(preview: ActionPreview) -> ActionRequest {
    ActionRequest {
        id: preview.idempotency_key.clone(),
        actors: ActionActors {
            initiator: "human".into(),
            executor: "sup".into(),
            agent: None,
            account: preview.account.clone(),
        },
        preview,
        grant_id: Some("review".into()),
        approval: None,
    }
}

#[test]
fn review_actions_are_sent_once_under_the_previewed_account_even_after_response_loss() {
    let db = Database::new();
    let mut store = db.open();
    let target = target("forge-a.example", "alice");
    let host = Host {
        source: target.source.clone(),
        revision: "abc",
        sent: RefCell::default(),
        lose_response: true,
    };
    let mut wrong_host = Host {
        source: target.source.clone(),
        revision: "abc",
        sent: RefCell::default(),
        lose_response: false,
    };
    wrong_host.source.instance = "forge-b.example".into();
    let mut wrong_account = Host {
        source: target.source.clone(),
        revision: "abc",
        sent: RefCell::default(),
        lose_response: false,
    };
    wrong_account.source.account = "bob".into();
    let actions = actions();
    install(
        &mut store,
        &actions[0].preview(&target, "abc", "grant-preview").unwrap(),
    );
    for action in &actions {
        let request = request(
            action
                .preview(&target, "abc", action.kind().as_str())
                .unwrap(),
        );
        let execution = ReviewExecution {
            target: &target,
            action,
            draft_id: None,
        };
        for wrong in [&wrong_host, &wrong_account] {
            assert!(
                execution
                    .execute(&mut store, wrong, &request, conditions)
                    .is_err()
            );
            assert!(wrong.sent.borrow().is_empty());
        }
        for _ in 0..2 {
            let result = execution
                .execute(&mut store, &host, &request, conditions)
                .unwrap();
            assert_eq!(result.state, ActionState::Confirmed.as_str());
            assert_eq!(result.account, "alice");
        }
    }
    assert_eq!(
        host.sent
            .borrow()
            .iter()
            .map(|(target, action, _)| (&target.source.account, action))
            .collect::<Vec<_>>(),
        actions
            .iter()
            .map(|action| (&target.source.account, action))
            .collect::<Vec<_>>()
    );
}

#[test]
fn draft_survives_reopening_and_a_stale_revision_blocks_dispatch() {
    let db = Database::new();
    let target = target("forge-a.example", "alice");
    let host = Host {
        source: target.source.clone(),
        revision: "def",
        sent: RefCell::default(),
        lose_response: false,
    };
    let action = actions().into_iter().next().unwrap();
    let draft = ReviewDraft {
        id: "draft".into(),
        target: target.clone(),
        revision: "abc".into(),
        body: "local draft".into(),
    };
    db.open().save_review_draft(&draft).unwrap();
    let mut store = db.open();
    assert_eq!(
        store.get_review_draft("draft").unwrap(),
        Some(draft.clone())
    );
    let execution = ReviewExecution {
        target: &target,
        action: &action,
        draft_id: Some("draft"),
    };
    let preview = action.preview_draft(&draft, "stale-draft").unwrap();
    install(&mut store, &preview);
    let error = execution
        .execute(&mut store, &host, &request(preview), conditions)
        .unwrap_err();
    assert!(error.to_string().contains("stale review draft"));
    assert!(host.sent.borrow().is_empty());
    let updated = ReviewDraft {
        revision: "def".into(),
        ..draft
    };
    store.save_review_draft(&updated).unwrap();
    let preview = action.preview_draft(&updated, "updated-draft").unwrap();
    let result = execution
        .execute(&mut store, &host, &request(preview), conditions)
        .unwrap();
    assert_eq!(result.state, ActionState::Confirmed.as_str());
    assert_eq!(host.sent.borrow().len(), 1);
}

#[test]
fn request_reviewers_previews_rejects_empty_and_dispatches_idempotently() {
    use forge_core::action::ActionKind;
    use forge_core::codeowners::CodeOwner;

    let db = Database::new();
    let mut store = db.open();
    let target = target("github.com", "alice");

    // Reject empty or blank reviewer lists.
    assert!(
        ReviewAction::RequestReviewers { reviewers: vec![] }
            .preview(&target, "abc", "empty")
            .is_err()
    );
    assert!(
        ReviewAction::RequestReviewers {
            reviewers: vec!["   ".into()]
        }
        .preview(&target, "abc", "blank")
        .is_err()
    );

    // Filter out already-approved and already-requested code owners.
    let required = vec![
        CodeOwner::User("bob".into()),
        CodeOwner::Team {
            org: "org".into(),
            slug: "core".into(),
        },
        CodeOwner::User("carol".into()),
    ];
    let action = ReviewAction::for_missing_codeowners(&required, ["bob"], ["org/core"])
        .expect("carol is still missing");
    assert_eq!(
        action,
        ReviewAction::RequestReviewers {
            reviewers: vec!["@carol".into()],
        }
    );
    assert_eq!(action.kind(), ActionKind::RequestReviewers);
    assert_eq!(action.kind().class(), ActionClass::A1);

    // When all required owners are already approved or requested, no action is produced.
    assert!(
        ReviewAction::for_missing_codeowners(&required, ["bob"], ["org/core", "carol"]).is_none()
    );

    let preview = action
        .preview(&target, "abc", "req-reviewers-42")
        .expect("valid RequestReviewers preview");

    // Without a grant for ActionKind::RequestReviewers, dispatch is refused.
    let host = Host {
        source: target.source.clone(),
        revision: "abc",
        sent: RefCell::default(),
        lose_response: true,
    };
    let execution = ReviewExecution {
        target: &target,
        action: &action,
        draft_id: None,
    };
    let refused = execution
        .execute(&mut store, &host, &request(preview.clone()), conditions)
        .unwrap();
    assert_eq!(refused.state, ActionState::Refused.as_str());
    assert!(host.sent.borrow().is_empty());

    // Install an A1 grant authorizing RequestReviewers.
    ActionPipeline::new(&mut store, &GrantOnlyTransport)
        .create_grant(
            &Grant {
                id: "review".into(),
                actor: "human".into(),
                repository: preview.target.repository.clone(),
                max_class: ActionClass::A1,
                kinds: vec![ActionKind::RequestReviewers],
                expires_at_ms: 100,
                rate_limit_count: 5,
                rate_limit_window_ms: 50,
                issued_by: "human".into(),
                issued_by_role: ActorRole::Human,
            },
            10,
        )
        .unwrap();

    // Replay after lost response confirms via read_effect_applied without duplicate send.
    let req = request(
        action
            .preview(&target, "abc", "req-reviewers-42-granted")
            .unwrap(),
    );
    for _ in 0..2 {
        let result = execution
            .execute(&mut store, &host, &req, conditions)
            .unwrap();
        assert_eq!(result.state, ActionState::Confirmed.as_str());
    }
    assert_eq!(host.sent.borrow().len(), 1);
}
