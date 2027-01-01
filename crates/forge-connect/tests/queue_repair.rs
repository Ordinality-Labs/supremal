use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::TransportError;
use forge_connect::action::{
    ActionPipeline, ActionTransport, Dispatch, GhCliActionTransport, GitHubActionTransport,
};
use forge_connect::github::GhCliTransport;
use forge_connect::mergify::{MergifyHttpTransport, MergifyQueuePauseTransport};
use forge_connect::queue_control::{QueueController, QueueObservation, QueueOutcome};
use forge_connect::stop::{StopActionOutcome, stop_with_read_back};
use forge_core::account::AccountId;
use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActorRole, Grant};
use forge_core::queue_control::{
    OperatorAttention, QueueAction, QueuePolicy, QueueRepairStrategy, RecognizedRepair,
    TrunkIncident,
};
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::{Value, json};

const REPO: &str = "example/test-repository";
const URL: &str = "https://api.mergify.com/v1/repos/example/test-repository/merge-queue/pause";
const VERSION: &str = "2026-11-20";
const GRANT_ID: &str = "grant-queue-a1";
const INCIDENT: QueueObservation<'static> = QueueObservation {
    repository: REPO,
    actor: "forge",
    now_ms: 10,
    incident: TrunkIncident::Confirmed {
        reason: "trunk-check incident 321",
    },
    repair: None,
};
const READY: QueueObservation<'static> = QueueObservation {
    repair: Some(RecognizedRepair {
        pull_request: 6,
        has_priority_label: false,
    }),
    ..INCIDENT
};
const PASSING: QueueObservation<'static> = QueueObservation {
    incident: TrunkIncident::Passing,
    ..INCIDENT
};

struct Host {
    pause: Option<(String, &'static str)>,
    writes: Vec<&'static str>,
    queue: Vec<u64>,
    labels: BTreeSet<(u64, String)>,
    pr_revision: String,
    fail_label: bool,
    reject_pause: bool,
    lose_pause_reply: bool,
    lose_resume_reply: bool,
    fail_next_get_reads: usize,
    replace_pause_after_label: bool,
    mutate_pause_on_second_get: bool,
    mutate_pr_revision_on_second_read: bool,
    get_count: usize,
    pr_revision_read_count: usize,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            pause: None,
            writes: Vec::new(),
            queue: Vec::new(),
            labels: BTreeSet::new(),
            pr_revision: "pr-head-sha-1".to_owned(),
            fail_label: false,
            reject_pause: false,
            lose_pause_reply: false,
            lose_resume_reply: false,
            fail_next_get_reads: 0,
            replace_pause_after_label: false,
            mutate_pause_on_second_get: false,
            mutate_pr_revision_on_second_read: false,
            get_count: 0,
            pr_revision_read_count: 0,
        }
    }
}

impl Host {
    fn pause_json(&self) -> String {
        match &self.pause {
            Some((reason, at)) => json!({"paused": true, "reason": reason, "paused_at": at}),
            None => json!({"paused": false, "reason": null, "paused_at": null}),
        }
        .to_string()
    }

    fn land_next(&mut self) -> Option<u64> {
        (!self.queue.is_empty() && self.pause.is_none()).then(|| self.queue.remove(0))
    }
}

#[derive(Clone)]
struct Transport(Rc<RefCell<Host>>);

impl MergifyHttpTransport for Transport {
    fn get(&mut self, url: &str, version: &str) -> Result<String, TransportError> {
        assert_eq!((url, version), (URL, VERSION));
        let mut host = self.0.borrow_mut();
        host.get_count += 1;
        if host.mutate_pause_on_second_get && host.get_count == 2 {
            host.pause = Some(("human pause mid-flight".to_owned(), "2026-12-30T00:00:09Z"));
        }
        if host.fail_next_get_reads > 0 {
            host.fail_next_get_reads -= 1;
            return Err(TransportError::Offline("mergify read offline".to_owned()));
        }
        Ok(host.pause_json())
    }
}

impl MergifyQueuePauseTransport for Transport {
    fn put_pause(
        &mut self,
        url: &str,
        version: &str,
        body: &Value,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        dispatch.start(|| {
            assert_eq!((url, version), (URL, VERSION));
            let reason = body["reason"].as_str().unwrap();
            assert!(reason.ends_with("trunk-check incident 321"));
            let mut host = self.0.borrow_mut();
            assert!(host.pause.is_none());
            if host.reject_pause {
                return Err(TransportError::Failed("pause rejected".to_owned()));
            }
            host.writes.push("PUT");
            host.pause = Some((reason.to_owned(), "2026-12-30T00:00:01Z"));
            if host.lose_pause_reply {
                return Err(TransportError::Offline("reply lost".to_owned()));
            }
            Ok(host.pause_json())
        })
    }

    fn delete_pause(
        &mut self,
        url: &str,
        version: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        dispatch.start(|| {
            assert_eq!((url, version), (URL, VERSION));
            let mut host = self.0.borrow_mut();
            host.writes.push("DELETE");
            host.pause = None;
            if host.lose_resume_reply {
                return Err(TransportError::Offline("reply lost".to_owned()));
            }
            Ok(())
        })
    }
}

impl GitHubActionTransport for Transport {
    fn account(&self) -> &str {
        "github:github.com:1"
    }
}

impl ActionTransport for Transport {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        assert_eq!(repository, REPO);
        assert!(target.starts_with("pull/"));
        let mut host = self.0.borrow_mut();
        host.pr_revision_read_count += 1;
        if host.mutate_pr_revision_on_second_read && host.pr_revision_read_count == 2 {
            host.pr_revision = "pr-head-sha-2".to_owned();
        }
        Ok(host.pr_revision.clone())
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        assert_eq!(preview.action_kind, ActionKind::AddLabel);
        let pr: u64 = preview
            .target
            .subject
            .strip_prefix("pull/")
            .unwrap()
            .parse()
            .unwrap();
        Ok(self
            .0
            .borrow()
            .labels
            .contains(&(pr, preview.effect.clone())))
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        dispatch.start(|| {
            assert_eq!(preview.action_kind, ActionKind::AddLabel);
            assert_eq!(preview.target.repository, REPO);
            assert_eq!(preview.target.subject, "pull/6");
            assert_eq!(preview.effect, "trunk-fix");
            let mut host = self.0.borrow_mut();
            if host.fail_label {
                return Err(TransportError::Failed("label rejected".to_owned()));
            }
            host.writes.push("label");
            host.labels.insert((6, preview.effect.clone()));
            let index = host.queue.iter().position(|&pr| pr == 6).unwrap();
            host.queue.remove(index);
            host.queue.insert(0, 6);
            if host.replace_pause_after_label {
                host.pause = Some(("operator maintenance".to_owned(), "2026-12-30T00:00:02Z"));
            }
            Ok(format!("label added: {}", preview.effect))
        })
    }
}

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

fn default_grant() -> Grant {
    Grant {
        id: GRANT_ID.to_owned(),
        actor: "forge".to_owned(),
        repository: REPO.to_owned(),
        max_class: ActionClass::A1,
        kinds: vec![
            ActionKind::PauseQueue,
            ActionKind::ResumeQueue,
            ActionKind::AddLabel,
        ],
        expires_at_ms: 100,
        rate_limit_count: 10,
        rate_limit_window_ms: 1_000,
        issued_by: "operator".to_owned(),
        issued_by_role: ActorRole::Human,
    }
}

struct Fixture {
    controller: QueueController<Transport, Transport, Transport>,
    host: Rc<RefCell<Host>>,
    db: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
        Self::with_grant(Some(default_grant()))
    }

    fn with_grant(grant: Option<Grant>) -> Self {
        let host = Rc::new(RefCell::new(Host {
            queue: (1..=6).collect(),
            ..Host::default()
        }));
        let transport = Transport(host.clone());
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let db = std::env::temp_dir().join(format!(
            "sup-queue-repair-{}-{id}/forge.db",
            std::process::id()
        ));
        if let Some(grant) = grant {
            let mut store = SqliteStore::open(&db).unwrap();
            ActionPipeline::new(&mut store, &transport)
                .create_grant(&grant, 1)
                .unwrap();
        }
        Self {
            controller: QueueController {
                read: transport.clone(),
                write: transport.clone(),
                github: transport,
                policy: QueuePolicy {
                    strategy: QueueRepairStrategy::PauseThenPriority,
                    max_pause_duration_ms: 20,
                },
            },
            host,
            db,
        }
    }

    fn seed_grant(&self, grant: &Grant) {
        let mut store = SqliteStore::open(&self.db).unwrap();
        ActionPipeline::new(&mut store, &self.controller.github)
            .create_grant(grant, 1)
            .unwrap();
    }

    fn reconcile(
        &mut self,
        observation: QueueObservation<'static>,
        grant_id: Option<&str>,
    ) -> Result<Vec<QueueOutcome<'static>>, forge_connect::queue_control::QueueControlError> {
        self.controller.reconcile(
            &mut SqliteStore::open(&self.db).unwrap(),
            observation,
            grant_id,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.db.parent().unwrap());
    }
}

fn action_states(store: &SqliteStore, action_id: &str) -> Vec<String> {
    store
        .list_action_log(action_id)
        .unwrap()
        .into_iter()
        .map(|entry| entry.entry.state)
        .collect()
}

#[test]
fn a_ready_repair_lands_ahead_of_five_queued_changes() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    assert_eq!(fixture.host.borrow_mut().land_next(), None);
    assert_eq!(
        SqliteStore::open_readonly(&fixture.db)
            .unwrap()
            .queue_pause_warnings()
            .unwrap()
            .len(),
        1
    );
    fixture.reconcile(READY, Some(GRANT_ID)).unwrap();
    assert_eq!(fixture.host.borrow().writes, ["PUT", "label", "DELETE"]);
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let actions = store.list_actions().unwrap();
    assert_eq!(actions.len(), 3);
    for action in &actions {
        assert_eq!(action.grant_id.as_deref(), Some(GRANT_ID));
        assert_eq!(action.state, "confirmed");
        assert_eq!(
            action_states(&store, &action.id),
            ["drafted", "previewed", "approved", "sending", "confirmed"]
        );
        let events = store.list_action_log(&action.id).unwrap();
        assert!(
            events
                .iter()
                .all(|event| event.entry.grant_id.as_deref() == Some(GRANT_ID))
        );
    }
    let label_action = actions
        .iter()
        .find(|action| action.account.starts_with("github:"))
        .unwrap();
    assert_eq!(label_action.account, "github:github.com:1");
    let events = store.list_action_log(&label_action.id).unwrap();
    assert!(
        events
            .iter()
            .all(|event| event.entry.account == label_action.account)
    );
    assert_eq!(fixture.host.borrow_mut().land_next(), Some(6));
    assert!(
        fixture
            .reconcile(PASSING, Some(GRANT_ID))
            .unwrap()
            .is_empty()
    );
    assert_eq!(fixture.host.borrow_mut().land_next(), Some(1));
    assert!(
        SqliteStore::open_readonly(&fixture.db)
            .unwrap()
            .queue_pause_warnings()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn human_pause_is_not_resumed_even_if_they_replace_ours() {
    let mut fixture = Fixture::new();
    fixture.host.borrow_mut().pause = Some(("human".to_owned(), "later"));
    assert!(
        fixture
            .reconcile(PASSING, Some(GRANT_ID))
            .unwrap()
            .is_empty()
    );
    fixture.host.borrow_mut().pause = None;
    fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    fixture.host.borrow_mut().replace_pause_after_label = true;
    assert_eq!(
        fixture.reconcile(READY, Some(GRANT_ID)).unwrap().last(),
        Some(&QueueOutcome::AskOperator(
            OperatorAttention::PauseStateUnconfirmed
        ))
    );
    assert!(
        fixture
            .reconcile(PASSING, Some(GRANT_ID))
            .unwrap()
            .is_empty()
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "label"]);
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let resume = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.idempotency_key.starts_with("queue-resume:"))
        .unwrap();
    assert_eq!(resume.state, "superseded");
    assert_eq!(
        action_states(&store, &resume.id),
        ["drafted", "previewed", "approved", "superseded"]
    );
}

#[test]
fn no_grant_expired_revoked_or_pause_only_grant_recommends_without_writing() {
    let mut fixture = Fixture::new();
    assert!(matches!(
        fixture.reconcile(INCIDENT, None).unwrap().as_slice(),
        [QueueOutcome::Recommended(QueueAction::Pause { .. })]
    ));
    assert!(matches!(
        fixture
            .reconcile(INCIDENT, Some("revoked-or-missing"))
            .unwrap()
            .as_slice(),
        [QueueOutcome::Recommended(QueueAction::Pause { .. })]
    ));
    let expired = QueueObservation {
        now_ms: 100,
        ..INCIDENT
    };
    assert!(matches!(
        fixture
            .reconcile(expired, Some(GRANT_ID))
            .unwrap()
            .as_slice(),
        [QueueOutcome::Recommended(QueueAction::Pause { .. })]
    ));
    fixture.seed_grant(&Grant {
        id: "pause-only".to_owned(),
        kinds: vec![ActionKind::PauseQueue],
        ..default_grant()
    });
    assert!(matches!(
        fixture
            .reconcile(INCIDENT, Some("pause-only"))
            .unwrap()
            .as_slice(),
        [QueueOutcome::Recommended(QueueAction::Pause { .. })]
    ));
    assert_eq!(
        fixture.reconcile(READY, None).unwrap(),
        [QueueOutcome::Recommended(QueueAction::LabelTrunkFix {
            pull_request: 6
        })]
    );
    assert!(fixture.host.borrow().writes.is_empty());
    assert!(
        SqliteStore::open_readonly(&fixture.db)
            .unwrap()
            .queue_pause(REPO)
            .unwrap()
            .is_none()
    );
    fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    assert_eq!(
        fixture.reconcile(PASSING, None).unwrap(),
        [QueueOutcome::Recommended(QueueAction::Resume)]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
}

#[test]
fn rate_limit_exhaustion_refuses_pause_and_discards_pending_row_atomically() {
    let mut fixture = Fixture::with_grant(Some(Grant {
        rate_limit_count: 1,
        rate_limit_window_ms: 1_000,
        ..default_grant()
    }));
    // Use the single allowed action on labeling PR #6 first (with no pause needed).
    fixture.reconcile(READY, Some(GRANT_ID)).unwrap();
    assert_eq!(fixture.host.borrow().writes, ["label"]);

    // Now the grant's rate limit is exhausted: PauseQueue must be Refused,
    // no PUT may be sent, and no orphan queue_pauses row may remain.
    let outcomes = fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    assert!(matches!(
        outcomes.as_slice(),
        [QueueOutcome::Recommended(QueueAction::Pause { .. })]
    ));
    assert_eq!(fixture.host.borrow().writes, ["label"]);
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    assert!(store.queue_pause(REPO).unwrap().is_none());
    let pause_action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.idempotency_key.starts_with("queue-pause:"))
        .unwrap();
    assert_eq!(pause_action.state, "refused");
    assert_eq!(pause_action.grant_id.as_deref(), Some(GRANT_ID));
    assert_eq!(
        action_states(&store, &pause_action.id),
        ["drafted", "previewed", "refused"]
    );
}

#[test]
fn stale_revision_blocks_pause_and_label_without_host_writes_or_orphan_pauses() {
    let mut fixture = Fixture::new();
    fixture.host.borrow_mut().mutate_pause_on_second_get = true;
    let outcomes = fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    assert_eq!(
        outcomes,
        [QueueOutcome::AskOperator(
            OperatorAttention::PauseStateUnconfirmed
        )]
    );
    assert!(fixture.host.borrow().writes.is_empty());
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    assert!(store.queue_pause(REPO).unwrap().is_none());
    let pause_action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.idempotency_key.starts_with("queue-pause:"))
        .unwrap();
    assert_eq!(pause_action.state, "superseded");
    assert_eq!(
        action_states(&store, &pause_action.id),
        ["drafted", "previewed", "approved", "superseded"]
    );

    // Also verify stale PR revision blocks AddLabel without mutating host.
    let mut label_fixture = Fixture::new();
    label_fixture
        .host
        .borrow_mut()
        .mutate_pr_revision_on_second_read = true;
    let outcomes = label_fixture.reconcile(READY, Some(GRANT_ID)).unwrap();
    assert_eq!(
        outcomes,
        [QueueOutcome::Recommended(QueueAction::LabelTrunkFix {
            pull_request: 6
        })]
    );
    assert!(label_fixture.host.borrow().writes.is_empty());
    let store = SqliteStore::open_readonly(&label_fixture.db).unwrap();
    let label_action = store.list_actions().unwrap().pop().unwrap();
    assert_eq!(label_action.state, "superseded");
}

#[test]
fn duplicate_reconcile_reuses_deterministic_idempotency_key_without_duplicate_writes() {
    let mut fixture = Fixture::new();
    let first = fixture.reconcile(READY, Some(GRANT_ID)).unwrap();
    assert_eq!(
        first,
        [QueueOutcome::Applied(QueueAction::LabelTrunkFix {
            pull_request: 6
        })]
    );
    // Re-running with the identical observation (still reporting has_priority_label: false)
    // must reuse the stored idempotency_key and not issue a second host write.
    let second = fixture.reconcile(READY, Some(GRANT_ID)).unwrap();
    assert_eq!(
        second,
        [QueueOutcome::Applied(QueueAction::LabelTrunkFix {
            pull_request: 6
        })]
    );
    assert_eq!(fixture.host.borrow().writes, ["label"]);
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let actions = store.list_actions().unwrap();
    assert_eq!(actions.len(), 1);
    assert_eq!(
        actions[0].idempotency_key,
        format!("queue-label:{REPO}:pull/6:trunk-fix")
    );
}

#[test]
fn stop_discards_only_a_matching_pending_pause_when_absence_is_definitive() {
    let mut fixture = Fixture::new();
    fixture.host.borrow_mut().reject_pause = true;
    assert!(fixture.reconcile(INCIDENT, Some(GRANT_ID)).is_err());
    let mut store = SqliteStore::open(&fixture.db).unwrap();
    store
        .record_queue_pause("example/other", "other incident", 40)
        .unwrap();
    drop(store);

    let unknown = stop_with_read_back(&fixture.db, 30, "unknown pause", |_| {
        Err(TransportError::Offline("no confirmation".to_owned()))
    })
    .unwrap();
    assert_eq!(unknown.actions[0].outcome, StopActionOutcome::Unknown);
    assert_eq!(unknown.paused_queues.len(), 2);

    let report = stop_with_read_back(&fixture.db, 31, "rejected pause", |_| Ok(false)).unwrap();
    assert_eq!(report.actions[0].outcome, StopActionOutcome::NotSent);
    assert_eq!(report.paused_queues.len(), 1);
    assert_eq!(report.paused_queues[0].repository, "example/other");
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    assert!(store.queue_pause(REPO).unwrap().is_none());
    assert_eq!(store.list_actions().unwrap()[0].state, "not_sent");
    assert_eq!(store.queue_pause_warnings().unwrap().len(), 1);
}

#[test]
fn lost_pause_reply_recovers_without_replay_and_escalates_at_the_limit() {
    let mut fixture = Fixture::new();
    fixture.host.borrow_mut().lose_pause_reply = true;
    // ActionPipeline immediately reads back the host pause and confirms it atomically.
    assert!(matches!(
        fixture
            .reconcile(INCIDENT, Some(GRANT_ID))
            .unwrap()
            .as_slice(),
        [QueueOutcome::Applied(QueueAction::Pause { .. })]
    ));
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let pause_action = store.list_actions().unwrap().pop().unwrap();
    assert_eq!(
        action_states(&store, &pause_action.id),
        [
            "drafted",
            "previewed",
            "approved",
            "sending",
            "unconfirmed",
            "confirmed"
        ]
    );
    assert!(
        store
            .queue_pause(REPO)
            .unwrap()
            .unwrap()
            .host_paused_at
            .is_some()
    );
    let elapsed = QueueObservation {
        now_ms: 30,
        ..INCIDENT
    };
    assert_eq!(
        fixture.reconcile(elapsed, Some(GRANT_ID)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::PauseTimeLimitExceeded
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert_eq!(
        fixture.reconcile(PASSING, Some(GRANT_ID)).unwrap(),
        [QueueOutcome::Applied(QueueAction::Resume)]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "DELETE"]);
}

#[test]
fn label_failure_does_not_unpause_the_queue() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    fixture.host.borrow_mut().fail_label = true;
    assert!(fixture.reconcile(READY, Some(GRANT_ID)).is_err());
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());
}

#[test]
fn an_open_queue_read_back_settles_a_lost_resume_without_replay() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT_ID)).unwrap();
    fixture.host.borrow_mut().lose_resume_reply = true;
    // Immediate read-back settles lost resume reply atomically without replay.
    assert_eq!(
        fixture.reconcile(PASSING, Some(GRANT_ID)).unwrap(),
        [QueueOutcome::Applied(QueueAction::Resume)]
    );
    assert!(fixture.reconcile(PASSING, None).unwrap().is_empty());
    assert_eq!(fixture.host.borrow().writes, ["PUT", "DELETE"]);
    assert!(
        SqliteStore::open_readonly(&fixture.db)
            .unwrap()
            .queue_pause(REPO)
            .unwrap()
            .is_none()
    );
}

#[test]
fn gh_cli_action_transport_enforces_profile_store_and_repository_binding() {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("sup-queue-gh-binding-{}-{id}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let profile = Profile::new(&dir, "test").unwrap();
    let account = AccountId::new("github", "github.com", "1").unwrap();
    let mut store = SqliteStore::open(profile.database()).unwrap();
    let github = GhCliActionTransport::new(GhCliTransport::new(profile, account).unwrap());
    ActionPipeline::new(&mut store, &github)
        .create_grant(&default_grant(), 1)
        .unwrap();
    let host = Rc::new(RefCell::new(Host {
        queue: (1..=6).collect(),
        ..Host::default()
    }));
    let mergify = Transport(host.clone());
    let mut controller = QueueController {
        read: mergify.clone(),
        write: mergify,
        github,
        policy: QueuePolicy {
            strategy: QueueRepairStrategy::PauseThenPriority,
            max_pause_duration_ms: 20,
        },
    };
    // Repository is not bound to the account, so GhCliActionTransport rejects LabelTrunkFix
    // before any host write or ActionPipeline send can occur.
    assert!(
        controller
            .reconcile(&mut store, READY, Some(GRANT_ID))
            .is_err()
    );
    assert!(host.borrow().writes.is_empty());
    assert!(store.list_actions().unwrap().is_empty());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}
