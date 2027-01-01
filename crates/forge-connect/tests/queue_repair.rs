use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::TransportError;
use forge_connect::action::{ActionPipeline, ActionTransport, Dispatch};
use forge_connect::mergify::{MergifyHttpTransport, MergifyQueuePauseTransport};
use forge_connect::queue_control::{
    QueueControlError, QueueController, QueueObservation, QueueOutcome,
};
use forge_connect::stop::{StopActionOutcome, stop_with_read_back};
use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActorRole, Grant};
use forge_core::queue_control::{
    OperatorAttention, QueueAction, QueueActionGrant, QueueActionKind, QueuePolicy,
    QueueRepairStrategy, RecognizedRepair, TrunkIncident,
};
use forge_store::SqliteStore;
use serde_json::{Value, json};

const REPO: &str = "example/test-repository";
const ACCOUNT: &str = "github:github.com:1";
const URL: &str = "https://api.mergify.com/v1/repos/example/test-repository/merge-queue/pause";
const VERSION: &str = "2026-11-20";
const GRANT_ID: &str = "queue-label-grant";
const HEAD_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DRIFTED_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

const GRANT: QueueActionGrant<'static> = QueueActionGrant {
    id: GRANT_ID,
    automation_generation: 0,
    repository: REPO,
    actor: "forge",
    kinds: &[
        QueueActionKind::Pause,
        QueueActionKind::Resume,
        QueueActionKind::LabelTrunkFix,
    ],
    expires_at_ms: 100,
};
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
        head_sha: HEAD_SHA,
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
    head_sha: String,
    labels: Vec<String>,
    writes: Vec<&'static str>,
    reads: usize,
    read_back_calls: usize,
    queue: Vec<u64>,
    permission_allowed: bool,
    fail_permission_check: bool,
    fail_read_revision: bool,
    fail_label: bool,
    lose_label_reply: bool,
    fail_read_back: bool,
    reject_pause: bool,
    lose_pause_reply: bool,
    lose_resume_reply: bool,
    replace_pause_after_label: bool,
}

impl Default for Host {
    fn default() -> Self {
        Self {
            pause: None,
            head_sha: HEAD_SHA.to_owned(),
            labels: Vec::new(),
            writes: Vec::new(),
            reads: 0,
            read_back_calls: 0,
            queue: Vec::new(),
            permission_allowed: true,
            fail_permission_check: false,
            fail_read_revision: false,
            fail_label: false,
            lose_label_reply: false,
            fail_read_back: false,
            reject_pause: false,
            lose_pause_reply: false,
            lose_resume_reply: false,
            replace_pause_after_label: false,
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
        host.reads += 1;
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

impl ActionTransport for Transport {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        assert_eq!((repository, target), (REPO, "pull/6"));
        let mut host = self.0.borrow_mut();
        host.reads += 1;
        if host.fail_read_revision {
            return Err(TransportError::Offline("revision read failed".to_owned()));
        }
        Ok(host.head_sha.clone())
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        assert_eq!(preview.account, ACCOUNT);
        assert_eq!(preview.target.repository, REPO);
        assert_eq!(preview.target.subject, "pull/6");
        let mut host = self.0.borrow_mut();
        host.reads += 1;
        if host.fail_permission_check {
            return Err(TransportError::Offline(
                "permission check failed".to_owned(),
            ));
        }
        Ok(host.permission_allowed)
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        assert_eq!(preview.target.repository, REPO);
        assert_eq!(preview.target.subject, "pull/6");
        let mut host = self.0.borrow_mut();
        host.reads += 1;
        host.read_back_calls += 1;
        if host.fail_read_back {
            return Err(TransportError::Offline("read-back failed".to_owned()));
        }
        Ok(host
            .labels
            .iter()
            .any(|label| label.eq_ignore_ascii_case(&preview.effect)))
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        dispatch.start(|| {
            assert_eq!(preview.account, ACCOUNT);
            assert_eq!(preview.target.repository, REPO);
            assert_eq!(preview.target.subject, "pull/6");
            assert_eq!(preview.effect, "trunk-fix");
            assert_eq!(preview.action_kind, ActionKind::AddLabel);
            let mut host = self.0.borrow_mut();
            if host.fail_label {
                return Err(TransportError::Failed("label rejected".to_owned()));
            }
            host.writes.push("label");
            host.labels.push(preview.effect.clone());
            let index = host.queue.iter().position(|&pr| pr == 6).unwrap();
            host.queue.remove(index);
            host.queue.insert(0, 6);
            if host.replace_pause_after_label {
                host.pause = Some(("operator maintenance".to_owned(), "2026-12-30T00:00:02Z"));
            }
            if host.lose_label_reply {
                return Err(TransportError::Offline("label reply lost".to_owned()));
            }
            Ok(format!("label added: {}", preview.effect))
        })
    }
}

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    controller: QueueController<Transport, Transport, Transport>,
    host: Rc<RefCell<Host>>,
    db: std::path::PathBuf,
}

impl Fixture {
    fn new() -> Self {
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
        let mut store = SqliteStore::open(&db).unwrap();
        ActionPipeline::new(&mut store, &transport)
            .create_grant(
                &Grant {
                    id: GRANT_ID.to_owned(),
                    actor: "forge".to_owned(),
                    repository: REPO.to_owned(),
                    max_class: ActionClass::A1,
                    kinds: vec![ActionKind::AddLabel],
                    expires_at_ms: 100,
                    rate_limit_count: 5,
                    rate_limit_window_ms: 60_000,
                    issued_by: "operator".to_owned(),
                    issued_by_role: ActorRole::Human,
                },
                0,
            )
            .unwrap();
        drop(store);
        Self {
            controller: QueueController {
                read: transport.clone(),
                write: transport.clone(),
                github: transport,
                account: ACCOUNT.to_owned(),
                policy: QueuePolicy {
                    strategy: QueueRepairStrategy::PauseThenPriority,
                    max_pause_duration_ms: 20,
                },
            },
            host,
            db,
        }
    }

    fn reconcile(
        &mut self,
        observation: QueueObservation<'static>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<Vec<QueueOutcome<'static>>, QueueControlError> {
        self.controller.reconcile(
            &mut SqliteStore::open(&self.db).unwrap(),
            observation,
            grant,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.db.parent().unwrap());
    }
}

#[test]
fn a_ready_repair_lands_ahead_of_five_queued_changes() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    assert_eq!(fixture.host.borrow_mut().land_next(), None);
    assert_eq!(
        SqliteStore::open_readonly(&fixture.db)
            .unwrap()
            .queue_pause_warnings()
            .unwrap()
            .len(),
        1
    );
    fixture.reconcile(READY, Some(GRANT)).unwrap();
    assert_eq!(fixture.host.borrow().writes, ["PUT", "label", "DELETE"]);
    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.account.starts_with("github:"))
        .unwrap();
    assert_eq!(action.account, ACCOUNT);
    assert_eq!(action.state, "confirmed");
    assert_eq!(action.grant_id.as_deref(), Some(GRANT_ID));
    let payload: Value = serde_json::from_str(&action.payload).unwrap();
    assert_eq!(payload["expected_revision"], HEAD_SHA);
    assert!(!action.payload.contains("queue observation"));
    let events = store.list_action_log(&action.id).unwrap();
    assert_eq!(
        events
            .iter()
            .map(|event| event.entry.state.as_str())
            .collect::<Vec<_>>(),
        ["drafted", "previewed", "approved", "sending", "confirmed"]
    );
    assert!(
        events
            .iter()
            .all(|event| event.entry.account == action.account)
    );
    assert_eq!(fixture.host.borrow_mut().land_next(), Some(6));
    assert!(fixture.reconcile(PASSING, Some(GRANT)).unwrap().is_empty());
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
    assert!(fixture.reconcile(PASSING, Some(GRANT)).unwrap().is_empty());
    fixture.host.borrow_mut().pause = None;
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    fixture.host.borrow_mut().replace_pause_after_label = true;
    assert_eq!(
        fixture.reconcile(READY, Some(GRANT)).unwrap().last(),
        Some(&QueueOutcome::AskOperator(
            OperatorAttention::PauseStateUnconfirmed
        ))
    );
    assert!(fixture.reconcile(PASSING, Some(GRANT)).unwrap().is_empty());
    assert_eq!(fixture.host.borrow().writes, ["PUT", "label"]);
}

#[test]
fn no_grant_recommends_actions_without_writing() {
    let mut fixture = Fixture::new();
    assert!(matches!(
        fixture.reconcile(INCIDENT, None).unwrap().as_slice(),
        [QueueOutcome::Recommended(QueueAction::Pause { .. })]
    ));
    assert_eq!(
        fixture.reconcile(READY, None).unwrap(),
        [QueueOutcome::Recommended(QueueAction::LabelTrunkFix {
            pull_request: 6,
            head_sha: HEAD_SHA,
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
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    assert_eq!(
        fixture.reconcile(PASSING, None).unwrap(),
        [QueueOutcome::Recommended(QueueAction::Resume)]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
}

#[test]
fn stop_discards_only_a_matching_pending_pause_when_absence_is_definitive() {
    let mut fixture = Fixture::new();
    fixture.host.borrow_mut().reject_pause = true;
    assert!(fixture.reconcile(INCIDENT, Some(GRANT)).is_err());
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
    assert!(fixture.reconcile(INCIDENT, Some(GRANT)).is_err());
    let elapsed = QueueObservation {
        now_ms: 30,
        ..INCIDENT
    };
    assert_eq!(
        fixture.reconcile(elapsed, Some(GRANT)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::PauseTimeLimitExceeded
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert_eq!(
        fixture.reconcile(PASSING, Some(GRANT)).unwrap(),
        [QueueOutcome::Applied(QueueAction::Resume)]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "DELETE"]);
}

#[test]
fn label_failure_does_not_unpause_the_queue() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    fixture.host.borrow_mut().fail_label = true;
    assert_eq!(
        fixture.reconcile(READY, Some(GRANT)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::RepairLabelNotConfirmed
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());
}

#[test]
fn an_open_queue_read_back_settles_a_lost_resume_without_replay() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    fixture.host.borrow_mut().lose_resume_reply = true;
    assert!(fixture.reconcile(PASSING, Some(GRANT)).is_err());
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
fn blank_or_invalid_head_sha_is_rejected_before_any_host_call() {
    let mut fixture = Fixture::new();
    for bad_sha in [
        "",
        "   ",
        "not-a-sha",
        "0000000000000000000000000000000000000000",
    ] {
        let observation = QueueObservation {
            repair: Some(RecognizedRepair {
                pull_request: 6,
                head_sha: bad_sha,
                has_priority_label: false,
            }),
            ..INCIDENT
        };
        assert!(matches!(
            fixture.reconcile(observation, Some(GRANT)),
            Err(QueueControlError::InvalidObservation)
        ));
    }
    assert_eq!(fixture.host.borrow().reads, 0);
    assert!(fixture.host.borrow().writes.is_empty());
}

#[test]
fn head_sha_drift_before_label_supersedes_action_and_keeps_queue_paused() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    fixture.host.borrow_mut().head_sha = DRIFTED_SHA.to_owned();

    assert_eq!(
        fixture.reconcile(READY, Some(GRANT)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::RepairRevisionChanged
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());

    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.account == ACCOUNT)
        .unwrap();
    assert_eq!(action.state, "superseded");
    assert_eq!(action.outcome.as_deref(), Some("target revision changed"));
    let payload: Value = serde_json::from_str(&action.payload).unwrap();
    assert_eq!(payload["expected_revision"], HEAD_SHA);
    assert!(!action.payload.contains("queue observation"));
}

#[test]
fn permission_denial_blocks_label_and_keeps_queue_paused() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    fixture.host.borrow_mut().permission_allowed = false;

    assert_eq!(
        fixture.reconcile(READY, Some(GRANT)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::RepairLabelNotConfirmed
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());

    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.account == ACCOUNT)
        .unwrap();
    assert_eq!(action.state, "superseded");
    assert_eq!(action.outcome.as_deref(), Some("live permission denied"));
}

#[test]
fn transport_errors_on_revision_or_permission_check_fail_closed() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();

    fixture.host.borrow_mut().fail_permission_check = true;
    assert!(matches!(
        fixture.reconcile(READY, Some(GRANT)),
        Err(QueueControlError::Host(_))
    ));
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());

    fixture.host.borrow_mut().fail_permission_check = false;
    fixture.host.borrow_mut().fail_read_revision = true;
    assert!(matches!(
        fixture.reconcile(READY, Some(GRANT)),
        Err(QueueControlError::Host(_))
    ));
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());
}

#[test]
fn already_labeled_repair_checks_live_revision_before_resuming() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    let labeled = QueueObservation {
        repair: Some(RecognizedRepair {
            pull_request: 6,
            head_sha: HEAD_SHA,
            has_priority_label: true,
        }),
        ..INCIDENT
    };

    fixture.host.borrow_mut().head_sha = DRIFTED_SHA.to_owned();
    assert_eq!(
        fixture.reconcile(labeled, Some(GRANT)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::RepairRevisionChanged
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());

    fixture.host.borrow_mut().head_sha = HEAD_SHA.to_owned();
    assert_eq!(
        fixture.reconcile(labeled, Some(GRANT)).unwrap(),
        [QueueOutcome::Applied(QueueAction::Resume)]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "DELETE"]);
    assert!(fixture.host.borrow().pause.is_none());
}

#[test]
fn lost_label_reply_recovers_via_read_back_without_duplicate_send() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    fixture.host.borrow_mut().lose_label_reply = true;
    fixture.host.borrow_mut().fail_read_back = true;

    assert_eq!(
        fixture.reconcile(READY, Some(GRANT)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::RepairLabelNotConfirmed
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "label"]);
    assert!(fixture.host.borrow().pause.is_some());
    assert_eq!(fixture.host.borrow().read_back_calls, 1);

    fixture.host.borrow_mut().fail_read_back = false;
    assert_eq!(
        fixture.reconcile(READY, Some(GRANT)).unwrap(),
        [
            QueueOutcome::Applied(QueueAction::LabelTrunkFix {
                pull_request: 6,
                head_sha: HEAD_SHA,
            }),
            QueueOutcome::Applied(QueueAction::Resume),
        ]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "label", "DELETE"]);
    assert!(fixture.host.borrow().pause.is_none());
    assert_eq!(fixture.host.borrow().read_back_calls, 2);

    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.account == ACCOUNT)
        .unwrap();
    assert_eq!(action.state, "confirmed");
}

#[test]
fn missing_persisted_grant_is_refused_without_resuming() {
    let mut fixture = Fixture::new();
    fixture.reconcile(INCIDENT, Some(GRANT)).unwrap();
    let unknown_grant = QueueActionGrant {
        id: "unknown-grant",
        ..GRANT
    };

    assert_eq!(
        fixture.reconcile(READY, Some(unknown_grant)).unwrap(),
        [QueueOutcome::AskOperator(
            OperatorAttention::RepairLabelNotConfirmed
        )]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT"]);
    assert!(fixture.host.borrow().pause.is_some());

    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let action = store
        .list_actions()
        .unwrap()
        .into_iter()
        .find(|action| action.account == ACCOUNT)
        .unwrap();
    assert_eq!(action.state, "refused");
}
