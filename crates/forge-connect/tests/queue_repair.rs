use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::TransportError;
use forge_connect::action::Dispatch;
use forge_connect::github::GitHubPrLabelTransport;
use forge_connect::mergify::{MergifyHttpTransport, MergifyQueuePauseTransport};
use forge_connect::queue_control::{
    QueueController, QueueObservation, QueueOutcome, preview_priority_change,
};
use forge_connect::stop::{StopActionOutcome, stop_with_read_back};
use forge_core::action::{ActionClass, ActionKind};
use forge_core::queue_control::{
    ActiveFreeze, OperatorAttention, PriorityChangeRequest, QueueAction, QueueActionGrant,
    QueueActionKind, QueuePolicy, QueueRepairStrategy, RecognizedRepair, TrunkIncident,
};
use forge_store::SqliteStore;
use serde_json::{Value, json};

const REPO: &str = "example/test-repository";
const URL: &str = "https://api.mergify.com/v1/repos/example/test-repository/merge-queue/pause";
const VERSION: &str = "2026-11-20";
const GRANT: QueueActionGrant<'static> = QueueActionGrant {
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
    active_freeze: None,
    priority_change: None,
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

#[derive(Default)]
struct Host {
    pause: Option<(String, &'static str)>,
    writes: Vec<&'static str>,
    queue: Vec<u64>,
    labels: Vec<(u64, String)>,
    fail_label: bool,
    reject_pause: bool,
    lose_pause_reply: bool,
    lose_resume_reply: bool,
    replace_pause_after_label: bool,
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
        Ok(self.0.borrow().pause_json())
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
            assert!(
                reason.ends_with("trunk-check incident 321")
                    || reason.contains("[freeze:weekend-freeze]: Weekend merge freeze")
            );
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

impl GitHubPrLabelTransport for Transport {
    fn account(&self) -> String {
        "github:github.com:1".to_owned()
    }

    fn add_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        dispatch.start(|| {
            assert_eq!(repository, REPO);
            let mut host = self.0.borrow_mut();
            if host.fail_label {
                return Err(TransportError::Failed("label rejected".to_owned()));
            }
            host.writes.push("label");
            host.labels.push((pull_request, label.to_owned()));
            if label == "trunk-fix"
                && let Some(index) = host.queue.iter().position(|&pr| pr == pull_request)
            {
                host.queue.remove(index);
                host.queue.insert(0, pull_request);
            }
            if host.replace_pause_after_label {
                host.pause = Some(("operator maintenance".to_owned(), "2026-12-30T00:00:02Z"));
            }
            Ok(())
        })
    }

    fn remove_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        dispatch.start(|| {
            assert_eq!(repository, REPO);
            let mut host = self.0.borrow_mut();
            if host.fail_label {
                return Err(TransportError::Failed("label remove rejected".to_owned()));
            }
            host.writes.push("remove_label");
            host.labels
                .retain(|(pr, existing)| !(*pr == pull_request && existing == label));
            Ok(())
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

    fn reconcile(
        &mut self,
        observation: QueueObservation<'static>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<Vec<QueueOutcome<'static>>, forge_connect::queue_control::QueueControlError> {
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
    assert_eq!(action.account, "github:github.com:1");
    let events = store.list_action_log(&action.id).unwrap();
    assert_eq!(events.len(), 2);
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
    assert!(fixture.reconcile(READY, Some(GRANT)).is_err());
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
fn change_priority_swaps_mutually_exclusive_labels_with_audit_log() {
    let mut fixture = Fixture::new();
    fixture
        .host
        .borrow_mut()
        .labels
        .push((4, "priority:normal".to_owned()));
    const REMOVE: [&str; 1] = ["priority:normal"];
    let request = PriorityChangeRequest {
        pull_request: 4,
        target_tier: "high",
        target_label: "priority:high",
        remove_labels: &REMOVE,
    };
    let preview = preview_priority_change("github:github.com:1", REPO, request, "rev-1", "key-1");
    assert!(preview.is_complete());
    assert_eq!(preview.action_class, ActionClass::A1);
    assert_eq!(preview.action_kind, ActionKind::ChangePriority);

    let obs = QueueObservation {
        priority_change: Some(request),
        ..PASSING
    };
    let priority_grant = QueueActionGrant {
        kinds: &[QueueActionKind::ChangePriority],
        ..GRANT
    };
    let outcomes = fixture.reconcile(obs, Some(priority_grant)).unwrap();
    assert_eq!(
        outcomes,
        vec![QueueOutcome::Applied(QueueAction::ChangePriority {
            pull_request: 4,
            target_tier: "high",
            target_label: "priority:high",
            remove_labels: &REMOVE,
        })]
    );
    assert_eq!(fixture.host.borrow().writes, ["remove_label", "label"]);
    assert_eq!(
        fixture.host.borrow().labels,
        vec![(4, "priority:high".to_owned())]
    );

    let store = SqliteStore::open_readonly(&fixture.db).unwrap();
    let actions = store.list_actions().unwrap();
    assert_eq!(actions.len(), 1);
    assert!(actions[0].payload.contains("\"change_priority\""));
    assert_eq!(actions[0].state, "confirmed");
    assert_eq!(store.list_action_log(&actions[0].id).unwrap().len(), 2);
}

#[test]
fn scheduled_freeze_pauses_and_resumes_without_lifting_human_pause() {
    let mut fixture = Fixture::new();
    let freeze = ActiveFreeze {
        window_id: "weekend-freeze",
        reason: "Weekend merge freeze",
        ends_at_ms: 90,
    };
    let open_window = QueueObservation {
        active_freeze: Some(freeze),
        ..PASSING
    };
    let outcomes = fixture.reconcile(open_window, Some(GRANT)).unwrap();
    assert_eq!(
        outcomes,
        vec![QueueOutcome::Applied(QueueAction::FreezePause {
            window_id: "weekend-freeze",
            reason: "Weekend merge freeze",
            deadline_ms: 90,
        })]
    );
    let stored = SqliteStore::open_readonly(&fixture.db)
        .unwrap()
        .queue_pause(REPO)
        .unwrap()
        .unwrap();
    assert_eq!(stored.freeze_window_id.as_deref(), Some("weekend-freeze"));

    // When the window ends and trunk passes, Supremal lifts its own freeze pause.
    let end_window = QueueObservation {
        now_ms: 95,
        active_freeze: None,
        ..PASSING
    };
    let resumed = fixture.reconcile(end_window, Some(GRANT)).unwrap();
    assert_eq!(
        resumed,
        vec![
            QueueOutcome::AskOperator(OperatorAttention::PauseTimeLimitExceeded),
            QueueOutcome::Applied(QueueAction::FreezeResume)
        ]
    );
    assert_eq!(fixture.host.borrow().writes, ["PUT", "DELETE"]);
    assert!(
        SqliteStore::open_readonly(&fixture.db)
            .unwrap()
            .queue_pause(REPO)
            .unwrap()
            .is_none()
    );

    // If a human pauses the queue, automation never lifts it when the freeze window ends.
    fixture.host.borrow_mut().pause =
        Some(("human maintenance".to_owned(), "2027-01-01T00:00:00Z"));
    assert!(fixture.reconcile(PASSING, Some(GRANT)).unwrap().is_empty());
    assert_eq!(fixture.host.borrow().writes, ["PUT", "DELETE"]);
}
