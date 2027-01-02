use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::TransportError;
use forge_connect::action::Dispatch;
use forge_connect::github::GitHubPrLabelTransport;
use forge_connect::mergify::{MergifyHttpTransport, MergifyQueuePauseTransport};
use forge_connect::queue_control::{
    QueueController, QueueObservation, QueueOutcome, resolve_queue_grant,
};
use forge_connect::stop::{StopActionOutcome, stop_with_read_back};
use forge_core::action::ActionKind;
use forge_core::queue_control::{
    DequeuedCandidate, OperatorAttention, QueueAction, QueueActionGrant, QueueActionKind,
    QueuePolicy, QueueRepairStrategy, RecognizedRepair, TrunkFixCandidate, TrunkIncident,
};
use forge_store::{GrantRecord, SqliteStore};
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
    trunk_fix_candidates: &[],
    failing_checks: &[],
    dequeued_candidates: &[],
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
    added_labels: Vec<u64>,
    removed_labels: Vec<u64>,
    requeued: Vec<(u64, String)>,
    account_override: Option<String>,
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

impl GitHubPrLabelTransport for Transport {
    fn account(&self) -> String {
        self.0
            .borrow()
            .account_override
            .clone()
            .unwrap_or_else(|| "github:github.com:1".to_owned())
    }

    fn add_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        dispatch.start(|| {
            assert_eq!((repository, label), (REPO, "trunk-fix"));
            let mut host = self.0.borrow_mut();
            if host.fail_label {
                return Err(TransportError::Failed("label rejected".to_owned()));
            }
            host.writes.push("label");
            host.added_labels.push(pull_request);
            if let Some(index) = host.queue.iter().position(|&pr| pr == pull_request) {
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
            assert_eq!((repository, label), (REPO, "trunk-fix"));
            let mut host = self.0.borrow_mut();
            host.writes.push("unlabel");
            host.removed_labels.push(pull_request);
            Ok(())
        })
    }

    fn requeue_pull_request(
        &mut self,
        repository: &str,
        pull_request: u64,
        command: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        dispatch.start(|| {
            assert_eq!(repository, REPO);
            let mut host = self.0.borrow_mut();
            host.writes.push("requeue");
            host.requeued.push((pull_request, command.to_owned()));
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
fn trunk_fix_ownership_persists_in_sqlite_and_preserves_manual_labels() {
    let mut fixture = Fixture::new();
    fixture.controller.policy.strategy = QueueRepairStrategy::PriorityOnly;
    let grant = QueueActionGrant {
        automation_generation: 0,
        repository: REPO,
        actor: "forge",
        kinds: &[
            QueueActionKind::LabelTrunkFix,
            QueueActionKind::RemoveTrunkFixLabel,
        ],
        expires_at_ms: 10_000,
    };
    let files_fix: &[&str] = &["crates/pqvcs-kernel/src/lib.rs"];
    let files_too_large: [&str; 26] = ["crates/pqvcs-kernel/src/big.rs"; 26];
    let candidates = [
        TrunkFixCandidate {
            pull_request: 101,
            head_sha: "sha101",
            is_draft: false,
            has_hold_label: false,
            has_trunk_fix_label: false,
            is_same_repo: true,
            is_mergify_pr: false,
            required_checks_passing: true,
            has_failing_full_ci: false,
            changed_files: files_fix,
            changed_lines: 40,
            created_at_ms: 1,
        },
        TrunkFixCandidate {
            pull_request: 102,
            head_sha: "sha102",
            is_draft: false,
            has_hold_label: false,
            has_trunk_fix_label: true, // manual label (not in SQLite)
            is_same_repo: true,
            is_mergify_pr: false,
            required_checks_passing: true,
            has_failing_full_ci: false,
            changed_files: files_fix,
            changed_lines: 10,
            created_at_ms: 2,
        },
        TrunkFixCandidate {
            pull_request: 103,
            head_sha: "sha103",
            is_draft: false,
            has_hold_label: false,
            has_trunk_fix_label: false,
            is_same_repo: true,
            is_mergify_pr: false,
            required_checks_passing: true,
            has_failing_full_ci: false,
            changed_files: &files_too_large, // exceeds cap of 25 files
            changed_lines: 20,
            created_at_ms: 3,
        },
    ];
    let failing = ["check (linux)"];
    let mut store = SqliteStore::open(&fixture.db).unwrap();
    let outcomes = fixture
        .controller
        .reconcile(
            &mut store,
            QueueObservation {
                trunk_fix_candidates: &candidates,
                failing_checks: &failing,
                ..INCIDENT
            },
            Some(grant),
        )
        .unwrap();
    assert_eq!(
        outcomes,
        vec![QueueOutcome::Applied(QueueAction::LabelTrunkFix {
            pull_request: 101
        })]
    );
    assert_eq!(fixture.host.borrow().added_labels, vec![101]);
    let tracked = store.list_trunk_fix_labels(REPO).unwrap();
    assert_eq!(tracked.len(), 1);
    assert_eq!(tracked[0].pull_request, 101);
    assert_eq!(tracked[0].head_sha, "sha101");

    // Trunk becomes green: only Supremal-applied #101 is removed; manual #102 is preserved.
    let green_candidates = [
        TrunkFixCandidate {
            has_trunk_fix_label: true,
            ..candidates[0]
        },
        candidates[1],
    ];
    let cleanup = fixture
        .controller
        .reconcile(
            &mut store,
            QueueObservation {
                trunk_fix_candidates: &green_candidates,
                ..PASSING
            },
            Some(grant),
        )
        .unwrap();
    assert_eq!(
        cleanup,
        vec![QueueOutcome::Applied(QueueAction::RemoveTrunkFixLabel {
            pull_request: 101
        })]
    );
    assert_eq!(fixture.host.borrow().removed_labels, vec![101]);
    assert!(store.list_trunk_fix_labels(REPO).unwrap().is_empty());
}

#[test]
fn stranded_dequeued_prs_persist_per_sha_caps_and_reject_github_actions_bot() {
    let mut fixture = Fixture::new();
    fixture.controller.policy.strategy = QueueRepairStrategy::PriorityOnly;
    let grant = QueueActionGrant {
        automation_generation: 0,
        repository: REPO,
        actor: "forge",
        kinds: &[QueueActionKind::RequeuePullRequest],
        expires_at_ms: 10_000_000,
    };
    let candidate = DequeuedCandidate {
        pull_request: 201,
        head_sha: "sha201",
        is_draft: false,
        has_hold_label: false,
        has_dequeued_label: true,
        is_mergify_pr: false,
        merge_state_clean: true,
        required_checks_passing: true,
        has_failing_full_ci: false,
        unproven_stacked_batch: false, // cap = 2
        dequeued_at_ms: 1_000,
        prior_attempts_for_sha: 0,
    };
    let candidates = [candidate];
    let mut store = SqliteStore::open(&fixture.db).unwrap();

    // First run after 10-minute cooldown (600_000 ms).
    let first = fixture
        .controller
        .reconcile(
            &mut store,
            QueueObservation {
                now_ms: 700_000,
                dequeued_candidates: &candidates,
                ..PASSING
            },
            Some(grant),
        )
        .unwrap();
    assert_eq!(
        first,
        vec![QueueOutcome::Applied(QueueAction::RequeuePullRequest {
            pull_request: 201,
            head_sha: "sha201",
            unproven_stacked_batch: false,
        })]
    );

    // Second run still allowed (attempt 2 of 2).
    let second = fixture
        .controller
        .reconcile(
            &mut store,
            QueueObservation {
                now_ms: 800_000,
                dequeued_candidates: &candidates,
                ..PASSING
            },
            Some(grant),
        )
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(
        store
            .requeue_attempt(REPO, 201, "sha201")
            .unwrap()
            .unwrap()
            .attempts,
        2
    );

    // Third run is blocked by persisted per-SHA cap of 2.
    let third = fixture
        .controller
        .reconcile(
            &mut store,
            QueueObservation {
                now_ms: 900_000,
                dequeued_candidates: &candidates,
                ..PASSING
            },
            Some(grant),
        )
        .unwrap();
    assert!(third.is_empty());

    // A github-actions[bot] account must be rejected even with a fresh SHA.
    fixture.host.borrow_mut().account_override = Some("github-actions[bot]".to_owned());
    let fresh = DequeuedCandidate {
        head_sha: "sha201-v2",
        ..candidate
    };
    let err = fixture
        .controller
        .reconcile(
            &mut store,
            QueueObservation {
                now_ms: 950_000,
                dequeued_candidates: &[fresh],
                ..PASSING
            },
            Some(grant),
        )
        .unwrap_err();
    assert!(format!("{err:?}").contains("github-actions[bot]"));
}

#[test]
fn resolve_queue_grant_reads_active_a1_grants_from_sqlite() {
    let fixture = Fixture::new();
    let mut store = SqliteStore::open(&fixture.db).unwrap();
    store
        .save_grant(&GrantRecord {
            id: "g-requeue".to_owned(),
            actor: "forge".to_owned(),
            repository: REPO.to_owned(),
            max_class: "A1".to_owned(),
            kinds: ActionKind::RequeuePullRequest.as_str().to_owned(),
            expires_at_ms: 5_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 3_600_000,
            issued_by: "alice".to_owned(),
            created_at_ms: 1,
        })
        .unwrap();
    let resolved = resolve_queue_grant(&store, "g-requeue", "forge", REPO, 1_000)
        .unwrap()
        .expect("active grant should resolve");
    assert_eq!(resolved.kinds, vec![QueueActionKind::RequeuePullRequest]);
    assert!(
        resolve_queue_grant(&store, "g-requeue", "forge", REPO, 6_000)
            .unwrap()
            .is_none()
    );
}
