use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use forge_connect::queue_control::{
    QueueControlError, QueueController, QueueObservation, QueueOutcome, resolve_queue_grant,
};
use forge_core::queue_control::{
    DequeuedCandidate, OperatorAttention, PauseOwner, QueueAction, QueueInput, QueuePolicy,
    QueueRepairStrategy, TrunkFixCandidate, TrunkIncident,
};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use super::http::{Fault, Request, Result};
use super::{State, claims, views};

/// Pluggable driver for running `QueueController` reconciliation inside `forge-server`
/// (both on-demand via HTTP and on a background schedule).
pub trait QueueReconcileDriver: Send + Sync {
    fn reconcile_http(
        &self,
        store: &mut SqliteStore,
        observation: QueueObservation<'_>,
        grant_id: Option<&str>,
        policy: QueuePolicy,
    ) -> std::result::Result<Vec<Value>, QueueControlError>;

    fn reconcile_scheduled(&self, db: &Path, now_ms: i64);
}

pub struct QueueSchedule {
    pub interval: Duration,
    pub driver: Box<dyn QueueReconcileDriver>,
    serial: Mutex<()>,
}

impl QueueSchedule {
    pub fn new(interval: Duration, driver: Box<dyn QueueReconcileDriver>) -> Self {
        Self {
            interval,
            driver,
            serial: Mutex::new(()),
        }
    }

    pub(super) fn run_scheduled(&self, db: &Path, now_ms: i64) {
        if let Ok(_guard) = self.serial.try_lock() {
            self.driver.reconcile_scheduled(db, now_ms);
        }
    }
}

/// Convenience helper to serialize `QueueOutcome` values into API JSON objects.
pub fn outcome_json(outcome: QueueOutcome<'_>) -> Value {
    match outcome {
        QueueOutcome::Recommended(action) => action_outcome_json("recommended", action),
        QueueOutcome::Applied(action) => action_outcome_json("applied", action),
        QueueOutcome::AskOperator(attention) => json!({
            "status": "ask_operator",
            "attention": match attention {
                OperatorAttention::PauseTimeLimitExceeded => "pause_time_limit_exceeded",
                OperatorAttention::PauseStateUnconfirmed => "pause_state_unconfirmed",
            },
        }),
    }
}

fn action_outcome_json(status: &str, action: QueueAction<'_>) -> Value {
    match action {
        QueueAction::Pause {
            reason,
            deadline_ms,
        } => json!({
            "status": status,
            "kind": "pause_queue",
            "reason": reason,
            "deadline_ms": deadline_ms,
        }),
        QueueAction::Resume => json!({
            "status": status,
            "kind": "resume_queue",
        }),
        QueueAction::LabelTrunkFix { pull_request } => json!({
            "status": status,
            "kind": "add_label",
            "pull_request": pull_request,
            "label": forge_core::queue_control::TRUNK_FIX_LABEL,
        }),
        QueueAction::RemoveTrunkFixLabel { pull_request } => json!({
            "status": status,
            "kind": "remove_label",
            "pull_request": pull_request,
            "label": forge_core::queue_control::TRUNK_FIX_LABEL,
        }),
        QueueAction::RequeuePullRequest {
            pull_request,
            head_sha,
            unproven_stacked_batch,
        } => json!({
            "status": status,
            "kind": "requeue_pull_request",
            "pull_request": pull_request,
            "head_sha": head_sha,
            "unproven_stacked_batch": unproven_stacked_batch,
        }),
    }
}

/// Execute `QueueController::reconcile` with a SQLite-resolved grant and return JSON outcomes.
pub fn run_controller<R, W, G>(
    controller: &mut QueueController<R, W, G>,
    store: &mut SqliteStore,
    observation: QueueObservation<'_>,
    grant_id: Option<&str>,
) -> std::result::Result<Vec<Value>, QueueControlError>
where
    R: forge_connect::mergify::MergifyHttpTransport,
    W: forge_connect::mergify::MergifyQueuePauseTransport,
    G: forge_connect::github::GitHubPrLabelTransport,
{
    let resolved = match grant_id {
        Some(id) => resolve_queue_grant(
            store,
            id,
            observation.actor,
            observation.repository,
            observation.now_ms,
        )?,
        None => None,
    };
    let grant = resolved.as_ref().map(|g| g.as_grant());
    let outcomes = controller.reconcile(store, observation, grant)?;
    Ok(outcomes.into_iter().map(outcome_json).collect())
}

struct OwnedTrunkFixCandidate {
    pull_request: u64,
    head_sha: String,
    is_draft: bool,
    has_hold_label: bool,
    has_trunk_fix_label: bool,
    is_same_repo: bool,
    is_mergify_pr: bool,
    required_checks_passing: bool,
    has_failing_full_ci: bool,
    changed_files: Vec<String>,
    changed_lines: usize,
    created_at_ms: i64,
}

struct OwnedDequeuedCandidate {
    pull_request: u64,
    head_sha: String,
    is_draft: bool,
    has_hold_label: bool,
    has_dequeued_label: bool,
    is_mergify_pr: bool,
    merge_state_clean: bool,
    required_checks_passing: bool,
    has_failing_full_ci: bool,
    unproven_stacked_batch: bool,
    dequeued_at_ms: i64,
    prior_attempts_for_sha: u32,
}

pub(super) fn reconcile(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    let body = if request.header("content-type").is_none()
        && request.header("content-length").is_none()
        && buffered.is_empty()
    {
        return Ok((
            200,
            views::envelope(
                "queue reconcile",
                true,
                json!({
                    "dry_run": true,
                    "outcomes": [],
                }),
            ),
        ));
    } else {
        request.body(stream, buffered)?
    };

    let invalid = || Fault::bad_request("invalid queue reconcile request");
    let Value::Object(map) = body else {
        return Err(invalid());
    };
    let repository = map
        .get("repository")
        .and_then(Value::as_str)
        .filter(|repo| {
            repo.split('/').count() == 2
                && repo.split('/').all(|part| {
                    !part.is_empty()
                        && part != "."
                        && part != ".."
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                })
        })
        .ok_or_else(invalid)?;
    let default_actor = state
        .actions
        .as_ref()
        .map_or("forge", super::actions::Actions::actor);
    let actor = map
        .get("actor")
        .and_then(Value::as_str)
        .filter(|a| !a.trim().is_empty())
        .unwrap_or(default_actor);
    let grant_id = match map.get("grant_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) if !id.trim().is_empty() => Some(id.as_str()),
        _ => return Err(invalid()),
    };
    let now_ms = match map.get("now_ms") {
        None | Some(Value::Null) => claims::now_ms(),
        Some(Value::Number(n)) => n.as_i64().ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let dry_run = map.get("dry_run").and_then(Value::as_bool).unwrap_or(false);
    let strategy = match map.get("strategy").and_then(Value::as_str) {
        None | Some("priority_only") => QueueRepairStrategy::PriorityOnly,
        Some("freeze_excluding_repair_label") => QueueRepairStrategy::FreezeExcludingRepairLabel,
        Some("pause_then_priority") => QueueRepairStrategy::PauseThenPriority,
        Some(_) => return Err(invalid()),
    };
    let policy = QueuePolicy {
        strategy,
        ..QueuePolicy::default()
    };

    let confirmed_reason: String;
    let incident = match map.get("incident") {
        None | Some(Value::Null) => TrunkIncident::Passing,
        Some(Value::String(s)) if s == "passing" => TrunkIncident::Passing,
        Some(Value::String(s)) if s == "suspected" => TrunkIncident::Suspected,
        Some(Value::Object(obj)) => {
            if let Some(reason) = obj
                .get("confirmed")
                .and_then(|c| c.get("reason"))
                .and_then(Value::as_str)
                .or_else(|| obj.get("reason").and_then(Value::as_str))
            {
                confirmed_reason = reason.to_owned();
                TrunkIncident::Confirmed {
                    reason: &confirmed_reason,
                }
            } else {
                return Err(invalid());
            }
        }
        _ => return Err(invalid()),
    };

    let failing_checks_owned: Vec<String> = match map.get("failing_checks") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(ToOwned::to_owned).ok_or_else(invalid))
            .collect::<Result<_>>()?,
        _ => return Err(invalid()),
    };
    let failing_checks: Vec<&str> = failing_checks_owned.iter().map(String::as_str).collect();

    let owned_trunk_fix: Vec<OwnedTrunkFixCandidate> = match map.get("trunk_fix_candidates") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| parse_trunk_fix_candidate(item).ok_or_else(invalid))
            .collect::<Result<_>>()?,
        _ => return Err(invalid()),
    };
    let trunk_fix_file_refs: Vec<Vec<&str>> = owned_trunk_fix
        .iter()
        .map(|c| c.changed_files.iter().map(String::as_str).collect())
        .collect();
    let trunk_fix_candidates: Vec<TrunkFixCandidate<'_>> = owned_trunk_fix
        .iter()
        .zip(trunk_fix_file_refs.iter())
        .map(|(c, files)| TrunkFixCandidate {
            pull_request: c.pull_request,
            head_sha: &c.head_sha,
            is_draft: c.is_draft,
            has_hold_label: c.has_hold_label,
            has_trunk_fix_label: c.has_trunk_fix_label,
            is_same_repo: c.is_same_repo,
            is_mergify_pr: c.is_mergify_pr,
            required_checks_passing: c.required_checks_passing,
            has_failing_full_ci: c.has_failing_full_ci,
            changed_files: files,
            changed_lines: c.changed_lines,
            created_at_ms: c.created_at_ms,
        })
        .collect();

    let owned_dequeued: Vec<OwnedDequeuedCandidate> = match map.get("dequeued_candidates") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| parse_dequeued_candidate(item).ok_or_else(invalid))
            .collect::<Result<_>>()?,
        _ => return Err(invalid()),
    };
    let dequeued_candidates: Vec<DequeuedCandidate<'_>> = owned_dequeued
        .iter()
        .map(|c| DequeuedCandidate {
            pull_request: c.pull_request,
            head_sha: &c.head_sha,
            is_draft: c.is_draft,
            has_hold_label: c.has_hold_label,
            has_dequeued_label: c.has_dequeued_label,
            is_mergify_pr: c.is_mergify_pr,
            merge_state_clean: c.merge_state_clean,
            required_checks_passing: c.required_checks_passing,
            has_failing_full_ci: c.has_failing_full_ci,
            unproven_stacked_batch: c.unproven_stacked_batch,
            dequeued_at_ms: c.dequeued_at_ms,
            prior_attempts_for_sha: c.prior_attempts_for_sha,
        })
        .collect();

    let observation = QueueObservation {
        repository,
        actor,
        now_ms,
        incident,
        repair: None,
        trunk_fix_candidates: &trunk_fix_candidates,
        failing_checks: &failing_checks,
        dequeued_candidates: &dequeued_candidates,
    };

    if !dry_run && let Some(schedule) = state.queue_schedule.as_ref() {
        let _guard = schedule
            .serial
            .lock()
            .map_err(|_| Fault::new(503, "queue_unavailable", "queue reconciler busy"))?;
        let mut store = SqliteStore::open(&state.db).map_err(Fault::store)?;
        let outcomes = schedule
            .driver
            .reconcile_http(&mut store, observation, grant_id, policy)
            .map_err(|_| {
                Fault::new(503, "queue_reconcile_failed", "queue reconciliation failed")
            })?;
        return Ok((
            200,
            views::envelope(
                "queue reconcile",
                true,
                json!({
                    "repository": repository,
                    "dry_run": false,
                    "outcomes": outcomes,
                }),
            ),
        ));
    }

    // Dry-run or no live queue transport configured: evaluate QueuePolicy against SQLite state.
    let store = SqliteStore::open_readonly(&state.db).map_err(Fault::store)?;
    let supremal_labels: Vec<u64> = store
        .list_trunk_fix_labels(repository)
        .map_err(Fault::store)?
        .into_iter()
        .map(|row| row.pull_request)
        .collect();
    let hydrated_dequeued: Vec<DequeuedCandidate<'_>> = dequeued_candidates
        .iter()
        .map(|candidate| {
            let persisted = store
                .requeue_attempt(repository, candidate.pull_request, candidate.head_sha)
                .map_err(Fault::store)?
                .map_or(0, |row| row.attempts);
            Ok(DequeuedCandidate {
                prior_attempts_for_sha: candidate.prior_attempts_for_sha.max(persisted),
                ..*candidate
            })
        })
        .collect::<Result<_>>()?;
    let pause = store
        .queue_pause(repository)
        .map_err(Fault::store)?
        .map(|p| PauseOwner::Supremal {
            deadline_ms: p.deadline_ms,
        });
    let resolved = match grant_id {
        Some(id) => {
            resolve_queue_grant(&store, id, actor, repository, now_ms).map_err(Fault::store)?
        }
        None => None,
    };
    let grant = if dry_run {
        None
    } else {
        resolved.as_ref().map(|g| g.as_grant())
    };
    let decisions = policy.decide(
        QueueInput {
            repository,
            actor,
            now_ms,
            incident,
            repair: None,
            pause,
            supremal_trunk_fix_labels: &supremal_labels,
            trunk_fix_candidates: &trunk_fix_candidates,
            failing_checks: &failing_checks,
            dequeued_candidates: &hydrated_dequeued,
        },
        grant,
    );
    let outcomes: Vec<Value> = decisions
        .into_iter()
        .map(|decision| match decision {
            forge_core::queue_control::QueueDecision::Recommended(action) => {
                outcome_json(QueueOutcome::Recommended(action))
            }
            forge_core::queue_control::QueueDecision::Granted(action) => {
                action_outcome_json("granted", action)
            }
            forge_core::queue_control::QueueDecision::AskOperator(attention) => {
                outcome_json(QueueOutcome::AskOperator(attention))
            }
        })
        .collect();
    Ok((
        200,
        views::envelope(
            "queue reconcile",
            true,
            json!({
                "repository": repository,
                "dry_run": true,
                "outcomes": outcomes,
            }),
        ),
    ))
}

fn parse_trunk_fix_candidate(value: &Value) -> Option<OwnedTrunkFixCandidate> {
    let obj = value.as_object()?;
    let changed_files = obj
        .get("changed_files")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|v| v.as_str().map(ToOwned::to_owned))
                .collect::<Option<Vec<_>>>()
        })
        .unwrap_or_else(|| Some(Vec::new()))?;
    Some(OwnedTrunkFixCandidate {
        pull_request: obj.get("pull_request")?.as_u64()?,
        head_sha: obj
            .get("head_sha")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        is_draft: obj
            .get("is_draft")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_hold_label: obj
            .get("has_hold_label")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_trunk_fix_label: obj
            .get("has_trunk_fix_label")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        is_same_repo: obj
            .get("is_same_repo")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        is_mergify_pr: obj
            .get("is_mergify_pr")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        required_checks_passing: obj
            .get("required_checks_passing")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        has_failing_full_ci: obj
            .get("has_failing_full_ci")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        changed_files,
        changed_lines: obj
            .get("changed_lines")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
        created_at_ms: obj
            .get("created_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(0),
    })
}

fn parse_dequeued_candidate(value: &Value) -> Option<OwnedDequeuedCandidate> {
    let obj = value.as_object()?;
    Some(OwnedDequeuedCandidate {
        pull_request: obj.get("pull_request")?.as_u64()?,
        head_sha: obj.get("head_sha")?.as_str()?.to_owned(),
        is_draft: obj
            .get("is_draft")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_hold_label: obj
            .get("has_hold_label")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        has_dequeued_label: obj
            .get("has_dequeued_label")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        is_mergify_pr: obj
            .get("is_mergify_pr")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        merge_state_clean: obj
            .get("merge_state_clean")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        required_checks_passing: obj
            .get("required_checks_passing")
            .and_then(Value::as_bool)
            .unwrap_or(true),
        has_failing_full_ci: obj
            .get("has_failing_full_ci")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        unproven_stacked_batch: obj
            .get("unproven_stacked_batch")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        dequeued_at_ms: obj
            .get("dequeued_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(0),
        prior_attempts_for_sha: obj
            .get("prior_attempts_for_sha")
            .and_then(Value::as_u64)
            .unwrap_or(0) as u32,
    })
}
