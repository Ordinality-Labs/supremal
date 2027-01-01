//! Local rehearsal orchestration, SQLite rehearsal caching, and rehearsal-backed next-step evaluation.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Instant;

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_core::packet::redact_secrets;
use forge_core::vcs::{DisagreementKind, RehearsalOutcome};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{
    JujutsuGitBackend, OrdRehearsal, VcsError, jujutsu_default_trunk, ord_rehearsal,
};
use forge_git::{
    CacheKey, Comparison, MergeKind, Rehearsal, RehearsalCache, RehearsalLimits, TrialMergeResult,
    resolve_rehearsal_inputs,
};
use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore, StoreError};
use serde_json::{Value, json};

use crate::claims::now_ms;

pub struct PersistentCache {
    store: SqliteStore,
    pending: Vec<PendingMerge>,
}

struct PendingMerge {
    kind: MergeKind,
    left: String,
    right: String,
    attributes: String,
    result: CachedMerge,
}

fn store_key(key: CacheKey<'_>) -> RehearsalKey<'_> {
    RehearsalKey {
        kind: match key.kind {
            MergeKind::Trunk => RehearsalKind::Trunk,
            MergeKind::Pair => RehearsalKind::Pair,
        },
        left_commit: key.left_commit,
        right_commit: key.right_commit,
        attributes: key.attributes,
    }
}

impl PersistentCache {
    pub fn new(store: SqliteStore) -> Self {
        Self {
            store,
            pending: Vec::new(),
        }
    }

    pub fn flush(mut self) -> Result<(), StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = self.pending;
        self.store.put_rehearsal_batch(pending.iter().map(|entry| {
            (
                store_key(CacheKey {
                    kind: entry.kind,
                    left_commit: &entry.left,
                    right_commit: &entry.right,
                    attributes: &entry.attributes,
                }),
                &entry.result,
            )
        }))
    }
}

impl RehearsalCache for PersistentCache {
    fn get(
        &self,
        key: CacheKey<'_>,
    ) -> Result<Option<TrialMergeResult>, Box<dyn std::error::Error>> {
        Ok(self
            .store
            .get_rehearsal(store_key(key))?
            .map(|entry| TrialMergeResult {
                clean: entry.clean,
                tree_oid: entry.tree_oid,
                conflict_paths: entry.conflict_paths,
            }))
    }

    fn put(
        &mut self,
        key: CacheKey<'_>,
        result: &TrialMergeResult,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.pending.push(PendingMerge {
            kind: key.kind,
            left: key.left_commit.to_owned(),
            right: key.right_commit.to_owned(),
            attributes: key.attributes.to_owned(),
            result: CachedMerge {
                clean: result.clean,
                tree_oid: result.tree_oid.clone(),
                conflict_paths: result.conflict_paths.clone(),
                computed_at_ms: now_ms(),
            },
        });
        Ok(())
    }
}

pub struct LocalRehearsalRequest<'a> {
    pub repo: &'a Path,
    pub trunk: Option<&'a str>,
    pub heads: &'a [&'a str],
    pub limits: RehearsalLimits,
    pub db: Option<&'a Path>,
    pub landing_order: bool,
    pub run_ordinality: bool,
}

#[derive(Debug)]
pub struct LocalRehearsalOutcome {
    pub trunk: String,
    pub heads: Vec<String>,
    pub labels: HashMap<String, String>,
    pub report: Rehearsal,
    pub ord: Option<OrdRehearsal>,
    pub backend: Option<JujutsuGitBackend>,
}

#[derive(Debug)]
pub enum LocalRehearsalError {
    TimedOut(String),
    Unreadable(String),
    Failed(String),
}

impl LocalRehearsalError {
    pub fn message(&self) -> &str {
        match self {
            Self::TimedOut(msg) | Self::Unreadable(msg) | Self::Failed(msg) => msg,
        }
    }
}

fn discovery_error(error: &VcsError) -> LocalRehearsalError {
    if matches!(error, VcsError::Io(io_err) if io_err.kind() == io::ErrorKind::TimedOut) {
        LocalRehearsalError::TimedOut(error.to_string())
    } else {
        LocalRehearsalError::Unreadable(error.to_string())
    }
}

pub fn run_local_rehearsal(
    request: &LocalRehearsalRequest<'_>,
    jj: JujutsuAdapter,
    ord: OrdinalityAdapter,
) -> Result<LocalRehearsalOutcome, LocalRehearsalError> {
    let started = Instant::now();
    let remaining = || {
        request
            .limits
            .max_duration
            .saturating_sub(started.elapsed())
    };
    let jj = jj.with_timeout(remaining());
    let backend = if request.limits.max_duration.is_zero() {
        None
    } else {
        JujutsuGitBackend::discover(request.repo, &jj).map_err(|e| discovery_error(&e))?
    };
    let git_repo = backend
        .as_ref()
        .map_or(request.repo, |jj| jj.directory.as_path());
    let default_trunk = if backend.is_some() && request.trunk.is_none() {
        jujutsu_default_trunk(git_repo, request.repo, &jj).map_err(|e| discovery_error(&e))?
    } else {
        None
    };
    let resolved = resolve_rehearsal_inputs(
        git_repo,
        request.trunk,
        request.heads,
        default_trunk.as_deref(),
    )
    .map_err(|e| LocalRehearsalError::Unreadable(e.to_string()))?;
    let mut cache = request
        .db
        .map(SqliteStore::open)
        .transpose()
        .map_err(|e| LocalRehearsalError::Failed(e.to_string()))?
        .map(PersistentCache::new);
    let limits = RehearsalLimits {
        max_duration: remaining(),
        ..request.limits
    };
    let report = forge_git::rehearse(
        git_repo,
        &resolved.trunk,
        &resolved.heads,
        limits,
        cache.as_mut().map(|cache| cache as &mut dyn RehearsalCache),
        request.landing_order,
    )
    .map_err(|e| LocalRehearsalError::Failed(e.to_string()))?;
    if let Some(cache) = cache {
        cache
            .flush()
            .map_err(|e| LocalRehearsalError::Failed(e.to_string()))?;
    }
    let ord = if request.run_ordinality {
        ord_rehearsal(
            request.repo,
            &resolved.trunk,
            &resolved.heads,
            &report,
            ord,
            remaining(),
        )
        .map_err(|e| LocalRehearsalError::Failed(e.to_string()))?
    } else {
        None
    };
    Ok(LocalRehearsalOutcome {
        trunk: resolved.trunk,
        heads: resolved.heads,
        labels: resolved.labels,
        report,
        ord,
        backend,
    })
}

pub struct NextStepItem {
    pub change: String,
    pub commit: String,
    pub message: &'static str,
    pub json: Value,
}

pub struct NextStepsReport {
    pub items: Vec<NextStepItem>,
    pub total: usize,
    pub shown: usize,
    pub partial: bool,
}

impl NextStepsReport {
    pub fn to_json(&self, jj: Option<&JujutsuGitBackend>) -> Value {
        let mut data = json!({
            "items": self.items.iter().map(|item| &item.json).collect::<Vec<_>>(),
            "total": self.total,
            "shown": self.shown,
            "partial": self.partial,
        });
        if let Some(jj) = jj {
            data["jujutsu_git_backend"] = jujutsu_backend_json(jj);
        }
        data
    }
}

pub fn evaluate_next_steps(
    heads: &[String],
    labels: &HashMap<String, String>,
    report: &Rehearsal,
    output_limit: Option<usize>,
) -> NextStepsReport {
    let mut earlier_conflict: HashMap<usize, (usize, Vec<String>)> = HashMap::new();
    let indices: HashMap<_, _> = heads
        .iter()
        .enumerate()
        .map(|(i, head)| (head, i))
        .collect();
    for row in report.pairs.iter().filter(|row| !row.result.clean) {
        let left = indices[&row.left_commit];
        let right = indices[&row.right_commit];
        let (earlier, later) = if left < right {
            (left, right)
        } else {
            (right, left)
        };
        let redacted: Vec<String> = row
            .result
            .conflict_paths
            .iter()
            .map(|path| redact_secrets(path))
            .collect();
        earlier_conflict
            .entry(later)
            .and_modify(|existing| {
                if earlier < existing.0 {
                    *existing = (earlier, redacted.clone());
                }
            })
            .or_insert((earlier, redacted));
    }
    let trunk: HashMap<_, _> = report
        .trunk
        .iter()
        .map(|row| {
            let redacted: Vec<String> = row
                .result
                .conflict_paths
                .iter()
                .map(|path| redact_secrets(path))
                .collect();
            (&row.right_commit, (row.result.clean, redacted))
        })
        .collect();
    let shown = output_limit.unwrap_or(heads.len()).min(heads.len());
    let partial = shown < heads.len() || !report.coverage.complete();
    let items = heads
        .iter()
        .take(shown)
        .enumerate()
        .map(|(i, head)| {
            let trunk_entry = trunk.get(head);
            let conflicts_with_trunk = matches!(trunk_entry, Some((false, _)));
            let trunk_paths: Vec<&str> = trunk_entry
                .map(|(_, paths)| paths.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let sibling_entry = earlier_conflict.get(&i);
            let conflicts_with_change_ahead = sibling_entry.is_some();
            let blocking_change =
                sibling_entry.map(|(earlier, _)| labels[&heads[*earlier]].as_str());
            let sibling_paths: Vec<&str> = sibling_entry
                .map(|(_, paths)| paths.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let data_missing_or_stale = !report.coverage.complete()
                && !conflicts_with_trunk
                && !conflicts_with_change_ahead;
            let decision = decide_next_step(&ChangeState {
                data_missing_or_stale,
                missing_source: data_missing_or_stale.then_some("rehearsal"),
                conflicts_with_trunk,
                trunk_conflict_paths: &trunk_paths,
                conflicts_with_change_ahead,
                blocking_change,
                sibling_conflict_paths: &sibling_paths,
                queued: true,
                queue_position: u32::try_from(i + 1).ok(),
                evidence_age_ms: 0,
                ..ChangeState::EMPTY
            });
            let json = json!({
                "change": labels[head],
                "commit": head,
                "rule_order": decision.rule_order,
                "step": match decision.step {
                    NextStep::Wait => "wait",
                    NextStep::Repair => "repair",
                    NextStep::Decide => "decide",
                    NextStep::Unknown => "unknown",
                },
                "actor": match decision.actor {
                    Actor::Agent => "agent",
                    Actor::Maintainer => "maintainer",
                    Actor::None => "none",
                },
                "reason_code": decision.reason_code,
                "message": decision.message,
                "do_not_push": decision.do_not_push,
                "evidence_age_ms": decision.evidence_age_ms,
                "evidence": evidence_json(decision.evidence),
            });
            NextStepItem {
                change: labels[head].clone(),
                commit: head.clone(),
                message: decision.message,
                json,
            }
        })
        .collect();
    NextStepsReport {
        items,
        total: heads.len(),
        shown,
        partial,
    }
}

pub fn evidence_json(evidence: NextStepEvidence<'_>) -> Value {
    match evidence {
        NextStepEvidence::MissingOrStale { source, since } => json!({
            "kind": "missing_or_stale",
            "source": source,
            "since": since,
        }),
        NextStepEvidence::OwnCheckFailed {
            job,
            failure,
            repro_command,
        } => json!({
            "kind": "own_check_failed",
            "job": job,
            "failure": failure,
            "repro_command": repro_command,
        }),
        NextStepEvidence::ConflictsWithTrunk { paths, landing } => json!({
            "kind": "conflicts_with_trunk",
            "paths": paths,
            "landing": landing,
        }),
        NextStepEvidence::RepairsOpenIncident { incident_id } => json!({
            "kind": "repairs_open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::OpenIncident { incident_id } => json!({
            "kind": "open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::NeedsDecision { decision_owner } => json!({
            "kind": "needs_decision",
            "decision_owner": decision_owner,
        }),
        NextStepEvidence::QueuedSiblingConflict {
            blocking_change,
            paths,
            repair_needed_when,
        } => json!({
            "kind": "queued_sibling_conflict",
            "blocking_change": blocking_change,
            "paths": paths,
            "repair_needed_when": repair_needed_when,
        }),
        NextStepEvidence::QueuedOrRunning {
            queue_position,
            normal_duration_ms,
        } => json!({
            "kind": "queued_or_running",
            "queue_position": queue_position,
            "normal_duration_ms": normal_duration_ms,
        }),
    }
}

pub fn jujutsu_backend_json(jj: &JujutsuGitBackend) -> Value {
    json!({
        "losses": jj.losses.iter().map(|loss| json!({
            "kind": loss.kind, "message": loss.message,
        })).collect::<Vec<_>>(),
        "unsupported_operations": jj.unsupported.iter().map(|item| json!({
            "operation": item.operation, "reason": item.reason,
        })).collect::<Vec<_>>(),
    })
}

pub fn rehearsal_summary(
    report: &Rehearsal,
    ord: Option<&OrdRehearsal>,
) -> (bool, &'static str, &'static str) {
    let complete = report.coverage.complete() && ord.is_none_or(|ord| ord.complete);
    let conflicts = report
        .trunk
        .iter()
        .chain(&report.pairs)
        .filter(|row| !row.result.clean)
        .count();
    let ord_conflicts = ord.is_some_and(|ord| {
        ord.pairs
            .iter()
            .any(|pair| matches!(pair.outcome, RehearsalOutcome::Conflict { .. }))
    });
    let disagreements = ord.is_some_and(|ord| !ord.disagreements.is_empty());
    let (status, description) = if !complete {
        ("incomplete", "incomplete")
    } else if conflicts == 0 && ord_conflicts {
        (
            "conflicts",
            "Git clean text merge, Ordinality reported conflicts",
        )
    } else if disagreements {
        ("conflicts", "conflicts; Git and Ordinality disagree")
    } else if conflicts > 0 {
        ("conflicts", "conflicts")
    } else {
        ("clean_text_merge", "clean text merge")
    };
    (complete, status, description)
}

pub fn rehearsal_json(
    trunk: &str,
    labels: &HashMap<String, String>,
    report: &Rehearsal,
    ord: Option<&OrdRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> Value {
    let coverage = &report.coverage;
    let (_, status, _) = rehearsal_summary(report, ord);
    let mut data = json!({
        "status": status,
        "trunk_commit": trunk,
        "coverage": {
            "heads_total": coverage.heads_total, "heads_checked": coverage.heads_checked,
            "pairs_total": coverage.pairs_total, "pairs_checked": coverage.pairs_checked,
            "hit_head_limit": coverage.hit_head_limit, "hit_time_limit": coverage.hit_time_limit,
            "complete": coverage.complete(),
        },
        "trunk": report.trunk.iter().map(|row| comparison_json(row, None, Some(&labels[&row.right_commit]))).collect::<Vec<_>>(),
        "pairs": report.pairs.iter().map(|row| comparison_json(row, Some(&labels[&row.left_commit]), Some(&labels[&row.right_commit]))).collect::<Vec<_>>(),
    });
    if let Some(landing) = &report.landing_order {
        data["landing_order"] = json!({
            "direct_conflicts": landing.direct_conflicts,
            "landing_order_conflicts": landing.landing_order_conflicts,
            "only_in_landing_order": landing.only_in_landing_order,
            "only_in_direct": landing.only_in_direct,
        });
    }
    if let Some(ord) = ord {
        if let Some(reason) = ord.incomplete_reason {
            data["ord_rehearsal_incomplete_reason"] = json!(reason);
        }
        data["ord_rehearsal"] = json!(
            ord.pairs
                .iter()
                .map(|pair| json!({
                    "left_commit": pair.left,
                    "right_commit": pair.right,
                    "left": labels[&pair.left],
                    "right": labels[&pair.right],
                    "outcome": outcome_json(&pair.outcome),
                }))
                .collect::<Vec<_>>()
        );
        data["disagreements"] = json!(
            ord.disagreements
                .iter()
                .map(|row| json!({
                    "left_commit": row.left,
                    "right_commit": row.right,
                    "left": labels[&row.left],
                    "right": labels[&row.right],
                    "engine": row.vcs_engine,
                    "kind": disagreement_code(row.kind),
                    "git": outcome_json(&row.git),
                    "ord": outcome_json(&row.vcs),
                }))
                .collect::<Vec<_>>()
        );
    }
    if let Some(jj) = jj {
        data["jujutsu_git_backend"] = jujutsu_backend_json(jj);
    }
    data
}

fn disagreement_code(kind: DisagreementKind) -> &'static str {
    match kind {
        DisagreementKind::GitCleanVcsConflict => "git_clean_vcs_conflict",
        DisagreementKind::GitConflictVcsClean => "git_conflict_vcs_clean",
        DisagreementKind::ConflictPathsDiffer => "conflict_paths_differ",
        DisagreementKind::EngineError => "engine_error",
    }
}

fn outcome_json(outcome: &RehearsalOutcome) -> Value {
    match outcome {
        RehearsalOutcome::Clean => json!({ "status": "clean" }),
        RehearsalOutcome::Conflict { paths } => json!({
            "status": "conflict",
            "paths": paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
        }),
        RehearsalOutcome::Error { message } => json!({
            "status": "error",
            "message": redact_secrets(message),
        }),
    }
}

fn comparison_json(row: &Comparison, left: Option<&String>, right: Option<&String>) -> Value {
    json!({
        "left_commit": row.left_commit, "right_commit": row.right_commit,
        "left": left, "right": right,
        "clean": row.result.clean, "tree_oid": row.result.tree_oid,
        "conflict_paths": row.result.conflict_paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
    })
}

pub fn default_db_path(db: Option<&PathBuf>) -> Option<&Path> {
    db.map(PathBuf::as_path)
}
