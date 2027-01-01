//! Background incremental rehearsal worker and snapshot-to-advice helpers.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_core::packet::redact_secrets;
use forge_core::rehearsal::{
    ConflictEdge, ConflictGraph, RehearsalAdvice, RehearsalChange, RehearsalConfig,
    RehearsalStatus, UnrehearsedReason, advise_rehearsal,
};
use forge_git::{
    CacheKey, Comparison, MergeKind, Rehearsal, RehearsalCache, RehearsalLimits, TrialMergeResult,
};
use forge_store::{
    CachedMerge, RehearsalKey, RehearsalKind, RehearsalSnapshot, RehearsalStore,
    SnapshotComparison, SnapshotCoverage, SnapshotHead, SnapshotNextItem, SqliteStore, sha256_hex,
};
use serde_json::{Value, json};

use crate::claims;

pub const DEFAULT_REHEARSAL_POLL: Duration = Duration::from_secs(2);

/// Configuration for the background rehearsal worker running inside [`crate::api::Server`].
#[derive(Debug, Clone)]
pub struct RehearsalWorkerConfig {
    pub repo: PathBuf,
    pub trunk: Option<String>,
    pub poll_interval: Duration,
    pub limits: RehearsalLimits,
}

impl RehearsalWorkerConfig {
    pub fn new(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            trunk: None,
            poll_interval: DEFAULT_REHEARSAL_POLL,
            limits: RehearsalLimits::default(),
        }
    }

    pub fn with_trunk(mut self, trunk: impl Into<String>) -> Self {
        self.trunk = Some(trunk.into());
        self
    }

    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval;
        self
    }

    pub fn with_limits(mut self, limits: RehearsalLimits) -> Self {
        self.limits = limits;
        self
    }
}

/// Run one incremental rehearsal poll cycle for `config.repo`.
///
/// Resolves trunk and open branch refs, checks whether the ref fingerprint changed,
/// runs `forge_git::rehearse` using the shared SQLite `rehearsal_cache`, flushes new
/// cache entries, and persists an updated [`RehearsalSnapshot`] (emitting an
/// `api_events` entry via SQLite trigger when changed).
///
/// Returns `Ok(true)` if a new snapshot was persisted, `Ok(false)` if refs were
/// unchanged.
pub fn run_rehearsal_cycle(
    db: &Path,
    config: &RehearsalWorkerConfig,
    last_fingerprint: &mut Option<String>,
) -> Result<bool, String> {
    let (trunk, heads, labels) =
        discover_inputs(&config.repo, config.trunk.as_deref()).map_err(|e| e.to_string())?;
    let fingerprint = compute_fingerprint(&trunk, &heads, &labels, config.limits);

    if last_fingerprint.as_deref() == Some(fingerprint.as_str()) {
        return Ok(false);
    }

    let store = SqliteStore::open_rehearsal(db).map_err(|e| e.to_string())?;
    if let Ok(Some(existing)) = store.latest_rehearsal_snapshot()
        && existing.fingerprint == fingerprint
    {
        *last_fingerprint = Some(fingerprint);
        return Ok(false);
    }

    let mut cache = PersistentRehearsalCache::new(store);
    let report = forge_git::rehearse(
        &config.repo,
        &trunk,
        &heads,
        config.limits,
        Some(&mut cache),
        false,
    )
    .map_err(|e| e.to_string())?;
    let mut store = cache.flush().map_err(|e| e.to_string())?;

    let repository = redact_secrets(&config.repo.to_string_lossy());
    let snapshot = build_snapshot(
        repository,
        &trunk,
        &heads,
        &labels,
        &report,
        config.limits,
        fingerprint.clone(),
        claims::now_ms(),
    );
    let saved = store
        .save_rehearsal_snapshot(&snapshot)
        .map_err(|e| e.to_string())?;
    *last_fingerprint = Some(fingerprint);
    Ok(saved.is_some())
}

type DiscoveredInputs = (String, Vec<String>, HashMap<String, String>);

fn discover_inputs(
    repo: &Path,
    configured_trunk: Option<&str>,
) -> Result<DiscoveredInputs, forge_git::GitError> {
    let trunk_ref = if let Some(trunk) = configured_trunk {
        trunk.to_owned()
    } else {
        let branches = forge_git::local_heads(repo, None)?;
        if branches.iter().any(|(name, _)| name == "refs/heads/main") {
            "refs/heads/main".to_owned()
        } else {
            "HEAD".to_owned()
        }
    };
    let commits = forge_git::resolve_commits(repo, &[trunk_ref.as_str()])?;
    let trunk = commits.into_iter().next().expect("trunk commit");
    let mut heads = Vec::new();
    let mut labels = HashMap::new();
    for (name, oid) in forge_git::local_heads(repo, Some(&trunk))? {
        if forge_git::share_history(repo, &trunk, &oid)? {
            let label = redact_secrets(name.trim_start_matches("refs/heads/"));
            if let std::collections::hash_map::Entry::Vacant(entry) = labels.entry(oid) {
                heads.push(entry.key().clone());
                entry.insert(label);
            }
        }
    }
    Ok((trunk, heads, labels))
}

fn compute_fingerprint(
    trunk: &str,
    heads: &[String],
    labels: &HashMap<String, String>,
    limits: RehearsalLimits,
) -> String {
    let mut payload = format!(
        "trunk={trunk}\nmax_heads={}\ntimeout_secs={}\n",
        limits.max_heads,
        limits.max_duration.as_secs()
    );
    for head in heads {
        let label = labels.get(head).map_or("", String::as_str);
        payload.push_str(label);
        payload.push('=');
        payload.push_str(head);
        payload.push('\n');
    }
    sha256_hex(payload.as_bytes())
}

#[allow(clippy::too_many_arguments)]
pub fn build_snapshot(
    repository: String,
    trunk: &str,
    heads: &[String],
    labels: &HashMap<String, String>,
    report: &Rehearsal,
    limits: RehearsalLimits,
    fingerprint: String,
    computed_at_ms: i64,
) -> RehearsalSnapshot {
    let coverage = SnapshotCoverage {
        heads_total: report.coverage.heads_total,
        heads_checked: report.coverage.heads_checked,
        pairs_total: report.coverage.pairs_total,
        pairs_checked: report.coverage.pairs_checked,
        hit_head_limit: report.coverage.hit_head_limit,
        hit_time_limit: report.coverage.hit_time_limit,
    };
    let complete = coverage.complete();
    let snapshot_heads = heads
        .iter()
        .map(|oid| SnapshotHead {
            label: redact_secrets(labels.get(oid).map_or(oid.as_str(), String::as_str)),
            commit: oid.clone(),
        })
        .collect();
    let trunk_comparisons = report
        .trunk
        .iter()
        .map(|row| to_snapshot_comparison(row, None, labels.get(&row.right_commit)))
        .collect();
    let pair_comparisons = report
        .pairs
        .iter()
        .map(|row| {
            to_snapshot_comparison(
                row,
                labels.get(&row.left_commit),
                labels.get(&row.right_commit),
            )
        })
        .collect();
    let next_items = derive_next_items(heads, labels, report);
    RehearsalSnapshot {
        seq: 0,
        repository,
        trunk_commit: trunk.to_owned(),
        fingerprint,
        computed_at_ms,
        complete,
        head_limit: limits.max_heads,
        timeout_secs: limits.max_duration.as_secs(),
        coverage,
        heads: snapshot_heads,
        trunk_comparisons,
        pair_comparisons,
        next_items,
    }
}

fn to_snapshot_comparison(
    row: &Comparison,
    left: Option<&String>,
    right: Option<&String>,
) -> SnapshotComparison {
    SnapshotComparison {
        left_commit: row.left_commit.clone(),
        right_commit: row.right_commit.clone(),
        left: left.map(|value| redact_secrets(value)),
        right: right.map(|value| redact_secrets(value)),
        clean: row.result.clean,
        tree_oid: row.result.tree_oid.clone(),
        conflict_paths: row
            .result
            .conflict_paths
            .iter()
            .map(|path| redact_secrets(path))
            .collect(),
    }
}

fn derive_next_items(
    heads: &[String],
    labels: &HashMap<String, String>,
    report: &Rehearsal,
) -> Vec<SnapshotNextItem> {
    let mut earlier_conflict: HashMap<usize, (usize, Vec<String>)> = HashMap::new();
    let indices: HashMap<_, _> = heads
        .iter()
        .enumerate()
        .map(|(i, head)| (head, i))
        .collect();
    for row in report.pairs.iter().filter(|row| !row.result.clean) {
        let Some(&left) = indices.get(&row.left_commit) else {
            continue;
        };
        let Some(&right) = indices.get(&row.right_commit) else {
            continue;
        };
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

    heads
        .iter()
        .enumerate()
        .map(|(i, head)| {
            let label = redact_secrets(labels.get(head).map_or(head.as_str(), String::as_str));
            let trunk_entry = trunk.get(head);
            let conflicts_with_trunk = matches!(trunk_entry, Some((false, _)));
            let trunk_paths: Vec<&str> = trunk_entry
                .map(|(_, paths)| paths.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let sibling_entry = earlier_conflict.get(&i);
            let conflicts_with_change_ahead = sibling_entry.is_some();
            let blocking_label = sibling_entry.map(|(earlier, _)| {
                let earlier_head = &heads[*earlier];
                redact_secrets(
                    labels
                        .get(earlier_head)
                        .map_or(earlier_head.as_str(), String::as_str),
                )
            });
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
                blocking_change: blocking_label.as_deref(),
                sibling_conflict_paths: &sibling_paths,
                queued: true,
                queue_position: u32::try_from(i + 1).ok(),
                evidence_age_ms: 0,
                ..ChangeState::EMPTY
            });
            SnapshotNextItem {
                change: label,
                commit: head.clone(),
                rule_order: decision.rule_order,
                step: match decision.step {
                    NextStep::Wait => "wait",
                    NextStep::Repair => "repair",
                    NextStep::Decide => "decide",
                    NextStep::Unknown => "unknown",
                }
                .to_owned(),
                actor: match decision.actor {
                    Actor::Agent => "agent",
                    Actor::Maintainer => "maintainer",
                    Actor::None => "none",
                }
                .to_owned(),
                reason_code: decision.reason_code.to_owned(),
                message: decision.message.to_owned(),
                do_not_push: decision.do_not_push,
                evidence_age_ms: decision.evidence_age_ms,
                evidence: evidence_json(decision.evidence),
            }
        })
        .collect()
}

fn evidence_json(evidence: NextStepEvidence<'_>) -> Value {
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

/// Convert a persisted [`RehearsalSnapshot`] into deterministic conflict-graph advice.
pub fn snapshot_to_advice(
    snapshot: &RehearsalSnapshot,
    config: &RehearsalConfig,
) -> RehearsalAdvice {
    let trunk_by_commit: HashMap<&str, &SnapshotComparison> = snapshot
        .trunk_comparisons
        .iter()
        .map(|row| (row.right_commit.as_str(), row))
        .collect();
    let mut pair_checked_commits: HashSet<&str> = HashSet::new();
    for row in &snapshot.pair_comparisons {
        pair_checked_commits.insert(row.left_commit.as_str());
        pair_checked_commits.insert(row.right_commit.as_str());
    }

    let changes: Vec<RehearsalChange> = snapshot
        .heads
        .iter()
        .map(|head| {
            let status = match trunk_by_commit.get(head.commit.as_str()) {
                Some(row) if !row.clean => {
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::TrunkConflict {
                        paths: row.conflict_paths.clone(),
                    })
                }
                Some(_) => {
                    if snapshot.coverage.hit_time_limit
                        && snapshot.coverage.pairs_checked < snapshot.coverage.pairs_total
                        && !pair_checked_commits.contains(head.commit.as_str())
                    {
                        RehearsalStatus::Unrehearsed(UnrehearsedReason::Timeout {
                            limit_secs: snapshot.timeout_secs,
                        })
                    } else {
                        RehearsalStatus::Rehearsed
                    }
                }
                None if snapshot.coverage.hit_head_limit => {
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::HeadLimitReached {
                        limit: snapshot.head_limit,
                    })
                }
                None if snapshot.coverage.hit_time_limit => {
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::Timeout {
                        limit_secs: snapshot.timeout_secs,
                    })
                }
                None => RehearsalStatus::Unrehearsed(UnrehearsedReason::Other(
                    "not rehearsed".to_owned(),
                )),
            };
            RehearsalChange {
                id: head.label.clone(),
                agent: None,
                diff_size: 0,
                status,
            }
        })
        .collect();

    let label_by_commit: HashMap<&str, &str> = snapshot
        .heads
        .iter()
        .map(|head| (head.commit.as_str(), head.label.as_str()))
        .collect();

    let conflicts: Vec<ConflictEdge> = snapshot
        .pair_comparisons
        .iter()
        .filter(|row| !row.clean)
        .map(|row| {
            let change_a = row
                .left
                .as_deref()
                .or_else(|| label_by_commit.get(row.left_commit.as_str()).copied())
                .unwrap_or(&row.left_commit)
                .to_owned();
            let change_b = row
                .right
                .as_deref()
                .or_else(|| label_by_commit.get(row.right_commit.as_str()).copied())
                .unwrap_or(&row.right_commit)
                .to_owned();
            ConflictEdge {
                change_a,
                change_b,
                paths: row.conflict_paths.clone(),
                derived_rule: None,
                whole_tree_check: None,
            }
        })
        .collect();

    let graph = ConflictGraph::new(conflicts);
    advise_rehearsal(&changes, &graph, config)
}

struct PersistentRehearsalCache {
    store: RehearsalStore,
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

impl PersistentRehearsalCache {
    fn new(store: RehearsalStore) -> Self {
        Self {
            store,
            pending: Vec::new(),
        }
    }

    fn flush(mut self) -> Result<RehearsalStore, forge_store::StoreError> {
        if !self.pending.is_empty() {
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
            }))?;
        }
        Ok(self.store)
    }
}

impl RehearsalCache for PersistentRehearsalCache {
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
                computed_at_ms: claims::now_ms(),
            },
        });
        Ok(())
    }
}
