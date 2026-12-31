use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_git::{
    CacheKey, Comparison, MergeKind, Rehearsal, RehearsalCache, RehearsalLimits, TrialMergeResult,
};
use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore};
use serde_json::{Value, json};

use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets,
};

struct Options<'a> {
    json: bool,
    repo: &'a Path,
    trunk: Option<&'a str>,
    heads: Vec<&'a str>,
    limits: RehearsalLimits,
    db: Option<PathBuf>,
    landing_order: bool,
    output_limit: Option<usize>,
}

impl<'a> Options<'a> {
    fn parse(command: &str, args: &'a [String]) -> Result<Self, String> {
        let mut options = Self {
            json: false,
            repo: Path::new("."),
            trunk: None,
            heads: Vec::new(),
            limits: RehearsalLimits::default(),
            db: None,
            landing_order: false,
            output_limit: None,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--landing-order" if command == "rehearse" => options.landing_order = true,
                "--repo" | "--trunk" | "--head" | "--db" | "--max-heads" | "--timeout-secs"
                | "--limit" => {
                    let value = args
                        .next()
                        .filter(|value| !value.starts_with('-') && !value.is_empty())
                        .ok_or_else(|| format!("Missing value for {arg}"))?;
                    let invalid = || format!("Invalid value for {arg}");
                    match arg {
                        "--repo" => options.repo = Path::new(value),
                        "--trunk" => options.trunk = Some(value),
                        "--head" => options.heads.push(value),
                        "--db" => options.db = Some(PathBuf::from(value)),
                        "--max-heads" => {
                            options.limits.max_heads = value.parse().map_err(|_| invalid())?
                        }
                        "--timeout-secs" => {
                            options.limits.max_duration =
                                Duration::from_secs(value.parse().map_err(|_| invalid())?);
                        }
                        "--limit" if command == "next" => {
                            options.output_limit = Some(
                                value
                                    .parse::<usize>()
                                    .ok()
                                    .filter(|n| *n > 0)
                                    .ok_or_else(invalid)?,
                            );
                        }
                        _ => return Err(format!("Unsupported option {arg}")),
                    }
                }
                _ => return Err(format!("Unsupported option {}", redact_secrets(arg))),
            }
        }
        Ok(options)
    }
}

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let options = match Options::parse(command, args) {
        Ok(options) => options,
        Err(error) => {
            return failure(
                command,
                args.iter().any(|a| a == "--json"),
                EXIT_USAGE,
                &error,
            );
        }
    };
    let (trunk, heads, labels) = match inputs(&options) {
        Ok(inputs) => inputs,
        Err(error) => return failure(command, options.json, EXIT_UNREADABLE, &error.to_string()),
    };
    let mut cache = match options.db.as_ref().map(SqliteStore::open).transpose() {
        Ok(store) => store.map(PersistentCache::new),
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    let result = forge_git::rehearse(
        options.repo,
        &trunk,
        &heads,
        options.limits,
        cache.as_mut().map(|cache| cache as &mut dyn RehearsalCache),
        options.landing_order,
    );
    let report = match result {
        Ok(report) => report,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    if let Some(cache) = cache
        && let Err(error) = cache.flush()
    {
        return failure(command, options.json, EXIT_FAILED, &error.to_string());
    }
    if command == "next" {
        return output_next(&options, &heads, &labels, &report);
    }
    output_rehearsal(options.json, &trunk, &labels, &report)
}

type Labels = HashMap<String, String>;
type Inputs = (String, Vec<String>, Labels);

fn inputs(options: &Options<'_>) -> Result<Inputs, forge_git::GitError> {
    let trunk_ref = if let Some(trunk) = options.trunk {
        trunk
    } else {
        let branches = forge_git::local_heads(options.repo, None)?;
        if branches.iter().any(|(name, _)| name == "refs/heads/main") {
            "refs/heads/main"
        } else {
            "HEAD"
        }
    };
    let mut revs = vec![trunk_ref];
    revs.extend(&options.heads);
    let commits = forge_git::resolve_commits(options.repo, &revs)?;
    let mut commits = commits.into_iter();
    let trunk = commits.next().expect("trunk");
    let candidates: Vec<_> = if options.heads.is_empty() {
        let mut discovered = Vec::new();
        for (name, oid) in forge_git::local_heads(options.repo, Some(&trunk))? {
            if forge_git::share_history(options.repo, &trunk, &oid)? {
                discovered.push((name.trim_start_matches("refs/heads/").to_owned(), oid));
            }
        }
        discovered
    } else {
        options
            .heads
            .iter()
            .map(|head| (*head).to_owned())
            .zip(commits)
            .collect()
    };
    let mut heads = Vec::new();
    let mut labels = HashMap::new();
    for (label, oid) in candidates {
        if let std::collections::hash_map::Entry::Vacant(entry) = labels.entry(oid) {
            heads.push(entry.key().clone());
            entry.insert(redact_secrets(&label));
        }
    }
    Ok((trunk, heads, labels))
}

fn failure(command: &str, json: bool, code: u8, error: &str) -> ExitCode {
    let error = redact_secrets(error);
    if json {
        let data = if command == "next" {
            json!({ "error": error, "items": [], "total": 0, "shown": 0, "partial": true })
        } else {
            json!({ "error": error })
        };
        emit_json(command, false, &data.to_string());
    } else {
        eprintln!("{error}");
    }
    ExitCode::from(code)
}

fn output_rehearsal(json: bool, trunk: &str, labels: &Labels, report: &Rehearsal) -> ExitCode {
    let coverage = &report.coverage;
    let complete = coverage.complete();
    let conflicts = report
        .trunk
        .iter()
        .chain(&report.pairs)
        .filter(|row| !row.result.clean)
        .count();
    let (status, description) = if !complete {
        ("incomplete", "incomplete")
    } else if conflicts > 0 {
        ("conflicts", "conflicts")
    } else {
        ("clean_text_merge", "clean text merge")
    };
    if json {
        let mut data = json!({
            "status": status,
            "trunk_commit": trunk,
            "coverage": {
                "heads_total": coverage.heads_total, "heads_checked": coverage.heads_checked,
                "pairs_total": coverage.pairs_total, "pairs_checked": coverage.pairs_checked,
                "hit_head_limit": coverage.hit_head_limit, "hit_time_limit": coverage.hit_time_limit,
                "complete": complete,
            },
            "trunk": report.trunk.iter().map(|row| comparison(row, None, Some(&labels[&row.right_commit]))).collect::<Vec<_>>(),
            "pairs": report.pairs.iter().map(|row| comparison(row, Some(&labels[&row.left_commit]), Some(&labels[&row.right_commit]))).collect::<Vec<_>>(),
        });
        if let Some(landing) = &report.landing_order {
            data["landing_order"] = json!({
                "direct_conflicts": landing.direct_conflicts,
                "landing_order_conflicts": landing.landing_order_conflicts,
                "only_in_landing_order": landing.only_in_landing_order,
                "only_in_direct": landing.only_in_direct,
            });
        }
        emit_json("rehearse", complete, &data.to_string());
    } else {
        println!(
            "Rehearsal: {description}. Checked {}/{} heads and {}/{} eligible pairs.",
            coverage.heads_checked,
            coverage.heads_total,
            coverage.pairs_checked,
            coverage.pairs_total
        );
        if coverage.hit_head_limit {
            println!("Head limit reached.");
        }
        if coverage.hit_time_limit {
            println!("Time limit reached.");
        }
        for row in report.trunk.iter().filter(|row| !row.result.clean) {
            println!("Trunk vs {}: {}", labels[&row.right_commit], paths(row));
        }
        for row in report.pairs.iter().filter(|row| !row.result.clean) {
            println!(
                "{} vs {}: {}",
                labels[&row.left_commit],
                labels[&row.right_commit],
                paths(row)
            );
        }
        if let Some(landing) = &report.landing_order {
            println!(
                "Landing order: {} direct, {} sequential, {} only sequential, {} only direct.",
                landing.direct_conflicts,
                landing.landing_order_conflicts,
                landing.only_in_landing_order,
                landing.only_in_direct
            );
        }
    }
    ExitCode::from(if complete { EXIT_OK } else { EXIT_INCOMPLETE })
}

fn paths(row: &Comparison) -> String {
    let paths = row.result.conflict_paths.join(", ");
    if paths.is_empty() {
        "conflict".into()
    } else {
        redact_secrets(&paths)
    }
}

fn comparison(row: &Comparison, left: Option<&String>, right: Option<&String>) -> Value {
    json!({
        "left_commit": row.left_commit, "right_commit": row.right_commit,
        "left": left, "right": right,
        "clean": row.result.clean, "tree_oid": row.result.tree_oid,
        "conflict_paths": row.result.conflict_paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
    })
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

fn output_next(
    options: &Options<'_>,
    heads: &[String],
    labels: &Labels,
    report: &Rehearsal,
) -> ExitCode {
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
    let shown = options.output_limit.unwrap_or(heads.len()).min(heads.len());
    let partial = shown < heads.len() || !report.coverage.complete();
    let items: Vec<_> = heads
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
            if !options.json {
                println!("{}: {}", labels[head], decision.message);
            }
            json!({
                "change": labels[head],
                "commit": head,
                "rule_order": decision.rule_order,
                "step": match decision.step {
                    NextStep::Wait => "wait", NextStep::Repair => "repair", NextStep::Decide => "decide",
                    NextStep::Unknown => "unknown",
                },
                "actor": match decision.actor {
                    Actor::Agent => "agent", Actor::Maintainer => "maintainer", Actor::None => "none",
                },
                "reason_code": decision.reason_code,
                "message": decision.message,
                "do_not_push": decision.do_not_push,
                "evidence_age_ms": decision.evidence_age_ms,
                "evidence": evidence_json(decision.evidence),
            })
        })
        .collect();
    if options.json {
        emit_json(
            "next",
            !partial,
            &json!({
                "items": items, "total": heads.len(), "shown": shown, "partial": partial,
            })
            .to_string(),
        );
    } else {
        println!(
            "Next steps: {shown} of {} open changes (partial: {partial}).",
            heads.len()
        );
    }
    ExitCode::from(if partial { EXIT_INCOMPLETE } else { EXIT_OK })
}

struct PersistentCache {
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
    fn new(store: SqliteStore) -> Self {
        Self {
            store,
            pending: Vec::new(),
        }
    }

    fn flush(mut self) -> Result<(), forge_store::StoreError> {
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

#[allow(clippy::disallowed_methods)]
fn cache_timestamp_ms() -> Result<i64, Box<dyn std::error::Error>> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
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
                computed_at_ms: cache_timestamp_ms()?,
            },
        });
        Ok(())
    }
}
