use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_core::next_step::{
    Actor, ChangeState, NextStep, NextStepDecision, NextStepEvidence, decide_next_step,
};
use forge_core::vcs::{
    DisagreementKind, GitBackendLoss, PairVerdict, RehearsalDisagreement, RehearsalOutcome,
    UnsupportedOperation, compare_rehearsal_outcomes, describe_git_backend_losses, track_changes,
};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{VcsAdapter, VcsError, detect_adapter, pair_verdict};
use forge_git::{
    CacheKey, Comparison, MergeKind, Rehearsal, RehearsalCache, RehearsalLimits, TrialMergeResult,
    safe_git_command,
};
use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore};
use serde_json::{Value, json};

use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets,
    warn_on_startup_pause,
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
    warn_on_startup_pause();
    let ord = std::env::var_os("SUP_ORD_BIN").map_or_else(OrdinalityAdapter::new, |bin| {
        OrdinalityAdapter::with_command(bin, [] as [&str; 0])
    });
    run_local(command, options, JujutsuAdapter::new(), ord)
}

fn run_local(
    command: &str,
    options: Options<'_>,
    jj: JujutsuAdapter,
    ord: OrdinalityAdapter,
) -> ExitCode {
    let started = Instant::now();
    let remaining = || {
        options
            .limits
            .max_duration
            .saturating_sub(started.elapsed())
    };
    let jj = jj.with_timeout(remaining());
    let discovered = if options.limits.max_duration.is_zero() {
        Ok(None)
    } else {
        JujutsuGitBackend::discover(options.repo, &jj)
    };
    let backend = match discovered {
        Ok(jj) => jj,
        Err(error) => return discovery_failure(command, options.json, &error),
    };
    let git_repo = backend
        .as_ref()
        .map_or(options.repo, |jj| jj.directory.as_path());
    let default_trunk = if backend.is_some() && options.trunk.is_none() {
        match jujutsu_default_trunk(git_repo, options.repo, &jj) {
            Ok(trunk) => trunk,
            Err(error) => return discovery_failure(command, options.json, &error),
        }
    } else {
        None
    };
    let (trunk, heads, labels) = match inputs(git_repo, &options, default_trunk.as_deref()) {
        Ok(inputs) => inputs,
        Err(error) => return failure(command, options.json, EXIT_UNREADABLE, &error.to_string()),
    };
    let mut cache = match options.db.as_ref().map(SqliteStore::open).transpose() {
        Ok(store) => store.map(PersistentCache::new),
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    let limits = RehearsalLimits {
        max_duration: remaining(),
        ..options.limits
    };
    let result = forge_git::rehearse(
        git_repo,
        &trunk,
        &heads,
        limits,
        cache.as_mut().map(|cache| cache as &mut dyn RehearsalCache),
        options.landing_order,
    );
    let report = match result {
        Ok(report) => report,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    let cache_timestamps = if let Some(mut cache) = cache {
        if let Err(error) = cache.flush() {
            return failure(command, options.json, EXIT_FAILED, &error.to_string());
        }
        cache.into_timestamps()
    } else {
        HashMap::new()
    };
    if command == "next" {
        let now_ms = if cache_timestamps.is_empty() {
            0
        } else {
            cache_timestamp_ms().unwrap_or(0)
        };
        return output_next(
            &options,
            &heads,
            &labels,
            &report,
            &cache_timestamps,
            now_ms,
            backend.as_ref(),
        );
    }
    let ord = match ord_rehearsal(options.repo, &trunk, &heads, &report, ord, remaining()) {
        Ok(ord) => ord,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    output_rehearsal(
        options.json,
        &trunk,
        &labels,
        &report,
        ord.as_ref(),
        backend.as_ref(),
    )
}

fn discovery_failure(command: &str, json: bool, error: &VcsError) -> ExitCode {
    let code = if matches!(error, VcsError::Io(error) if error.kind() == io::ErrorKind::TimedOut) {
        EXIT_INCOMPLETE
    } else {
        EXIT_UNREADABLE
    };
    failure(command, json, code, &error.to_string())
}

struct JujutsuGitBackend {
    directory: PathBuf,
    losses: Vec<GitBackendLoss>,
    unsupported: Vec<UnsupportedOperation>,
}

impl JujutsuGitBackend {
    fn discover(repo: &Path, jj: &JujutsuAdapter) -> Result<Option<Self>, VcsError> {
        let Some(workspace) = jj.workspace_root(repo)? else {
            return Ok(None);
        };
        if let Some(git) = git_worktree_root(repo).map_err(VcsError::Io)? {
            let workspace = workspace.canonicalize().map_err(VcsError::Io)?;
            if git != workspace && git.starts_with(workspace) {
                return Ok(None);
            }
        }
        let directory = jj.git_backend_dir(repo)?;
        let standalone = directory.ends_with(".jj/repo/store/git");
        let changes = track_changes(&jj.list_revisions(repo)?);
        Ok(Some(Self {
            directory,
            losses: describe_git_backend_losses(&changes, standalone),
            unsupported: jj.unsupported_operations(),
        }))
    }

    fn json(&self) -> Value {
        json!({
            "losses": self.losses.iter().map(|loss| json!({
                "kind": loss.kind, "message": loss.message,
            })).collect::<Vec<_>>(),
            "unsupported_operations": self.unsupported.iter().map(|item| json!({
                "operation": item.operation, "reason": item.reason,
            })).collect::<Vec<_>>(),
        })
    }

    fn print(&self) {
        println!("Using the Jujutsu Git backend.");
        for loss in &self.losses {
            println!("  {}", loss.message);
        }
        for item in &self.unsupported {
            println!("  Unsupported ({}): {}", item.operation, item.reason);
        }
    }
}

fn git_worktree_root(repo: &Path) -> io::Result<Option<PathBuf>> {
    let out =
        safe_git_command(Some(repo), &["rev-parse", "--show-toplevel"], None, false).output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let path = out.stdout.strip_suffix(b"\n").unwrap_or(&out.stdout);
    #[cfg(unix)]
    let path = {
        use std::os::unix::ffi::OsStrExt;
        Path::new(std::ffi::OsStr::from_bytes(path))
    };
    #[cfg(not(unix))]
    let path = Path::new(
        std::str::from_utf8(path.strip_suffix(b"\r").unwrap_or(path)).map_err(io::Error::other)?,
    );
    path.canonicalize().map(Some)
}

fn jujutsu_default_trunk(
    git: &Path,
    workspace: &Path,
    jj: &JujutsuAdapter,
) -> Result<Option<String>, VcsError> {
    let branches = forge_git::local_heads(git, None).map_err(VcsError::Git)?;
    if branches.iter().any(|(name, _)| name == "refs/heads/main") {
        Ok(Some("refs/heads/main".to_owned()))
    } else {
        jj.trunk_commit(workspace)
    }
}

struct OrdRehearsal {
    pairs: Vec<PairVerdict>,
    disagreements: Vec<RehearsalDisagreement>,
    complete: bool,
    incomplete_reason: Option<&'static str>,
}

impl OrdRehearsal {
    fn timed_out() -> Self {
        Self {
            pairs: Vec::new(),
            disagreements: Vec::new(),
            complete: false,
            incomplete_reason: Some("Ordinality rehearsal time limit reached"),
        }
    }
}

fn ord_rehearsal(
    repo: &Path,
    trunk: &str,
    heads: &[String],
    report: &Rehearsal,
    ord: OrdinalityAdapter,
    remaining: Duration,
) -> Result<Option<OrdRehearsal>, VcsError> {
    if heads.is_empty() || report.coverage.hit_time_limit {
        return Ok(None);
    }
    if remaining.is_zero() {
        return Ok(Some(OrdRehearsal::timed_out()));
    }
    let ord = ord.with_timeout(remaining);
    match compare_ordinality_rehearsal(repo, trunk, &report.pairs, &ord) {
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
            Ok(Some(OrdRehearsal::timed_out()))
        }
        result => result,
    }
}

fn compare_ordinality_rehearsal(
    repo: &Path,
    trunk: &str,
    pairs: &[Comparison],
    ord: &OrdinalityAdapter,
) -> Result<Option<OrdRehearsal>, VcsError> {
    let adapter = detect_adapter(repo, ord)?;
    let mut seen = HashSet::new();
    let heads = pairs
        .iter()
        .flat_map(|pair| [&pair.left_commit, &pair.right_commit])
        .filter(|&head| seen.insert(head))
        .cloned()
        .collect::<Vec<_>>();
    let Some(mut ord_pairs) = adapter.rehearse_pairs(repo, trunk, &heads)? else {
        return Ok(None);
    };
    let git = pairs.iter().map(pair_verdict).collect::<Vec<_>>();
    let disagreements = compare_rehearsal_outcomes(&git, "ord", &ord_pairs);
    let git_pairs: HashSet<_> = git.iter().map(PairVerdict::unordered_key).collect();
    ord_pairs.retain(|pair| git_pairs.contains(&pair.unordered_key()));
    let complete = ord_pairs
        .iter()
        .all(|pair| !matches!(pair.outcome, RehearsalOutcome::Error { .. }));
    Ok(Some(OrdRehearsal {
        pairs: ord_pairs,
        disagreements,
        complete,
        incomplete_reason: None,
    }))
}

type Labels = HashMap<String, String>;
type Inputs = (String, Vec<String>, Labels);

fn inputs(
    repo: &Path,
    options: &Options<'_>,
    default_trunk: Option<&str>,
) -> Result<Inputs, forge_git::GitError> {
    let trunk_ref = if let Some(trunk) = options.trunk.or(default_trunk) {
        trunk
    } else {
        let branches = forge_git::local_heads(repo, None)?;
        if branches.iter().any(|(name, _)| name == "refs/heads/main") {
            "refs/heads/main"
        } else {
            "HEAD"
        }
    };
    let mut revs = vec![trunk_ref];
    revs.extend(&options.heads);
    let commits = forge_git::resolve_commits(repo, &revs)?;
    let mut commits = commits.into_iter();
    let trunk = commits.next().expect("trunk");
    let candidates: Vec<_> = if options.heads.is_empty() {
        let mut discovered = Vec::new();
        for (name, oid) in forge_git::local_heads(repo, Some(&trunk))? {
            if forge_git::share_history(repo, &trunk, &oid)? {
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

fn output_rehearsal(
    json: bool,
    trunk: &str,
    labels: &Labels,
    report: &Rehearsal,
    ord: Option<&OrdRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    let coverage = &report.coverage;
    let complete = coverage.complete() && ord.is_none_or(|ord| ord.complete);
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
    if json {
        let mut data = json!({
            "status": status,
            "trunk_commit": trunk,
            "coverage": {
                "heads_total": coverage.heads_total, "heads_checked": coverage.heads_checked,
                "pairs_total": coverage.pairs_total, "pairs_checked": coverage.pairs_checked,
                "hit_head_limit": coverage.hit_head_limit, "hit_time_limit": coverage.hit_time_limit,
                "complete": coverage.complete(),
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
            data["jujutsu_git_backend"] = jj.json();
        }
        emit_json("rehearse", complete, &data.to_string());
    } else {
        if let Some(jj) = jj {
            jj.print();
        }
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
        if let Some(ord) = ord {
            if let Some(reason) = ord.incomplete_reason {
                println!("{reason}.");
            }
            println!("Ordinality rehearsal: {} pair(s).", ord.pairs.len());
            for pair in &ord.pairs {
                println!(
                    "  {} vs {}: {}",
                    labels[&pair.left],
                    labels[&pair.right],
                    outcome_text(&pair.outcome),
                );
            }
            for row in &ord.disagreements {
                println!(
                    "Disagreement, {} vs {}: Git {}; ord {}.",
                    labels[&row.left],
                    labels[&row.right],
                    outcome_text(&row.git),
                    outcome_text(&row.vcs),
                );
            }
        }
    }
    ExitCode::from(if complete { EXIT_OK } else { EXIT_INCOMPLETE })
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

fn outcome_text(outcome: &RehearsalOutcome) -> String {
    match outcome {
        RehearsalOutcome::Clean => "clean".into(),
        RehearsalOutcome::Conflict { paths } if paths.is_empty() => "conflict".into(),
        RehearsalOutcome::Conflict { paths } => {
            format!("conflict ({})", redact_secrets(&paths.join(", ")))
        }
        RehearsalOutcome::Error { message } => format!("error ({})", redact_secrets(message)),
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct SiblingConflict {
    change: String,
    commit: String,
    conflict_paths: Vec<String>,
}

fn redacted_sorted_paths(paths: &[String]) -> Vec<String> {
    let mut redacted: Vec<String> = paths.iter().map(|path| redact_secrets(path)).collect();
    redacted.sort();
    redacted.dedup();
    redacted
}

fn collect_sibling_conflicts<'a>(
    report: &'a Rehearsal,
    labels: &Labels,
) -> HashMap<&'a str, Vec<SiblingConflict>> {
    let mut by_head: HashMap<&'a str, Vec<SiblingConflict>> = HashMap::new();
    for row in report.pairs.iter().filter(|row| !row.result.clean) {
        let paths = redacted_sorted_paths(&row.result.conflict_paths);
        by_head
            .entry(row.left_commit.as_str())
            .or_default()
            .push(SiblingConflict {
                change: labels[&row.right_commit].clone(),
                commit: row.right_commit.clone(),
                conflict_paths: paths.clone(),
            });
        by_head
            .entry(row.right_commit.as_str())
            .or_default()
            .push(SiblingConflict {
                change: labels[&row.left_commit].clone(),
                commit: row.left_commit.clone(),
                conflict_paths: paths,
            });
    }
    for conflicts in by_head.values_mut() {
        conflicts.sort_by(|a, b| (&a.change, &a.commit).cmp(&(&b.change, &b.commit)));
        conflicts.dedup_by(|a, b| {
            if a.change == b.change && a.commit == b.commit {
                b.conflict_paths.extend(a.conflict_paths.iter().cloned());
                b.conflict_paths.sort();
                b.conflict_paths.dedup();
                true
            } else {
                false
            }
        });
    }
    by_head
}

fn head_evidence_age_ms(
    head: &str,
    report: &Rehearsal,
    cache_timestamps: &CacheTimestamps,
    now_ms: i64,
) -> u64 {
    if cache_timestamps.is_empty() {
        return 0;
    }
    let trunk_ts = report
        .trunk
        .iter()
        .filter(|row| row.right_commit == head)
        .filter_map(|row| {
            cache_timestamps.get(&cache_timestamp_key(
                MergeKind::Trunk,
                &row.left_commit,
                &row.right_commit,
            ))
        });
    let pair_ts = report
        .pairs
        .iter()
        .filter(|row| row.left_commit == head || row.right_commit == head)
        .filter_map(|row| {
            cache_timestamps.get(&cache_timestamp_key(
                MergeKind::Pair,
                &row.left_commit,
                &row.right_commit,
            ))
        });
    let Some(&oldest_ms) = trunk_ts.chain(pair_ts).min() else {
        return 0;
    };
    u64::try_from(now_ms.saturating_sub(oldest_ms).max(0)).unwrap_or(0)
}

fn next_step_label(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

fn actor_label(actor: Actor) -> &'static str {
    match actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    }
}

fn push_redacted_field(details: &mut Vec<String>, key: &str, value: Option<&str>) {
    if let Some(value) = value.filter(|value| !value.is_empty()) {
        details.push(format!("{key}: {}", redact_secrets(value)));
    }
}

fn append_conflict_details(
    details: &mut Vec<String>,
    trunk_conflict_paths: &[String],
    sibling_conflicts: &[SiblingConflict],
) {
    if !trunk_conflict_paths.is_empty() {
        let paths: Vec<String> = trunk_conflict_paths
            .iter()
            .map(|path| redact_secrets(path))
            .collect();
        details.push(format!("trunk conflicts: {}", paths.join(", ")));
    }
    if !sibling_conflicts.is_empty() {
        let peers: Vec<String> = sibling_conflicts
            .iter()
            .map(|conflict| {
                let change = redact_secrets(&conflict.change);
                if conflict.conflict_paths.is_empty() {
                    change
                } else {
                    let paths: Vec<String> = conflict
                        .conflict_paths
                        .iter()
                        .map(|path| redact_secrets(path))
                        .collect();
                    format!("{change} ({})", paths.join(", "))
                }
            })
            .collect();
        details.push(format!("sibling conflicts: {}", peers.join("; ")));
    }
}

fn format_next_line_parts(label: &str, message: &str, details: &[String]) -> String {
    let label = redact_secrets(label);
    let prefix = if message.is_empty() {
        label
    } else {
        format!("{label}: {message}")
    };
    if details.is_empty() {
        prefix
    } else {
        format!("{prefix} [{}]", details.join("; "))
    }
}

fn format_next_text_line(
    label: &str,
    decision: &NextStepDecision<'_>,
    trunk_conflict_paths: &[String],
    sibling_conflicts: &[SiblingConflict],
) -> String {
    let mut details = vec![
        format!("step: {}", next_step_label(decision.step)),
        format!("reason: {}", decision.reason_code),
        format!("actor: {}", actor_label(decision.actor)),
        format!("age: {}ms", decision.evidence_age_ms),
    ];
    if decision.do_not_push {
        details.push("do not push".to_owned());
    }
    let mut fallback_trunk_paths: Vec<String> = Vec::new();
    match decision.evidence {
        NextStepEvidence::MissingOrStale { source, since } => {
            push_redacted_field(&mut details, "missing_source", source);
            push_redacted_field(&mut details, "since", since);
        }
        NextStepEvidence::OwnCheckFailed {
            job,
            failure,
            repro_command,
        } => {
            push_redacted_field(&mut details, "job", job);
            push_redacted_field(&mut details, "failure", failure);
            push_redacted_field(&mut details, "repro", repro_command);
        }
        NextStepEvidence::ConflictsWithTrunk { paths, landing } => {
            push_redacted_field(&mut details, "landing", landing);
            if trunk_conflict_paths.is_empty() && !paths.is_empty() {
                fallback_trunk_paths = paths.iter().map(|path| (*path).to_owned()).collect();
            }
        }
        NextStepEvidence::RepairsOpenIncident { incident_id }
        | NextStepEvidence::OpenIncident { incident_id } => {
            push_redacted_field(&mut details, "incident", incident_id);
        }
        NextStepEvidence::NeedsDecision { decision_owner } => {
            push_redacted_field(&mut details, "decision_owner", decision_owner);
        }
        NextStepEvidence::QueuedSiblingConflict {
            blocking_change,
            paths,
            repair_needed_when,
        } => {
            push_redacted_field(&mut details, "blocking_change", blocking_change);
            if sibling_conflicts.is_empty() && !paths.is_empty() {
                let redacted: Vec<String> = paths.iter().map(|path| redact_secrets(path)).collect();
                details.push(format!("conflict paths: {}", redacted.join(", ")));
            }
            push_redacted_field(&mut details, "repair_needed_when", repair_needed_when);
        }
        NextStepEvidence::QueuedOrRunning {
            queue_position,
            normal_duration_ms,
        } => {
            if let Some(position) = queue_position {
                details.push(format!("queue_position: {position}"));
            }
            if let Some(duration_ms) = normal_duration_ms {
                details.push(format!("normal_duration: {duration_ms}ms"));
            }
        }
    }
    let effective_trunk_paths = if trunk_conflict_paths.is_empty() {
        fallback_trunk_paths.as_slice()
    } else {
        trunk_conflict_paths
    };
    append_conflict_details(&mut details, effective_trunk_paths, sibling_conflicts);
    format_next_line_parts(label, decision.message, &details)
}

pub(crate) fn format_next_json_item(item: &Value) -> String {
    let label = item["change"].as_str().unwrap_or("unknown");
    let message = item["message"].as_str().unwrap_or("");
    let mut details = Vec::new();
    push_redacted_field(&mut details, "step", item["step"].as_str());
    push_redacted_field(&mut details, "reason", item["reason_code"].as_str());
    push_redacted_field(&mut details, "actor", item["actor"].as_str());
    if let Some(age_ms) = item["evidence_age_ms"].as_u64() {
        details.push(format!("age: {age_ms}ms"));
    }
    if item["do_not_push"].as_bool() == Some(true) {
        details.push("do not push".to_owned());
    }
    let trunk_conflict_paths: Vec<String> = item["conflict_paths"]
        .as_array()
        .map(|paths| {
            paths
                .iter()
                .filter_map(Value::as_str)
                .filter(|path| !path.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let sibling_conflicts: Vec<SiblingConflict> = item["sibling_conflicts"]
        .as_array()
        .map(|conflicts| {
            conflicts
                .iter()
                .filter_map(|conflict| {
                    let change = conflict["change"].as_str()?.to_owned();
                    let commit = conflict["commit"].as_str().unwrap_or("").to_owned();
                    let conflict_paths = conflict["conflict_paths"]
                        .as_array()
                        .map(|paths| {
                            paths
                                .iter()
                                .filter_map(Value::as_str)
                                .filter(|path| !path.is_empty())
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    Some(SiblingConflict {
                        change,
                        commit,
                        conflict_paths,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let mut fallback_trunk_paths: Vec<String> = Vec::new();
    if let Some(evidence) = item.get("evidence").filter(|value| value.is_object()) {
        match evidence["kind"].as_str() {
            Some("missing_or_stale") => {
                push_redacted_field(&mut details, "missing_source", evidence["source"].as_str());
                push_redacted_field(&mut details, "since", evidence["since"].as_str());
            }
            Some("own_check_failed") => {
                push_redacted_field(&mut details, "job", evidence["job"].as_str());
                push_redacted_field(&mut details, "failure", evidence["failure"].as_str());
                push_redacted_field(&mut details, "repro", evidence["repro_command"].as_str());
            }
            Some("conflicts_with_trunk") => {
                push_redacted_field(&mut details, "landing", evidence["landing"].as_str());
                if trunk_conflict_paths.is_empty()
                    && let Some(paths) = evidence["paths"].as_array()
                {
                    fallback_trunk_paths = paths
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|path| !path.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
            }
            Some("repairs_open_incident" | "open_incident") => {
                push_redacted_field(&mut details, "incident", evidence["incident_id"].as_str());
            }
            Some("needs_decision") => {
                push_redacted_field(
                    &mut details,
                    "decision_owner",
                    evidence["decision_owner"].as_str(),
                );
            }
            Some("queued_sibling_conflict") => {
                push_redacted_field(
                    &mut details,
                    "blocking_change",
                    evidence["blocking_change"].as_str(),
                );
                if sibling_conflicts.is_empty()
                    && let Some(paths) = evidence["paths"].as_array()
                {
                    let redacted: Vec<String> = paths
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|path| !path.is_empty())
                        .map(redact_secrets)
                        .collect();
                    if !redacted.is_empty() {
                        details.push(format!("conflict paths: {}", redacted.join(", ")));
                    }
                }
                push_redacted_field(
                    &mut details,
                    "repair_needed_when",
                    evidence["repair_needed_when"].as_str(),
                );
            }
            Some("queued_or_running") => {
                if let Some(position) = evidence["queue_position"].as_u64() {
                    details.push(format!("queue_position: {position}"));
                }
                if let Some(duration_ms) = evidence["normal_duration_ms"].as_u64() {
                    details.push(format!("normal_duration: {duration_ms}ms"));
                }
            }
            _ => {}
        }
    }
    let effective_trunk_paths = if trunk_conflict_paths.is_empty() {
        fallback_trunk_paths.as_slice()
    } else {
        trunk_conflict_paths.as_slice()
    };
    append_conflict_details(&mut details, effective_trunk_paths, &sibling_conflicts);
    format_next_line_parts(label, &redact_secrets(message), &details)
}

fn output_next(
    options: &Options<'_>,
    heads: &[String],
    labels: &Labels,
    report: &Rehearsal,
    cache_timestamps: &CacheTimestamps,
    now_ms: i64,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    if !options.json
        && let Some(jj) = jj
    {
        jj.print();
    }
    let sibling_conflicts_by_head = collect_sibling_conflicts(report, labels);
    let trunk: HashMap<_, _> = report
        .trunk
        .iter()
        .map(|row| {
            (
                &row.right_commit,
                (
                    row.result.clean,
                    redacted_sorted_paths(&row.result.conflict_paths),
                ),
            )
        })
        .collect();
    let shown = options.output_limit.unwrap_or(heads.len()).min(heads.len());
    let has_more = shown < heads.len();
    let partial = has_more || !report.coverage.complete();
    let items: Vec<_> = heads
        .iter()
        .take(shown)
        .map(|head| {
            let trunk_entry = trunk.get(head);
            let conflicts_with_trunk = matches!(trunk_entry, Some((false, _)));
            let trunk_conflict_paths: &[String] = trunk_entry
                .filter(|(clean, _)| !clean)
                .map_or(&[], |(_, paths)| paths.as_slice());
            let trunk_paths: Vec<&str> = trunk_conflict_paths.iter().map(String::as_str).collect();
            let head_sibling_conflicts: &[SiblingConflict] = sibling_conflicts_by_head
                .get(head.as_str())
                .map_or(&[], Vec::as_slice);
            let data_missing_or_stale = !conflicts_with_trunk;
            let missing_source = if !data_missing_or_stale {
                None
            } else if !report.coverage.complete() {
                Some("rehearsal")
            } else {
                Some("ci_and_queue")
            };
            let evidence_age_ms = head_evidence_age_ms(head, report, cache_timestamps, now_ms);
            let decision = decide_next_step(&ChangeState {
                data_missing_or_stale,
                missing_source,
                conflicts_with_trunk,
                trunk_conflict_paths: &trunk_paths,
                conflicts_with_change_ahead: false,
                queued: false,
                evidence_age_ms,
                ..ChangeState::EMPTY
            });
            if !options.json {
                println!(
                    "{}",
                    format_next_text_line(
                        &labels[head],
                        &decision,
                        trunk_conflict_paths,
                        head_sibling_conflicts,
                    )
                );
            }
            json!({
                "change": labels[head],
                "commit": head,
                "rule_order": decision.rule_order,
                "step": next_step_label(decision.step),
                "actor": actor_label(decision.actor),
                "reason_code": decision.reason_code,
                "message": decision.message,
                "do_not_push": decision.do_not_push,
                "evidence_age_ms": decision.evidence_age_ms,
                "evidence": evidence_json(decision.evidence),
                "conflict_paths": trunk_conflict_paths,
                "sibling_conflicts": head_sibling_conflicts
                    .iter()
                    .map(|conflict| json!({
                        "change": conflict.change,
                        "commit": conflict.commit,
                        "conflict_paths": conflict.conflict_paths,
                    }))
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    if options.json {
        let mut data = json!({
            "items": items,
            "total": heads.len(),
            "shown": shown,
            "partial": partial,
            "next_cursor": Value::Null,
            "has_more": has_more,
        });
        if let Some(jj) = jj {
            data["jujutsu_git_backend"] = jj.json();
        }
        emit_json("next", !partial, &data.to_string());
    } else {
        println!(
            "Next steps: {shown} of {} open changes (partial: {partial}).",
            heads.len()
        );
    }
    ExitCode::from(if partial { EXIT_INCOMPLETE } else { EXIT_OK })
}

type CacheTimestampKey = (MergeKind, String, String);
type CacheTimestamps = HashMap<CacheTimestampKey, i64>;

fn cache_timestamp_key(kind: MergeKind, left: &str, right: &str) -> CacheTimestampKey {
    match kind {
        MergeKind::Pair if left > right => (kind, right.to_owned(), left.to_owned()),
        _ => (kind, left.to_owned(), right.to_owned()),
    }
}

struct PersistentCache {
    store: SqliteStore,
    pending: Vec<PendingMerge>,
    timestamps: RefCell<CacheTimestamps>,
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
            timestamps: RefCell::new(HashMap::new()),
        }
    }

    fn flush(&mut self) -> Result<(), forge_store::StoreError> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let pending = std::mem::take(&mut self.pending);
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

    fn into_timestamps(self) -> CacheTimestamps {
        self.timestamps.into_inner()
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
        Ok(self.store.get_rehearsal(store_key(key))?.map(|entry| {
            self.timestamps.borrow_mut().insert(
                cache_timestamp_key(key.kind, key.left_commit, key.right_commit),
                entry.computed_at_ms,
            );
            TrialMergeResult {
                clean: entry.clean,
                tree_oid: entry.tree_oid,
                conflict_paths: entry.conflict_paths,
            }
        }))
    }

    fn put(
        &mut self,
        key: CacheKey<'_>,
        result: &TrialMergeResult,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let computed_at_ms = cache_timestamp_ms()?;
        self.timestamps.borrow_mut().insert(
            cache_timestamp_key(key.kind, key.left_commit, key.right_commit),
            computed_at_ms,
        );
        self.pending.push(PendingMerge {
            kind: key.kind,
            left: key.left_commit.to_owned(),
            right: key.right_commit.to_owned(),
            attributes: key.attributes.to_owned(),
            result: CachedMerge {
                clean: result.clean,
                tree_oid: result.tree_oid.clone(),
                conflict_paths: result.conflict_paths.clone(),
                computed_at_ms,
            },
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Repo(PathBuf);

    impl Repo {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "sup-rehearse-jj-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let repo = Self(path);
            Self::init(&repo.0);
            repo
        }

        fn init(path: &Path) {
            Self::git(path, &["init", "-b", "main"]);
            Self::git(path, &["config", "user.name", "Test"]);
            Self::git(path, &["config", "user.email", "test@example.invalid"]);
            Self::git(path, &["commit", "--allow-empty", "-m", "base"]);
        }

        fn git(path: &Path, args: &[&str]) -> String {
            let out = safe_git_command(Some(path), args, None, false)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout).unwrap().trim().to_owned()
        }

        fn pair(&self) -> [String; 3] {
            let base = Self::git(&self.0, &["rev-parse", "HEAD"]);
            let branch = |name: &str| {
                Self::git(&self.0, &["checkout", "-b", name, "main"]);
                fs::write(self.0.join(name), name).unwrap();
                Self::git(&self.0, &["add", name]);
                Self::git(&self.0, &["commit", "-m", name]);
                Self::git(&self.0, &["rev-parse", "HEAD"])
            };
            let ids = [base, branch("first"), branch("second")];
            fs::write(
                self.0.join("jj-fixture.json"),
                serde_json::to_vec(&ids).unwrap(),
            )
            .unwrap();
            ids
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn python() -> &'static str {
        ["python3", "python"]
            .into_iter()
            .find(|program| {
                Command::new(program)
                    .arg("--version")
                    .output()
                    .is_ok_and(|out| out.status.success())
            })
            .expect("Python is required for adapter tests")
    }

    fn mock(script: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../forge-git/tests")
            .join(script)
    }

    fn jj(scenario: &str) -> JujutsuAdapter {
        JujutsuAdapter::with_command(
            python(),
            [mock("mock_jj.py").as_os_str(), scenario.as_ref()],
        )
    }

    fn ord(scenario: &str) -> OrdinalityAdapter {
        OrdinalityAdapter::with_command(
            python(),
            [mock("mock_ord.py").as_os_str(), scenario.as_ref()],
        )
    }

    fn options(repo: &Path, max_duration: Duration) -> Options<'_> {
        Options {
            json: true,
            repo,
            trunk: None,
            heads: Vec::new(),
            limits: RehearsalLimits {
                max_duration,
                ..RehearsalLimits::default()
            },
            db: None,
            landing_order: false,
            output_limit: None,
        }
    }

    #[test]
    fn nested_git_worktree_is_not_replaced_by_enclosing_jujutsu_workspace() {
        let repo = Repo::new();
        repo.pair();
        let child = repo.0.join("child");
        let nested = repo.0.join("nested");
        fs::create_dir(&child).unwrap();
        fs::create_dir(&nested).unwrap();
        Repo::init(&nested);
        let adapter = jj("colocated");
        assert!(
            JujutsuGitBackend::discover(&child, &adapter)
                .unwrap()
                .is_some()
        );
        assert!(
            JujutsuGitBackend::discover(&nested, &adapter)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn standalone_rehearsal_uses_jujutsu_trunk_when_git_head_is_unborn() {
        let repo = Repo::new();
        let [base, ..] = repo.pair();
        let git = ".jj/repo/store/git";
        Repo::git(&repo.0, &["init", "--bare", git]);
        Repo::git(&repo.0, &["push", git, "main:refs/remotes/origin/main"]);
        fs::remove_dir_all(repo.0.join(".git")).unwrap();
        let backend = repo.0.join(git);
        assert!(forge_git::resolve_commits(&backend, &["HEAD", "refs/heads/main"]).is_err());
        let adapter = jj("standalone");
        assert_eq!(
            jujutsu_default_trunk(&backend, &repo.0, &adapter).unwrap(),
            Some(base)
        );
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(20)),
                adapter,
                ord("plain")
            ),
            ExitCode::from(EXIT_OK)
        );
    }

    #[test]
    fn missing_jujutsu_trunk_falls_back_to_git_head() {
        let repo = Repo::new();
        repo.pair();
        Repo::git(&repo.0, &["branch", "-m", "main", "base"]);
        for command in ["rehearse", "next"] {
            assert_eq!(
                run_local(
                    command,
                    options(&repo.0, Duration::from_secs(20)),
                    jj("missing-trunk"),
                    ord("plain"),
                ),
                ExitCode::from(EXIT_OK)
            );
        }
    }

    #[test]
    fn colocated_jujutsu_still_reports_ordinality_verdicts() {
        let repo = Repo::new();
        repo.pair();
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(20)),
                jj("colocated"),
                ord("pair-incomplete")
            ),
            ExitCode::from(EXIT_INCOMPLETE)
        );
    }

    #[test]
    fn jujutsu_discovery_cannot_exceed_the_requested_rehearsal_budget() {
        let repo = Repo::new();
        let start = Instant::now();
        assert_eq!(
            run_local(
                "rehearse",
                options(&repo.0, Duration::from_secs(1)),
                jj("slow"),
                ord("plain")
            ),
            ExitCode::from(EXIT_INCOMPLETE)
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn head_evidence_age_uses_oldest_timestamp_and_clamps_negative_skew() {
        let report = Rehearsal {
            trunk: vec![Comparison {
                left_commit: "t".repeat(40),
                right_commit: "a".repeat(40),
                result: TrialMergeResult {
                    clean: true,
                    tree_oid: None,
                    conflict_paths: Vec::new(),
                },
            }],
            pairs: vec![Comparison {
                left_commit: "b".repeat(40),
                right_commit: "a".repeat(40),
                result: TrialMergeResult {
                    clean: false,
                    tree_oid: None,
                    conflict_paths: vec!["path.txt".into()],
                },
            }],
            ..Rehearsal::default()
        };
        let mut timestamps = CacheTimestamps::new();
        timestamps.insert(
            cache_timestamp_key(MergeKind::Trunk, &"t".repeat(40), &"a".repeat(40)),
            10_000,
        );
        // Inserted in reversed pair order to verify normalization.
        timestamps.insert(
            cache_timestamp_key(MergeKind::Pair, &"a".repeat(40), &"b".repeat(40)),
            12_000,
        );
        assert_eq!(
            head_evidence_age_ms(&"a".repeat(40), &report, &timestamps, 15_500),
            5_500
        );
        // Future timestamp (clock skew) clamps to 0.
        assert_eq!(
            head_evidence_age_ms(&"a".repeat(40), &report, &timestamps, 9_000),
            0
        );
        // Missing cache returns 0.
        assert_eq!(
            head_evidence_age_ms(&"a".repeat(40), &report, &CacheTimestamps::new(), 15_500),
            0
        );
    }

    #[test]
    fn format_next_text_line_renders_unknown_missing_source_and_since() {
        let decision = decide_next_step(&ChangeState {
            data_missing_or_stale: true,
            missing_source: Some("ci_and_queue"),
            missing_since: Some("2027-01-01T00:00:00Z"),
            evidence_age_ms: 0,
            ..ChangeState::EMPTY
        });
        let line = format_next_text_line("clean", &decision, &[], &[]);
        assert_eq!(
            line,
            "clean: Required data is missing or too old to decide safely. [step: unknown; reason: data_missing_or_stale; actor: none; age: 0ms; missing_source: ci_and_queue; since: 2027-01-01T00:00:00Z]"
        );

        let decision_no_evidence = decide_next_step(&ChangeState {
            data_missing_or_stale: true,
            ..ChangeState::EMPTY
        });
        let line_no_evidence = format_next_text_line("clean", &decision_no_evidence, &[], &[]);
        assert_eq!(
            line_no_evidence,
            "clean: Required data is missing or too old to decide safely. [step: unknown; reason: data_missing_or_stale; actor: none; age: 0ms]"
        );
        assert!(!line_no_evidence.contains("null"));
        assert!(!line_no_evidence.contains("missing_source"));
        assert!(!line_no_evidence.contains("since"));
    }

    #[test]
    fn format_next_text_line_renders_repair_with_trunk_conflicts() {
        let paths = ["src/lib.rs"];
        let decision = decide_next_step(&ChangeState {
            conflicts_with_trunk: true,
            trunk_conflict_paths: &paths,
            trunk_conflict_landing: Some("#4568"),
            evidence_age_ms: 420,
            ..ChangeState::EMPTY
        });
        let line = format_next_text_line("conflicting", &decision, &["src/lib.rs".to_owned()], &[]);
        assert_eq!(
            line,
            "conflicting: Change conflicts with the trunk. [step: repair; reason: conflicts_with_trunk; actor: agent; age: 420ms; landing: #4568; trunk conflicts: src/lib.rs]"
        );
    }

    #[test]
    fn format_next_text_line_renders_wait_with_do_not_push_and_age() {
        let decision = decide_next_step(&ChangeState {
            incident_open: true,
            incident_id: Some("inc-42"),
            queued: true,
            evidence_age_ms: 5_500,
            ..ChangeState::EMPTY
        });
        let line = format_next_text_line("queued-branch", &decision, &[], &[]);
        assert_eq!(
            line,
            "queued-branch: Not caused by this change. Do not push; pushing loses its place in the queue. [step: wait; reason: open_incident; actor: none; age: 5500ms; do not push; incident: inc-42]"
        );
    }

    #[test]
    fn format_next_text_line_redacts_secrets_in_labels_and_paths() {
        let secret = concat!("ghp_", "1234567890abcdefghijklmnopqrstuv1234");
        let paths = [secret];
        let decision = decide_next_step(&ChangeState {
            conflicts_with_trunk: true,
            trunk_conflict_paths: &paths,
            evidence_age_ms: 10,
            ..ChangeState::EMPTY
        });
        let line = format_next_text_line(
            &format!("branch-{secret}"),
            &decision,
            &[format!("dir/{secret}.txt")],
            &[],
        );
        assert!(!line.contains(secret));
        assert!(line.contains("[REDACTED]"));
    }
}
