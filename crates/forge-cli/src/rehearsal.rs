use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_core::batch_rehearsal::{
    BatchRehearsalReport, BreakageKind, CandidateCheckOutcome, CandidateMergeOutcome,
    CandidateStatus, CandidateStepResult, FirstBreakage,
};
use forge_core::check_class::{ClassSource, ClassTransition, PairCheckObservation};
use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};
use forge_core::vcs::{
    DisagreementKind, GitBackendLoss, PairVerdict, RehearsalDisagreement, RehearsalOutcome,
    UnsupportedOperation, compare_rehearsal_outcomes, describe_git_backend_losses, track_changes,
};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{VcsAdapter, VcsError, detect_adapter, pair_verdict};
use forge_git::{
    CacheKey, Comparison, ManagedMirror, MergeKind, QueuedHead, Rehearsal, RehearsalCache,
    RehearsalLimits, TrialMergeResult, safe_git_command,
};
use forge_store::{CachedMerge, RehearsalKey, RehearsalKind, SqliteStore};
use serde_json::{Value, json};

static NEXT_BATCH_MIRROR: AtomicU64 = AtomicU64::new(0);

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
    batch: bool,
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
            batch: false,
            output_limit: None,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--landing-order" if command == "rehearse" => options.landing_order = true,
                "--batch" if command == "rehearse" => options.batch = true,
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
    let mut store = match cache.map(PersistentCache::flush).transpose() {
        Ok(store) => store,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    if command == "next" {
        return output_next(&options, &heads, &labels, &report, backend.as_ref());
    }
    let ord = match ord_rehearsal(options.repo, &trunk, &heads, &report, ord, remaining()) {
        Ok(ord) => ord,
        Err(error) => return failure(command, options.json, EXIT_FAILED, &error.to_string()),
    };
    let batch = if options.batch {
        match run_batch_rehearsal(git_repo, &trunk, &heads, &labels, store.as_mut()) {
            Ok(batch) => Some(batch),
            Err(error) => return failure(command, options.json, EXIT_FAILED, &error),
        }
    } else {
        None
    };
    output_rehearsal(
        options.json,
        &trunk,
        &labels,
        &report,
        ord.as_ref(),
        backend.as_ref(),
        batch.as_ref(),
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
    batch: Option<&BatchRun>,
) -> ExitCode {
    let coverage = &report.coverage;
    let complete = coverage.complete()
        && ord.is_none_or(|ord| ord.complete)
        && batch.is_none_or(|batch| batch.report.complete);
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
    let batch_flagged = batch.is_some_and(|batch| batch.report.is_flagged());
    let (status, description) = if !complete {
        ("incomplete", "incomplete")
    } else if let Some(fb) = batch.and_then(|b| b.report.first_breakage.as_ref()) {
        match fb.kind {
            BreakageKind::CheckFailed { .. } => ("check_failed", "batch check failed"),
            BreakageKind::MergeConflict { .. } => ("conflicts", "batch merge conflict"),
        }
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
    let ok = complete && !batch_flagged;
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
        if let Some(batch) = batch {
            data["batch"] = batch_json(batch);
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
        emit_json("rehearse", ok, &data.to_string());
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
        if let Some(batch) = batch {
            print_batch(batch);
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
    ExitCode::from(if !complete {
        EXIT_INCOMPLETE
    } else if batch_flagged {
        EXIT_FAILED
    } else {
        EXIT_OK
    })
}

struct BatchRun {
    report: BatchRehearsalReport,
    head_labels: HashMap<u64, String>,
    demoted_checks: Vec<String>,
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse_change_id(label: &str) -> Option<u64> {
    if let Ok(id) = label.parse::<u64>() {
        return Some(id);
    }
    let digits = label
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|s| !s.is_empty())?;
    digits.parse::<u64>().ok()
}

fn run_batch_rehearsal(
    git_repo: &Path,
    trunk: &str,
    heads: &[String],
    labels: &Labels,
    store: Option<&mut SqliteStore>,
) -> Result<BatchRun, String> {
    let temp_id = NEXT_BATCH_MIRROR.fetch_add(1, Ordering::Relaxed);
    let temp_root = std::env::temp_dir().join(format!(
        "sup-batch-rehearsal-{}-{temp_id}",
        std::process::id()
    ));
    fs::create_dir_all(&temp_root).map_err(|err| err.to_string())?;
    let _guard = TempDirGuard(temp_root.clone());

    let mirror = ManagedMirror::ensure_from_local(&temp_root, "batch", git_repo)
        .map_err(|e| e.to_string())?;
    let mut checks = mirror
        .load_trunk_checks(trunk)
        .map_err(|err| err.to_string())?;

    let mut demoted_checks = Vec::new();
    if let Some(store) = store.as_deref() {
        let classifications = store
            .list_check_classifications()
            .map_err(|err| err.to_string())?;
        let by_name: HashMap<_, _> = classifications
            .into_iter()
            .map(|c| (c.name.clone(), c))
            .collect();
        for check in &mut checks {
            if let Some(persisted) = by_name.get(&check.spec.name) {
                check.spec.class = persisted.class;
                if matches!(persisted.source, ClassSource::Contradiction(_)) {
                    demoted_checks.push(check.spec.name.clone());
                }
            }
        }
    }

    let mut queue = Vec::with_capacity(heads.len());
    let mut head_labels = HashMap::with_capacity(heads.len());
    let mut next_fallback: u64 = 1;
    for oid in heads {
        let label = labels.get(oid).cloned().unwrap_or_else(|| oid.clone());
        let change_id = match parse_change_id(&label) {
            Some(id) if id > 0 && !head_labels.contains_key(&id) => id,
            _ => {
                while head_labels.contains_key(&next_fallback) {
                    next_fallback += 1;
                }
                let id = next_fallback;
                next_fallback += 1;
                id
            }
        };
        head_labels.insert(change_id, label);
        queue.push(QueuedHead {
            change_id,
            revision: oid.clone(),
        });
    }

    let report = mirror
        .rehearse_next_batch(trunk, &queue, &checks)
        .map_err(|err| err.to_string())?;

    if let Some(store) = store {
        let now_ms = cache_timestamp_ms().map_err(|err| err.to_string())?;
        store
            .save_batch_rehearsal(&report, now_ms)
            .map_err(|err| err.to_string())?;

        // Detect pass-apart, fail-together observations when a multi-member
        // candidate fails a check that passed on the immediately preceding prefix.
        if report.steps.len() >= 2 {
            let checks_by_name: HashMap<&str, &forge_git::TrunkCheckCommand> =
                checks.iter().map(|c| (c.spec.name.as_str(), c)).collect();
            for step in &report.steps[1..] {
                let prev = &report.steps[step.position - 1];
                for outcome in &step.checks {
                    if outcome.verdict != CheckVerdict::Fail {
                        continue;
                    }
                    let prev_passed = prev
                        .checks
                        .iter()
                        .any(|c| c.check == outcome.check && c.verdict == CheckVerdict::Pass);
                    if !prev_passed {
                        continue;
                    }
                    let Some(cmd) = checks_by_name.get(outcome.check.as_str()) else {
                        continue;
                    };
                    let solo_head = &queue[step.position];
                    let solo = mirror
                        .rehearse_next_batch(
                            trunk,
                            std::slice::from_ref(solo_head),
                            std::slice::from_ref(*cmd),
                        )
                        .map_err(|err| err.to_string())?;
                    let solo_verdict = solo
                        .steps
                        .first()
                        .and_then(|s| s.checks.first())
                        .map_or(CheckVerdict::NotEvaluated, |c| c.verdict);
                    if solo_verdict == CheckVerdict::Pass {
                        let detail = outcome.diagnostic.clone().unwrap_or_else(|| {
                            format!("{} failed on combined candidate", outcome.check)
                        });
                        let (_, transition) = store
                            .record_check_pair_observation(
                                &outcome.check,
                                PairCheckObservation {
                                    change_a: prev.added_change,
                                    change_b: step.added_change,
                                    batch_id: None,
                                    a_alone: CheckVerdict::Pass,
                                    b_alone: CheckVerdict::Pass,
                                    combined: CheckVerdict::Fail,
                                    detail,
                                },
                                now_ms,
                            )
                            .map_err(|err| err.to_string())?;
                        if matches!(
                            transition,
                            ClassTransition::DemotedToWholeTree
                                | ClassTransition::ConfirmedWholeTree
                        ) && !demoted_checks.contains(&outcome.check)
                        {
                            demoted_checks.push(outcome.check.clone());
                        }
                    }
                }
            }
        }
    }

    Ok(BatchRun {
        report,
        head_labels,
        demoted_checks,
    })
}

fn batch_verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

fn batch_reason_str(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::Skipped => "skipped",
        NotEvaluatedReason::Neutral => "neutral",
        NotEvaluatedReason::Cancelled => "cancelled",
        NotEvaluatedReason::Absent => "absent",
        NotEvaluatedReason::TimedOut => "timed_out",
        NotEvaluatedReason::MemoryLimit => "memory_limit",
        NotEvaluatedReason::DiskLimit => "disk_limit",
        NotEvaluatedReason::ProcessLimit => "process_limit",
        NotEvaluatedReason::NetworkBlocked => "network_blocked",
        NotEvaluatedReason::SandboxUnavailable => "sandbox_unavailable",
        NotEvaluatedReason::CheckerModifiedByChange => "checker_modified_by_change",
        NotEvaluatedReason::InputsChanged => "inputs_changed",
        NotEvaluatedReason::UntrustedReporter => "untrusted_reporter",
        NotEvaluatedReason::UntrustedTool => "untrusted_tool",
        NotEvaluatedReason::UnknownConclusion => "unknown_conclusion",
    }
}

fn batch_check_json(outcome: &CandidateCheckOutcome) -> Value {
    json!({
        "check": outcome.check,
        "class": outcome.class.as_str(),
        "verdict": batch_verdict_str(outcome.verdict),
        "reason": outcome.reason.map(batch_reason_str),
        "used_trusted_trunk_tool": outcome.used_trusted_trunk_tool,
        "ran_in_sandbox": outcome.ran_in_sandbox,
        "diagnostic": outcome.diagnostic.as_deref().map(redact_secrets),
    })
}

fn batch_step_json(step: &CandidateStepResult, head_labels: &HashMap<u64, String>) -> Value {
    let merge = match &step.merge {
        CandidateMergeOutcome::CleanTextMerge { tree_oid } => json!({
            "status": "clean_text_merge",
            "tree_oid": tree_oid,
            "paths": [],
        }),
        CandidateMergeOutcome::Conflict { paths } => json!({
            "status": "conflict",
            "tree_oid": Value::Null,
            "paths": paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
        }),
    };
    let status = match &step.status {
        CandidateStatus::CleanTextMergeAndChecksPassed => "clean_text_merge_and_checks_passed",
        CandidateStatus::MergeConflict => "merge_conflict",
        CandidateStatus::CheckFailed { .. } => "check_failed",
        CandidateStatus::Incomplete { .. } => "incomplete",
    };
    let head = head_labels
        .get(&step.added_change)
        .cloned()
        .unwrap_or_else(|| step.added_change.to_string());
    json!({
        "position": step.position,
        "added_change": step.added_change,
        "included_changes": step.included_changes,
        "head": head,
        "merge": merge,
        "checks": step.checks.iter().map(batch_check_json).collect::<Vec<_>>(),
        "status": status,
    })
}

fn first_breakage_json(fb: &FirstBreakage, head_labels: &HashMap<u64, String>) -> Value {
    let head = head_labels
        .get(&fb.change_id)
        .cloned()
        .unwrap_or_else(|| fb.change_id.to_string());
    let kind = match &fb.kind {
        BreakageKind::MergeConflict { paths } => json!({
            "type": "merge_conflict",
            "paths": paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
        }),
        BreakageKind::CheckFailed { check, diagnostic } => json!({
            "type": "check_failed",
            "check": check,
            "diagnostic": diagnostic.as_deref().map(redact_secrets),
        }),
    };
    json!({
        "position": fb.position,
        "change_id": fb.change_id,
        "head": head,
        "kind": kind,
    })
}

fn batch_json(batch: &BatchRun) -> Value {
    let report = &batch.report;
    let mut obj = json!({
        "steps": report
            .steps
            .iter()
            .map(|step| batch_step_json(step, &batch.head_labels))
            .collect::<Vec<_>>(),
        "first_breakage": report
            .first_breakage
            .as_ref()
            .map(|fb| first_breakage_json(fb, &batch.head_labels)),
        "covered_members": report.covered_members,
        "total_members": report.total_members,
        "complete": report.complete,
    });
    if !batch.demoted_checks.is_empty() {
        obj["demoted_checks"] = json!(batch.demoted_checks);
    }
    obj
}

fn print_batch(batch: &BatchRun) {
    let report = &batch.report;
    println!(
        "Batch rehearsal: covered {}/{} members (complete: {}).",
        report.covered_members, report.total_members, report.complete
    );
    if !batch.demoted_checks.is_empty() {
        println!(
            "  Demoted to whole-tree: {}",
            batch.demoted_checks.join(", ")
        );
    }
    for step in &report.steps {
        let head = batch
            .head_labels
            .get(&step.added_change)
            .map(String::as_str)
            .unwrap_or("unknown");
        let status = match &step.status {
            CandidateStatus::CleanTextMergeAndChecksPassed => "pass".to_owned(),
            CandidateStatus::MergeConflict => "merge_conflict".to_owned(),
            CandidateStatus::CheckFailed { failing_checks } => {
                format!("check_failed ({})", failing_checks.join(", "))
            }
            CandidateStatus::Incomplete { unevaluated_checks } => {
                format!("incomplete ({})", unevaluated_checks.join(", "))
            }
        };
        println!("  Step {} ({}): {}", step.position, head, status);
        for check in &step.checks {
            let reason = check
                .reason
                .map(|r| format!(" [{}]", batch_reason_str(r)))
                .unwrap_or_default();
            let diag = check
                .diagnostic
                .as_deref()
                .map(|d| format!(": {}", redact_secrets(d)))
                .unwrap_or_default();
            println!(
                "    {}: {}{}{}",
                check.check,
                batch_verdict_str(check.verdict),
                reason,
                diag
            );
        }
    }
    if let Some(fb) = &report.first_breakage {
        let head = batch
            .head_labels
            .get(&fb.change_id)
            .map(String::as_str)
            .unwrap_or("unknown");
        match &fb.kind {
            BreakageKind::MergeConflict { paths } => println!(
                "First breakage: step {} ({}) merge conflict ({}).",
                fb.position,
                head,
                redact_secrets(&paths.join(", "))
            ),
            BreakageKind::CheckFailed { check, diagnostic } => {
                let diag = diagnostic
                    .as_deref()
                    .map(|d| format!(" ({})", redact_secrets(d)))
                    .unwrap_or_default();
                println!(
                    "First breakage: step {} ({}) check '{}' failed{}.",
                    fb.position, head, check, diag
                );
            }
        }
    }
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

fn output_next(
    options: &Options<'_>,
    heads: &[String],
    labels: &Labels,
    report: &Rehearsal,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    if !options.json
        && let Some(jj) = jj
    {
        jj.print();
    }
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
        let mut data = json!({
            "items": items, "total": heads.len(), "shown": shown, "partial": partial,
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

    fn flush(mut self) -> Result<SqliteStore, forge_store::StoreError> {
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
            batch: false,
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
}
