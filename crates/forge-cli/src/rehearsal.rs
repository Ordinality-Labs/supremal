use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_core::batch_rehearsal::check_failure_conflict_edges;
use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_core::rehearsal::ConflictEdge;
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
    checks: bool,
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
            checks: false,
            output_limit: None,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--landing-order" if command == "rehearse" => options.landing_order = true,
                "--checks" if command == "rehearse" => options.checks = true,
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
    let checks = if options.checks {
        match run_trunk_checks(git_repo, &trunk, &labels, &report, &remaining) {
            Ok(checks) => Some(checks),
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
        checks.as_ref(),
        backend.as_ref(),
    )
}

static NEXT_CHECKS_MIRROR_ID: AtomicU64 = AtomicU64::new(0);

struct TempMirrorDir(PathBuf);

impl TempMirrorDir {
    fn new() -> io::Result<Self> {
        let id = NEXT_CHECKS_MIRROR_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sup-rehearse-checks-{}-{id}", std::process::id()));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }
}

impl Drop for TempMirrorDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct UnevaluatedCheckRecord {
    changes: Vec<String>,
    check: String,
    reason: &'static str,
}

struct TrunkChecksRehearsal {
    trunk_failed_checks: HashMap<String, Vec<String>>,
    pair_failed_checks: HashMap<(String, String), Vec<String>>,
    check_conflicts: Vec<ConflictEdge>,
    unevaluated_checks: Vec<UnevaluatedCheckRecord>,
    complete: bool,
    hit_time_limit: bool,
}

fn run_trunk_checks(
    git_repo: &Path,
    trunk: &str,
    labels: &Labels,
    report: &Rehearsal,
    remaining: &dyn Fn() -> Duration,
) -> Result<TrunkChecksRehearsal, String> {
    let temp_dir = TempMirrorDir::new().map_err(|err| err.to_string())?;
    let mirror = ManagedMirror::ensure_from_local(&temp_dir.0, "rehearse", git_repo)
        .map_err(|err| err.to_string())?;
    let fast_checks: Vec<_> = mirror
        .load_trunk_checks(trunk)
        .map_err(|err| err.to_string())?
        .into_iter()
        .filter(|check| check.spec.fast && check.spec.class.must_run_on_every_candidate())
        .collect();

    let mut result = TrunkChecksRehearsal {
        trunk_failed_checks: HashMap::new(),
        pair_failed_checks: HashMap::new(),
        check_conflicts: Vec::new(),
        unevaluated_checks: Vec::new(),
        complete: true,
        hit_time_limit: false,
    };

    if fast_checks.is_empty() {
        return Ok(result);
    }

    if report.coverage.hit_time_limit || remaining().is_zero() {
        result.complete = false;
        result.hit_time_limit = true;
        return Ok(result);
    }

    let mut checked_heads: HashSet<&str> = HashSet::new();
    let mut seen_conflicts: BTreeSet<(String, String, String)> = BTreeSet::new();

    for row in report.pairs.iter().filter(|row| row.result.clean) {
        let rem = remaining();
        if rem.is_zero() {
            result.complete = false;
            result.hit_time_limit = true;
            break;
        }
        let budgeted_checks: Vec<_> = fast_checks
            .iter()
            .cloned()
            .map(|mut check| {
                check.timeout = check.timeout.min(rem);
                check
            })
            .collect();
        let queue = [
            QueuedHead {
                change_id: 0,
                revision: row.left_commit.clone(),
            },
            QueuedHead {
                change_id: 1,
                revision: row.right_commit.clone(),
            },
        ];
        let batch = mirror
            .rehearse_next_batch(trunk, &queue, &budgeted_checks)
            .map_err(|err| err.to_string())?;
        checked_heads.insert(row.left_commit.as_str());
        checked_heads.insert(row.right_commit.as_str());

        let label_for = |id: u64| match id {
            0 => labels[&row.left_commit].clone(),
            _ => labels[&row.right_commit].clone(),
        };
        if !batch.complete {
            result.complete = false;
        }
        for step in &batch.steps {
            if step.position == 0
                && let forge_core::batch_rehearsal::CandidateStatus::CheckFailed { failing_checks } =
                    &step.status
            {
                let entry = result
                    .trunk_failed_checks
                    .entry(row.left_commit.clone())
                    .or_default();
                for check in failing_checks {
                    if !entry.contains(check) {
                        entry.push(check.clone());
                    }
                }
                entry.sort();
            }
            for outcome in &step.checks {
                if outcome.verdict == CheckVerdict::NotEvaluated {
                    result.complete = false;
                    if outcome.reason == Some(NotEvaluatedReason::TimedOut) {
                        result.hit_time_limit = true;
                    }
                    result.unevaluated_checks.push(UnevaluatedCheckRecord {
                        changes: step
                            .included_changes
                            .iter()
                            .copied()
                            .map(&label_for)
                            .collect(),
                        check: outcome.check.clone(),
                        reason: not_evaluated_reason_code(outcome.reason),
                    });
                }
            }
        }

        let edges = check_failure_conflict_edges(&batch, label_for);
        if !edges.is_empty() {
            let mut failed_names = BTreeSet::new();
            for edge in edges {
                if let Some(check) = &edge.whole_tree_check {
                    failed_names.insert(check.clone());
                    let key = (edge.change_a.clone(), edge.change_b.clone(), check.clone());
                    if seen_conflicts.insert(key) {
                        result.check_conflicts.push(edge);
                    }
                }
            }
            if !failed_names.is_empty() {
                result.pair_failed_checks.insert(
                    (row.left_commit.clone(), row.right_commit.clone()),
                    failed_names.into_iter().collect(),
                );
            }
        }
    }

    if !result.hit_time_limit {
        for row in report
            .trunk
            .iter()
            .filter(|row| row.result.clean && !checked_heads.contains(row.right_commit.as_str()))
        {
            let rem = remaining();
            if rem.is_zero() {
                result.complete = false;
                result.hit_time_limit = true;
                break;
            }
            let budgeted_checks: Vec<_> = fast_checks
                .iter()
                .cloned()
                .map(|mut check| {
                    check.timeout = check.timeout.min(rem);
                    check
                })
                .collect();
            let queue = [QueuedHead {
                change_id: 0,
                revision: row.right_commit.clone(),
            }];
            let batch = mirror
                .rehearse_next_batch(trunk, &queue, &budgeted_checks)
                .map_err(|err| err.to_string())?;
            if !batch.complete {
                result.complete = false;
            }
            for step in &batch.steps {
                if step.position == 0
                    && let forge_core::batch_rehearsal::CandidateStatus::CheckFailed {
                        failing_checks,
                    } = &step.status
                {
                    let entry = result
                        .trunk_failed_checks
                        .entry(row.right_commit.clone())
                        .or_default();
                    for check in failing_checks {
                        if !entry.contains(check) {
                            entry.push(check.clone());
                        }
                    }
                    entry.sort();
                }
                for outcome in &step.checks {
                    if outcome.verdict == CheckVerdict::NotEvaluated {
                        result.complete = false;
                        if outcome.reason == Some(NotEvaluatedReason::TimedOut) {
                            result.hit_time_limit = true;
                        }
                        result.unevaluated_checks.push(UnevaluatedCheckRecord {
                            changes: vec![labels[&row.right_commit].clone()],
                            check: outcome.check.clone(),
                            reason: not_evaluated_reason_code(outcome.reason),
                        });
                    }
                }
            }
        }
    }

    Ok(result)
}

fn not_evaluated_reason_code(reason: Option<NotEvaluatedReason>) -> &'static str {
    match reason {
        Some(NotEvaluatedReason::Skipped) => "skipped",
        Some(NotEvaluatedReason::Neutral) => "neutral",
        Some(NotEvaluatedReason::Cancelled) => "cancelled",
        Some(NotEvaluatedReason::Absent) => "absent",
        Some(NotEvaluatedReason::TimedOut) => "timed_out",
        Some(NotEvaluatedReason::MemoryLimit) => "memory_limit",
        Some(NotEvaluatedReason::DiskLimit) => "disk_limit",
        Some(NotEvaluatedReason::ProcessLimit) => "process_limit",
        Some(NotEvaluatedReason::NetworkBlocked) => "network_blocked",
        Some(NotEvaluatedReason::SandboxUnavailable) => "sandbox_unavailable",
        Some(NotEvaluatedReason::CheckerModifiedByChange) => "checker_modified_by_change",
        Some(NotEvaluatedReason::UntrustedTool) => "untrusted_tool",
        Some(NotEvaluatedReason::InputsChanged) => "inputs_changed",
        Some(NotEvaluatedReason::UntrustedReporter) => "untrusted_reporter",
        Some(NotEvaluatedReason::UnknownConclusion) => "unknown_conclusion",
        None => "not_evaluated",
    }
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
    checks: Option<&TrunkChecksRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    let coverage = &report.coverage;
    let complete = coverage.complete()
        && ord.is_none_or(|ord| ord.complete)
        && checks.is_none_or(|checks| checks.complete);
    let conflicts = report
        .trunk
        .iter()
        .chain(&report.pairs)
        .filter(|row| !row.result.clean)
        .count();
    let check_conflicts = checks.map_or(0, |checks| {
        checks.check_conflicts.len() + checks.trunk_failed_checks.len()
    });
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
    } else if conflicts == 0 && check_conflicts > 0 {
        ("conflicts", "Git clean text merge, trunk checks failed")
    } else if conflicts > 0 || check_conflicts > 0 {
        ("conflicts", "conflicts")
    } else {
        ("clean_text_merge", "clean text merge")
    };
    if json {
        let pairs_json = report
            .pairs
            .iter()
            .map(|row| {
                let mut obj = comparison(
                    row,
                    Some(&labels[&row.left_commit]),
                    Some(&labels[&row.right_commit]),
                );
                if let Some(checks) = checks
                    && let Some(failed) = checks
                        .pair_failed_checks
                        .get(&(row.left_commit.clone(), row.right_commit.clone()))
                {
                    obj["failed_checks"] = json!(
                        failed
                            .iter()
                            .map(|name| redact_secrets(name))
                            .collect::<Vec<_>>()
                    );
                }
                obj
            })
            .collect::<Vec<_>>();
        let trunk_json = report
            .trunk
            .iter()
            .map(|row| {
                let mut obj = comparison(row, None, Some(&labels[&row.right_commit]));
                if let Some(checks) = checks
                    && let Some(failed) = checks.trunk_failed_checks.get(&row.right_commit)
                {
                    obj["failed_checks"] = json!(
                        failed
                            .iter()
                            .map(|name| redact_secrets(name))
                            .collect::<Vec<_>>()
                    );
                }
                obj
            })
            .collect::<Vec<_>>();
        let mut data = json!({
            "status": status,
            "trunk_commit": trunk,
            "coverage": {
                "heads_total": coverage.heads_total, "heads_checked": coverage.heads_checked,
                "pairs_total": coverage.pairs_total, "pairs_checked": coverage.pairs_checked,
                "hit_head_limit": coverage.hit_head_limit, "hit_time_limit": coverage.hit_time_limit,
                "complete": coverage.complete(),
            },
            "trunk": trunk_json,
            "pairs": pairs_json,
        });
        if let Some(checks) = checks {
            data["incomplete"] = json!(!complete);
            data["check_conflicts"] = json!(
                checks
                    .check_conflicts
                    .iter()
                    .map(|edge| json!({
                        "change_a": redact_secrets(&edge.change_a),
                        "change_b": redact_secrets(&edge.change_b),
                        "paths": edge.paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
                        "whole_tree_check": edge.whole_tree_check.as_deref().map(redact_secrets),
                    }))
                    .collect::<Vec<_>>()
            );
            data["checks"] = json!({
                "enabled": true,
                "complete": checks.complete,
                "incomplete": !checks.complete,
                "hit_time_limit": checks.hit_time_limit,
                "unevaluated_checks": checks
                    .unevaluated_checks
                    .iter()
                    .map(|row| json!({
                        "changes": row.changes.iter().map(|c| redact_secrets(c)).collect::<Vec<_>>(),
                        "check": redact_secrets(&row.check),
                        "reason": row.reason,
                    }))
                    .collect::<Vec<_>>(),
            });
        }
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
        if let Some(checks) = checks {
            if checks.hit_time_limit {
                println!("Check time limit reached.");
            }
            for edge in &checks.check_conflicts {
                if let Some(check) = &edge.whole_tree_check {
                    println!(
                        "{} vs {}: whole-tree check {}",
                        redact_secrets(&edge.change_a),
                        redact_secrets(&edge.change_b),
                        redact_secrets(check),
                    );
                }
            }
            for row in &checks.unevaluated_checks {
                println!(
                    "Check {} not evaluated ({}) for {}.",
                    redact_secrets(&row.check),
                    row.reason,
                    row.changes
                        .iter()
                        .map(|c| redact_secrets(c))
                        .collect::<Vec<_>>()
                        .join(", "),
                );
            }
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

fn format_next_text_line(
    label: &str,
    message: &str,
    trunk_conflict_paths: &[String],
    sibling_conflicts: &[SiblingConflict],
) -> String {
    let mut details = Vec::new();
    if !trunk_conflict_paths.is_empty() {
        details.push(format!(
            "trunk conflicts: {}",
            trunk_conflict_paths.join(", ")
        ));
    }
    if !sibling_conflicts.is_empty() {
        let peers: Vec<String> = sibling_conflicts
            .iter()
            .map(|conflict| {
                if conflict.conflict_paths.is_empty() {
                    conflict.change.clone()
                } else {
                    format!(
                        "{} ({})",
                        conflict.change,
                        conflict.conflict_paths.join(", ")
                    )
                }
            })
            .collect();
        details.push(format!("sibling conflicts: {}", peers.join("; ")));
    }
    if details.is_empty() {
        format!("{label}: {message}")
    } else {
        format!("{label}: {message} [{}]", details.join("; "))
    }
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
                        decision.message,
                        trunk_conflict_paths,
                        head_sibling_conflicts,
                    )
                );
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
            checks: false,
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
}
