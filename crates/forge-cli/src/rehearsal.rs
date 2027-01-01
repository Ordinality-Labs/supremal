use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_core::vcs::{
    DisagreementKind, GitBackendLoss, PairVerdict, RehearsalDisagreement, RehearsalOutcome,
    UnsupportedOperation, compare_rehearsal_outcomes, describe_git_backend_losses, track_changes,
};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{VcsAdapter, VcsError, pair_verdict};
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
    fail_on_conflicts: bool,
    fail_on_disagreements: bool,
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
            fail_on_conflicts: false,
            fail_on_disagreements: false,
        };
        let mut args = args.iter().map(String::as_str);
        while let Some(arg) = args.next() {
            match arg {
                "--json" => options.json = true,
                "--landing-order" if command == "rehearse" => options.landing_order = true,
                "--repo" | "--trunk" | "--head" | "--db" | "--max-heads" | "--timeout-secs"
                | "--limit" | "--fail-on" => {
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
                        "--fail-on" if command == "rehearse" => match value {
                            "conflicts" => options.fail_on_conflicts = true,
                            "disagreements" => options.fail_on_disagreements = true,
                            _ => {
                                return Err(format!(
                                    "Unsupported --fail-on value: {}",
                                    redact_secrets(value)
                                ));
                            }
                        },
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
    run_local(
        command,
        options,
        JujutsuAdapter::new(),
        OrdinalityAdapter::from_env(),
    )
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
    if let Some(cache) = cache
        && let Err(error) = cache.flush()
    {
        return failure(command, options.json, EXIT_FAILED, &error.to_string());
    }
    let ord = ord_rehearsal(options.repo, &trunk, &heads, &report, ord, remaining());
    if command == "next" {
        return output_next(
            &options,
            &trunk,
            &heads,
            &labels,
            &report,
            ord.as_ref(),
            backend.as_ref(),
        );
    }
    output_rehearsal(
        &options,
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
    trunk: Vec<PairVerdict>,
    pairs: Vec<PairVerdict>,
    trunk_disagreements: Vec<RehearsalDisagreement>,
    disagreements: Vec<RehearsalDisagreement>,
    complete: bool,
    incomplete_reason: Option<String>,
    remediation_hint: Option<String>,
}

impl OrdRehearsal {
    fn timed_out() -> Self {
        Self {
            trunk: Vec::new(),
            pairs: Vec::new(),
            trunk_disagreements: Vec::new(),
            disagreements: Vec::new(),
            complete: false,
            incomplete_reason: Some("Ordinality rehearsal time limit reached".into()),
            remediation_hint: Some(
                "Re-run with a larger --timeout-secs budget or run `sup doctor`.".into(),
            ),
        }
    }

    fn degraded(error: &VcsError) -> Self {
        Self {
            trunk: Vec::new(),
            pairs: Vec::new(),
            trunk_disagreements: Vec::new(),
            disagreements: Vec::new(),
            complete: false,
            incomplete_reason: Some(redact_secrets(&error.to_string())),
            remediation_hint: Some(redact_secrets(&degraded_hint(error))),
        }
    }

    fn has_conflicts(&self) -> bool {
        self.trunk
            .iter()
            .chain(&self.pairs)
            .any(|row| matches!(row.outcome, RehearsalOutcome::Conflict { .. }))
    }

    fn has_disagreements(&self) -> bool {
        !self.trunk_disagreements.is_empty() || !self.disagreements.is_empty()
    }
}

fn degraded_hint(error: &VcsError) -> String {
    match error {
        VcsError::CommandError { kind, hint, .. } => {
            if let Some(hint) = hint {
                hint.clone()
            } else if kind.contains("lock") {
                "Wait for other ord operations to finish or run `sup doctor`.".into()
            } else {
                "Run `sup doctor` to inspect Ordinality colocation and binary health.".into()
            }
        }
        VcsError::UnsupportedSchema { expected, .. } => {
            format!(
                "Upgrade or align `ord` (or `SUP_ORD_BIN`) to emit `{expected}`, then run `sup doctor`."
            )
        }
        VcsError::InvalidJson(_) => {
            "Verify `ord` (or `SUP_ORD_BIN`) emits valid `ordinality.cli.v1` JSON and run `sup doctor`."
                .into()
        }
        _ => "Verify `ord` (or `SUP_ORD_BIN`) is runnable and run `sup doctor`.".into(),
    }
}

fn ord_rehearsal(
    repo: &Path,
    trunk: &str,
    heads: &[String],
    report: &Rehearsal,
    ord: OrdinalityAdapter,
    remaining: Duration,
) -> Option<OrdRehearsal> {
    if heads.is_empty() || report.coverage.hit_time_limit {
        return None;
    }
    if remaining.is_zero() {
        return Some(OrdRehearsal::timed_out());
    }
    let ord = ord.with_timeout(remaining);
    match compare_ordinality_rehearsal(repo, trunk, report, &ord) {
        Ok(result) => result,
        Err(VcsError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut => {
            Some(OrdRehearsal::timed_out())
        }
        Err(error) => Some(OrdRehearsal::degraded(&error)),
    }
}

fn compare_ordinality_rehearsal(
    repo: &Path,
    trunk: &str,
    report: &Rehearsal,
    ord: &OrdinalityAdapter,
) -> Result<Option<OrdRehearsal>, VcsError> {
    if !ord.probe(repo)? {
        return Ok(None);
    }
    let mut seen = HashSet::new();
    let heads = report
        .trunk
        .iter()
        .map(|row| &row.right_commit)
        .chain(
            report
                .pairs
                .iter()
                .flat_map(|pair| [&pair.left_commit, &pair.right_commit]),
        )
        .filter(|&head| seen.insert(head))
        .cloned()
        .collect::<Vec<_>>();
    let mut verdicts = ord.rehearse_all(repo, trunk, &heads)?;
    let git_trunk = report.trunk.iter().map(pair_verdict).collect::<Vec<_>>();
    let trunk_disagreements = compare_rehearsal_outcomes(&git_trunk, "ord", &verdicts.trunk);
    let git_trunk_keys: HashSet<_> = git_trunk.iter().map(PairVerdict::unordered_key).collect();
    verdicts
        .trunk
        .retain(|row| git_trunk_keys.contains(&row.unordered_key()));

    let git_pairs = report.pairs.iter().map(pair_verdict).collect::<Vec<_>>();
    let disagreements = compare_rehearsal_outcomes(&git_pairs, "ord", &verdicts.pairs);
    let git_pair_keys: HashSet<_> = git_pairs.iter().map(PairVerdict::unordered_key).collect();
    verdicts
        .pairs
        .retain(|pair| git_pair_keys.contains(&pair.unordered_key()));

    let complete = verdicts
        .trunk
        .iter()
        .chain(&verdicts.pairs)
        .all(|row| !matches!(row.outcome, RehearsalOutcome::Error { .. }));
    Ok(Some(OrdRehearsal {
        trunk: verdicts.trunk,
        pairs: verdicts.pairs,
        trunk_disagreements,
        disagreements,
        complete,
        incomplete_reason: None,
        remediation_hint: None,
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

fn disagreement_next_command(
    trunk: &str,
    row: &RehearsalDisagreement,
    is_trunk: bool,
    labels: &Labels,
) -> String {
    if row.kind == DisagreementKind::EngineError {
        return "sup doctor".to_owned();
    }
    let trunk_ref = redact_secrets(trunk);
    let right = labels
        .get(&row.right)
        .map_or(row.right.as_str(), String::as_str);
    if is_trunk {
        redact_secrets(&format!(
            "ord rehearse pairs --base {trunk_ref} --candidate {right}"
        ))
    } else {
        let left = labels
            .get(&row.left)
            .map_or(row.left.as_str(), String::as_str);
        redact_secrets(&format!(
            "ord rehearse pairs --base {trunk_ref} --candidate {left} --candidate {right}"
        ))
    }
}

fn ord_trunk_json(ord: &OrdRehearsal, labels: &Labels) -> Value {
    json!(
        ord.trunk
            .iter()
            .map(|row| json!({
                "trunk_commit": row.left,
                "right_commit": row.right,
                "right": labels[&row.right],
                "outcome": outcome_json(&row.outcome),
            }))
            .collect::<Vec<_>>()
    )
}

fn ord_pairs_json(ord: &OrdRehearsal, labels: &Labels) -> Value {
    json!(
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
    )
}

fn trunk_disagreements_json(trunk: &str, ord: &OrdRehearsal, labels: &Labels) -> Value {
    json!(
        ord.trunk_disagreements
            .iter()
            .map(|row| json!({
                "trunk_commit": row.left,
                "right_commit": row.right,
                "right": labels[&row.right],
                "engine": row.vcs_engine,
                "kind": disagreement_code(row.kind),
                "git": outcome_json(&row.git),
                "ord": outcome_json(&row.vcs),
                "next_command": disagreement_next_command(trunk, row, true, labels),
            }))
            .collect::<Vec<_>>()
    )
}

fn pair_disagreements_json(trunk: &str, ord: &OrdRehearsal, labels: &Labels) -> Value {
    json!(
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
                "next_command": disagreement_next_command(trunk, row, false, labels),
            }))
            .collect::<Vec<_>>()
    )
}

fn output_rehearsal(
    options: &Options<'_>,
    trunk: &str,
    labels: &Labels,
    report: &Rehearsal,
    ord: Option<&OrdRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    let json = options.json;
    let trunk_display = options.trunk.unwrap_or(trunk);
    let coverage = &report.coverage;
    let complete = coverage.complete() && ord.is_none_or(|ord| ord.complete);
    let conflicts = report
        .trunk
        .iter()
        .chain(&report.pairs)
        .filter(|row| !row.result.clean)
        .count();
    let ord_conflicts = ord.is_some_and(OrdRehearsal::has_conflicts);
    let disagreements = ord.is_some_and(OrdRehearsal::has_disagreements);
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
            if let Some(reason) = &ord.incomplete_reason {
                data["ord_rehearsal_incomplete_reason"] = json!(reason);
            }
            if let Some(hint) = &ord.remediation_hint {
                data["ord_rehearsal_hint"] = json!(hint);
            }
            data["ord_trunk"] = ord_trunk_json(ord, labels);
            data["ord_rehearsal"] = ord_pairs_json(ord, labels);
            data["trunk_disagreements"] = trunk_disagreements_json(trunk_display, ord, labels);
            data["disagreements"] = pair_disagreements_json(trunk_display, ord, labels);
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
            if let Some(reason) = &ord.incomplete_reason {
                println!("{reason}.");
            }
            if let Some(hint) = &ord.remediation_hint {
                println!("  Next: {hint}");
            }
            if !ord.trunk.is_empty() {
                println!("Ordinality trunk rehearsal: {} head(s).", ord.trunk.len());
                for row in &ord.trunk {
                    println!(
                        "  Trunk vs {}: {}",
                        labels[&row.right],
                        outcome_text(&row.outcome),
                    );
                }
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
            for row in &ord.trunk_disagreements {
                println!(
                    "Disagreement, Trunk vs {}: Git {}; ord {}.",
                    labels[&row.right],
                    outcome_text(&row.git),
                    outcome_text(&row.vcs),
                );
                println!(
                    "  Next: {}",
                    disagreement_next_command(trunk_display, row, true, labels)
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
                println!(
                    "  Next: {}",
                    disagreement_next_command(trunk_display, row, false, labels)
                );
            }
        }
    }
    let fail_triggered = (options.fail_on_conflicts && (conflicts > 0 || ord_conflicts))
        || (options.fail_on_disagreements && disagreements);
    ExitCode::from(if fail_triggered {
        EXIT_FAILED
    } else if complete {
        EXIT_OK
    } else {
        EXIT_INCOMPLETE
    })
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

fn merge_paths(target: &mut Vec<String>, extra: impl IntoIterator<Item = String>) {
    for path in extra {
        if !target.contains(&path) {
            target.push(path);
        }
    }
}

fn output_next(
    options: &Options<'_>,
    trunk_commit: &str,
    heads: &[String],
    labels: &Labels,
    report: &Rehearsal,
    ord: Option<&OrdRehearsal>,
    jj: Option<&JujutsuGitBackend>,
) -> ExitCode {
    let trunk_display = options.trunk.unwrap_or(trunk_commit);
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
    let mut record_pair_conflict = |left_id: &String, right_id: &String, paths: Vec<String>| {
        let (Some(&left), Some(&right)) = (indices.get(left_id), indices.get(right_id)) else {
            return;
        };
        let (earlier, later) = if left < right {
            (left, right)
        } else {
            (right, left)
        };
        earlier_conflict
            .entry(later)
            .and_modify(|existing| {
                if earlier < existing.0 {
                    *existing = (earlier, paths.clone());
                } else if earlier == existing.0 {
                    merge_paths(&mut existing.1, paths.clone());
                }
            })
            .or_insert((earlier, paths));
    };
    for row in report.pairs.iter().filter(|row| !row.result.clean) {
        let redacted: Vec<String> = row
            .result
            .conflict_paths
            .iter()
            .map(|path| redact_secrets(path))
            .collect();
        record_pair_conflict(&row.left_commit, &row.right_commit, redacted);
    }
    if let Some(ord) = ord {
        for pair in &ord.pairs {
            if let RehearsalOutcome::Conflict { paths } = &pair.outcome {
                let redacted: Vec<String> = paths.iter().map(|path| redact_secrets(path)).collect();
                record_pair_conflict(&pair.left, &pair.right, redacted);
            }
        }
    }
    let mut trunk: HashMap<&String, (bool, Vec<String>)> = report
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
    if let Some(ord) = ord {
        for row in &ord.trunk {
            if let RehearsalOutcome::Conflict { paths } = &row.outcome {
                let redacted: Vec<String> = paths.iter().map(|path| redact_secrets(path)).collect();
                trunk
                    .entry(&row.right)
                    .and_modify(|entry| {
                        entry.0 = false;
                        merge_paths(&mut entry.1, redacted.clone());
                    })
                    .or_insert((false, redacted));
            }
        }
    }
    let mut disagreed_heads: HashSet<&str> = HashSet::new();
    if let Some(ord) = ord {
        for row in &ord.trunk_disagreements {
            disagreed_heads.insert(&row.right);
        }
        for row in &ord.disagreements {
            disagreed_heads.insert(&row.left);
            disagreed_heads.insert(&row.right);
        }
    }
    let ord_degraded = ord.is_some_and(|ord| !ord.complete);
    let shown = options.output_limit.unwrap_or(heads.len()).min(heads.len());
    let partial = shown < heads.len() || !report.coverage.complete() || ord_degraded;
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
            let has_disagreement = disagreed_heads.contains(head.as_str());
            let needs_decision = !conflicts_with_trunk && has_disagreement;
            let sibling_entry = earlier_conflict.get(&i);
            let conflicts_with_change_ahead = sibling_entry.is_some();
            let blocking_change =
                sibling_entry.map(|(earlier, _)| labels[&heads[*earlier]].as_str());
            let sibling_paths: Vec<&str> = sibling_entry
                .map(|(_, paths)| paths.iter().map(String::as_str).collect())
                .unwrap_or_default();
            let data_missing_or_stale = !report.coverage.complete()
                && !conflicts_with_trunk
                && !needs_decision
                && !conflicts_with_change_ahead;
            let decision = decide_next_step(&ChangeState {
                data_missing_or_stale,
                missing_source: data_missing_or_stale.then_some("rehearsal"),
                conflicts_with_trunk,
                trunk_conflict_paths: &trunk_paths,
                needs_decision,
                decision_owner: needs_decision.then_some("git_vs_ordinality"),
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
        if let Some(ord) = ord {
            let mut ord_json = json!({
                "status": if ord.complete { "ok" } else { "degraded" },
                "complete": ord.complete,
                "trunk": ord_trunk_json(ord, labels),
                "pairs": ord_pairs_json(ord, labels),
                "trunk_disagreements": trunk_disagreements_json(trunk_display, ord, labels),
                "disagreements": pair_disagreements_json(trunk_display, ord, labels),
            });
            if let Some(reason) = &ord.incomplete_reason {
                ord_json["incomplete_reason"] = json!(reason);
            }
            if let Some(hint) = &ord.remediation_hint {
                ord_json["hint"] = json!(hint);
            }
            data["ordinality"] = ord_json;
        }
        if let Some(jj) = jj {
            data["jujutsu_git_backend"] = jj.json();
        }
        emit_json("next", !partial, &data.to_string());
    } else {
        if let Some(ord) = ord {
            if !ord.complete {
                let reason = ord
                    .incomplete_reason
                    .as_deref()
                    .unwrap_or("Ordinality rehearsal did not complete");
                println!("WARNING: Ordinality rehearsal degraded: {reason}.");
                if let Some(hint) = &ord.remediation_hint {
                    println!("  Next: {hint}");
                }
            }
            for row in &ord.trunk_disagreements {
                println!(
                    "Disagreement, Trunk vs {}: Git {}; ord {}.",
                    labels[&row.right],
                    outcome_text(&row.git),
                    outcome_text(&row.vcs),
                );
                println!(
                    "  Next: {}",
                    disagreement_next_command(trunk_display, row, true, labels)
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
                println!(
                    "  Next: {}",
                    disagreement_next_command(trunk_display, row, false, labels)
                );
            }
        }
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
            fail_on_conflicts: false,
            fail_on_disagreements: false,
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
