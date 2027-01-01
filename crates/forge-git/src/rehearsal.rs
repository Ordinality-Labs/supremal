//! Cumulative next-batch candidate rehearsal and trusted `{tool}`/`{tree}` check execution.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use forge_core::batch_rehearsal::{
    BatchRehearsalReport, CandidateCheckOutcome, CandidateCheckSpec, CandidateMergeOutcome,
    QueueMember, rehearse_next_batch as rehearse_batch_pure,
};
use forge_core::trunk::{CheckVerdict, NotEvaluatedReason};

use crate::derived::DerivedMergeError;
use crate::sandbox::{SandboxConfig, run_check_in_sandbox};
use crate::{
    GitError, ManagedMirror, NEXT_TEMP_ID, ScratchGuard, remove_dir_force, run_git,
    safe_git_command, validate_safe_rev,
};

/// A queued change head to include in next-batch rehearsal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedHead {
    pub change_id: u64,
    pub revision: String,
}

/// Configuration for running a fast check from the trusted trunk (`{tool}`)
/// against a candidate tree (`{tree}`) treated strictly as data (Design §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkCheckCommand {
    pub spec: CandidateCheckSpec,
    /// Executable name or path; may contain `{tool}` or `{tree}`.
    pub program: String,
    /// Arguments passed to `program`; `{tool}` and `{tree}` are substituted.
    pub args: Vec<String>,
    /// Repository-relative paths belonging to the checker itself. If a queued
    /// change modifies any of these paths, the check is refused outside a
    /// sandbox and reported as `NotEvaluated (CheckerModifiedByChange)`.
    pub checker_paths: Vec<String>,
    /// Hard wall-clock timeout for each check invocation.
    pub timeout: Duration,
    /// Local container configuration for checks that must run in a sandbox.
    pub sandbox: Option<SandboxConfig>,
}

impl ManagedMirror {
    /// Build cumulative candidates in queue order (`[c0]`, `[c0, c1]`, ...) in a
    /// disposable scratch object directory and run every fast whole-tree check
    /// using the checker checked out from `trunk_commit` (`{tool}`) against
    /// each materialized candidate tree (`{tree}`).
    ///
    /// Neither the managed mirror nor the user's source repository is modified.
    pub fn rehearse_next_batch(
        &self,
        trunk_commit: &str,
        queue: &[QueuedHead],
        checks: &[TrunkCheckCommand],
    ) -> Result<BatchRehearsalReport, GitError> {
        validate_safe_rev("trunk_commit", trunk_commit)?;
        for head in queue {
            validate_safe_rev("revision", &head.revision)?;
        }

        let trunk_oid = self.rev_parse(trunk_commit)?;
        let mut resolved_heads = Vec::with_capacity(queue.len());
        for head in queue {
            let oid = self.rev_parse(&head.revision)?;
            resolved_heads.push((head.change_id, oid));
        }

        let fast_checker_paths: Vec<String> = checks
            .iter()
            .filter(|c| c.spec.fast && c.spec.class.must_run_on_every_candidate())
            .flat_map(|c| c.checker_paths.iter().map(|p| normalize_repo_path(p)))
            .collect();

        let mut members = Vec::with_capacity(resolved_heads.len());
        for (change_id, oid) in &resolved_heads {
            let edits_checker = if fast_checker_paths.is_empty() {
                false
            } else {
                let changed = self.changed_paths_from_trunk(&trunk_oid, oid)?;
                changed
                    .iter()
                    .any(|p| matches_any_checker_path(p, &fast_checker_paths))
            };
            members.push(QueueMember {
                change_id: *change_id,
                revision: oid.clone(),
                edits_checker,
            });
        }

        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let scratch_root = self
            .scratch_dir
            .join(format!("batch-{}-{id}", std::process::id()));
        let scratch_objects = scratch_root.join("objects");
        let tool_dir = scratch_root.join("tool");
        let trees_dir = scratch_root.join("trees");
        fs::create_dir_all(&scratch_objects)?;
        fs::create_dir_all(&trees_dir)?;
        let _guard = ScratchGuard {
            path: scratch_root.clone(),
            _lease: Some(lease),
        };

        let mirror_objects = self.mirror_dir.join("objects");
        let derived_config = self
            .load_derived_config(&scratch_objects, &trunk_oid)
            .map_err(|err| match err {
                DerivedMergeError::Git(git_err) => git_err,
                other => GitError::InvalidArg(other.to_string()),
            })?;
        let trunk_tree_oid = if derived_config.has_regenerate_rule() {
            Some(self.rev_parse(&format!("{trunk_oid}^{{tree}}"))?)
        } else {
            None
        };
        let has_fast_whole_tree = checks
            .iter()
            .any(|c| c.spec.fast && c.spec.class.must_run_on_every_candidate());
        if has_fast_whole_tree || !derived_config.is_empty() {
            materialize_tree(
                &self.mirror_dir,
                &scratch_objects,
                &mirror_objects,
                &trunk_oid,
                &tool_dir,
            )?;
        }

        let specs: Vec<CandidateCheckSpec> = checks.iter().map(|c| c.spec.clone()).collect();
        let checks_by_name: HashMap<&str, &TrunkCheckCommand> =
            checks.iter().map(|c| (c.spec.name.as_str(), c)).collect();

        let head_oids: Vec<&str> = resolved_heads.iter().map(|(_, oid)| oid.as_str()).collect();
        let head_derived_paths: Vec<Vec<String>> = if derived_config.is_empty() {
            vec![Vec::new(); resolved_heads.len()]
        } else {
            let mut per_head = Vec::with_capacity(resolved_heads.len());
            for (_, oid) in &resolved_heads {
                let changed = self.changed_paths_from_trunk(&trunk_oid, oid)?;
                let touched: Vec<String> = changed
                    .into_iter()
                    .filter(|p| derived_config.has_rule(p))
                    .collect();
                per_head.push(touched);
            }
            per_head
        };
        let mut derived_touch_counts: HashMap<&str, usize> = HashMap::new();
        let mut merge_step_index = 0_usize;
        let mut merge_error: Option<GitError> = None;
        let mut check_error: Option<GitError> = None;
        let mut materialized_trees: HashMap<String, PathBuf> = HashMap::new();
        let mut step_counter = 0_usize;

        let report = rehearse_batch_pure(
            &trunk_oid,
            &members,
            &specs,
            |base_commit, member| {
                let pos = merge_step_index;
                merge_step_index += 1;
                let mut combines_multiple_derived_edits = false;
                let unique_touched: HashSet<&str> =
                    head_derived_paths[pos].iter().map(String::as_str).collect();
                for path in unique_touched {
                    let count = derived_touch_counts.entry(path).or_insert(0);
                    *count += 1;
                    if *count >= 2 {
                        combines_multiple_derived_edits = true;
                    }
                }
                if merge_error.is_some() {
                    return CandidateMergeOutcome::Conflict { paths: Vec::new() };
                }
                let cumulative_heads = &head_oids[..=pos];
                match trial_merge_and_commit_in_scratch(
                    &self.mirror_dir,
                    &scratch_objects,
                    &mirror_objects,
                    base_commit,
                    &member.revision,
                ) {
                    Ok(ScratchMerge::Clean {
                        commit_oid,
                        tree_oid,
                    }) => {
                        let needs_regenerate = derived_config.has_regenerate_rule()
                            && trunk_tree_oid.as_deref() != Some(tree_oid.as_str());
                        if !needs_regenerate && !combines_multiple_derived_edits {
                            return CandidateMergeOutcome::CleanTextMerge {
                                tree_oid: commit_oid,
                            };
                        }
                        match self.resolve_derived_in_scratch(
                            &scratch_objects,
                            Some(&tool_dir),
                            &trunk_oid,
                            &derived_config,
                            cumulative_heads,
                        ) {
                            Ok(Some(resolved)) => CandidateMergeOutcome::DerivedRebuilt {
                                tree_oid: resolved.commit_oid,
                                rebuilt_paths: resolved.paths,
                            },
                            Ok(None) => CandidateMergeOutcome::CleanTextMerge {
                                tree_oid: commit_oid,
                            },
                            Err(err) => map_derived_error(err, &mut merge_error),
                        }
                    }
                    Ok(ScratchMerge::Conflict { paths }) => {
                        let derived_only =
                            !paths.is_empty() && paths.iter().all(|p| derived_config.has_rule(p));
                        if !derived_only {
                            return CandidateMergeOutcome::Conflict { paths };
                        }
                        match self.resolve_derived_in_scratch(
                            &scratch_objects,
                            Some(&tool_dir),
                            &trunk_oid,
                            &derived_config,
                            cumulative_heads,
                        ) {
                            Ok(Some(resolved)) => CandidateMergeOutcome::DerivedRebuilt {
                                tree_oid: resolved.commit_oid,
                                rebuilt_paths: resolved.paths,
                            },
                            Ok(None) => CandidateMergeOutcome::Conflict { paths },
                            Err(err) => map_derived_error(err, &mut merge_error),
                        }
                    }
                    Err(err) => {
                        merge_error = Some(err);
                        CandidateMergeOutcome::Conflict { paths: Vec::new() }
                    }
                }
            },
            |candidate_commit, spec, requires_sandbox| {
                if check_error.is_some() {
                    return CandidateCheckOutcome {
                        check: spec.name.clone(),
                        class: spec.class,
                        verdict: CheckVerdict::NotEvaluated,
                        reason: Some(NotEvaluatedReason::Absent),
                        used_trusted_trunk_tool: true,
                        ran_in_sandbox: false,
                        diagnostic: Some(String::from("aborted after earlier git error")),
                    };
                }
                let Some(cmd_cfg) = checks_by_name.get(spec.name.as_str()) else {
                    return CandidateCheckOutcome {
                        check: spec.name.clone(),
                        class: spec.class,
                        verdict: CheckVerdict::NotEvaluated,
                        reason: Some(NotEvaluatedReason::Absent),
                        used_trusted_trunk_tool: true,
                        ran_in_sandbox: false,
                        diagnostic: Some(String::from("no command configured for check")),
                    };
                };

                let tree_dir = if let Some(existing) = materialized_trees.get(candidate_commit) {
                    existing.clone()
                } else {
                    let dir = trees_dir.join(format!("step-{step_counter}"));
                    step_counter += 1;
                    if let Err(err) = materialize_tree(
                        &self.mirror_dir,
                        &scratch_objects,
                        &mirror_objects,
                        candidate_commit,
                        &dir,
                    ) {
                        check_error = Some(err);
                        return CandidateCheckOutcome {
                            check: spec.name.clone(),
                            class: spec.class,
                            verdict: CheckVerdict::NotEvaluated,
                            reason: Some(NotEvaluatedReason::Absent),
                            used_trusted_trunk_tool: true,
                            ran_in_sandbox: false,
                            diagnostic: Some(String::from("failed to materialize candidate tree")),
                        };
                    }
                    materialized_trees.insert(candidate_commit.to_owned(), dir.clone());
                    dir
                };

                if requires_sandbox {
                    if let Some(config) = &cmd_cfg.sandbox {
                        run_check_in_sandbox(config, cmd_cfg, &tool_dir, &tree_dir)
                    } else {
                        CandidateCheckOutcome {
                            check: spec.name.clone(),
                            class: spec.class,
                            verdict: CheckVerdict::NotEvaluated,
                            reason: Some(if spec.requires_sandbox {
                                NotEvaluatedReason::SandboxUnavailable
                            } else {
                                NotEvaluatedReason::CheckerModifiedByChange
                            }),
                            used_trusted_trunk_tool: false,
                            ran_in_sandbox: false,
                            diagnostic: Some(String::from("no sandbox configured for check")),
                        }
                    }
                } else {
                    run_trusted_check(cmd_cfg, &tool_dir, &tree_dir)
                }
            },
        );

        if let Some(err) = merge_error.or(check_error) {
            return Err(err);
        }

        Ok(report)
    }

    fn changed_paths_from_trunk(
        &self,
        trunk_oid: &str,
        head_oid: &str,
    ) -> Result<Vec<String>, GitError> {
        // Use three-dot diff so paths changed on trunk after head branched are
        // not falsely attributed to head. Fall back to two-dot diff if histories
        // are unrelated.
        let range = format!("{trunk_oid}...{head_oid}");
        let out = run_git(
            Some(&self.mirror_dir),
            &["diff", "--name-only", "--no-renames", "-z", &range, "--"],
            None,
            false,
        )?;
        let out = if out.status.success() {
            out
        } else {
            let fallback = run_git(
                Some(&self.mirror_dir),
                &[
                    "diff-tree",
                    "--no-commit-id",
                    "--name-only",
                    "--no-renames",
                    "-z",
                    "-r",
                    trunk_oid,
                    head_oid,
                ],
                None,
                false,
            )?;
            if !fallback.status.success() {
                return Err(GitError::CommandFailed {
                    args: vec![
                        "diff".to_owned(),
                        "--name-only".to_owned(),
                        trunk_oid.to_owned(),
                        head_oid.to_owned(),
                    ],
                    stderr: String::from_utf8_lossy(&fallback.stderr).into_owned(),
                });
            }
            fallback
        };

        Ok(String::from_utf8_lossy(&out.stdout)
            .split('\0')
            .filter(|path| !path.is_empty())
            .map(str::to_owned)
            .collect())
    }
}

enum ScratchMerge {
    Clean {
        commit_oid: String,
        tree_oid: String,
    },
    Conflict {
        paths: Vec<String>,
    },
}

fn map_derived_error(
    err: DerivedMergeError,
    merge_error: &mut Option<GitError>,
) -> CandidateMergeOutcome {
    match err {
        DerivedMergeError::Git(git_err) => {
            *merge_error = Some(git_err);
            CandidateMergeOutcome::Conflict { paths: Vec::new() }
        }
        DerivedMergeError::UnconfiguredConflict { path } => {
            CandidateMergeOutcome::Conflict { paths: vec![path] }
        }
        DerivedMergeError::Refused { ref path, .. }
        | DerivedMergeError::GeneratorFailed { ref path, .. }
        | DerivedMergeError::CheckFailed { ref path, .. }
        | DerivedMergeError::InvalidTable { ref path, .. }
        | DerivedMergeError::InvalidBudget { ref path, .. } => {
            let path = path.clone();
            let reason = err.to_string();
            CandidateMergeOutcome::DerivedFailed { path, reason }
        }
        DerivedMergeError::InvalidConfig(_)
        | DerivedMergeError::UnsupportedConflict { .. }
        | DerivedMergeError::UnsafeCandidate { .. } => CandidateMergeOutcome::DerivedFailed {
            path: String::new(),
            reason: err.to_string(),
        },
    }
}

fn trial_merge_and_commit_in_scratch(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    base: &str,
    head: &str,
) -> Result<ScratchMerge, GitError> {
    let out = run_git(
        Some(mirror_dir),
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            "-z",
            base,
            head,
        ],
        Some((scratch_objects, mirror_objects)),
        false,
    )?;

    let code = out.status.code().unwrap_or(-1);
    match code {
        0 => {
            let Some(tree_oid) = out
                .stdout
                .split(|byte| *byte == 0)
                .next()
                .filter(|tree| !tree.is_empty())
                .map(|tree| String::from_utf8_lossy(tree).trim().to_owned())
                .filter(|tree| !tree.is_empty())
            else {
                return Err(GitError::CommandFailed {
                    args: vec!["merge-tree".to_owned(), base.to_owned(), head.to_owned()],
                    stderr: String::from("merge-tree returned exit 0 with no tree OID"),
                });
            };
            let mut commit_cmd = safe_git_command(
                Some(mirror_dir),
                &[
                    "commit-tree",
                    &tree_oid,
                    "-p",
                    base,
                    "-p",
                    head,
                    "-m",
                    "supremal rehearsal candidate",
                ],
                Some((scratch_objects, mirror_objects)),
                false,
            );
            commit_cmd
                .env("GIT_AUTHOR_NAME", "Supremal")
                .env("GIT_AUTHOR_EMAIL", "supremal@invalid")
                .env("GIT_AUTHOR_DATE", "1970-01-01T00:00:00Z")
                .env("GIT_COMMITTER_NAME", "Supremal")
                .env("GIT_COMMITTER_EMAIL", "supremal@invalid")
                .env("GIT_COMMITTER_DATE", "1970-01-01T00:00:00Z");

            let commit_out = commit_cmd.output()?;
            if !commit_out.status.success() {
                return Err(GitError::CommandFailed {
                    args: vec!["commit-tree".to_owned(), tree_oid],
                    stderr: String::from_utf8_lossy(&commit_out.stderr).into_owned(),
                });
            }
            let commit_oid = String::from_utf8_lossy(&commit_out.stdout)
                .trim()
                .to_owned();
            Ok(ScratchMerge::Clean {
                commit_oid,
                tree_oid,
            })
        }
        1 => {
            let mut fields = out.stdout.split(|byte| *byte == 0);
            let _tree_oid = fields.next();
            let paths = fields
                .take_while(|path| !path.is_empty())
                .map(|path| String::from_utf8_lossy(path).into_owned())
                .collect();
            Ok(ScratchMerge::Conflict { paths })
        }
        _ => Err(GitError::CommandFailed {
            args: vec!["merge-tree".to_owned(), base.to_owned(), head.to_owned()],
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }),
    }
}

fn materialize_tree(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    tree_ish: &str,
    dest_dir: &Path,
) -> Result<(), GitError> {
    if dest_dir.exists() {
        remove_dir_force(dest_dir)?;
    }
    fs::create_dir_all(dest_dir)?;

    let index_file = dest_dir.with_extension("idx");
    let _ = fs::remove_file(&index_file);

    let mut read_tree = safe_git_command(
        Some(mirror_dir),
        &["read-tree", tree_ish],
        Some((scratch_objects, mirror_objects)),
        false,
    );
    read_tree.env("GIT_INDEX_FILE", &index_file);
    let read_out = read_tree.output()?;
    if !read_out.status.success() {
        let _ = fs::remove_file(&index_file);
        return Err(GitError::CommandFailed {
            args: vec!["read-tree".to_owned(), tree_ish.to_owned()],
            stderr: String::from_utf8_lossy(&read_out.stderr).into_owned(),
        });
    }

    let mut checkout = safe_git_command(
        None,
        &["checkout-index", "-a", "-f"],
        Some((scratch_objects, mirror_objects)),
        false,
    );
    checkout
        .env("GIT_DIR", mirror_dir)
        .env("GIT_WORK_TREE", dest_dir)
        .env("GIT_INDEX_FILE", &index_file);
    let checkout_out = checkout.output()?;
    let _ = fs::remove_file(&index_file);

    if !checkout_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec![
                "checkout-index".to_owned(),
                "-a".to_owned(),
                "-f".to_owned(),
            ],
            stderr: String::from_utf8_lossy(&checkout_out.stderr).into_owned(),
        });
    }

    Ok(())
}

fn run_trusted_check(
    cfg: &TrunkCheckCommand,
    tool_dir: &Path,
    tree_dir: &Path,
) -> CandidateCheckOutcome {
    if cfg.program.contains("{tree}") {
        return CandidateCheckOutcome {
            check: cfg.spec.name.clone(),
            class: cfg.spec.class,
            verdict: CheckVerdict::NotEvaluated,
            reason: Some(NotEvaluatedReason::UntrustedReporter),
            used_trusted_trunk_tool: false,
            ran_in_sandbox: false,
            diagnostic: Some(String::from(
                "check program must come from trusted trunk ({tool}), not candidate tree ({tree})",
            )),
        };
    }

    let tool_str = tool_dir.to_string_lossy();
    let tree_str = tree_dir.to_string_lossy();
    let program = cfg.program.replace("{tool}", &tool_str);

    // Reject any program path that points inside the candidate tree.
    let program_path = Path::new(&program);
    let resolved_program = if program_path.is_absolute() {
        program_path.to_path_buf()
    } else if program.contains('/') || program.contains('\\') {
        tool_dir.join(program_path)
    } else {
        program_path.to_path_buf()
    };
    if let (Ok(canon_prog), Ok(canon_tree)) = (
        fs::canonicalize(&resolved_program),
        fs::canonicalize(tree_dir),
    ) && canon_prog.starts_with(&canon_tree)
    {
        return CandidateCheckOutcome {
            check: cfg.spec.name.clone(),
            class: cfg.spec.class,
            verdict: CheckVerdict::NotEvaluated,
            reason: Some(NotEvaluatedReason::UntrustedReporter),
            used_trusted_trunk_tool: false,
            ran_in_sandbox: false,
            diagnostic: Some(String::from(
                "check program resolves inside candidate tree ({tree})",
            )),
        };
    }

    let substitute_arg = |s: &str| s.replace("{tool}", &tool_str).replace("{tree}", &tree_str);
    let args: Vec<String> = cfg.args.iter().map(|a| substitute_arg(a)).collect();

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .current_dir(tool_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS");

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return CandidateCheckOutcome {
                check: cfg.spec.name.clone(),
                class: cfg.spec.class,
                verdict: CheckVerdict::NotEvaluated,
                reason: Some(NotEvaluatedReason::Absent),
                used_trusted_trunk_tool: true,
                ran_in_sandbox: false,
                diagnostic: Some(format!("failed to spawn check command: {err}")),
            };
        }
    };

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = mpsc::channel();
    let (stderr_tx, stderr_rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stdout_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = stdout_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut pipe) = stderr_pipe {
            let _ = pipe.read_to_end(&mut buf);
        }
        let _ = stderr_tx.send(buf);
    });

    let deadline = Instant::now() + cfg.timeout;
    let (_tx, rx) = mpsc::channel::<()>();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let remaining = deadline.saturating_duration_since(now);
                let step = remaining.min(Duration::from_millis(10));
                let _ = rx.recv_timeout(step);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let Some(status) = status else {
        // Do not block on stdout/stderr reader threads if a grandchild helper
        // kept an inherited pipe open past the timeout.
        return CandidateCheckOutcome {
            check: cfg.spec.name.clone(),
            class: cfg.spec.class,
            verdict: CheckVerdict::NotEvaluated,
            reason: Some(NotEvaluatedReason::TimedOut),
            used_trusted_trunk_tool: true,
            ran_in_sandbox: false,
            diagnostic: Some(format!("timed out after {:?}", cfg.timeout)),
        };
    };

    let drain_stdout = deadline.saturating_duration_since(Instant::now());
    let stdout_bytes = match stdout_rx.recv_timeout(drain_stdout) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return CandidateCheckOutcome {
                check: cfg.spec.name.clone(),
                class: cfg.spec.class,
                verdict: CheckVerdict::NotEvaluated,
                reason: Some(NotEvaluatedReason::TimedOut),
                used_trusted_trunk_tool: true,
                ran_in_sandbox: false,
                diagnostic: Some(format!("timed out draining stdout after {:?}", cfg.timeout)),
            };
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    };
    let drain_stderr = deadline.saturating_duration_since(Instant::now());
    let stderr_bytes = match stderr_rx.recv_timeout(drain_stderr) {
        Ok(bytes) => bytes,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return CandidateCheckOutcome {
                check: cfg.spec.name.clone(),
                class: cfg.spec.class,
                verdict: CheckVerdict::NotEvaluated,
                reason: Some(NotEvaluatedReason::TimedOut),
                used_trusted_trunk_tool: true,
                ran_in_sandbox: false,
                diagnostic: Some(format!("timed out draining stderr after {:?}", cfg.timeout)),
            };
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => Vec::new(),
    };

    if status.success() {
        CandidateCheckOutcome {
            check: cfg.spec.name.clone(),
            class: cfg.spec.class,
            verdict: CheckVerdict::Pass,
            reason: None,
            used_trusted_trunk_tool: true,
            ran_in_sandbox: false,
            diagnostic: None,
        }
    } else {
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        let stdout_text = String::from_utf8_lossy(&stdout_bytes);
        let diagnostic = stderr_text
            .lines()
            .chain(stdout_text.lines())
            .map(str::trim)
            .find(|l| !l.is_empty())
            .map(ToOwned::to_owned);
        CandidateCheckOutcome {
            check: cfg.spec.name.clone(),
            class: cfg.spec.class,
            verdict: CheckVerdict::Fail,
            reason: None,
            used_trusted_trunk_tool: true,
            ran_in_sandbox: false,
            diagnostic,
        }
    }
}

fn normalize_repo_path(path: &str) -> String {
    let normalized = path.trim().replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .to_owned()
}

fn matches_any_checker_path(changed: &str, checker_paths: &[String]) -> bool {
    checker_paths.iter().any(|pattern| {
        if let Some(dir) = pattern.strip_suffix('/') {
            changed == dir || changed.starts_with(pattern)
        } else {
            changed == pattern
        }
    })
}
