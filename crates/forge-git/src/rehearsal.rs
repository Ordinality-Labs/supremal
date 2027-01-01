//! Cumulative next-batch candidate rehearsal and trusted `{tool}`/`{tree}` check execution.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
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

use crate::sandbox::{SandboxConfig, run_check_in_sandbox_with_base_ref};
use crate::{
    GitError, ManagedMirror, NEXT_TEMP_ID, ScratchGuard, null_device, remove_dir_force, run_git,
    safe_git_command, validate_safe_rev,
};

const SYNTHETIC_AUTHOR_NAME: &str = "Supremal";
const SYNTHETIC_AUTHOR_EMAIL: &str = "supremal[bot]@users.noreply.github.com";
const SYNTHETIC_COMMIT_DATE: &str = "1970-01-01T00:00:00Z";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GitObjectAccess {
    /// Trusted host execution: point `.git/objects/info/alternates` read-only at
    /// `scratch_objects` and `mirror_objects`.
    Alternates,
    /// Sandboxed container execution: pack `trunk_oid`, synthetic `HEAD`, and
    /// their trees/blobs inside `dest_dir/.git/objects/pack` with no host paths.
    SelfContainedPack,
}

struct CandidateGitMetadata<'a> {
    trunk_oid: &'a str,
    object_access: GitObjectAccess,
}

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
    /// Arguments passed to `program`; `{tool}`, `{tree}`, and `{base_ref}` are substituted.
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
        let has_fast_whole_tree = checks
            .iter()
            .any(|c| c.spec.fast && c.spec.class.must_run_on_every_candidate());
        if has_fast_whole_tree {
            materialize_tree(
                &self.mirror_dir,
                &scratch_objects,
                &mirror_objects,
                &trunk_oid,
                &tool_dir,
                None,
            )?;
        }

        let specs: Vec<CandidateCheckSpec> = checks.iter().map(|c| c.spec.clone()).collect();
        let checks_by_name: HashMap<&str, &TrunkCheckCommand> =
            checks.iter().map(|c| (c.spec.name.as_str(), c)).collect();

        let mut merge_error: Option<GitError> = None;
        let mut check_error: Option<GitError> = None;
        let mut materialized_trees: HashMap<(String, bool), PathBuf> = HashMap::new();
        let mut step_counter = 0_usize;

        let report = rehearse_batch_pure(
            &trunk_oid,
            &members,
            &specs,
            |base_commit, member| {
                if merge_error.is_some() {
                    return CandidateMergeOutcome::Conflict { paths: Vec::new() };
                }
                match trial_merge_and_commit_in_scratch(
                    &self.mirror_dir,
                    &scratch_objects,
                    &mirror_objects,
                    base_commit,
                    &member.revision,
                ) {
                    Ok(outcome) => outcome,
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

                if requires_sandbox && cmd_cfg.sandbox.is_none() {
                    return CandidateCheckOutcome {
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
                    };
                }

                let cache_key = (candidate_commit.to_owned(), requires_sandbox);
                let tree_dir = if let Some(existing) = materialized_trees.get(&cache_key) {
                    existing.clone()
                } else {
                    let dir = trees_dir.join(format!("step-{step_counter}"));
                    step_counter += 1;
                    let object_access = if requires_sandbox {
                        GitObjectAccess::SelfContainedPack
                    } else {
                        GitObjectAccess::Alternates
                    };
                    if let Err(err) = materialize_tree(
                        &self.mirror_dir,
                        &scratch_objects,
                        &mirror_objects,
                        candidate_commit,
                        &dir,
                        Some(CandidateGitMetadata {
                            trunk_oid: &trunk_oid,
                            object_access,
                        }),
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
                    materialized_trees.insert(cache_key, dir.clone());
                    dir
                };

                if requires_sandbox {
                    let config = cmd_cfg
                        .sandbox
                        .as_ref()
                        .expect("sandbox presence checked before materialization");
                    run_check_in_sandbox_with_base_ref(
                        config,
                        cmd_cfg,
                        &tool_dir,
                        &tree_dir,
                        Some(&trunk_oid),
                    )
                } else {
                    run_trusted_check(cmd_cfg, &tool_dir, &tree_dir, &trunk_oid)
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

fn trial_merge_and_commit_in_scratch(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    base: &str,
    head: &str,
) -> Result<CandidateMergeOutcome, GitError> {
    let out = run_git(
        Some(mirror_dir),
        &[
            "merge-tree",
            "--write-tree",
            "--name-only",
            "--no-messages",
            base,
            head,
        ],
        Some((scratch_objects, mirror_objects)),
        false,
    )?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let code = out.status.code().unwrap_or(-1);
    match code {
        0 => {
            let Some(tree_oid) = stdout
                .lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(GitError::CommandFailed {
                    args: vec!["merge-tree".to_owned(), base.to_owned(), head.to_owned()],
                    stderr: String::from("merge-tree returned exit 0 with no tree OID"),
                });
            };
            let commit_oid = create_synthetic_commit(
                mirror_dir,
                scratch_objects,
                mirror_objects,
                tree_oid,
                &[base, head],
            )?;
            Ok(CandidateMergeOutcome::CleanTextMerge {
                tree_oid: commit_oid,
            })
        }
        1 => {
            let mut lines = stdout.lines();
            let _tree_oid = lines.next();
            let mut paths = Vec::new();
            for line in lines {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    break;
                }
                paths.push(trimmed.to_owned());
            }
            Ok(CandidateMergeOutcome::Conflict { paths })
        }
        _ => Err(GitError::CommandFailed {
            args: vec!["merge-tree".to_owned(), base.to_owned(), head.to_owned()],
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }),
    }
}

fn create_synthetic_commit(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    tree_oid: &str,
    parents: &[&str],
) -> Result<String, GitError> {
    let mut args = vec!["commit-tree", tree_oid];
    for parent in parents {
        args.push("-p");
        args.push(parent);
    }
    args.extend(["-m", "supremal rehearsal candidate"]);

    let mut commit_cmd = safe_git_command(
        Some(mirror_dir),
        &args,
        Some((scratch_objects, mirror_objects)),
        false,
    );
    commit_cmd
        .env("GIT_AUTHOR_NAME", SYNTHETIC_AUTHOR_NAME)
        .env("GIT_AUTHOR_EMAIL", SYNTHETIC_AUTHOR_EMAIL)
        .env("GIT_AUTHOR_DATE", SYNTHETIC_COMMIT_DATE)
        .env("GIT_COMMITTER_NAME", SYNTHETIC_AUTHOR_NAME)
        .env("GIT_COMMITTER_EMAIL", SYNTHETIC_AUTHOR_EMAIL)
        .env("GIT_COMMITTER_DATE", SYNTHETIC_COMMIT_DATE);

    let commit_out = commit_cmd.output()?;
    if !commit_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["commit-tree".to_owned(), tree_oid.to_owned()],
            stderr: String::from_utf8_lossy(&commit_out.stderr).into_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&commit_out.stdout)
        .trim()
        .to_owned())
}

fn pack_minimal_objects(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    commits: &[&str],
    pack_prefix: &Path,
) -> Result<(), GitError> {
    let mut rev_list_args = vec!["rev-list", "--objects", "--no-walk"];
    rev_list_args.extend_from_slice(commits);
    let rev_list_out = run_git(
        Some(mirror_dir),
        &rev_list_args,
        Some((scratch_objects, mirror_objects)),
        false,
    )?;
    if !rev_list_out.status.success() {
        return Err(GitError::CommandFailed {
            args: rev_list_args.into_iter().map(str::to_owned).collect(),
            stderr: String::from_utf8_lossy(&rev_list_out.stderr).into_owned(),
        });
    }

    let pack_prefix_str = pack_prefix.to_string_lossy();
    let mut pack_cmd = safe_git_command(
        Some(mirror_dir),
        &["pack-objects", "-q", &pack_prefix_str],
        Some((scratch_objects, mirror_objects)),
        false,
    );
    pack_cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = pack_cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&rev_list_out.stdout)?;
    }
    let pack_out = child.wait_with_output()?;
    if !pack_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["pack-objects".to_owned(), "-q".to_owned()],
            stderr: String::from_utf8_lossy(&pack_out.stderr).into_owned(),
        });
    }
    Ok(())
}

fn materialize_tree(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    tree_ish: &str,
    dest_dir: &Path,
    git_metadata: Option<CandidateGitMetadata<'_>>,
) -> Result<(), GitError> {
    if dest_dir.exists() {
        remove_dir_force(dest_dir)?;
    }
    fs::create_dir_all(dest_dir)?;

    let (git_dir, index_file) = if git_metadata.is_some() {
        let git_dir = dest_dir.join(".git");
        fs::create_dir_all(git_dir.join("objects").join("info"))?;
        fs::create_dir_all(git_dir.join("objects").join("pack"))?;
        fs::create_dir_all(git_dir.join("refs").join("remotes").join("origin"))?;
        let index_file = git_dir.join("index");
        (Some(git_dir), index_file)
    } else {
        let index_file = dest_dir.with_extension("idx");
        let _ = fs::remove_file(&index_file);
        (None, index_file)
    };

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

    if !checkout_out.status.success() {
        let _ = fs::remove_file(&index_file);
        return Err(GitError::CommandFailed {
            args: vec![
                "checkout-index".to_owned(),
                "-a".to_owned(),
                "-f".to_owned(),
            ],
            stderr: String::from_utf8_lossy(&checkout_out.stderr).into_owned(),
        });
    }

    let Some(meta) = git_metadata else {
        let _ = fs::remove_file(&index_file);
        return Ok(());
    };
    let git_dir = git_dir.expect("git_dir created when git_metadata is Some");

    let tree_spec = format!("{tree_ish}^{{tree}}");
    let tree_rev = run_git(
        Some(mirror_dir),
        &["rev-parse", "--verify", "--end-of-options", &tree_spec],
        Some((scratch_objects, mirror_objects)),
        false,
    )?;
    if !tree_rev.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["rev-parse".to_owned(), tree_spec],
            stderr: String::from_utf8_lossy(&tree_rev.stderr).into_owned(),
        });
    }
    let candidate_tree_oid = String::from_utf8_lossy(&tree_rev.stdout).trim().to_owned();

    // Always create a synthetic candidate commit whose first (and sole) parent is
    // `trunk_oid`, so `HEAD^1` resolves to `trunk_oid` on both single-change and
    // multi-change cumulative candidates.
    let synthetic_head_oid = create_synthetic_commit(
        mirror_dir,
        scratch_objects,
        mirror_objects,
        &candidate_tree_oid,
        &[meta.trunk_oid],
    )?;

    fs::write(git_dir.join("HEAD"), format!("{synthetic_head_oid}\n"))?;
    fs::write(
        git_dir
            .join("refs")
            .join("remotes")
            .join("origin")
            .join("main"),
        format!("{}\n", meta.trunk_oid),
    )?;
    fs::write(
        git_dir.join("config"),
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
    )?;

    match meta.object_access {
        GitObjectAccess::Alternates => {
            fs::write(
                git_dir.join("objects").join("info").join("alternates"),
                format!(
                    "{}\n{}\n",
                    scratch_objects.to_string_lossy(),
                    mirror_objects.to_string_lossy()
                ),
            )?;
        }
        GitObjectAccess::SelfContainedPack => {
            // Mark trunk_oid as the shallow boundary so commands such as
            // `git merge-base HEAD refs/remotes/origin/main` never walk past
            // `trunk_oid` into unpacked history.
            fs::write(git_dir.join("shallow"), format!("{}\n", meta.trunk_oid))?;
            pack_minimal_objects(
                mirror_dir,
                scratch_objects,
                mirror_objects,
                &[meta.trunk_oid, &synthetic_head_oid],
                &git_dir.join("objects").join("pack").join("pack"),
            )?;
        }
    }

    // Refresh index stat cache against the materialized working tree so read-only
    // container checks avoid re-hashing every tracked file.
    let mut refresh = safe_git_command(None, &["update-index", "-q", "--refresh"], None, false);
    refresh
        .env("GIT_DIR", &git_dir)
        .env("GIT_WORK_TREE", dest_dir);
    let refresh_out = refresh.output()?;
    if !refresh_out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec![
                "update-index".to_owned(),
                "-q".to_owned(),
                "--refresh".to_owned(),
            ],
            stderr: String::from_utf8_lossy(&refresh_out.stderr).into_owned(),
        });
    }

    Ok(())
}

fn run_trusted_check(
    cfg: &TrunkCheckCommand,
    tool_dir: &Path,
    tree_dir: &Path,
    base_ref: &str,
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

    let substitute_arg = |s: &str| {
        s.replace("{tool}", &tool_str)
            .replace("{tree}", &tree_str)
            .replace("{base_ref}", base_ref)
    };
    let args: Vec<String> = cfg.args.iter().map(|a| substitute_arg(a)).collect();

    let null_dev = null_device();
    let git_config_overrides = [
        ("core.hooksPath", null_dev),
        ("core.fsmonitor", "false"),
        ("diff.external", ""),
        ("filter.lfs.clean", ""),
        ("filter.lfs.smudge", ""),
        ("filter.lfs.process", ""),
        ("credential.helper", ""),
    ];

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .current_dir(tool_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_COMMON_DIR")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null_dev)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_COUNT", git_config_overrides.len().to_string());
    for (idx, (key, value)) in git_config_overrides.iter().enumerate() {
        cmd.env(format!("GIT_CONFIG_KEY_{idx}"), key)
            .env(format!("GIT_CONFIG_VALUE_{idx}"), value);
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = safe_git_command(Some(dir), args, None, false)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    #[test]
    fn self_contained_pack_materialization_resolves_git_refs_without_host_paths() {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "supremal-self-contained-pack-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let data = root.join("data");
        let scratch = root.join("scratch");
        let dest = root.join("candidate");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&scratch).unwrap();

        git_ok(&src, &["init", "-b", "main"]);
        git_ok(&src, &["config", "user.name", "Test"]);
        git_ok(&src, &["config", "user.email", "test@example.invalid"]);
        fs::write(src.join("file.txt"), "v1\n").unwrap();
        git_ok(&src, &["add", "."]);
        git_ok(&src, &["commit", "-m", "ancestor"]);
        fs::write(src.join("file.txt"), "v2\n").unwrap();
        git_ok(&src, &["add", "."]);
        git_ok(&src, &["commit", "-m", "trunk"]);
        let trunk_oid = git_ok(&src, &["rev-parse", "HEAD"]);

        git_ok(&src, &["checkout", "-b", "pr-1", &trunk_oid]);
        fs::write(src.join("file.txt"), "v3\n").unwrap();
        fs::write(src.join("added.txt"), "new\n").unwrap();
        git_ok(&src, &["add", "."]);
        git_ok(&src, &["commit", "-m", "pr 1"]);
        let pr_oid = git_ok(&src, &["rev-parse", "HEAD"]);
        git_ok(&src, &["checkout", "main"]);

        let mirror = ManagedMirror::ensure_from_local(&data, "packtest", &src).unwrap();
        let mirror_objects = mirror.mirror_dir().join("objects");

        materialize_tree(
            mirror.mirror_dir(),
            &scratch,
            &mirror_objects,
            &pr_oid,
            &dest,
            Some(CandidateGitMetadata {
                trunk_oid: &trunk_oid,
                object_access: GitObjectAccess::SelfContainedPack,
            }),
        )
        .unwrap();

        let git_dir = dest.join(".git");
        assert!(
            !git_dir
                .join("objects")
                .join("info")
                .join("alternates")
                .exists()
        );
        assert!(git_dir.join("shallow").exists());
        assert!(git_dir.join("index").exists());

        // Confirm zero host path leaks in .git metadata files.
        let mirror_str = mirror.mirror_dir().to_string_lossy();
        let scratch_str = scratch.to_string_lossy();
        for file in ["HEAD", "config", "shallow", "refs/remotes/origin/main"] {
            let content = fs::read_to_string(git_dir.join(file)).unwrap();
            assert!(
                !content.contains(mirror_str.as_ref()),
                "host mirror path leaked in {file}"
            );
            assert!(
                !content.contains(scratch_str.as_ref()),
                "host scratch path leaked in {file}"
            );
        }

        // Remove source, mirror, and scratch completely to prove dest is 100% self-contained.
        drop(mirror);
        fs::remove_dir_all(&src).unwrap();
        fs::remove_dir_all(&data).unwrap();
        fs::remove_dir_all(&scratch).unwrap();

        assert_eq!(
            git_ok(&dest, &["rev-parse", "--verify", "HEAD^1"]),
            trunk_oid
        );
        assert_eq!(
            git_ok(
                &dest,
                &["rev-parse", "--verify", "refs/remotes/origin/main"]
            ),
            trunk_oid
        );
        assert_eq!(
            git_ok(&dest, &["merge-base", "HEAD", "refs/remotes/origin/main"]),
            trunk_oid
        );
        assert_eq!(
            git_ok(&dest, &["log", "origin/main..HEAD", "--format=%ae"]),
            SYNTHETIC_AUTHOR_EMAIL
        );
        let tracked = git_ok(&dest, &["ls-files"]);
        assert_eq!(tracked, "added.txt\nfile.txt");
        let head_files = git_ok(&dest, &["ls-tree", "-r", "--name-only", "HEAD"]);
        assert_eq!(head_files, "added.txt\nfile.txt");
        let diff = git_ok(&dest, &["diff", "--name-only", &trunk_oid, "--"]);
        assert_eq!(diff, "added.txt\nfile.txt");
        assert_eq!(
            git_ok(&dest, &["show", &format!("{trunk_oid}:file.txt")]),
            "v2"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
