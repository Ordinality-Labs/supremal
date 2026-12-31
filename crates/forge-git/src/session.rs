//! Scoped rehearsal sessions with retained scratch objects, trusted `{tool}`
//! worktrees, materialized `{tree}` directories, direct argv execution, and
//! read-only A0 unified diff patch offers.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::{
    GitError, ManagedMirror, NEXT_TEMP_ID, TrialMergeResult, WorktreeGuard, remove_dir_force,
    run_git, safe_git_command, validate_safe_rev,
};

/// Default per-stream capture limit (64 KiB) for generator and check output.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 64 * 1024;

/// Action classification per `docs/design.md` Section 9.
///
/// `RehearsalSession` is strictly read-only and only ever emits `A0ReadOnly`
/// patch offers; applying or pushing a patch to a branch is a separate granted
/// A2 action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionClass {
    A0ReadOnly,
}

/// Reason why host execution was refused or did not complete with a pass/fail verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotEvaluatedReason {
    /// Command template did not cleanly separate `{tool}` and `{tree}`.
    MissingToolTreeSeparation(String),
    /// The candidate modified one or more paths belonging to the trusted tool/checker.
    ToolPathModified { paths: Vec<String> },
    /// Subprocess exceeded its wall-clock timeout.
    TimedOut { timeout: Duration },
    /// Trial merge produced conflicts, so no merged candidate tree was evaluated.
    MergeConflict { paths: Vec<String> },
    /// Subprocess failed to spawn.
    SpawnFailed(String),
}

/// Verdict for a trusted-trunk command or post-rebuild verification check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckVerdict {
    Pass,
    Fail { exit_code: Option<i32> },
    NotEvaluated(NotEvaluatedReason),
}

/// Direct argv template for executing a trusted-trunk command (`{tool}`)
/// against a materialized candidate directory (`{tree}`) without a shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandTemplate {
    /// Executable name or path; must not reference `{tree}`.
    pub program: String,
    /// Arguments passed directly to `program` with `{tool}` and `{tree}` substituted.
    pub args: Vec<String>,
    /// Repository-relative paths belonging to the tool or checker itself.
    /// If the candidate modifies any of these paths (or any `{tool}/...` path
    /// referenced by `program` or `args`), host execution is refused.
    pub tool_paths: Vec<String>,
    /// Wall-clock timeout for the subprocess.
    pub timeout: Duration,
    /// Maximum bytes captured per stream (`stdout` and `stderr`).
    pub max_output_bytes: usize,
}

impl CommandTemplate {
    /// Construct a `CommandTemplate` with the default bounded output limit.
    pub fn new(
        program: impl Into<String>,
        args: Vec<String>,
        tool_paths: Vec<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            program: program.into(),
            args,
            tool_paths,
            timeout,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// Bounded output and verdict from running a [`CommandTemplate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub verdict: CheckVerdict,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// Read-only A0 unified diff patch offer for declared derived files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchOffer {
    pub action_class: ActionClass,
    pub trunk_oid: String,
    pub candidate_tree_oid: String,
    pub derived_files: Vec<String>,
    pub unified_diff: String,
}

/// Specification for rebuilding declared derived files from `{tool}` against
/// `{tree}` and verifying the rebuilt `{tree}` before emitting a [`PatchOffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildSpec {
    /// Repository-relative paths of declared derived files to diff and offer.
    pub derived_files: Vec<String>,
    /// Generator command run from `{tool}` against `{tree}`.
    pub generator: CommandTemplate,
    /// Post-rebuild verification check run from `{tool}` against rebuilt `{tree}`.
    pub check: CommandTemplate,
}

/// Result of running a full scoped rehearsal rebuild, post-rebuild check, and
/// optional A0 patch offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuildRehearsalResult {
    pub merge: TrialMergeResult,
    pub generator_output: Option<CommandOutput>,
    pub check_verdict: CheckVerdict,
    pub check_output: Option<CommandOutput>,
    pub patch_offer: Option<PatchOffer>,
}

/// Scoped rehearsal session that retains scratch trial-merge objects, a
/// disposable lease, materialized `{tree}` directories, and an optional
/// detached `{tool}` worktree until dropped.
///
/// Never mutates the source repository, bare mirror refs, or any remote branch.
pub struct RehearsalSession<'a> {
    mirror: &'a ManagedMirror,
    scratch_root: PathBuf,
    scratch_objects_dir: PathBuf,
    trees_dir: PathBuf,
    tool_worktree: Option<WorktreeGuard>,
    trusted_trunk_oid: Option<String>,
    _lease: fs::File,
}

impl<'a> RehearsalSession<'a> {
    pub(crate) fn new(mirror: &'a ManagedMirror) -> Result<Self, GitError> {
        let lease = mirror.open_disposable_lease()?;
        lease.lock_shared()?;

        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let scratch_root = mirror
            .scratch_dir()
            .join(format!("session-{}-{id}", std::process::id()));
        let scratch_objects_dir = scratch_root.join("objects");
        let trees_dir = scratch_root.join("trees");

        if let Err(err) =
            fs::create_dir_all(&scratch_objects_dir).and_then(|()| fs::create_dir_all(&trees_dir))
        {
            let _ = remove_dir_force(&scratch_root);
            return Err(err.into());
        }

        Ok(Self {
            mirror,
            scratch_root,
            scratch_objects_dir,
            trees_dir,
            tool_worktree: None,
            trusted_trunk_oid: None,
            _lease: lease,
        })
    }

    /// Root directory holding all scratch objects and materialized trees for this session.
    pub fn scratch_root(&self) -> &Path {
        &self.scratch_root
    }

    /// Scratch Git object directory retained for the lifetime of this session.
    pub fn scratch_objects_dir(&self) -> &Path {
        &self.scratch_objects_dir
    }

    /// Directory containing materialized `{tree}` directories for this session.
    pub fn trees_dir(&self) -> &Path {
        &self.trees_dir
    }

    /// Path to the detached trusted-trunk `{tool}` worktree, if checked out.
    pub fn tool_dir(&self) -> Option<&Path> {
        self.tool_worktree.as_ref().map(WorktreeGuard::path)
    }

    /// Run `git merge-tree --write-tree --name-only --no-messages` while
    /// retaining newly written tree/blob objects in this session's scratch
    /// object directory so downstream materialization can inspect `tree_oid`.
    pub fn trial_merge(&self, base: &str, head: &str) -> Result<TrialMergeResult, GitError> {
        validate_safe_rev("base", base)?;
        validate_safe_rev("head", head)?;

        let mirror_objects = self.mirror.mirror_dir().join("objects");
        let out = run_git(
            Some(self.mirror.mirror_dir()),
            &[
                "merge-tree",
                "--write-tree",
                "--name-only",
                "--no-messages",
                base,
                head,
            ],
            Some((&self.scratch_objects_dir, &mirror_objects)),
            false,
        )?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let code = out.status.code().unwrap_or(-1);
        match code {
            0 => Ok(TrialMergeResult {
                clean: true,
                tree_oid: stdout.lines().next().map(str::trim).map(ToOwned::to_owned),
                conflict_paths: Vec::new(),
            }),
            1 => {
                let mut lines = stdout.lines();
                let tree_oid = lines.next().map(str::trim).map(ToOwned::to_owned);
                let mut conflict_paths = Vec::new();
                for line in lines {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        break;
                    }
                    conflict_paths.push(trimmed.to_owned());
                }
                Ok(TrialMergeResult {
                    clean: false,
                    tree_oid,
                    conflict_paths,
                })
            }
            _ => Err(GitError::CommandFailed {
                args: vec!["merge-tree".to_owned(), base.to_owned(), head.to_owned()],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }),
        }
    }

    /// Materialize a `tree_oid` (including a scratch trial-merge tree) into a
    /// disposable `{tree}` directory using hardened `safe_git_command` without
    /// altering mirror refs or the source clone.
    pub fn materialize_tree(&self, tree_oid: &str) -> Result<PathBuf, GitError> {
        validate_safe_rev("tree_oid", tree_oid)?;

        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dest_dir = self.trees_dir.join(format!("tree-{id}"));
        let index_file = self.trees_dir.join(format!("tree-{id}.idx"));
        fs::create_dir_all(&dest_dir)?;

        let mirror_dir = self.mirror.mirror_dir();
        let mirror_objects = mirror_dir.join("objects");

        let mut read_tree = safe_git_command(
            Some(mirror_dir),
            &["read-tree", tree_oid],
            Some((&self.scratch_objects_dir, &mirror_objects)),
            false,
        );
        read_tree.env("GIT_INDEX_FILE", &index_file);
        let read_out = read_tree.output()?;
        if !read_out.status.success() {
            let _ = fs::remove_file(&index_file);
            let _ = remove_dir_force(&dest_dir);
            return Err(GitError::CommandFailed {
                args: vec!["read-tree".to_owned(), tree_oid.to_owned()],
                stderr: String::from_utf8_lossy(&read_out.stderr).into_owned(),
            });
        }

        let mut checkout = safe_git_command(
            None,
            &["checkout-index", "-a", "-f"],
            Some((&self.scratch_objects_dir, &mirror_objects)),
            false,
        );
        checkout
            .env("GIT_DIR", mirror_dir)
            .env("GIT_WORK_TREE", &dest_dir)
            .env("GIT_INDEX_FILE", &index_file);
        let checkout_out = checkout.output()?;
        let _ = fs::remove_file(&index_file);

        if !checkout_out.status.success() {
            let _ = remove_dir_force(&dest_dir);
            return Err(GitError::CommandFailed {
                args: vec![
                    "checkout-index".to_owned(),
                    "-a".to_owned(),
                    "-f".to_owned(),
                ],
                stderr: String::from_utf8_lossy(&checkout_out.stderr).into_owned(),
            });
        }

        Ok(dest_dir)
    }

    /// Check out the last trusted trunk commit into a separate detached `{tool}`
    /// worktree using [`ManagedMirror::create_worktree`].
    pub fn checkout_trusted_tool(&mut self, trusted_trunk: &str) -> Result<&Path, GitError> {
        validate_safe_rev("trusted_trunk", trusted_trunk)?;
        let trunk_oid = self.mirror.rev_parse(trusted_trunk)?;
        if self.trusted_trunk_oid.as_deref() != Some(trunk_oid.as_str())
            || self.tool_worktree.is_none()
        {
            self.tool_worktree = None;
            let wt = self.mirror.create_worktree(&trunk_oid)?;
            self.trusted_trunk_oid = Some(trunk_oid);
            self.tool_worktree = Some(wt);
        }
        Ok(self
            .tool_worktree
            .as_ref()
            .expect("tool_worktree just initialized")
            .path())
    }

    /// Execute a [`CommandTemplate`] directly (no shell) by substituting `{tool}`
    /// and `{tree}`, stripping credential environment variables, enforcing the
    /// configured timeout, and capturing bounded stdout and stderr.
    ///
    /// Returns `CheckVerdict::NotEvaluated` if the template does not separate
    /// `{tool}` and `{tree}` or if execution times out.
    pub fn run_template(
        &self,
        template: &CommandTemplate,
        tree_dir: &Path,
    ) -> Result<CommandOutput, GitError> {
        let Some(tool_dir) = self.tool_dir() else {
            return Err(GitError::InvalidArg(
                "trusted trunk {tool} worktree must be checked out before running commands"
                    .to_owned(),
            ));
        };

        if let Err(reason) = validate_tool_tree_separation(template, tool_dir, tree_dir) {
            return Ok(CommandOutput {
                verdict: CheckVerdict::NotEvaluated(reason),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            });
        }

        Ok(execute_template(template, tool_dir, tree_dir))
    }

    /// Generate a unified diff of declared derived files by comparing
    /// `pre_tree` and `post_tree` snapshots using hardened
    /// `git diff --no-index --no-ext-diff`.
    pub fn diff_derived_files(
        &self,
        pre_tree: &Path,
        post_tree: &Path,
        derived_files: &[String],
    ) -> Result<String, GitError> {
        let validated = validate_derived_paths(derived_files)?;
        if validated.is_empty() {
            return Ok(String::new());
        }

        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let diff_root = self.trees_dir.join(format!("diff-{id}"));
        let dir_a = diff_root.join("a");
        let dir_b = diff_root.join("b");
        fs::create_dir_all(&dir_a)?;
        fs::create_dir_all(&dir_b)?;

        let result = (|| {
            for rel_path in &validated {
                copy_if_regular_inside(pre_tree, rel_path, &dir_a)?;
                copy_if_regular_inside(post_tree, rel_path, &dir_b)?;
            }

            let out = run_git(
                Some(&diff_root),
                &[
                    "diff",
                    "--no-index",
                    "--no-ext-diff",
                    "--no-color",
                    "--no-textconv",
                    "--no-prefix",
                    "--",
                    "a",
                    "b",
                ],
                None,
                false,
            )?;

            match out.status.code() {
                Some(0) => Ok(String::new()),
                Some(1) => Ok(String::from_utf8_lossy(&out.stdout).into_owned()),
                _ => Err(GitError::CommandFailed {
                    args: vec![
                        "diff".to_owned(),
                        "--no-index".to_owned(),
                        "--no-ext-diff".to_owned(),
                    ],
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                }),
            }
        })();

        let _ = remove_dir_force(&diff_root);
        result
    }

    /// Run a full scoped rehearsal:
    /// 1. Check out `trusted_trunk` as `{tool}`.
    /// 2. Trial-merge `candidate_rev` onto `trusted_trunk` in this session's
    ///    retained scratch object directory.
    /// 3. Refuse host execution as `NotEvaluated` if the candidate modifies any
    ///    tool path or if either command fails `{tool}`/`{tree}` separation.
    /// 4. Materialize `{tree}` and snapshot pre-rebuild derived files.
    /// 5. Run the trusted generator from `{tool}` against `{tree}`.
    /// 6. Run the trusted post-rebuild check from `{tool}` against rebuilt `{tree}`.
    /// 7. If the post-rebuild check passes and declared derived files changed,
    ///    emit a read-only A0 [`PatchOffer`].
    pub fn rehearse_rebuild(
        &mut self,
        trusted_trunk: &str,
        candidate_rev: &str,
        spec: &RebuildSpec,
    ) -> Result<RebuildRehearsalResult, GitError> {
        validate_safe_rev("trusted_trunk", trusted_trunk)?;
        validate_safe_rev("candidate_rev", candidate_rev)?;
        let derived_files = validate_derived_paths(&spec.derived_files)?;

        let trunk_oid = self.mirror.rev_parse(trusted_trunk)?;
        let candidate_oid = self.mirror.rev_parse(candidate_rev)?;
        let tool_dir = self.checkout_trusted_tool(&trunk_oid)?.to_path_buf();

        let merge = self.trial_merge(&trunk_oid, &candidate_oid)?;
        if !merge.clean {
            return Ok(RebuildRehearsalResult {
                check_verdict: CheckVerdict::NotEvaluated(NotEvaluatedReason::MergeConflict {
                    paths: merge.conflict_paths.clone(),
                }),
                merge,
                generator_output: None,
                check_output: None,
                patch_offer: None,
            });
        }

        let Some(tree_oid) = merge.tree_oid.clone().filter(|s| !s.is_empty()) else {
            return Err(GitError::CommandFailed {
                args: vec!["merge-tree".to_owned(), trunk_oid, candidate_oid],
                stderr: "merge-tree returned exit 0 without a tree OID".to_owned(),
            });
        };

        // Check whether candidate modifies any declared or referenced tool path.
        let tool_paths = collect_tool_paths(&[&spec.generator, &spec.check]);
        if !tool_paths.is_empty() {
            let changed = self.changed_paths_from_trunk(&trunk_oid, &candidate_oid)?;
            let touched: Vec<String> = changed
                .into_iter()
                .filter(|path| matches_any_tool_path(path, &tool_paths))
                .collect();
            if !touched.is_empty() {
                return Ok(RebuildRehearsalResult {
                    merge,
                    generator_output: None,
                    check_verdict: CheckVerdict::NotEvaluated(
                        NotEvaluatedReason::ToolPathModified { paths: touched },
                    ),
                    check_output: None,
                    patch_offer: None,
                });
            }
        }

        // Materialize candidate {tree} and pre-rebuild snapshot for diffing.
        let tree_dir = self.materialize_tree(&tree_oid)?;

        // Validate {tool}/{tree} separation for both generator and check before
        // executing any subprocess.
        if let Err(reason) = validate_tool_tree_separation(&spec.generator, &tool_dir, &tree_dir) {
            return Ok(RebuildRehearsalResult {
                merge,
                generator_output: None,
                check_verdict: CheckVerdict::NotEvaluated(reason),
                check_output: None,
                patch_offer: None,
            });
        }
        if let Err(reason) = validate_tool_tree_separation(&spec.check, &tool_dir, &tree_dir) {
            return Ok(RebuildRehearsalResult {
                merge,
                generator_output: None,
                check_verdict: CheckVerdict::NotEvaluated(reason),
                check_output: None,
                patch_offer: None,
            });
        }

        let pre_snapshot = self.snapshot_derived_files(&tree_dir, &derived_files)?;

        let generator_output = execute_template(&spec.generator, &tool_dir, &tree_dir);
        if generator_output.verdict != CheckVerdict::Pass {
            let check_verdict = generator_output.verdict.clone();
            let _ = remove_dir_force(&pre_snapshot);
            return Ok(RebuildRehearsalResult {
                merge,
                generator_output: Some(generator_output),
                check_verdict,
                check_output: None,
                patch_offer: None,
            });
        }

        let check_output = execute_template(&spec.check, &tool_dir, &tree_dir);
        let check_verdict = check_output.verdict.clone();

        let patch_offer = if check_verdict == CheckVerdict::Pass && !derived_files.is_empty() {
            let unified_diff = self.diff_derived_files(&pre_snapshot, &tree_dir, &derived_files)?;
            if unified_diff.is_empty() {
                None
            } else {
                Some(PatchOffer {
                    action_class: ActionClass::A0ReadOnly,
                    trunk_oid,
                    candidate_tree_oid: tree_oid,
                    derived_files,
                    unified_diff,
                })
            }
        } else {
            None
        };

        let _ = remove_dir_force(&pre_snapshot);

        Ok(RebuildRehearsalResult {
            merge,
            generator_output: Some(generator_output),
            check_verdict,
            check_output: Some(check_output),
            patch_offer,
        })
    }

    fn snapshot_derived_files(
        &self,
        tree_dir: &Path,
        derived_files: &[String],
    ) -> Result<PathBuf, GitError> {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let snapshot_dir = self.trees_dir.join(format!("pre-{id}"));
        fs::create_dir_all(&snapshot_dir)?;
        for rel_path in derived_files {
            copy_if_regular_inside(tree_dir, rel_path, &snapshot_dir)?;
        }
        Ok(snapshot_dir)
    }

    fn changed_paths_from_trunk(
        &self,
        trunk_oid: &str,
        candidate_oid: &str,
    ) -> Result<Vec<String>, GitError> {
        let range = format!("{trunk_oid}...{candidate_oid}");
        let out = run_git(
            Some(self.mirror.mirror_dir()),
            &["diff", "--name-only", &range, "--"],
            None,
            false,
        )?;
        let out = if out.status.success() {
            out
        } else {
            let fallback = run_git(
                Some(self.mirror.mirror_dir()),
                &[
                    "diff-tree",
                    "--no-commit-id",
                    "--name-only",
                    "-r",
                    trunk_oid,
                    candidate_oid,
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
                        candidate_oid.to_owned(),
                    ],
                    stderr: String::from_utf8_lossy(&fallback.stderr).into_owned(),
                });
            }
            fallback
        };

        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(normalize_repo_path)
            .collect())
    }
}

impl Drop for RehearsalSession<'_> {
    fn drop(&mut self) {
        // Drop the detached {tool} worktree first while the shared lease is still held.
        self.tool_worktree = None;
        let _ = remove_dir_force(&self.scratch_root);
    }
}

fn validate_tool_tree_separation(
    template: &CommandTemplate,
    tool_dir: &Path,
    tree_dir: &Path,
) -> Result<(), NotEvaluatedReason> {
    if template.program.trim().is_empty() {
        return Err(NotEvaluatedReason::MissingToolTreeSeparation(
            "command program must not be empty".to_owned(),
        ));
    }

    if template.program.contains("{tree}") {
        return Err(NotEvaluatedReason::MissingToolTreeSeparation(
            "command program must come from trusted trunk ({tool}), not candidate ({tree})"
                .to_owned(),
        ));
    }

    let references_tool = template.program.contains("{tool}")
        || template.args.iter().any(|arg| arg.contains("{tool}"));
    if !references_tool {
        return Err(NotEvaluatedReason::MissingToolTreeSeparation(
            "command must reference trusted trunk ({tool})".to_owned(),
        ));
    }

    let references_tree = template.args.iter().any(|arg| arg.contains("{tree}"));
    if !references_tree {
        return Err(NotEvaluatedReason::MissingToolTreeSeparation(
            "command must pass candidate directory ({tree}) separately as data".to_owned(),
        ));
    }

    // Validate every `{tool}/...` path stays strictly inside `{tool}`.
    for token in std::iter::once(&template.program).chain(template.args.iter()) {
        if let Some(rel) = extract_tool_rel_path(token)
            && validate_relative_repo_path("tool path", &rel).is_err()
        {
            return Err(NotEvaluatedReason::MissingToolTreeSeparation(format!(
                "invalid {{tool}} path reference: {rel}"
            )));
        }
    }

    let tool_str = tool_dir.to_string_lossy();
    let program = template.program.replace("{tool}", &tool_str);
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
        return Err(NotEvaluatedReason::MissingToolTreeSeparation(
            "command program resolves inside candidate directory ({tree})".to_owned(),
        ));
    }

    Ok(())
}

fn execute_template(template: &CommandTemplate, tool_dir: &Path, tree_dir: &Path) -> CommandOutput {
    let tool_str = tool_dir.to_string_lossy();
    let tree_str = tree_dir.to_string_lossy();

    let program = template.program.replace("{tool}", &tool_str);
    let args: Vec<String> = template
        .args
        .iter()
        .map(|arg| {
            arg.replace("{tool}", &tool_str)
                .replace("{tree}", &tree_str)
        })
        .collect();

    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .current_dir(tool_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GH_TOKEN")
        .env_remove("GITHUB_TOKEN")
        .env_remove("GIT_ASKPASS")
        .env_remove("SSH_ASKPASS");

    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => {
            return CommandOutput {
                verdict: CheckVerdict::NotEvaluated(NotEvaluatedReason::SpawnFailed(
                    err.to_string(),
                )),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
    };

    let limit = template.max_output_bytes;
    let stdout_rx = spawn_bounded_reader(child.stdout.take(), limit);
    let stderr_rx = spawn_bounded_reader(child.stderr.take(), limit);

    let deadline = Instant::now() + template.timeout;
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
        return CommandOutput {
            verdict: CheckVerdict::NotEvaluated(NotEvaluatedReason::TimedOut {
                timeout: template.timeout,
            }),
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        };
    };

    let drain_stdout = deadline.saturating_duration_since(Instant::now());
    let (stdout, stdout_truncated) = match stdout_rx.recv_timeout(drain_stdout) {
        Ok(captured) => captured,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return CommandOutput {
                verdict: CheckVerdict::NotEvaluated(NotEvaluatedReason::TimedOut {
                    timeout: template.timeout,
                }),
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
            };
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => (Vec::new(), false),
    };

    let drain_stderr = deadline.saturating_duration_since(Instant::now());
    let (stderr, stderr_truncated) = match stderr_rx.recv_timeout(drain_stderr) {
        Ok(captured) => captured,
        Err(mpsc::RecvTimeoutError::Timeout) => {
            return CommandOutput {
                verdict: CheckVerdict::NotEvaluated(NotEvaluatedReason::TimedOut {
                    timeout: template.timeout,
                }),
                stdout,
                stderr: Vec::new(),
                stdout_truncated,
                stderr_truncated: false,
            };
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => (Vec::new(), false),
    };

    let verdict = if status.success() {
        CheckVerdict::Pass
    } else {
        CheckVerdict::Fail {
            exit_code: status.code(),
        }
    };

    CommandOutput {
        verdict,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_bytes: usize,
) -> mpsc::Receiver<(Vec<u8>, bool)> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let mut truncated = false;
        if let Some(mut pipe) = pipe {
            let mut chunk = [0_u8; 4096];
            loop {
                match pipe.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        let remaining = max_bytes.saturating_sub(buf.len());
                        if remaining > 0 {
                            let to_take = n.min(remaining);
                            buf.extend_from_slice(&chunk[..to_take]);
                            if n > to_take {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send((buf, truncated));
    });
    rx
}

fn validate_derived_paths(paths: &[String]) -> Result<Vec<String>, GitError> {
    let mut set = BTreeSet::new();
    for path in paths {
        let normalized = validate_relative_repo_path("derived_file", path)?;
        set.insert(normalized);
    }
    Ok(set.into_iter().collect())
}

fn validate_relative_repo_path(field: &str, value: &str) -> Result<String, GitError> {
    if value.is_empty()
        || value.starts_with('-')
        || value.starts_with('/')
        || value.starts_with('\\')
        || value.contains('\0')
        || value.contains('\\')
    {
        return Err(GitError::InvalidArg(format!(
            "{field} must be a safe repository-relative path: {value:?}"
        )));
    }

    let mut segments = Vec::new();
    for segment in value.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || segment.eq_ignore_ascii_case(".git")
        {
            return Err(GitError::InvalidArg(format!(
                "{field} contains forbidden path segment: {value:?}"
            )));
        }
        segments.push(segment);
    }

    if segments.first().is_some_and(|first| first.contains(':')) {
        return Err(GitError::InvalidArg(format!(
            "{field} must not contain a drive prefix: {value:?}"
        )));
    }

    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::Normal(_)))
    {
        return Err(GitError::InvalidArg(format!(
            "{field} must contain only normal relative path components: {value:?}"
        )));
    }

    Ok(segments.join("/"))
}

fn copy_if_regular_inside(
    source_root: &Path,
    rel_path: &str,
    dest_root: &Path,
) -> Result<(), GitError> {
    let mut cursor = source_root.to_path_buf();
    let segments: Vec<&str> = rel_path.split('/').collect();
    for (idx, segment) in segments.iter().enumerate() {
        cursor.push(segment);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(GitError::InvalidArg(format!(
                        "derived path traverses a symlink: {rel_path}"
                    )));
                }
                let is_last = idx + 1 == segments.len();
                if is_last {
                    if !meta.file_type().is_file() {
                        return Err(GitError::InvalidArg(format!(
                            "derived path is not a regular file: {rel_path}"
                        )));
                    }
                    let dest_file = dest_root.join(rel_path);
                    if let Some(parent) = dest_file.parent() {
                        fs::create_dir_all(parent)?;
                    }
                    fs::copy(&cursor, &dest_file)?;
                } else if !meta.file_type().is_dir() {
                    return Ok(());
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn extract_tool_rel_path(token: &str) -> Option<String> {
    let (_, rest) = token.split_once("{tool}/")?;
    if rest.is_empty() {
        return None;
    }
    Some(rest.to_owned())
}

fn collect_tool_paths(templates: &[&CommandTemplate]) -> Vec<String> {
    let mut paths = BTreeSet::new();
    for template in templates {
        for path in &template.tool_paths {
            let normalized = normalize_repo_path(path);
            if !normalized.is_empty() {
                paths.insert(normalized);
            }
        }
        for token in std::iter::once(&template.program).chain(template.args.iter()) {
            if let Some(rel) = extract_tool_rel_path(token) {
                let normalized = normalize_repo_path(&rel);
                if !normalized.is_empty() {
                    paths.insert(normalized);
                }
            }
        }
    }
    paths.into_iter().collect()
}

fn normalize_repo_path(path: &str) -> String {
    let normalized = path.trim().replace('\\', "/");
    normalized
        .strip_prefix("./")
        .unwrap_or(&normalized)
        .to_owned()
}

fn matches_any_tool_path(changed: &str, tool_paths: &[String]) -> bool {
    tool_paths.iter().any(|pattern| {
        if let Some(dir) = pattern.strip_suffix('/') {
            changed == dir || changed.starts_with(pattern)
        } else {
            changed == pattern
                || changed
                    .strip_prefix(pattern.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        }
    })
}
