//! Safe, isolated Git mirrors, disposable worktrees, and scratch trial merges.
//!
//! All Git invocations disable hooks, filters, external diff tools, fsmonitor,
//! and submodule recursion, and strip credentials except when fetching.

pub mod derived;
pub mod diff;
pub mod jujutsu;
mod open_rehearsal;
pub mod ordinality;
pub use open_rehearsal::{
    CacheKey, Comparison, Coverage, LandingComparison, MergeKind, Rehearsal, RehearsalCache,
    RehearsalError, RehearsalLimits, local_heads, rehearse, resolve_commits, share_history,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

pub mod refresh;
pub mod rehearsal;
pub mod sandbox;
pub mod vcs;
pub use rehearsal::{QueuedHead, TrunkCheckCommand};

pub(crate) static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

/// Errors returned by [`ManagedMirror`] operations.
#[derive(Debug)]
pub enum GitError {
    /// A caller-supplied repository ID, ref, or OID failed safety validation.
    InvalidArg(String),
    /// A `git` invocation exited with a non-zero status.
    CommandFailed { args: Vec<String>, stderr: String },
    /// Filesystem I/O failed while managing mirrors, worktrees, or scratch dirs.
    Io(std::io::Error),
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArg(msg) => write!(f, "invalid Git argument: {msg}"),
            Self::CommandFailed { args, stderr } => {
                write!(f, "git {:?} failed: {}", args, stderr.trim())
            }
            Self::Io(err) => write!(f, "git storage I/O error: {err}"),
        }
    }
}

impl std::error::Error for GitError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for GitError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Authentication mode for remote Git operations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RemoteAuth {
    /// Strip credentials and disable all credential helpers.
    #[default]
    Anonymous,
    /// Inherit ambient environment credentials (`GH_TOKEN`, `GITHUB_TOKEN`, askpass, SSH).
    InheritEnv,
    /// Authenticate HTTPS fetches via `gh auth git-credential`, optionally scoped
    /// to a specific `GH_CONFIG_DIR` per account (Design §11).
    GhCli { config_dir: Option<PathBuf> },
}

/// Result of fetching remote pull request heads into `refs/supremal/pull/<n>/head`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrHeadFetchResult {
    /// Successfully fetched pull request numbers mapped to their resolved commit OIDs.
    pub fetched: BTreeMap<u64, String>,
    /// Sorted pull request numbers whose `refs/pull/<n>/head` ref was absent on the remote.
    pub missing: Vec<u64>,
}

/// Return the isolated mirror ref name for a fetched pull request head.
pub fn pr_head_ref(pr_number: u64) -> String {
    format!("refs/supremal/pull/{pr_number}/head")
}

/// Result of a trial merge using `git merge-tree --write-tree` (never `--quiet`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrialMergeResult {
    pub clean: bool,
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
}

/// Outcome of a trial merge that exports a clean merged tree as a plain
/// read-only data directory while retaining its scratch object directory
/// and disposable lease.
pub enum MaterializedMerge {
    /// Merge succeeded cleanly and the merged tree was exported read-only.
    Clean(ExportedTreeGuard),
    /// Merge had conflicts; scratch objects were already cleaned up.
    Conflict {
        tree_oid: Option<String>,
        conflict_paths: Vec<String>,
    },
}

/// RAII guard for a plain, read-only exported tree directory backed by a
/// scratch object directory and disposable mirror lease.
///
/// Dropping this guard removes both the exported files and the scratch object
/// directory and releases the disposable lease.
pub struct ExportedTreeGuard {
    path: PathBuf,
    tree_oid: String,
    _scratch: ScratchGuard,
}

impl ExportedTreeGuard {
    /// Path to the plain, read-only exported `{tree}` directory (no `.git` or hooks).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The Git tree OID that was exported.
    pub fn tree_oid(&self) -> &str {
        &self.tree_oid
    }
}

/// A managed bare mirror plus its isolated worktree and scratch directories.
pub struct ManagedMirror {
    data_dir: PathBuf,
    mirror_dir: PathBuf,
    worktrees_dir: PathBuf,
    scratch_dir: PathBuf,
}

impl ManagedMirror {
    /// Open or create a managed bare mirror under `data_dir` for `repo_id`,
    /// borrowing objects from a local `source_repo` without modifying it.
    pub fn ensure_from_local(
        data_dir: impl AsRef<Path>,
        repo_id: &str,
        source_repo: impl AsRef<Path>,
    ) -> Result<Self, GitError> {
        validate_safe_name("repo_id", repo_id)?;
        let data_dir = std::path::absolute(data_dir)?;
        let mirror_dir = data_dir.join("mirrors").join(format!("{repo_id}.git"));
        let worktrees_dir = data_dir.join("worktrees").join(repo_id);
        let scratch_dir = data_dir.join("scratch").join(repo_id);

        fs::create_dir_all(data_dir.join("mirrors"))?;
        fs::create_dir_all(&worktrees_dir)?;
        fs::create_dir_all(&scratch_dir)?;

        let source_repo = std::path::absolute(source_repo)?;
        let setup_lock = open_lock_file(&mirror_dir.with_extension("setup.lock"))?;
        setup_lock.lock()?;
        if !is_bare_mirror(&mirror_dir)? {
            // Read the source's object directory read-only so we can borrow objects
            // via alternates without touching the source clone.
            let common_dir = resolve_common_dir(&source_repo)?;
            let source_objects = common_dir.join("objects");
            remove_dir_force(&mirror_dir)?;

            let out = run_git(
                None,
                &[
                    "clone",
                    "--mirror",
                    "--no-hardlinks",
                    "--reference-if-able",
                    &source_repo.to_string_lossy(),
                    "--",
                    &source_repo.to_string_lossy(),
                    &mirror_dir.to_string_lossy(),
                ],
                None,
                true,
            )?;
            if !out.status.success() {
                return Err(GitError::CommandFailed {
                    args: vec!["clone".to_owned(), "--mirror".to_owned()],
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                });
            }

            // Ensure alternates points to the source's object dir if not already set.
            let alternates = mirror_dir.join("objects").join("info").join("alternates");
            if !alternates.exists() && source_objects.exists() {
                fs::create_dir_all(mirror_dir.join("objects").join("info"))?;
                fs::write(
                    &alternates,
                    format!("{}\n", source_objects.to_string_lossy()),
                )?;
            }
        } else {
            let out = run_git(
                Some(&mirror_dir),
                &[
                    "fetch",
                    "--prune",
                    "--no-auto-maintenance",
                    "--",
                    &source_repo.to_string_lossy(),
                    "+refs/*:refs/*",
                    "^refs/supremal/*",
                ],
                None,
                false,
            )?;
            if !out.status.success() {
                return Err(GitError::CommandFailed {
                    args: vec!["fetch".to_owned()],
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                });
            }
        }

        let mirror = Self {
            data_dir,
            mirror_dir,
            worktrees_dir,
            scratch_dir,
        };
        mirror.cleanup_stale()?;
        Ok(mirror)
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn mirror_dir(&self) -> &Path {
        &self.mirror_dir
    }

    pub fn worktrees_dir(&self) -> &Path {
        &self.worktrees_dir
    }

    pub fn scratch_dir(&self) -> &Path {
        &self.scratch_dir
    }

    /// Remove any leftover disposable worktrees or scratch object directories
    /// left behind by a previous crash, and prune Git's worktree metadata.
    pub fn cleanup_stale(&self) -> Result<(), GitError> {
        let lease = self.open_disposable_lease()?;
        match lease.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Ok(()),
            Err(fs::TryLockError::Error(err)) => return Err(err.into()),
        }
        remove_children(&self.worktrees_dir)?;
        remove_children(&self.scratch_dir)?;
        let _ = run_git(Some(&self.mirror_dir), &["worktree", "prune"], None, false);
        Ok(())
    }

    pub(crate) fn open_disposable_lease(&self) -> Result<fs::File, GitError> {
        open_lock_file(&self.mirror_dir.with_extension("disposable.lock"))
    }

    /// Create a detached, disposable worktree checked out at `commit`.
    /// The directory is automatically removed when the returned guard drops.
    pub fn create_worktree(&self, commit: &str) -> Result<WorktreeGuard, GitError> {
        validate_safe_rev("commit", commit)?;
        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let path = self
            .worktrees_dir
            .join(format!("wt-{}-{id}", std::process::id()));

        let out = run_git(
            Some(&self.mirror_dir),
            &[
                "worktree",
                "add",
                "--detach",
                "--",
                &path.to_string_lossy(),
                commit,
            ],
            None,
            false,
        )?;
        if !out.status.success() {
            let _ = remove_dir_force(&path);
            return Err(GitError::CommandFailed {
                args: vec!["worktree".to_owned(), "add".to_owned(), commit.to_owned()],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }

        Ok(WorktreeGuard {
            mirror_dir: self.mirror_dir.clone(),
            path,
            _lease: lease,
        })
    }

    /// Run a trial merge in a temporary scratch object directory using
    /// `git merge-tree --write-tree --name-only --no-messages -z` (never `--quiet`).
    ///
    /// Handles filenames that differ only by case even on Windows because it
    /// operates on Git trees instead of checking files out onto disk.
    pub fn trial_merge(&self, base: &str, head: &str) -> Result<TrialMergeResult, GitError> {
        validate_safe_rev("base", base)?;
        validate_safe_rev("head", head)?;

        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let scratch = self
            .scratch_dir
            .join(format!("merge-{}-{id}", std::process::id()));
        fs::create_dir_all(&scratch)?;
        let _guard = ScratchGuard {
            path: scratch.clone(),
            _lease: Some(lease),
        };

        let objects_dir = self.mirror_dir.join("objects");
        let out = run_git(
            Some(&self.mirror_dir),
            &[
                "merge-tree",
                "--write-tree",
                "--name-only",
                "--no-messages",
                "-z",
                base,
                head,
            ],
            Some((&scratch, &objects_dir)),
            false,
        )?;

        match out.status.code() {
            Some(code @ (0 | 1)) => {
                let mut fields = out.stdout.split(|byte| *byte == 0);
                let tree_oid = fields
                    .next()
                    .filter(|tree| !tree.is_empty())
                    .map(|tree| String::from_utf8_lossy(tree).into_owned());
                let conflict_paths = fields
                    .take_while(|path| !path.is_empty())
                    .map(|path| String::from_utf8_lossy(path).into_owned())
                    .collect();
                Ok(TrialMergeResult {
                    clean: code == 0,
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

    /// Run a trial merge in a temporary scratch object directory and, if clean,
    /// export the resulting tree OID as plain read-only files (no `.git`
    /// directory or Git hooks) while retaining the [`ScratchGuard`] and
    /// disposable mirror lease until the returned [`ExportedTreeGuard`] drops.
    pub fn trial_merge_export(
        &self,
        base: &str,
        head: &str,
    ) -> Result<MaterializedMerge, GitError> {
        validate_safe_rev("base", base)?;
        validate_safe_rev("head", head)?;

        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let scratch_root = self
            .scratch_dir
            .join(format!("export-{}-{id}", std::process::id()));
        let scratch_objects = scratch_root.join("objects");
        let tree_dir = scratch_root.join("tree");
        fs::create_dir_all(&scratch_objects)?;
        let guard = ScratchGuard {
            path: scratch_root.clone(),
            _lease: Some(lease),
        };

        let objects_dir = self.mirror_dir.join("objects");
        let out = run_git(
            Some(&self.mirror_dir),
            &[
                "merge-tree",
                "--write-tree",
                "--name-only",
                "--no-messages",
                base,
                head,
            ],
            Some((&scratch_objects, &objects_dir)),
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
                    .map(ToOwned::to_owned)
                else {
                    return Err(GitError::CommandFailed {
                        args: vec!["merge-tree".to_owned(), base.to_owned(), head.to_owned()],
                        stderr: String::from("merge-tree returned exit 0 with no tree OID"),
                    });
                };
                export_tree_plain_readonly(
                    &self.mirror_dir,
                    &scratch_objects,
                    &objects_dir,
                    &tree_oid,
                    &tree_dir,
                )?;
                Ok(MaterializedMerge::Clean(ExportedTreeGuard {
                    path: tree_dir,
                    tree_oid,
                    _scratch: guard,
                }))
            }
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
                Ok(MaterializedMerge::Conflict {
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

    /// Export a single commit or tree OID from the mirror as plain read-only
    /// files (no `.git` directory or Git hooks).
    pub fn export_tree(&self, rev: &str) -> Result<ExportedTreeGuard, GitError> {
        validate_safe_rev("rev", rev)?;
        let tree_oid = self.rev_parse(&format!("{rev}^{{tree}}"))?;

        let lease = self.open_disposable_lease()?;
        lease.lock_shared()?;
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let scratch_root = self
            .scratch_dir
            .join(format!("tree-{}-{id}", std::process::id()));
        let scratch_objects = scratch_root.join("objects");
        let tree_dir = scratch_root.join("tree");
        fs::create_dir_all(&scratch_objects)?;
        let guard = ScratchGuard {
            path: scratch_root,
            _lease: Some(lease),
        };

        let objects_dir = self.mirror_dir.join("objects");
        export_tree_plain_readonly(
            &self.mirror_dir,
            &scratch_objects,
            &objects_dir,
            &tree_oid,
            &tree_dir,
        )?;
        Ok(ExportedTreeGuard {
            path: tree_dir,
            tree_oid,
            _scratch: guard,
        })
    }

    /// Read a blob at `repo_path` from `rev` inside the mirror.
    /// Returns `Ok(None)` if the path does not exist in `rev`.
    pub fn read_blob(&self, rev: &str, repo_path: &str) -> Result<Option<Vec<u8>>, GitError> {
        validate_safe_rev("rev", rev)?;
        let normalized = validate_safe_repo_path(repo_path)?;
        let spec = format!("{rev}:{normalized}");
        let out = run_git(
            Some(&self.mirror_dir),
            &["cat-file", "-e", &spec],
            None,
            false,
        )?;
        if !out.status.success() {
            return Ok(None);
        }
        let cat = run_git(
            Some(&self.mirror_dir),
            &["cat-file", "blob", &spec],
            None,
            false,
        )?;
        if !cat.status.success() {
            return Err(GitError::CommandFailed {
                args: vec!["cat-file".to_owned(), "blob".to_owned(), spec],
                stderr: String::from_utf8_lossy(&cat.stderr).into_owned(),
            });
        }
        Ok(Some(cat.stdout))
    }

    /// List repository-relative paths changed by `head` relative to `base`
    /// using three-dot diff (`base...head`), falling back to two-dot diff-tree
    /// if histories are unrelated.
    pub fn changed_paths(&self, base: &str, head: &str) -> Result<Vec<String>, GitError> {
        validate_safe_rev("base", base)?;
        validate_safe_rev("head", head)?;
        let range = format!("{base}...{head}");
        let out = run_git(
            Some(&self.mirror_dir),
            &["diff", "--name-only", &range, "--"],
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
                    "-r",
                    base,
                    head,
                ],
                None,
                false,
            )?;
            if !fallback.status.success() {
                return Err(GitError::CommandFailed {
                    args: vec![
                        "diff".to_owned(),
                        "--name-only".to_owned(),
                        base.to_owned(),
                        head.to_owned(),
                    ],
                    stderr: String::from_utf8_lossy(&fallback.stderr).into_owned(),
                });
            }
            fallback
        };

        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|p| {
                let normalized = p.replace('\\', "/");
                normalized
                    .strip_prefix("./")
                    .unwrap_or(&normalized)
                    .to_owned()
            })
            .collect())
    }

    /// Resolve a ref or commit OID inside the mirror without modifying any repo.
    pub fn rev_parse(&self, rev: &str) -> Result<String, GitError> {
        validate_safe_rev("rev", rev)?;
        let out = run_git(
            Some(&self.mirror_dir),
            &["rev-parse", "--verify", "--end-of-options", rev],
            None,
            false,
        )?;
        if !out.status.success() {
            return Err(GitError::CommandFailed {
                args: vec!["rev-parse".to_owned(), rev.to_owned()],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
    }

    /// Fetch remote pull request head refs (`refs/pull/<n>/head`) into the mirror's
    /// isolated `refs/supremal/pull/<n>/head` namespace without touching the user's
    /// local checkout.
    ///
    /// Returns the resolved commit OID for every fetched PR and explicitly lists
    /// any PR numbers whose `refs/pull/<n>/head` ref was absent on the remote.
    /// Authentication, network, or other non-missing-ref fetch errors are returned
    /// directly as [`GitError::CommandFailed`].
    pub fn fetch_remote_pr_heads(
        &self,
        remote: &str,
        pr_numbers: &[u64],
        auth: &RemoteAuth,
    ) -> Result<PrHeadFetchResult, GitError> {
        validate_safe_remote(remote)?;
        if pr_numbers.is_empty() {
            return Ok(PrHeadFetchResult::default());
        }

        let unique_prs: BTreeSet<u64> = pr_numbers.iter().copied().collect();
        let setup_lock = open_lock_file(&self.mirror_dir.with_extension("setup.lock"))?;
        setup_lock.lock()?;

        let refspecs: Vec<String> = unique_prs
            .iter()
            .map(|pr| format!("+refs/pull/{pr}/head:{}", pr_head_ref(*pr)))
            .collect();
        let out = self.run_pr_fetch(remote, &refspecs, auth)?;

        if out.status.success() {
            let mut result = PrHeadFetchResult::default();
            for &pr in &unique_prs {
                let ref_name = pr_head_ref(pr);
                match self.rev_parse(&ref_name) {
                    Ok(oid) => {
                        result.fetched.insert(pr, oid);
                    }
                    Err(_) => {
                        result.missing.push(pr);
                    }
                }
            }
            return Ok(result);
        }

        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if !is_missing_remote_ref_error(&stderr) {
            return Err(GitError::CommandFailed {
                args: vec!["fetch".to_owned()],
                stderr,
            });
        }

        if unique_prs.len() == 1 {
            let pr = *unique_prs.iter().next().expect("checked non-empty");
            self.delete_pr_head_ref(pr);
            return Ok(PrHeadFetchResult {
                fetched: BTreeMap::new(),
                missing: vec![pr],
            });
        }

        let mut result = PrHeadFetchResult::default();
        for &pr in &unique_prs {
            let ref_name = pr_head_ref(pr);
            let refspec = format!("+refs/pull/{pr}/head:{ref_name}");
            let single = self.run_pr_fetch(remote, std::slice::from_ref(&refspec), auth)?;
            if single.status.success() {
                match self.rev_parse(&ref_name) {
                    Ok(oid) => {
                        result.fetched.insert(pr, oid);
                    }
                    Err(_) => {
                        result.missing.push(pr);
                    }
                }
            } else {
                let single_stderr = String::from_utf8_lossy(&single.stderr).into_owned();
                if is_missing_remote_ref_error(&single_stderr) {
                    self.delete_pr_head_ref(pr);
                    result.missing.push(pr);
                } else {
                    return Err(GitError::CommandFailed {
                        args: vec!["fetch".to_owned()],
                        stderr: single_stderr,
                    });
                }
            }
        }
        Ok(result)
    }

    fn run_pr_fetch(
        &self,
        remote: &str,
        refspecs: &[String],
        auth: &RemoteAuth,
    ) -> Result<Output, GitError> {
        let mut args = Vec::with_capacity(5 + refspecs.len());
        args.extend(["fetch", "--no-tags", "--no-auto-maintenance", "--", remote]);
        args.extend(refspecs.iter().map(String::as_str));
        let mut cmd = safe_git_command_with_auth(Some(&self.mirror_dir), &args, None, auth);
        cmd.env("LC_ALL", "C");
        cmd.output().map_err(GitError::from)
    }

    fn delete_pr_head_ref(&self, pr_number: u64) {
        let ref_name = pr_head_ref(pr_number);
        let _ = run_git(
            Some(&self.mirror_dir),
            &["update-ref", "-d", &ref_name],
            None,
            false,
        );
    }
}

/// RAII guard for a detached, disposable Git worktree.
pub struct WorktreeGuard {
    mirror_dir: PathBuf,
    path: PathBuf,
    _lease: fs::File,
}

impl WorktreeGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WorktreeGuard {
    fn drop(&mut self) {
        let _ = run_git(
            Some(&self.mirror_dir),
            &[
                "worktree",
                "remove",
                "--force",
                "--",
                &self.path.to_string_lossy(),
            ],
            None,
            false,
        );
        let _ = remove_dir_force(&self.path);
        let _ = run_git(Some(&self.mirror_dir), &["worktree", "prune"], None, false);
    }
}

pub(crate) struct ScratchGuard {
    pub(crate) path: PathBuf,
    pub(crate) _lease: Option<fs::File>,
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = remove_dir_force(&self.path);
    }
}

fn open_lock_file(path: &Path) -> Result<fs::File, GitError> {
    Ok(fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(path)?)
}

fn is_bare_mirror(path: &Path) -> Result<bool, GitError> {
    if !path.exists() {
        return Ok(false);
    }
    let out = run_git(
        None,
        &[
            "--git-dir",
            &path.to_string_lossy(),
            "rev-parse",
            "--is-bare-repository",
        ],
        None,
        false,
    )?;
    Ok(out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true")
}

fn resolve_common_dir(repo: &Path) -> Result<PathBuf, GitError> {
    let out = run_git(
        Some(repo),
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
        None,
        false,
    )?;
    if !out.status.success() {
        return Err(GitError::CommandFailed {
            args: vec!["rev-parse".to_owned(), "--git-common-dir".to_owned()],
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        });
    }
    Ok(PathBuf::from(String::from_utf8_lossy(&out.stdout).trim()))
}

fn null_device() -> &'static str {
    if cfg!(windows) { "NUL" } else { "/dev/null" }
}

/// Build a hardened `git` command with hooks, filters, external diff tools,
/// fsmonitor, and submodule recursion disabled, and credentials stripped unless
/// `allow_credentials` is true.
pub fn safe_git_command(
    cwd: Option<&Path>,
    args: &[&str],
    scratch_objects: Option<(&Path, &Path)>,
    allow_credentials: bool,
) -> Command {
    let auth = if allow_credentials {
        RemoteAuth::InheritEnv
    } else {
        RemoteAuth::Anonymous
    };
    safe_git_command_with_auth(cwd, args, scratch_objects, &auth)
}

/// Build a hardened `git` command with hooks, filters, external diff tools,
/// fsmonitor, submodule recursion, and global/system Git config disabled, while
/// applying scoped authentication according to `auth`.
pub fn safe_git_command_with_auth(
    cwd: Option<&Path>,
    args: &[&str],
    scratch_objects: Option<(&Path, &Path)>,
    auth: &RemoteAuth,
) -> Command {
    let mut cmd = Command::new("git");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args([
        "-c",
        &format!("core.hooksPath={}", null_device()),
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.untrackedCache=false",
        "-c",
        "core.autocrlf=false",
        "-c",
        "core.longpaths=true",
        "-c",
        "diff.external=",
        "-c",
        "diff.tool=",
        "-c",
        "merge.tool=",
        "-c",
        "filter.lfs.clean=",
        "-c",
        "filter.lfs.smudge=",
        "-c",
        "filter.lfs.process=",
        "-c",
        "submodule.recurse=false",
        "-c",
        "credential.helper=",
    ]);
    if matches!(auth, RemoteAuth::GhCli { .. }) {
        cmd.args(["-c", "credential.helper=!gh auth git-credential"]);
    }
    cmd.args(args);

    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", null_device());
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env_remove("GIT_DIR");
    cmd.env_remove("GIT_WORK_TREE");

    match auth {
        RemoteAuth::Anonymous => {
            cmd.env_remove("GH_TOKEN");
            cmd.env_remove("GITHUB_TOKEN");
            cmd.env_remove("GH_CONFIG_DIR");
            cmd.env_remove("GIT_ASKPASS");
            cmd.env_remove("SSH_ASKPASS");
        }
        RemoteAuth::InheritEnv => {}
        RemoteAuth::GhCli { config_dir } => {
            cmd.env_remove("GIT_ASKPASS");
            cmd.env_remove("SSH_ASKPASS");
            if let Some(dir) = config_dir {
                cmd.env("GH_CONFIG_DIR", dir);
                cmd.env_remove("GH_TOKEN");
                cmd.env_remove("GITHUB_TOKEN");
            }
        }
    }

    if let Some((scratch, alternate)) = scratch_objects {
        cmd.env("GIT_OBJECT_DIRECTORY", scratch);
        cmd.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alternate);
    }

    cmd
}

pub(crate) fn run_git(
    cwd: Option<&Path>,
    args: &[&str],
    scratch_objects: Option<(&Path, &Path)>,
    allow_credentials: bool,
) -> Result<Output, GitError> {
    safe_git_command(cwd, args, scratch_objects, allow_credentials)
        .output()
        .map_err(GitError::from)
}

fn validate_safe_name(field: &str, value: &str) -> Result<(), GitError> {
    if value.is_empty()
        || value.starts_with('-')
        || value.contains('/')
        || value.contains('\\')
        || value.contains("..")
    {
        return Err(GitError::InvalidArg(format!(
            "{field} must be a single safe path segment"
        )));
    }
    Ok(())
}

pub(crate) fn validate_safe_rev(field: &str, value: &str) -> Result<(), GitError> {
    if value.is_empty() || value.starts_with('-') || value.contains('\0') {
        return Err(GitError::InvalidArg(format!(
            "{field} must not be empty or start with '-'"
        )));
    }
    Ok(())
}

fn validate_safe_repo_path(path: &str) -> Result<String, GitError> {
    let trimmed = path.trim().replace('\\', "/");
    let stripped = trimmed.strip_prefix("./").unwrap_or(&trimmed);
    if stripped.is_empty()
        || stripped.starts_with('/')
        || stripped.starts_with('-')
        || stripped.contains('\0')
        || stripped.split('/').any(|seg| seg == "..")
    {
        return Err(GitError::InvalidArg(format!(
            "repo path must be a safe relative path: {path}"
        )));
    }
    Ok(stripped.to_owned())
}

fn validate_safe_remote(remote: &str) -> Result<(), GitError> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.contains('\0')
        || remote.contains('\n')
        || remote.contains('\r')
    {
        return Err(GitError::InvalidArg(
            "remote must not be empty, start with '-', or contain control characters".to_owned(),
        ));
    }
    Ok(())
}

fn is_missing_remote_ref_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("couldn't find remote ref") || lower.contains("not our ref")
}

fn export_tree_plain_readonly(
    mirror_dir: &Path,
    scratch_objects: &Path,
    mirror_objects: &Path,
    tree_oid: &str,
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
        &["read-tree", tree_oid],
        Some((scratch_objects, mirror_objects)),
        false,
    );
    read_tree.env("GIT_INDEX_FILE", &index_file);
    let read_out = read_tree.output()?;
    if !read_out.status.success() {
        let _ = fs::remove_file(&index_file);
        return Err(GitError::CommandFailed {
            args: vec!["read-tree".to_owned(), tree_oid.to_owned()],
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

    // Strip any accidental `.git` directory or file if a tree contained one.
    let dot_git = dest_dir.join(".git");
    if dot_git.is_dir() {
        remove_dir_force(&dot_git)?;
    } else if dot_git.exists() {
        let _ = fs::remove_file(&dot_git);
    }

    set_readonly_recursive(dest_dir)?;
    Ok(())
}

fn set_readonly_recursive(path: &Path) -> Result<(), GitError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            set_readonly_recursive(&entry.path())?;
        }
        #[cfg(unix)]
        {
            let mut perms = meta.permissions();
            perms.set_readonly(true);
            fs::set_permissions(path, perms)?;
        }
    } else {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)?;
    }
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_non_unix(path: &Path, meta: &fs::Metadata) {
    let mut perms = meta.permissions();
    if perms.readonly() {
        perms.set_readonly(false);
        let _ = fs::set_permissions(path, perms);
    }
}

fn make_writable_recursive(path: &Path) -> Result<(), GitError> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    if meta.is_dir() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if mode & 0o700 != 0o700 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
            }
        }
        #[cfg(not(unix))]
        clear_readonly_non_unix(path, &meta);
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                let _ = make_writable_recursive(&entry.path());
            }
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode();
            if mode & 0o600 != 0o600 {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o600));
            }
        }
        #[cfg(not(unix))]
        clear_readonly_non_unix(path, &meta);
    }
    Ok(())
}

fn remove_children(dir: &Path) -> Result<(), GitError> {
    if !dir.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            remove_dir_force(&path)?;
        } else {
            let _ = make_writable_recursive(&path);
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

pub(crate) fn remove_dir_force(path: &Path) -> Result<(), GitError> {
    if !path.exists() {
        return Ok(());
    }
    make_writable_recursive(path)?;
    fs::remove_dir_all(path)?;
    Ok(())
}
