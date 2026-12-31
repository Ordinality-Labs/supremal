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
pub mod repair;
pub use repair::{OpenPrHead, RepairSearchResult};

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

    /// Return true if `rev` resolves to a commit object currently present in
    /// the managed bare mirror.
    pub fn has_commit(&self, rev: &str) -> Result<bool, GitError> {
        validate_safe_rev("rev", rev)?;
        let commit_rev = format!("{rev}^{{commit}}");
        let out = run_git(
            Some(&self.mirror_dir),
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "--end-of-options",
                &commit_rev,
            ],
            None,
            false,
        )?;
        Ok(out.status.success())
    }

    /// Compute the sorted, deduplicated list of normalized repository-relative
    /// paths changed by `head` relative to its merge base with `base`.
    ///
    /// Runs read-only against the bare mirror with credentials stripped, uses
    /// NUL-delimited output (`-z`) so paths with spaces or special characters
    /// parse without quoting errors, and includes both old and new paths when
    /// a file is renamed or copied.
    pub fn changed_files(&self, base: &str, head: &str) -> Result<Vec<String>, GitError> {
        validate_safe_rev("base", base)?;
        validate_safe_rev("head", head)?;

        let base_oid = self.rev_parse(base)?;
        let head_oid = self.rev_parse(head)?;

        let merge_base_out = run_git(
            Some(&self.mirror_dir),
            &["merge-base", &base_oid, &head_oid],
            None,
            false,
        )?;
        let diff_base = if merge_base_out.status.success() {
            String::from_utf8_lossy(&merge_base_out.stdout)
                .trim()
                .to_owned()
        } else if merge_base_out.status.code() == Some(1) && merge_base_out.stderr.is_empty() {
            // Unrelated histories have no common ancestor; fall back to diffing
            // directly from `base_oid` to `head_oid`.
            base_oid
        } else {
            return Err(GitError::CommandFailed {
                args: vec!["merge-base".to_owned(), base.to_owned(), head.to_owned()],
                stderr: String::from_utf8_lossy(&merge_base_out.stderr).into_owned(),
            });
        };

        let diff_out = run_git(
            Some(&self.mirror_dir),
            &[
                "diff-tree",
                "--no-commit-id",
                "-r",
                "-M",
                "-z",
                "--name-status",
                &diff_base,
                &head_oid,
            ],
            None,
            false,
        )?;
        if !diff_out.status.success() {
            return Err(GitError::CommandFailed {
                args: vec![
                    "diff-tree".to_owned(),
                    "--name-status".to_owned(),
                    diff_base,
                    head_oid,
                ],
                stderr: String::from_utf8_lossy(&diff_out.stderr).into_owned(),
            });
        }

        Ok(parse_name_status_z(&diff_out.stdout))
    }

    /// Fetch a single ref from `remote` into `local_ref` inside the bare
    /// mirror without modifying the user's source checkout.
    ///
    /// This is the only operation that permits Git credentials via
    /// `safe_git_command`.
    pub fn fetch_ref(
        &self,
        remote: &str,
        remote_ref: &str,
        local_ref: &str,
    ) -> Result<String, GitError> {
        validate_safe_remote(remote)?;
        validate_safe_ref("remote_ref", remote_ref)?;
        validate_safe_ref("local_ref", local_ref)?;

        let refspec = format!("+{remote_ref}:{local_ref}");
        let out = run_git(
            Some(&self.mirror_dir),
            &[
                "fetch",
                "--no-tags",
                "--no-auto-maintenance",
                "--",
                remote,
                &refspec,
            ],
            None,
            true,
        )?;
        if !out.status.success() {
            return Err(GitError::CommandFailed {
                args: vec!["fetch".to_owned(), remote.to_owned(), refspec],
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            });
        }

        self.rev_parse(local_ref)
    }

    /// Fetch a pull request head ref (`refs/pull/<pr_number>/head`) from
    /// `remote` into the managed bare mirror.
    pub fn fetch_pull_request_head(
        &self,
        remote: &str,
        pr_number: u64,
    ) -> Result<String, GitError> {
        if pr_number == 0 {
            return Err(GitError::InvalidArg(
                "pr_number must be greater than zero".to_owned(),
            ));
        }
        let ref_name = format!("refs/pull/{pr_number}/head");
        self.fetch_ref(remote, &ref_name, &ref_name)
    }

    /// Ensure a pull request head commit is present in the bare mirror.
    ///
    /// If `expected_oid` is provided and already exists locally, returns its
    /// resolved OID without invoking `git fetch` (works offline). Otherwise
    /// fetches `refs/pull/<pr_number>/head` from `remote`.
    pub fn ensure_pull_request_head(
        &self,
        remote: &str,
        pr_number: u64,
        expected_oid: Option<&str>,
    ) -> Result<String, GitError> {
        if let Some(oid) = expected_oid {
            validate_safe_rev("expected_oid", oid)?;
            if self.has_commit(oid)? {
                return self.rev_parse(oid);
            }
        }

        let fetched_oid = self.fetch_pull_request_head(remote, pr_number)?;
        if let Some(oid) = expected_oid {
            if self.has_commit(oid)? {
                return self.rev_parse(oid);
            }
            return Err(GitError::CommandFailed {
                args: vec![
                    "fetch".to_owned(),
                    remote.to_owned(),
                    format!("refs/pull/{pr_number}/head"),
                ],
                stderr: format!(
                    "fetched refs/pull/{pr_number}/head ({fetched_oid}), but expected commit {oid} is not present"
                ),
            });
        }

        Ok(fetched_oid)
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

fn validate_safe_ref(field: &str, value: &str) -> Result<(), GitError> {
    if !value.starts_with("refs/")
        || value.ends_with('/')
        || value.ends_with(".lock")
        || value.contains('\0')
        || value.contains("..")
        || value.contains("//")
        || value.contains(':')
        || value.contains("@{")
        || value.contains('\\')
        || value.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '~' | '^' | '?' | '*' | '[')
        })
    {
        return Err(GitError::InvalidArg(format!(
            "{field} must be a safe qualified refs/* name"
        )));
    }
    Ok(())
}

/// Parse NUL-delimited output from `git diff-tree -r -M -z --name-status` into
/// a sorted, deduplicated list of normalized repository-relative paths.
///
/// For renames (`R*`) and copies (`C*`), both the old path and the new path are
/// included so callers matching failing files catch moves and replacements.
pub(crate) fn parse_name_status_z(bytes: &[u8]) -> Vec<String> {
    let mut parts = bytes.split(|&b| b == 0);
    let mut paths = Vec::new();

    while let Some(status_bytes) = parts.next() {
        if status_bytes.is_empty() {
            continue;
        }
        let status = String::from_utf8_lossy(status_bytes);
        if status.starts_with('R') || status.starts_with('C') {
            if let Some(old_bytes) = parts.next() {
                let old_path =
                    forge_core::culprit::normalize_repo_path(&String::from_utf8_lossy(old_bytes));
                if !old_path.is_empty() {
                    paths.push(old_path);
                }
            }
            if let Some(new_bytes) = parts.next() {
                let new_path =
                    forge_core::culprit::normalize_repo_path(&String::from_utf8_lossy(new_bytes));
                if !new_path.is_empty() {
                    paths.push(new_path);
                }
            }
        } else if let Some(path_bytes) = parts.next() {
            let path =
                forge_core::culprit::normalize_repo_path(&String::from_utf8_lossy(path_bytes));
            if !path.is_empty() {
                paths.push(path);
            }
        }
    }

    paths.sort();
    paths.dedup();
    paths
}

fn is_missing_remote_ref_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("couldn't find remote ref") || lower.contains("not our ref")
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
            let _ = fs::remove_file(&path);
        }
    }
    Ok(())
}

pub(crate) fn remove_dir_force(path: &Path) -> Result<(), GitError> {
    if !path.exists() {
        return Ok(());
    }
    fs::remove_dir_all(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_name_status_z_handles_renames_copies_spaces_and_dedups() {
        let raw = b"A\0added file.txt\0M\0src/lib.rs\0D\0old/deleted.rs\0R100\0docs/old name.md\0docs/new name.md\0C095\0src/lib.rs\0src/lib copy.rs\0";
        let paths = parse_name_status_z(raw);
        assert_eq!(
            paths,
            vec![
                "added file.txt",
                "docs/new name.md",
                "docs/old name.md",
                "old/deleted.rs",
                "src/lib copy.rs",
                "src/lib.rs",
            ]
        );
    }

    #[test]
    fn validate_safe_ref_rejects_injection_and_malformed_refs() {
        assert!(validate_safe_ref("ref", "refs/pull/42/head").is_ok());
        assert!(validate_safe_ref("ref", "HEAD").is_err());
        assert!(validate_safe_ref("ref", "--upload-pack=evil").is_err());
        assert!(validate_safe_ref("ref", "refs/pull/42/head:refs/heads/main").is_err());
        assert!(validate_safe_ref("ref", "refs/pull/../heads/main").is_err());
        assert!(validate_safe_ref("ref", "refs/pull/42/head.lock").is_err());
        assert!(validate_safe_ref("ref", "refs/pull/42/head ").is_err());
    }
}
