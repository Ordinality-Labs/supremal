//! Safe, isolated Git mirrors, disposable worktrees, and scratch trial merges.
//!
//! All Git invocations disable hooks, filters, external diff tools, fsmonitor,
//! and submodule recursion, and strip credentials except when fetching.

pub mod derived;
mod open_rehearsal;
pub use open_rehearsal::{
    CacheKey, Comparison, Coverage, LandingComparison, MergeKind, Rehearsal, RehearsalCache,
    RehearsalError, RehearsalLimits, local_heads, rehearse, resolve_commits, share_history,
};

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod rehearsal;
pub mod sandbox;
pub use rehearsal::{QueuedHead, TrunkCheckCommand};

pub(crate) static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);
const LAST_REFRESHED_FILE: &str = "supremal-last-refreshed-at-ms";

/// Errors returned by [`ManagedMirror`] operations.
#[derive(Debug)]
pub enum GitError {
    /// A caller-supplied repository ID, ref, or OID failed safety validation.
    InvalidArg(String),
    /// No valid bare mirror exists at the expected path.
    MirrorNotFound(PathBuf),
    /// A `git` invocation exited with a non-zero status.
    CommandFailed { args: Vec<String>, stderr: String },
    /// Filesystem I/O failed while managing mirrors, worktrees, or scratch dirs.
    Io(std::io::Error),
}

impl fmt::Display for GitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArg(msg) => write!(f, "invalid Git argument: {msg}"),
            Self::MirrorNotFound(path) => {
                write!(f, "managed mirror not found at {}", path.display())
            }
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

        write_last_refreshed_at_ms(&mirror_dir, current_unix_ms())?;

        let mirror = Self {
            data_dir,
            mirror_dir,
            worktrees_dir,
            scratch_dir,
        };
        mirror.cleanup_stale()?;
        Ok(mirror)
    }

    /// Open an existing managed bare mirror under `data_dir` for `repo_id`
    /// without acquiring write locks, running `git fetch`, or creating directories.
    pub fn open_existing(data_dir: impl AsRef<Path>, repo_id: &str) -> Result<Self, GitError> {
        validate_safe_name("repo_id", repo_id)?;
        let data_dir = std::path::absolute(data_dir)?;
        let mirror_dir = data_dir.join("mirrors").join(format!("{repo_id}.git"));
        let worktrees_dir = data_dir.join("worktrees").join(repo_id);
        let scratch_dir = data_dir.join("scratch").join(repo_id);

        if !is_bare_mirror(&mirror_dir)? {
            return Err(GitError::MirrorNotFound(mirror_dir));
        }

        Ok(Self {
            data_dir,
            mirror_dir,
            worktrees_dir,
            scratch_dir,
        })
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

    /// Return the Unix epoch timestamp in milliseconds of the last successful sync,
    /// or `None` if no timestamp has been recorded yet.
    pub fn last_refreshed_at_ms(&self) -> Option<u64> {
        read_last_refreshed_at_ms(&self.mirror_dir)
    }

    /// Return the elapsed time since the last successful sync using the system clock,
    /// or `None` if no timestamp has been recorded yet.
    pub fn refresh_age(&self) -> Option<Duration> {
        self.refresh_age_at(current_unix_ms())
    }

    /// Return the elapsed time since the last successful sync relative to `now_ms`,
    /// saturating at [`Duration::ZERO`] if `now_ms` precedes the recorded timestamp.
    pub fn refresh_age_at(&self, now_ms: u64) -> Option<Duration> {
        let refreshed_at_ms = self.last_refreshed_at_ms()?;
        Some(Duration::from_millis(
            now_ms.saturating_sub(refreshed_at_ms),
        ))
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
    /// `git merge-tree --write-tree --name-only --no-messages` (never `--quiet`).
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
                base,
                head,
            ],
            Some((&scratch, &objects_dir)),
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

#[allow(clippy::disallowed_methods)] // Real wall-clock time is persisted for mirror cache age; refresh_age_at supports deterministic tests.
fn current_unix_ms() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn write_last_refreshed_at_ms(mirror_dir: &Path, timestamp_ms: u64) -> Result<(), GitError> {
    let target = mirror_dir.join(LAST_REFRESHED_FILE);
    let temp_id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let temp = mirror_dir.join(format!(
        ".{LAST_REFRESHED_FILE}.{}.{temp_id}.tmp",
        std::process::id()
    ));
    if let Err(err) = fs::write(&temp, format!("{timestamp_ms}\n")) {
        let _ = fs::remove_file(&temp);
        return Err(err.into());
    }
    if let Err(err) = fs::rename(&temp, &target) {
        let _ = fs::remove_file(&temp);
        return Err(err.into());
    }
    Ok(())
}

fn read_last_refreshed_at_ms(mirror_dir: &Path) -> Option<u64> {
    let raw = fs::read_to_string(mirror_dir.join(LAST_REFRESHED_FILE)).ok()?;
    raw.trim().parse::<u64>().ok()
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
    cmd.args(args);

    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env("GIT_CONFIG_GLOBAL", null_device());
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env_remove("GIT_DIR");
    cmd.env_remove("GIT_WORK_TREE");

    if !allow_credentials {
        cmd.env_remove("GH_TOKEN");
        cmd.env_remove("GITHUB_TOKEN");
        cmd.env_remove("GIT_ASKPASS");
        cmd.env_remove("SSH_ASKPASS");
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
