//! Safe, isolated Git mirrors, disposable worktrees, and scratch trial merges.
//!
//! All Git invocations disable hooks, filters, external diff tools, fsmonitor,
//! and submodule recursion, and strip credentials except when fetching.

pub mod browse;
pub mod derived;
pub mod diff;
pub mod jujutsu;
pub mod mirror;
mod open_rehearsal;
pub mod ordinality;
pub use open_rehearsal::{
    CacheKey, Comparison, Coverage, LandingComparison, MergeKind, Rehearsal, RehearsalCache,
    RehearsalError, RehearsalLimits, local_heads, rehearse, resolve_commits, share_history,
};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod refresh;
pub mod rehearsal;
pub mod sandbox;
pub mod vcs;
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

/// Secret token value held transiently in memory for Git authentication.
///
/// `Debug` is always redacted and `Display` is intentionally not implemented
/// so credentials cannot leak into logs or error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedToken(String);

impl RedactedToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the raw token value for an authenticated Git invocation.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RedactedToken([REDACTED])")
    }
}

/// Environment variables scrubbed in `Anonymous` and scoped authentication modes
/// so ambient forge credentials and askpass/config overrides cannot leak across
/// repositories or accounts.
pub const SCRUBBED_AUTH_ENV_VARS: &[&str] = &[
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "GH_CONFIG_DIR",
    "GITLAB_TOKEN",
    "GL_TOKEN",
    "FORGEJO_TOKEN",
    "GITEA_TOKEN",
    "AZURE_DEVOPS_EXT_PAT",
    "SYSTEM_ACCESSTOKEN",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
];

const INTERNAL_ASKPASS_USERNAME_ENV: &str = "SUPREMAL_GIT_AUTH_USERNAME";
const INTERNAL_ASKPASS_TOKEN_ENV: &str = "SUPREMAL_GIT_AUTH_TOKEN";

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
    /// Authenticate HTTPS fetches with an explicit username and redacted token
    /// delivered through an ephemeral `GIT_ASKPASS` helper.
    BasicToken {
        username: String,
        token: RedactedToken,
    },
}

/// Remote Git ref layout for pull or merge request heads on a forge.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrRefLayout {
    /// GitHub pull request heads (`refs/pull/<n>/head`).
    GitHub,
    /// Forgejo / Gitea pull request heads (`refs/pull/<n>/head`).
    Forgejo,
    /// GitLab merge request heads (`refs/merge-requests/<n>/head`).
    GitLab,
    /// Azure DevOps pull request merge refs (`refs/pull/<n>/merge`).
    AzureDevOpsMerge,
    /// Validated custom layout (`<prefix>/<n>` or `<prefix>/<n>/<suffix>`).
    Custom { prefix: String, suffix: String },
}

impl PrRefLayout {
    /// Construct and validate a [`PrRefLayout::Custom`] ref layout.
    pub fn custom(prefix: impl Into<String>, suffix: impl Into<String>) -> Result<Self, GitError> {
        let layout = Self::Custom {
            prefix: prefix.into(),
            suffix: suffix.into(),
        };
        layout.validate()?;
        Ok(layout)
    }

    /// Validate that this ref layout produces safe Git ref names.
    pub fn validate(&self) -> Result<(), GitError> {
        self.remote_ref(1).map(|_| ())
    }

    /// Format and validate the remote ref name for pull/merge request `pr_number`.
    pub fn remote_ref(&self, pr_number: u64) -> Result<String, GitError> {
        let remote_ref = match self {
            Self::GitHub | Self::Forgejo => format!("refs/pull/{pr_number}/head"),
            Self::GitLab => format!("refs/merge-requests/{pr_number}/head"),
            Self::AzureDevOpsMerge => format!("refs/pull/{pr_number}/merge"),
            Self::Custom { prefix, suffix } => {
                validate_custom_pr_ref_components(prefix, suffix)?;
                let base = prefix.trim_end_matches('/');
                let tail = suffix.trim_start_matches('/');
                if tail.is_empty() {
                    format!("{base}/{pr_number}")
                } else {
                    format!("{base}/{pr_number}/{tail}")
                }
            }
        };
        validate_safe_rev("pr_ref", &remote_ref)?;
        Ok(remote_ref)
    }
}

/// Result of fetching remote pull request heads into `refs/supremal/pull/<n>/head`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrHeadFetchResult {
    /// Successfully fetched pull request numbers mapped to their resolved commit OIDs.
    pub fetched: BTreeMap<u64, String>,
    /// Sorted pull request numbers whose remote PR ref was absent on the remote.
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

    /// Fetch remote pull/merge request refs described by `layout` into the
    /// mirror's isolated `refs/supremal/pull/<n>/head` namespace without
    /// touching the user's local checkout.
    ///
    /// Returns the resolved commit OID for every fetched PR and explicitly lists
    /// any PR numbers whose remote ref was absent on the remote.
    /// Authentication, network, or other non-missing-ref fetch errors are returned
    /// directly as [`GitError::CommandFailed`].
    pub fn fetch_remote_pr_heads(
        &self,
        remote: &str,
        pr_numbers: &[u64],
        layout: &PrRefLayout,
        auth: &RemoteAuth,
    ) -> Result<PrHeadFetchResult, GitError> {
        validate_safe_remote(remote)?;
        layout.validate()?;
        if pr_numbers.is_empty() {
            return Ok(PrHeadFetchResult::default());
        }

        let unique_prs: BTreeSet<u64> = pr_numbers.iter().copied().collect();
        let setup_lock = open_lock_file(&self.mirror_dir.with_extension("setup.lock"))?;
        setup_lock.lock()?;

        let refspecs: Vec<String> = unique_prs
            .iter()
            .map(|pr| Ok(format!("+{}:{}", layout.remote_ref(*pr)?, pr_head_ref(*pr))))
            .collect::<Result<_, GitError>>()?;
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
            let remote_ref = layout.remote_ref(pr)?;
            let refspec = format!("+{remote_ref}:{ref_name}");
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
        let mut cmd = safe_git_command_with_auth(Some(&self.mirror_dir), &args, None, auth)?;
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
        // A process spawned by another thread can briefly inherit this open
        // description before exec closes it. Closing only our handle would
        // leave that copy holding the shared lock after the guard is gone.
        let _ = self._lease.unlock();
    }
}

pub(crate) struct ScratchGuard {
    pub(crate) path: PathBuf,
    pub(crate) _lease: Option<fs::File>,
}

impl Drop for ScratchGuard {
    fn drop(&mut self) {
        let _ = remove_dir_force(&self.path);
        if let Some(lease) = &self._lease {
            let _ = lease.unlock();
        }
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

/// A hardened `git` [`Command`] paired with any ephemeral authentication
/// helper resources that must live until the command finishes.
pub struct SafeGitCommand {
    command: Command,
    _askpass_guard: Option<AskpassGuard>,
}

impl SafeGitCommand {
    pub fn command(&self) -> &Command {
        &self.command
    }

    pub fn command_mut(&mut self) -> &mut Command {
        &mut self.command
    }

    /// Return the path to the ephemeral `GIT_ASKPASS` helper script, if one was
    /// created for this command.
    pub fn askpass_path(&self) -> Option<&Path> {
        self._askpass_guard.as_ref().map(AskpassGuard::path)
    }
}

impl Deref for SafeGitCommand {
    type Target = Command;

    fn deref(&self) -> &Self::Target {
        &self.command
    }
}

impl DerefMut for SafeGitCommand {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.command
    }
}

struct AskpassGuard {
    dir: PathBuf,
    script_path: PathBuf,
}

impl AskpassGuard {
    fn create() -> Result<Self, GitError> {
        let temp_root = std::env::temp_dir();
        let pid = std::process::id();
        let mut dir = None;
        for _ in 0..64 {
            let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = temp_root.join(format!("supremal-askpass-{pid}-{id}"));
            match create_owner_only_dir(&candidate) {
                Ok(()) => {
                    dir = Some(candidate);
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }
        let dir = dir.ok_or_else(|| {
            GitError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique ephemeral askpass directory",
            ))
        })?;

        let script_path = dir.join("askpass.sh");
        if let Err(err) = write_askpass_script(&script_path) {
            let _ = fs::remove_dir_all(&dir);
            return Err(err.into());
        }

        Ok(Self { dir, script_path })
    }

    fn path(&self) -> &Path {
        &self.script_path
    }
}

impl Drop for AskpassGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.script_path);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const ASKPASS_SCRIPT: &[u8] = b"#!/bin/sh\ncase \"$1\" in\n  [Uu]sername*) printf '%s\\n' \"$SUPREMAL_GIT_AUTH_USERNAME\" ;;\n  *) printf '%s\\n' \"$SUPREMAL_GIT_AUTH_TOKEN\" ;;\nesac\n";

fn create_owner_only_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

fn write_askpass_script(path: &Path) -> std::io::Result<()> {
    // On Unix, Git invokes GIT_ASKPASS directly via execve, which requires the
    // owner execute bit (0o700: rwx------, strictly owner-only with zero group
    // or other permissions). No secret is written to the file itself; secrets
    // are passed exclusively through private child-process environment variables.
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o700)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)?;

    file.write_all(ASKPASS_SCRIPT)?;
    file.flush()?;
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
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
        .expect("Anonymous and InheritEnv modes do not create askpass helpers")
        .command
}

/// Build a hardened `git` command with hooks, filters, external diff tools,
/// fsmonitor, submodule recursion, and global/system Git config disabled, while
/// applying scoped authentication according to `auth`.
pub fn safe_git_command_with_auth(
    cwd: Option<&Path>,
    args: &[&str],
    scratch_objects: Option<(&Path, &Path)>,
    auth: &RemoteAuth,
) -> Result<SafeGitCommand, GitError> {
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
        "core.alternateRefsCommand=",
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

    let mut askpass_guard = None;

    match auth {
        RemoteAuth::Anonymous => {
            scrub_auth_env_vars(&mut cmd);
        }
        RemoteAuth::InheritEnv => {}
        RemoteAuth::GhCli { config_dir } => {
            scrub_auth_env_vars(&mut cmd);
            if let Some(dir) = config_dir {
                cmd.env("GH_CONFIG_DIR", dir);
            }
        }
        RemoteAuth::BasicToken { username, token } => {
            validate_basic_token_auth(username, token)?;
            scrub_auth_env_vars(&mut cmd);
            let guard = AskpassGuard::create()?;
            cmd.env("GIT_ASKPASS", guard.path());
            cmd.env(INTERNAL_ASKPASS_USERNAME_ENV, username);
            cmd.env(INTERNAL_ASKPASS_TOKEN_ENV, token.expose());
            askpass_guard = Some(guard);
        }
    }

    if let Some((scratch, alternate)) = scratch_objects {
        cmd.env("GIT_OBJECT_DIRECTORY", scratch);
        cmd.env("GIT_ALTERNATE_OBJECT_DIRECTORIES", alternate);
    }

    Ok(SafeGitCommand {
        command: cmd,
        _askpass_guard: askpass_guard,
    })
}

fn scrub_auth_env_vars(cmd: &mut Command) {
    for var in SCRUBBED_AUTH_ENV_VARS {
        cmd.env_remove(var);
    }
    cmd.env_remove(INTERNAL_ASKPASS_USERNAME_ENV);
    cmd.env_remove(INTERNAL_ASKPASS_TOKEN_ENV);
}

fn validate_basic_token_auth(username: &str, token: &RedactedToken) -> Result<(), GitError> {
    if username.contains(['\0', '\n', '\r']) {
        return Err(GitError::InvalidArg(
            "basic auth username must not contain control characters".to_owned(),
        ));
    }
    if token.is_empty() {
        return Err(GitError::InvalidArg(
            "basic auth token must not be empty".to_owned(),
        ));
    }
    if token.expose().contains(['\0', '\n', '\r']) {
        return Err(GitError::InvalidArg(
            "basic auth token must not contain control characters".to_owned(),
        ));
    }
    Ok(())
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

fn validate_custom_pr_ref_components(prefix: &str, suffix: &str) -> Result<(), GitError> {
    if !prefix.starts_with("refs/") {
        return Err(GitError::InvalidArg(
            "custom PR ref prefix must start with 'refs/'".to_owned(),
        ));
    }
    for (field, value) in [("prefix", prefix), ("suffix", suffix)] {
        if value.contains("..")
            || value.contains("//")
            || value.contains(':')
            || value.contains('\\')
            || value
                .chars()
                .any(|ch| ch.is_whitespace() || ch.is_control())
        {
            return Err(GitError::InvalidArg(format!(
                "custom PR ref {field} contains invalid ref characters"
            )));
        }
    }
    if suffix.ends_with('/') {
        return Err(GitError::InvalidArg(
            "custom PR ref suffix must not end with '/'".to_owned(),
        ));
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
mod lease_tests {
    use super::*;

    struct Root(PathBuf);

    impl Root {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!(
                "sup-lease-release-{}-{}",
                std::process::id(),
                NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            Self(root)
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dropping_a_worktree_releases_its_lease_even_if_a_duplicate_handle_survives() {
        let root = Root::new();
        let lock_path = root.0.join("disposable.lock");
        let lease = open_lock_file(&lock_path).unwrap();
        lease.lock_shared().unwrap();
        let inherited = lease.try_clone().unwrap();
        let probe = open_lock_file(&lock_path).unwrap();
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        let path = root.0.join("worktree");
        fs::create_dir(&path).unwrap();
        let guard = WorktreeGuard {
            mirror_dir: root.0.join("missing-mirror.git"),
            path: path.clone(),
            _lease: lease,
        };
        drop(guard);
        assert!(!path.exists());
        probe.try_lock().unwrap();
        drop(inherited);
    }

    #[test]
    fn dropping_scratch_releases_only_its_own_shared_lease() {
        let root = Root::new();
        let lock_path = root.0.join("disposable.lock");
        let first = open_lock_file(&lock_path).unwrap();
        let second = open_lock_file(&lock_path).unwrap();
        first.lock_shared().unwrap();
        second.lock_shared().unwrap();
        let inherited = first.try_clone().unwrap();
        let first_path = root.0.join("scratch-first");
        let second_path = root.0.join("scratch-second");
        fs::create_dir(&first_path).unwrap();
        fs::create_dir(&second_path).unwrap();
        let guard = ScratchGuard {
            path: first_path,
            _lease: Some(first),
        };
        let other = ScratchGuard {
            path: second_path,
            _lease: Some(second),
        };
        let probe = open_lock_file(&lock_path).unwrap();
        drop(guard);
        assert!(matches!(
            probe.try_lock(),
            Err(fs::TryLockError::WouldBlock)
        ));
        drop(other);
        probe.try_lock().unwrap();
        drop(inherited);
    }
}
