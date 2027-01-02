//! Synchronize branches and tags without making the mirror a second authority.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::mirror::{
    PendingOutgoingRefs, Refs, differing_refs, incoming_change, outgoing_conflicts,
};
use forge_core::packet::redact_secrets;

use crate::{GitError, open_lock_file, safe_git_command};

static HOOK_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

const INTERNAL: &str = "refs/supremal";
const FETCH: &str = "refs/supremal/fetch/";
const RETAINED: &str = "refs/supremal/retained/";
const HOOKS: &str = "supremal-mirror-hooks";
const PRE_RECEIVE: &[u8] = b"#!/bin/sh\n\
source=$(git config --local --get supremal.mirrorSource)\n\
printf 'Incoming mirror is read-only; push to the authoritative repository: %s\\n' \"$source\" >&2\n\
exit 1\n";

pub use forge_core::mirror::check_push_allowed as check_incoming_push;

#[derive(Debug)]
pub struct MirrorError {
    pub reason: String,
    pub refs_behind: Option<usize>,
}

impl MirrorError {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: redact_secrets(&reason.into()),
            refs_behind: None,
        }
    }

    fn behind(mut self, count: usize) -> Self {
        self.refs_behind = Some(count);
        self
    }
}

impl fmt::Display for MirrorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.reason)
    }
}

impl std::error::Error for MirrorError {}

impl From<GitError> for MirrorError {
    fn from(error: GitError) -> Self {
        Self::new(error.to_string())
    }
}

impl From<std::io::Error> for MirrorError {
    fn from(error: std::io::Error) -> Self {
        Self::from(GitError::from(error))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedCommit {
    pub ref_name: String,
    pub old_oid: String,
    pub change_kind: String,
    pub retention_ref: String,
    pub retained_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug)]
pub struct SyncSummary {
    pub updated_refs: usize,
    pub retained: Vec<RetainedCommit>,
    pub remote_refs: Refs,
    pub source_commit_at_ms: Option<i64>,
}

pub fn init_bare_mirror(path: &Path) -> Result<(), MirrorError> {
    if is_bare(path)? {
        return Ok(());
    }
    if path.exists() && fs::read_dir(path)?.next().is_some() {
        return Err(MirrorError::new(
            "mirror path is not an empty directory or a bare Git repository",
        ));
    }
    let absolute = std::path::absolute(path)?;
    let path = absolute
        .to_str()
        .ok_or_else(|| MirrorError::new("mirror path is not UTF-8"))?;
    checked(None, &["init", "--bare", "--template=", "--", path], false)?;
    Ok(())
}

/// Protect native git-receive-pack as well as Supremal's own push policy.
pub fn protect_incoming(path: &Path, remote: &str) -> Result<(), MirrorError> {
    validate_remote(remote)?;
    reject_same_repository(path, remote)?;
    ensure_bare(path)?;
    checked(
        Some(path),
        &[
            "config",
            "--local",
            "--replace-all",
            "receive.hideRefs",
            "refs/",
        ],
        false,
    )?;
    let hidden = git(
        Some(path),
        &["config", "--local", "--get-all", "uploadpack.hideRefs"],
        false,
    )?;
    if !matches!(hidden.status.code(), Some(0 | 1)) {
        return Err(command_error("config", &hidden));
    }
    if !stdout(&hidden)?
        .lines()
        .any(|line| line == "refs/supremal/")
    {
        checked(
            Some(path),
            &[
                "config",
                "--local",
                "--add",
                "uploadpack.hideRefs",
                "refs/supremal/",
            ],
            false,
        )?;
    }
    install_push_refusal(path, remote)?;
    Ok(())
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn fsync_dir(dir: &Path) -> Result<(), std::io::Error> {
    fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn fsync_dir(_dir: &Path) -> Result<(), std::io::Error> {
    Ok(())
}

fn write_hook_atomically(
    directory: &Path,
    hook: &Path,
    contents: &[u8],
) -> Result<(), MirrorError> {
    match hook.symlink_metadata() {
        Ok(metadata) if metadata.file_type().is_file() => {
            if fs::read(hook)? == contents {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(hook, fs::Permissions::from_mode(0o755))?;
                }
                return Ok(());
            }
        }
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "pre-receive hook path is not a regular file",
            )
            .into());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let (temp_path, mut file) = loop {
        let seq = HOOK_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = directory.join(format!(".pre-receive.tmp-{}-{seq}", std::process::id()));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    };
    let mut guard = TempFileGuard::new(temp_path.clone());
    file.write_all(contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
    }
    file.sync_all()?;
    drop(file);
    fs::rename(&temp_path, hook)?;
    guard.disarm();
    fsync_dir(directory)?;
    Ok(())
}

fn install_push_refusal(path: &Path, remote: &str) -> Result<(), MirrorError> {
    let directory = path.join(HOOKS);
    match fs::create_dir(&directory) {
        Ok(()) => {}
        Err(error)
            if error.kind() == std::io::ErrorKind::AlreadyExists
                && directory.symlink_metadata()?.file_type().is_dir() => {}
        Err(error) => return Err(error.into()),
    }
    let hook = directory.join("pre-receive");
    write_hook_atomically(&directory, &hook, PRE_RECEIVE)?;
    checked(
        Some(path),
        &[
            "config",
            "--local",
            "--replace-all",
            "supremal.mirrorSource",
            remote,
        ],
        false,
    )?;
    checked(
        Some(path),
        &[
            "config",
            "--local",
            "--replace-all",
            "core.hooksPath",
            HOOKS,
        ],
        false,
    )?;
    Ok(())
}

pub fn validate_remote(remote: &str) -> Result<(), MirrorError> {
    if remote.is_empty()
        || remote.starts_with('-')
        || remote.chars().any(char::is_control)
        || redact_secrets(remote) != remote
    {
        return Err(MirrorError::new(
            "invalid mirror remote address; use a non-secret URL or path",
        ));
    }
    if let Some((scheme, address)) = remote.split_once("://") {
        let authority = address.split('/').next().unwrap_or_default();
        if !matches!(scheme, "file" | "git" | "http" | "https" | "ssh")
            || (scheme != "ssh" && authority.contains('@'))
            || (scheme == "ssh"
                && authority
                    .split('@')
                    .next()
                    .is_some_and(|user| user.contains(':'))
                && authority.contains('@'))
            || (matches!(scheme, "http" | "https") && address.contains(['?', '#']))
        {
            return Err(MirrorError::new(
                "unsupported mirror remote URL or credentials embedded in URL",
            ));
        }
    } else if remote.contains("::") {
        return Err(MirrorError::new(
            "Git remote helpers are not supported for mirrors",
        ));
    }
    Ok(())
}

/// Resolve ordinary filesystem remotes relative to the caller, not the mirror.
pub fn resolve_remote(remote: &str) -> Result<String, MirrorError> {
    validate_remote(remote)?;
    let path = Path::new(remote);
    if remote.contains("://") || (remote.contains(':') && !path.is_absolute()) {
        return Ok(remote.to_owned());
    }
    std::path::absolute(path)?
        .into_os_string()
        .into_string()
        .map_err(|_| MirrorError::new("mirror remote path is not UTF-8"))
}

fn reject_same_repository(path: &Path, remote: &str) -> Result<(), MirrorError> {
    let local = path.canonicalize()?;
    let comparison = remote
        .strip_prefix("file://")
        .map(|path| {
            path.strip_prefix("localhost/")
                .map_or(path, |_| &path["localhost".len()..])
        })
        .unwrap_or(remote);
    #[cfg(windows)]
    let comparison = if comparison.as_bytes().get(2) == Some(&b':') {
        comparison.strip_prefix('/').unwrap_or(comparison)
    } else {
        comparison
    };
    let other = Path::new(comparison);
    if other.canonicalize().is_ok_and(|other| local == other)
        || other
            .join(".git")
            .canonicalize()
            .is_ok_and(|other| local == other)
    {
        return Err(MirrorError::new(
            "mirror and authoritative repository cannot be the same path",
        ));
    }
    Ok(())
}

pub fn sync_incoming(
    path: &Path,
    remote: &str,
    retention_secs: u64,
    now_ms: i64,
) -> Result<SyncSummary, MirrorError> {
    sync_incoming_with_intent(path, remote, retention_secs, now_ms, &[], |_| Ok(()))
}

pub fn sync_incoming_with_intent<F>(
    path: &Path,
    remote: &str,
    retention_secs: u64,
    now_ms: i64,
    pending_retained: &[RetainedCommit],
    record_intent: F,
) -> Result<SyncSummary, MirrorError>
where
    F: FnMut(&[RetainedCommit]) -> Result<(), String>,
{
    let remote = resolve_remote(remote)?;
    ensure_bare(path)?;
    reject_same_repository(path, &remote)?;
    let _lock = lock_mirror(path)?;
    let promoted = if pending_retained.is_empty() {
        Vec::new()
    } else {
        let existing_retained = local_refs(path, &[RETAINED])?;
        pending_retained
            .iter()
            .filter(|entry| {
                existing_retained
                    .get(&entry.retention_ref)
                    .is_some_and(|oid| oid == &entry.old_oid)
            })
            .cloned()
            .collect()
    };
    let (mut advertised, head) = remote_refs(path, &remote, &["refs/"], true)?;
    advertised.retain(|name, _| !internal(name));
    let mut before = local_refs(path, &["refs/"])?;
    before.retain(|name, _| !internal(name));
    let advertised_behind = differing_refs(&before, &advertised).len();
    checked(
        Some(path),
        &[
            "fetch",
            "--atomic",
            "--prune",
            "--no-tags",
            "--no-write-fetch-head",
            "--no-auto-maintenance",
            "--no-recurse-submodules",
            "--refmap=",
            "--",
            &remote,
            "+refs/*:refs/supremal/fetch/*",
            "^refs/supremal",
            "^refs/supremal/*",
        ],
        true,
    )
    .map_err(|error| {
        MirrorError::new(format!("source fetch failed: {error}")).behind(advertised_behind)
    })?;
    let staged = local_refs(path, &[FETCH])?;
    let after: Refs = staged
        .iter()
        .map(|(name, oid)| (format!("refs/{}", &name[FETCH.len()..]), oid.clone()))
        .collect();
    let changes = differing_refs(&before, &after).len();
    let mut summary = complete_incoming(
        path,
        before,
        after,
        staged,
        retention_secs,
        now_ms,
        record_intent,
    )
    .map_err(|err| err.behind(changes))?;
    if !promoted.is_empty() {
        let mut combined = promoted;
        for entry in summary.retained {
            if !combined
                .iter()
                .any(|existing| existing.retention_ref == entry.retention_ref)
            {
                combined.push(entry);
            }
        }
        summary.retained = combined;
    }
    if let Some(head) = head.filter(|head| summary.remote_refs.contains_key(head)) {
        checked(Some(path), &["symbolic-ref", "HEAD", &head], false)
            .map_err(|err| err.behind(0))?;
    }
    Ok(summary)
}

fn complete_incoming<F>(
    path: &Path,
    before: Refs,
    after: Refs,
    staged: Refs,
    retention_secs: u64,
    now_ms: i64,
    mut record_intent: F,
) -> Result<SyncSummary, MirrorError>
where
    F: FnMut(&[RetainedCommit]) -> Result<(), String>,
{
    let changes = differing_refs(&before, &after);
    let expires_at_ms = now_ms
        .saturating_add(i64::try_from(retention_secs.saturating_mul(1_000)).unwrap_or(i64::MAX));
    let retained_prefix = format!("{RETAINED}{expires_at_ms}/");
    let existing = local_refs(path, &[&retained_prefix])?;
    let mut sequence = 0u64;
    let mut retained = Vec::new();
    let mut unblock = String::new();
    let mut transaction = String::new();
    for name in &changes {
        let old = before.get(*name).map(String::as_str);
        let new = after.get(*name).map(String::as_str);
        let edits = if new.is_none() && has_namespace_conflict(name, &after) {
            &mut unblock
        } else {
            &mut transaction
        };
        let is_ancestor = match (old, new) {
            (Some(old), Some(new)) if name.starts_with("refs/heads/") => {
                is_ancestor(path, old, new)?
            }
            _ => false,
        };
        if let (Some(old), Some(change_kind)) = (
            old,
            incoming_change(name, old, new, is_ancestor).retention_reason(),
        ) {
            let retention_ref = loop {
                let candidate = format!("{retained_prefix}{sequence}");
                sequence += 1;
                if !existing.contains_key(&candidate) {
                    break candidate;
                }
            };
            edit_ref(edits, &retention_ref, None, Some(old));
            retained.push(RetainedCommit {
                ref_name: (*name).to_owned(),
                old_oid: old.to_owned(),
                change_kind: change_kind.to_owned(),
                retention_ref,
                retained_at_ms: now_ms,
                expires_at_ms,
            });
        }
        edit_ref(edits, name, old, new);
    }
    for (name, oid) in staged {
        edit_ref(&mut transaction, &name, Some(&oid), None);
    }
    let source_commit_at_ms = latest_commit_time(path, FETCH)?;
    if !retained.is_empty() {
        record_intent(&retained).map_err(MirrorError::new)?;
    }
    // The files ref backend cannot replace a file with a directory in one transaction.
    update_refs(path, &unblock)?;
    update_refs(path, &transaction)?;
    Ok(SyncSummary {
        updated_refs: changes.len(),
        retained,
        remote_refs: after,
        source_commit_at_ms,
    })
}

fn has_namespace_conflict(name: &str, refs: &Refs) -> bool {
    let children = format!("{name}/");
    refs.range(children.clone()..)
        .next()
        .is_some_and(|(other, _)| other.starts_with(&children))
        || name
            .match_indices('/')
            .any(|(index, _)| refs.contains_key(&name[..index]))
}

pub fn sync_outgoing(
    path: &Path,
    remote: &str,
    expected: &Refs,
) -> Result<SyncSummary, MirrorError> {
    sync_outgoing_with_intent(path, remote, expected, &PendingOutgoingRefs::new(), |_| {
        Ok(())
    })
}

pub fn sync_outgoing_with_intent<F>(
    path: &Path,
    remote: &str,
    expected: &Refs,
    pending: &PendingOutgoingRefs,
    mut record_intent: F,
) -> Result<SyncSummary, MirrorError>
where
    F: FnMut(&[(String, Option<String>)]) -> Result<(), String>,
{
    let remote = resolve_remote(remote)?;
    ensure_bare(path)?;
    reject_same_repository(path, &remote)?;
    let _lock = lock_mirror(path)?;
    let (actual, _) = remote_refs(path, &remote, &["refs/heads/", "refs/tags/"], false)?;
    let desired = local_refs(path, &["refs/heads/", "refs/tags/"])?;
    let conflicts: Vec<_> = outgoing_conflicts(expected, &actual)
        .into_iter()
        .filter(|conflict| {
            conflict.actual != desired.get(conflict.name).map(String::as_str)
                && !matches_pending_target(pending, conflict.name, conflict.actual)
        })
        .collect();
    let changes = differing_refs(&actual, &desired);
    if !conflicts.is_empty() {
        let detail = conflicts
            .iter()
            .map(|conflict| {
                format!(
                    "{} (expected {}, found {})",
                    conflict.name,
                    conflict.expected.unwrap_or("absent"),
                    conflict.actual.unwrap_or("absent")
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(MirrorError::new(format!(
            "destination diverged; refusing to overwrite: {detail}"
        ))
        .behind(changes.len()));
    }
    let source_commit_at_ms = latest_commit_time(path, "refs/")?;
    if !changes.is_empty() {
        let planned: Vec<(String, Option<String>)> = changes
            .iter()
            .map(|name| ((*name).to_owned(), desired.get(*name).cloned()))
            .collect();
        record_intent(&planned).map_err(|err| MirrorError::new(err).behind(changes.len()))?;
    }
    let (unblock, remaining): (Vec<_>, Vec<_>) = changes
        .iter()
        .copied()
        .partition(|name| !desired.contains_key(*name) && has_namespace_conflict(name, &desired));
    push_refs(path, &remote, &actual, &desired, &unblock)
        .map_err(|err| err.behind(changes.len()))?;
    push_refs(path, &remote, &actual, &desired, &remaining)
        .map_err(|err| err.behind(remaining.len()))?;
    Ok(SyncSummary {
        updated_refs: changes.len(),
        retained: Vec::new(),
        remote_refs: desired,
        source_commit_at_ms,
    })
}

fn matches_pending_target(pending: &PendingOutgoingRefs, name: &str, actual: Option<&str>) -> bool {
    pending
        .get(name)
        .is_some_and(|targets| targets.iter().any(|target| target.as_deref() == actual))
}

fn push_refs(
    path: &Path,
    remote: &str,
    actual: &Refs,
    desired: &Refs,
    changes: &[&str],
) -> Result<(), MirrorError> {
    if changes.is_empty() {
        return Ok(());
    }
    let leases: Vec<_> = changes
        .iter()
        .map(|name| {
            format!(
                "--force-with-lease={name}:{}",
                actual.get(*name).map_or("", String::as_str)
            )
        })
        .collect();
    let refspecs: Vec<_> = changes
        .iter()
        .map(|name| format!("{}:{name}", desired.get(*name).map_or("", String::as_str)))
        .collect();
    let mut args = vec![
        "push",
        "--atomic",
        "--no-follow-tags",
        "--recurse-submodules=no",
    ];
    if Path::new(remote).is_absolute() || remote.starts_with("file://") {
        args.push(
            "--receive-pack=unset GIT_CONFIG_PARAMETERS GIT_CONFIG_COUNT; exec git-receive-pack",
        );
    }
    args.extend(leases.iter().map(String::as_str));
    args.extend(["--", remote]);
    args.extend(refspecs.iter().map(String::as_str));
    checked(Some(path), &args, true)
        .map_err(|error| MirrorError::new(format!("destination push failed: {error}")))?;
    Ok(())
}

/// Expiry is encoded in the ref so a store failure after Git commits cannot leak it indefinitely.
pub fn prune_expired_retained(path: &Path, now_ms: i64) -> Result<usize, MirrorError> {
    ensure_bare(path)?;
    let _lock = lock_mirror(path)?;
    let mut transaction = String::new();
    let mut count = 0;
    for (name, oid) in local_refs(path, &[RETAINED])? {
        if let Some((expiry, sequence)) = name[RETAINED.len()..].split_once('/')
            && expiry.parse::<i64>().is_ok_and(|expiry| expiry <= now_ms)
            && sequence.parse::<u64>().is_ok()
        {
            edit_ref(&mut transaction, &name, Some(&oid), None);
            count += 1;
        }
    }
    update_refs(path, &transaction)?;
    Ok(count)
}

fn ensure_bare(path: &Path) -> Result<(), MirrorError> {
    if is_bare(path)? {
        Ok(())
    } else {
        Err(MirrorError::new(
            "mirror path must be a bare Git repository",
        ))
    }
}

fn is_bare(path: &Path) -> Result<bool, MirrorError> {
    if !path.is_dir() {
        return Ok(false);
    }
    let output = git(
        Some(path),
        &["--git-dir=.", "rev-parse", "--is-bare-repository"],
        false,
    )?;
    Ok(output.status.success() && stdout(&output)?.trim() == "true")
}

fn internal(name: &str) -> bool {
    name == INTERNAL
        || name
            .strip_prefix(INTERNAL)
            .is_some_and(|name| name.starts_with('/'))
}

fn lock_mirror(path: &Path) -> Result<fs::File, MirrorError> {
    let file = open_lock_file(&path.join("supremal-mirror.lock"))?;
    file.lock()?;
    Ok(file)
}

fn remote_refs(
    path: &Path,
    remote: &str,
    prefixes: &[&str],
    include_head: bool,
) -> Result<(Refs, Option<String>), MirrorError> {
    let patterns: Vec<_> = prefixes.iter().map(|prefix| format!("{prefix}*")).collect();
    let mut args = vec![
        "ls-remote",
        if include_head { "--symref" } else { "--refs" },
        "--",
        remote,
    ];
    args.extend(patterns.iter().map(String::as_str));
    if include_head {
        args.push("HEAD");
    }
    let output = checked(Some(path), &args, true)
        .map_err(|error| MirrorError::new(format!("lost access to mirror remote: {error}")))?;
    let mut refs = Refs::new();
    let mut head = None;
    for line in stdout(&output)?.lines() {
        let (oid, name) = line
            .split_once('\t')
            .ok_or_else(|| MirrorError::new("invalid remote ref listing"))?;
        if include_head && name == "HEAD" {
            head = oid
                .strip_prefix("ref: refs/heads/")
                .map(|branch| format!("refs/heads/{branch}"))
                .or(head);
        } else if !name.ends_with("^{}") {
            add_ref(&mut refs, name, oid, prefixes)?;
        }
    }
    Ok((refs, head))
}

fn local_refs(path: &Path, prefixes: &[&str]) -> Result<Refs, MirrorError> {
    let mut args = vec![
        "for-each-ref",
        "--format=%(objectname)%09%(refname)%09%(symref)",
        "--",
    ];
    args.extend(prefixes);
    let output = checked(Some(path), &args, false)?;
    let mut refs = Refs::new();
    for line in stdout(&output)?.lines() {
        let mut parts = line.split('\t');
        let (Some(oid), Some(name), Some("")) = (parts.next(), parts.next(), parts.next()) else {
            return Err(MirrorError::new(
                "invalid or symbolic ref in mirrored namespace",
            ));
        };
        add_ref(&mut refs, name, oid, prefixes)?;
    }
    Ok(refs)
}

fn add_ref(refs: &mut Refs, name: &str, oid: &str, prefixes: &[&str]) -> Result<(), MirrorError> {
    if !prefixes.iter().any(|prefix| name.starts_with(prefix))
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
        || !matches!(oid.len(), 40 | 64)
        || !oid.bytes().all(|b| b.is_ascii_hexdigit())
        || refs.insert(name.to_owned(), oid.to_owned()).is_some()
    {
        return Err(MirrorError::new(
            "invalid or duplicate ref in mirror listing",
        ));
    }
    Ok(())
}

fn latest_commit_time(path: &Path, prefix: &str) -> Result<Option<i64>, MirrorError> {
    let output = checked(
        Some(path),
        &[
            "for-each-ref",
            "--format=%(committerdate:unix) %(*committerdate:unix)",
            "--",
            prefix,
        ],
        false,
    )?;
    Ok(stdout(&output)?
        .split_whitespace()
        .filter_map(|value| value.parse::<i64>().ok())
        .max()
        .map(|seconds| seconds.saturating_mul(1_000)))
}

fn is_ancestor(path: &Path, old: &str, new: &str) -> Result<bool, MirrorError> {
    let output = git(
        Some(path),
        &["merge-base", "--is-ancestor", old, new],
        false,
    )?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(command_error("merge-base", &output)),
    }
}

fn edit_ref(transaction: &mut String, name: &str, old: Option<&str>, new: Option<&str>) {
    use std::fmt::Write as _;
    transaction.push_str("option no-deref\n");
    match (old, new) {
        (None, Some(new)) => writeln!(transaction, "create {name} {new}").unwrap(),
        (Some(old), Some(new)) => writeln!(transaction, "update {name} {new} {old}").unwrap(),
        (Some(old), None) => writeln!(transaction, "delete {name} {old}").unwrap(),
        (None, None) => unreachable!(),
    }
}

fn update_refs(path: &Path, edits: &str) -> Result<(), MirrorError> {
    if edits.is_empty() {
        return Ok(());
    }
    let mut child = mirror_git_command(Some(path), &["update-ref", "--stdin"], false)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    let (written, output) = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let result = stdin.write_all(edits.as_bytes());
            drop(stdin);
            result
        });
        let output = child.wait_with_output();
        let written = writer
            .join()
            .unwrap_or_else(|_| Err(std::io::Error::other("update-ref stdin writer panicked")));
        (written, output)
    });
    let output = output?;
    if !output.status.success() {
        return Err(command_error("update-ref", &output));
    }
    written?;
    Ok(())
}

fn stdout(output: &Output) -> Result<&str, MirrorError> {
    std::str::from_utf8(&output.stdout).map_err(|_| MirrorError::new("Git returned non-UTF-8 refs"))
}

fn command_error(command: &str, output: &Output) -> MirrorError {
    MirrorError::new(format!(
        "git {command} failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

fn checked(path: Option<&Path>, args: &[&str], network: bool) -> Result<Output, MirrorError> {
    let output = git(path, args, network)?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(command_error(args[0], &output))
    }
}

fn mirror_git_command(path: Option<&Path>, args: &[&str], network: bool) -> Command {
    let mut full_args = Vec::with_capacity(args.len() + 4);
    full_args.extend(["-c", "core.fsync=all", "-c", "core.fsyncMethod=fsync"]);
    full_args.extend_from_slice(args);
    let mut command = safe_git_command(path, &full_args, None, network);
    command.env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh");
    command
}

fn git(path: Option<&Path>, args: &[&str], network: bool) -> Result<Output, MirrorError> {
    Ok(mirror_git_command(path, args, network).output()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "sup-mirror-unit-{label}-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn mirror_git_command_sets_fsync_flags_only_for_mirror_commands() {
        let mirror_cmd = mirror_git_command(None, &["status"], false);
        let mirror_args: Vec<String> = mirror_cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let fsync_pos = mirror_args
            .windows(4)
            .position(|window| window == ["-c", "core.fsync=all", "-c", "core.fsyncMethod=fsync"])
            .expect("mirror git command must include -c core.fsync=all -c core.fsyncMethod=fsync");
        let status_pos = mirror_args
            .iter()
            .position(|arg| arg == "status")
            .expect("subcommand must be present");
        assert!(fsync_pos < status_pos);

        let generic_cmd = safe_git_command(None, &["status"], None, false);
        let generic_args: Vec<String> = generic_cmd
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert!(
            !generic_args.iter().any(|arg| arg.starts_with("core.fsync")),
            "safe_git_command must not globally force core.fsync"
        );
    }

    #[test]
    fn write_hook_atomically_replaces_partial_file_and_leaves_no_temp_files() {
        let dir = temp_dir("atomic-hook");
        let hooks = dir.join(HOOKS);
        fs::create_dir_all(&hooks).unwrap();
        let hook = hooks.join("pre-receive");

        // Simulate a partial pre-receive left behind by a prior interrupted write.
        fs::write(&hook, b"#!/bin/sh\npartial").unwrap();
        write_hook_atomically(&hooks, &hook, PRE_RECEIVE).unwrap();
        assert_eq!(fs::read(&hook).unwrap(), PRE_RECEIVE);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&hook).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }

        // No leftover temp files in hooks directory.
        let entries: Vec<String> = fs::read_dir(&hooks)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["pre-receive"]);

        // Rejects non-regular file at pre-receive path and leaves no temp files.
        fs::remove_file(&hook).unwrap();
        fs::create_dir(&hook).unwrap();
        assert!(write_hook_atomically(&hooks, &hook, PRE_RECEIVE).is_err());
        let entries: Vec<String> = fs::read_dir(&hooks)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["pre-receive"]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_refs_handles_large_batch_and_stderr_without_deadlocking() {
        let dir = temp_dir("large-update-refs");
        let repo = dir.join("bare.git");
        init_bare_mirror(&repo).unwrap();

        // Create a valid commit object in the bare repository.
        let tree_out = Command::new("git")
            .current_dir(&repo)
            .args(["mktree"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(tree_out.status.success());
        let tree = String::from_utf8(tree_out.stdout)
            .unwrap()
            .trim()
            .to_owned();
        let commit_out = Command::new("git")
            .current_dir(&repo)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .args(["commit-tree", &tree, "-m", "root"])
            .output()
            .unwrap();
        assert!(commit_out.status.success());
        let commit = String::from_utf8(commit_out.stdout)
            .unwrap()
            .trim()
            .to_owned();

        // Build >140 KB of stdin commands (exceeding standard 64 KB pipe buffers) while
        // keeping loose-ref fsync count bounded so macOS/Windows CI stay well under nextest's
        // 5s/10s slow-timeout budget.
        use std::fmt::Write as _;
        let mut edits = String::new();
        for index in 0..20 {
            edit_ref(
                &mut edits,
                &format!("refs/heads/batch-pipe-buffer-test-branch-{index:04}"),
                None,
                Some(&commit),
            );
        }
        for index in 0..1_500 {
            writeln!(
                edits,
                "verify refs/heads/verify-pipe-buffer-padding-branch-{index:04} 0000000000000000000000000000000000000000"
            )
            .unwrap();
        }
        assert!(edits.len() > 140_000);
        update_refs(&repo, &edits).unwrap();
        assert_eq!(local_refs(&repo, &["refs/heads/"]).unwrap().len(), 20);

        // Also verify a failing large batch (>200 KB) that produces stderr diagnostics returns an error without deadlocking.
        let mut bad_edits = String::new();
        for index in 0..2_500 {
            edit_ref(
                &mut bad_edits,
                &format!("refs/heads/bad-pipe-buffer-test-branch-{index:04}"),
                Some("0000000000000000000000000000000000000001"),
                Some(&commit),
            );
        }
        assert!(bad_edits.len() > 200_000);
        let error = update_refs(&repo, &bad_edits).unwrap_err();
        assert!(error.reason.contains("git update-ref failed"), "{error}");

        let _ = fs::remove_dir_all(&dir);
    }
}
