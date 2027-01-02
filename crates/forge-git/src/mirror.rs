//! Synchronize branches and tags without making the mirror a second authority.

use std::fmt;
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use forge_core::mirror::{Refs, differing_refs, incoming_change, outgoing_conflicts};
use forge_core::packet::redact_secrets;

use crate::{GitError, open_lock_file, safe_git_command};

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

#[derive(Debug)]
pub struct RetainedCommit {
    pub ref_name: String,
    pub old_oid: String,
    pub change_kind: &'static str,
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
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&hook)
    {
        Ok(mut file) => file.write_all(PRE_RECEIVE)?,
        Err(error)
            if error.kind() == std::io::ErrorKind::AlreadyExists
                && hook.symlink_metadata()?.file_type().is_file()
                && fs::read(&hook)? == PRE_RECEIVE => {}
        Err(error) => return Err(error.into()),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hook, fs::Permissions::from_mode(0o755))?;
    }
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
    let remote = resolve_remote(remote)?;
    ensure_bare(path)?;
    reject_same_repository(path, &remote)?;
    let _lock = lock_mirror(path)?;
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
    let summary = complete_incoming(path, before, after, staged, retention_secs, now_ms)
        .map_err(|err| err.behind(changes))?;
    if let Some(head) = head.filter(|head| summary.remote_refs.contains_key(head)) {
        checked(Some(path), &["symbolic-ref", "HEAD", &head], false)
            .map_err(|err| err.behind(0))?;
    }
    Ok(summary)
}

fn complete_incoming(
    path: &Path,
    before: Refs,
    after: Refs,
    staged: Refs,
    retention_secs: u64,
    now_ms: i64,
) -> Result<SyncSummary, MirrorError> {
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
                change_kind,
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

#[derive(Debug, Clone)]
pub struct OutgoingPlan {
    remote: String,
    actual: Refs,
    desired: Refs,
    unblock: Vec<String>,
    remaining: Vec<String>,
    conflicts: Vec<String>,
    updated_refs: usize,
    source_commit_at_ms: Option<i64>,
}

impl OutgoingPlan {
    pub fn remote(&self) -> &str {
        &self.remote
    }

    pub fn actual_refs(&self) -> &Refs {
        &self.actual
    }

    pub fn desired_refs(&self) -> &Refs {
        &self.desired
    }

    pub fn unblock_refs(&self) -> &[String] {
        &self.unblock
    }

    pub fn remaining_refs(&self) -> &[String] {
        &self.remaining
    }

    pub fn conflicts(&self) -> &[String] {
        &self.conflicts
    }

    pub fn conflict_detail(&self) -> Option<String> {
        (!self.conflicts.is_empty()).then(|| {
            format!(
                "destination diverged; refusing to overwrite: {}",
                self.conflicts.join(", ")
            )
        })
    }

    pub fn updated_refs(&self) -> usize {
        self.updated_refs
    }

    pub fn source_commit_at_ms(&self) -> Option<i64> {
        self.source_commit_at_ms
    }

    pub fn is_noop(&self) -> bool {
        self.unblock.is_empty() && self.remaining.is_empty()
    }

    /// Split a multi-batch plan into at most two sequential single-batch plans:
    /// batch 1 deletes namespace-conflicting `unblock` refs (target = `intermediate_refs`),
    /// batch 2 applies `remaining` refs from `intermediate_refs` to `desired`.
    pub fn into_single_batch_plans(self) -> Vec<Self> {
        if !self.conflicts.is_empty() || self.unblock.is_empty() || self.remaining.is_empty() {
            return vec![self];
        }
        let mut intermediate = self.actual.clone();
        for name in &self.unblock {
            intermediate.remove(name);
        }
        let unblock_len = self.unblock.len();
        let remaining_len = self.remaining.len();
        let unblock_plan = Self {
            remote: self.remote.clone(),
            actual: self.actual,
            desired: intermediate.clone(),
            unblock: self.unblock,
            remaining: Vec::new(),
            conflicts: Vec::new(),
            updated_refs: unblock_len,
            source_commit_at_ms: self.source_commit_at_ms,
        };
        let remaining_plan = Self {
            remote: self.remote,
            actual: intermediate,
            desired: self.desired,
            unblock: Vec::new(),
            remaining: self.remaining,
            conflicts: Vec::new(),
            updated_refs: remaining_len,
            source_commit_at_ms: self.source_commit_at_ms,
        };
        vec![unblock_plan, remaining_plan]
    }

    /// Build a read-back-only plan for recovering an already-landed batch.
    pub fn for_read_back(
        remote: String,
        actual: Refs,
        desired: Refs,
        source_commit_at_ms: Option<i64>,
    ) -> Self {
        Self {
            remote,
            actual,
            desired,
            unblock: Vec::new(),
            remaining: Vec::new(),
            conflicts: Vec::new(),
            updated_refs: 0,
            source_commit_at_ms,
        }
    }

    pub fn into_summary(self) -> SyncSummary {
        SyncSummary {
            updated_refs: self.updated_refs,
            retained: Vec::new(),
            remote_refs: self.desired,
            source_commit_at_ms: self.source_commit_at_ms,
        }
    }
}

/// Read-only outgoing mirror plan: inspects local and remote refs without mutating the remote.
pub fn plan_outgoing(
    path: &Path,
    remote: &str,
    expected: &Refs,
) -> Result<OutgoingPlan, MirrorError> {
    let remote = resolve_remote(remote)?;
    ensure_bare(path)?;
    reject_same_repository(path, &remote)?;
    let _lock = lock_mirror(path)?;
    let (actual, _) = remote_refs(path, &remote, &["refs/heads/", "refs/tags/"], false)?;
    let desired = local_refs(path, &["refs/heads/", "refs/tags/"])?;
    let conflicts: Vec<String> = outgoing_conflicts(expected, &actual)
        .into_iter()
        .filter(|conflict| conflict.actual != desired.get(conflict.name).map(String::as_str))
        .map(|conflict| {
            format!(
                "{} (expected {}, found {})",
                conflict.name,
                conflict.expected.unwrap_or("absent"),
                conflict.actual.unwrap_or("absent")
            )
        })
        .collect();
    let changes = differing_refs(&actual, &desired);
    let updated_refs = changes.len();
    let source_commit_at_ms = latest_commit_time(path, "refs/")?;
    let (unblock, remaining): (Vec<_>, Vec<_>) = changes
        .iter()
        .copied()
        .partition(|name| !desired.contains_key(*name) && has_namespace_conflict(name, &desired));
    let unblock = unblock.into_iter().map(str::to_owned).collect();
    let remaining = remaining.into_iter().map(str::to_owned).collect();
    Ok(OutgoingPlan {
        remote,
        actual,
        desired,
        unblock,
        remaining,
        conflicts,
        updated_refs,
        source_commit_at_ms,
    })
}

/// Acquire the local bare mirror lock around fenced outgoing pushes.
pub fn lock_outgoing_mirror(path: &Path) -> Result<fs::File, MirrorError> {
    ensure_bare(path)?;
    lock_mirror(path)
}

/// Read current remote refs (`refs/heads/*`, `refs/tags/*`) for revision checks and stop read-back.
pub fn read_outgoing_remote_refs(path: &Path, remote: &str) -> Result<Refs, MirrorError> {
    let remote = resolve_remote(remote)?;
    ensure_bare(path)?;
    reject_same_repository(path, &remote)?;
    let (actual, _) = remote_refs(path, &remote, &["refs/heads/", "refs/tags/"], false)?;
    Ok(actual)
}

/// Verify whether the remote mirror refs match `desired`.
pub fn verify_outgoing_refs(
    path: &Path,
    remote: &str,
    desired: &Refs,
) -> Result<bool, MirrorError> {
    let actual = read_outgoing_remote_refs(path, remote)?;
    Ok(&actual == desired)
}

/// Build an atomic `--force-with-lease` `git push` command for a planned batch of refs.
pub fn build_push_command(
    path: &Path,
    remote: &str,
    actual: &Refs,
    desired: &Refs,
    changes: &[String],
) -> Command {
    let leases: Vec<_> = changes
        .iter()
        .map(|name| {
            format!(
                "--force-with-lease={name}:{}",
                actual.get(name).map_or("", String::as_str)
            )
        })
        .collect();
    let refspecs: Vec<_> = changes
        .iter()
        .map(|name| format!("{}:{name}", desired.get(name).map_or("", String::as_str)))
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
    let mut command = safe_git_command(Some(path), &args, None, true);
    command.env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh");
    command
}

pub fn sync_outgoing(
    path: &Path,
    remote: &str,
    expected: &Refs,
) -> Result<SyncSummary, MirrorError> {
    let plan = plan_outgoing(path, remote, expected)?;
    if let Some(detail) = plan.conflict_detail() {
        return Err(MirrorError::new(detail).behind(plan.updated_refs()));
    }
    let _lock = lock_mirror(path)?;
    push_refs(
        path,
        plan.remote(),
        plan.actual_refs(),
        plan.desired_refs(),
        plan.unblock_refs(),
    )
    .map_err(|err| err.behind(plan.updated_refs()))?;
    push_refs(
        path,
        plan.remote(),
        plan.actual_refs(),
        plan.desired_refs(),
        plan.remaining_refs(),
    )
    .map_err(|err| err.behind(plan.remaining_refs().len()))?;
    Ok(plan.into_summary())
}

fn push_refs(
    path: &Path,
    remote: &str,
    actual: &Refs,
    desired: &Refs,
    changes: &[String],
) -> Result<(), MirrorError> {
    if changes.is_empty() {
        return Ok(());
    }
    let mut command = build_push_command(path, remote, actual, desired, changes);
    let output = command.output()?;
    if !output.status.success() {
        return Err(MirrorError::new(format!(
            "destination push failed: {}",
            command_error("push", &output)
        )));
    }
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
    let mut child = safe_git_command(Some(path), &["update-ref", "--stdin"], None, false)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let written = child.stdin.take().unwrap().write_all(edits.as_bytes());
    let output = child.wait_with_output()?;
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

fn git(path: Option<&Path>, args: &[&str], network: bool) -> Result<Output, MirrorError> {
    let mut command = safe_git_command(path, args, None, network);
    command.env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh");
    Ok(command.output()?)
}
