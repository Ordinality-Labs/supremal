//! Synchronize branches and tags without making the mirror a second authority.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::Ordering;

use forge_core::mirror::{Refs, differing_refs, incoming_change, outgoing_conflicts};
use forge_core::packet::redact_secrets;

use crate::{GitError, NEXT_TEMP_ID, open_lock_file, run_git_with_stdin, safe_git_command};

const INTERNAL: &str = "refs/supremal";
const FETCH: &str = "refs/supremal/fetch/";
const FETCH_HEAD: &str = "refs/supremal/fetch-head";
const RETAINED: &str = "refs/supremal/retained/";
const MAX_BATCH_REV_LIST_COMMITS: usize = 50_000;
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
    let mut before = local_refs(path, &["refs/"])?;
    before.retain(|name, _| !internal(name));
    let head = match fetch_incoming_with_head(path, &remote) {
        Ok(head) => head,
        Err(error) => {
            let (mut advertised, _) = remote_refs(path, &remote, &["refs/"], true)?;
            advertised.retain(|name, _| !internal(name));
            let advertised_behind = differing_refs(&before, &advertised).len();
            return Err(
                MirrorError::new(format!("source fetch failed: {error}")).behind(advertised_behind)
            );
        }
    };
    let staged = local_refs(path, &[FETCH])?;
    let staged_head = local_refs_matching(path, &format!("{FETCH_HEAD}*"), FETCH_HEAD)?;
    let after: Refs = staged
        .iter()
        .map(|(name, oid)| (format!("refs/{}", &name[FETCH.len()..]), oid.clone()))
        .collect();
    let changes = differing_refs(&before, &after).len();
    let summary = complete_incoming(
        path,
        before,
        after,
        staged,
        staged_head,
        retention_secs,
        now_ms,
    )
    .map_err(|err| err.behind(changes))?;
    if let Some(head) = head.filter(|head| summary.remote_refs.contains_key(head)) {
        checked(Some(path), &["symbolic-ref", "HEAD", &head], false)
            .map_err(|err| err.behind(0))?;
    }
    Ok(summary)
}

struct TraceFileGuard(PathBuf);

impl Drop for TraceFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn fetch_incoming_with_head(path: &Path, remote: &str) -> Result<Option<String>, MirrorError> {
    let abs_path = std::path::absolute(path)?;
    let trace_id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let trace_path = abs_path.join(format!(
        ".supremal-fetch-trace-{}-{trace_id}.tmp",
        std::process::id()
    ));
    let _trace_guard = TraceFileGuard(trace_path.clone());

    let mut command = safe_git_command(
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
            remote,
            "+refs/*:refs/supremal/fetch/*",
            "^refs/supremal",
            "^refs/supremal/*",
            "+HEAD*:refs/supremal/fetch-head*",
        ],
        None,
        true,
    );
    command.env("GIT_ALLOW_PROTOCOL", "file:git:http:https:ssh");
    command.env("GIT_TRACE_PACKET", &trace_path);
    let output = command.output()?;
    if !output.status.success() {
        return Err(command_error("fetch", &output));
    }

    let head = fs::read(&trace_path)
        .ok()
        .and_then(|bytes| parse_trace_head_symref(&String::from_utf8_lossy(&bytes)));
    Ok(head)
}

fn parse_trace_head_symref(trace: &str) -> Option<String> {
    let mut head = None;
    for line in trace.lines() {
        let Some((_, packet)) = line.split_once("packet:") else {
            continue;
        };
        let Some((_, payload)) = packet.split_once("< ") else {
            continue;
        };
        if let Some((_, rest)) = payload.split_once(" HEAD ") {
            for token in rest.split_ascii_whitespace() {
                if let Some(branch) = token.strip_prefix("symref-target:refs/heads/")
                    && !branch.is_empty()
                {
                    head = Some(format!("refs/heads/{branch}"));
                }
            }
        } else if let Some((_, caps)) = payload
            .split_once(" HEAD\\0")
            .or_else(|| payload.split_once(" HEAD\0"))
        {
            for token in caps.split_ascii_whitespace() {
                if let Some(branch) = token.strip_prefix("symref=HEAD:refs/heads/")
                    && !branch.is_empty()
                {
                    head = Some(format!("refs/heads/{branch}"));
                }
            }
        }
    }
    head
}

fn complete_incoming(
    path: &Path,
    before: Refs,
    after: Refs,
    staged: Refs,
    staged_head: Refs,
    retention_secs: u64,
    now_ms: i64,
) -> Result<SyncSummary, MirrorError> {
    let changes = differing_refs(&before, &after);
    let ancestry_queries: Vec<(&str, &str)> = changes
        .iter()
        .filter_map(|name| {
            if !name.starts_with("refs/heads/") {
                return None;
            }
            let old = before.get(*name).map(String::as_str)?;
            let new = after.get(*name).map(String::as_str)?;
            Some((old, new))
        })
        .collect();
    let ancestry_results = batch_is_ancestor(path, &ancestry_queries)?;
    let mut ancestry_iter = ancestry_results.into_iter();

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
            (Some(_), Some(_)) if name.starts_with("refs/heads/") => {
                ancestry_iter.next().unwrap_or(false)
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
    for (name, oid) in staged.into_iter().chain(staged_head) {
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

pub fn sync_outgoing(
    path: &Path,
    remote: &str,
    expected: &Refs,
) -> Result<SyncSummary, MirrorError> {
    let remote = resolve_remote(remote)?;
    ensure_bare(path)?;
    reject_same_repository(path, &remote)?;
    let _lock = lock_mirror(path)?;
    let (actual, _) = remote_refs(path, &remote, &["refs/heads/", "refs/tags/"], false)?;
    let desired = local_refs(path, &["refs/heads/", "refs/tags/"])?;
    let conflicts: Vec<_> = outgoing_conflicts(expected, &actual)
        .into_iter()
        .filter(|conflict| conflict.actual != desired.get(conflict.name).map(String::as_str))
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
    parse_local_refs(&output, prefixes)
}

fn local_refs_matching(path: &Path, pattern: &str, prefix: &str) -> Result<Refs, MirrorError> {
    let output = checked(
        Some(path),
        &[
            "for-each-ref",
            "--format=%(objectname)%09%(refname)%09%(symref)",
            "--",
            pattern,
        ],
        false,
    )?;
    parse_local_refs(&output, &[prefix])
}

fn parse_local_refs(output: &Output, prefixes: &[&str]) -> Result<Refs, MirrorError> {
    let mut refs = Refs::new();
    for line in stdout(output)?.lines() {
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

fn batch_is_ancestor(path: &Path, pairs: &[(&str, &str)]) -> Result<Vec<bool>, MirrorError> {
    use std::fmt::Write as _;

    if pairs.is_empty() {
        return Ok(Vec::new());
    }
    if pairs.len() == 1 {
        let (old, new) = pairs[0];
        if old == new {
            return Ok(vec![true]);
        }
        return Ok(vec![is_ancestor(path, old, new)?]);
    }

    let mut results: Vec<Option<bool>> = vec![None; pairs.len()];
    let mut unique_new: HashSet<&str> = HashSet::new();
    let mut unique_old: HashSet<&str> = HashSet::new();
    for (idx, &(old, new)) in pairs.iter().enumerate() {
        if old == new {
            results[idx] = Some(true);
        } else {
            unique_new.insert(new);
            unique_old.insert(old);
        }
    }

    if unique_new.is_empty() {
        return Ok(results.into_iter().map(Option::unwrap).collect());
    }

    let mut step1_input = String::new();
    for new in &unique_new {
        let _ = writeln!(step1_input, "{new}");
    }
    for old in &unique_old {
        let _ = writeln!(step1_input, "^{old}");
    }

    let cap_arg = format!("--max-count={MAX_BATCH_REV_LIST_COMMITS}");
    let (step1_out, step1_written) = run_git_with_stdin(
        Some(path),
        &["rev-list", "--parents", &cap_arg, "--stdin"],
        step1_input.as_bytes(),
        false,
    )?;
    if !step1_out.status.success() {
        return Err(command_error("rev-list", &step1_out));
    }
    step1_written?;

    let step1_stdout = stdout(&step1_out)?;
    let mut parents_map: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut line_count = 0usize;
    for line in step1_stdout.lines() {
        let mut parts = line.split_ascii_whitespace();
        if let Some(oid) = parts.next() {
            parents_map.insert(oid, parts.collect());
            line_count += 1;
        }
    }
    let truncated = line_count >= MAX_BATCH_REV_LIST_COMMITS;

    let mut ambiguous_indices: Vec<usize> = Vec::new();
    let mut boundary_commits: HashSet<&str> = HashSet::new();

    for (idx, &(old, new)) in pairs.iter().enumerate() {
        if results[idx].is_some() {
            continue;
        }
        if !parents_map.contains_key(new) {
            if !truncated {
                boundary_commits.insert(new);
                ambiguous_indices.push(idx);
            }
            continue;
        }

        let mut visited: HashSet<&str> = HashSet::new();
        let mut queue: VecDeque<&str> = VecDeque::new();
        let mut found = false;
        let mut hit_boundary = false;
        visited.insert(new);
        queue.push_back(new);

        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = parents_map.get(cur) {
                for &parent in parents {
                    if parent == old {
                        found = true;
                        break;
                    }
                    if parents_map.contains_key(parent) {
                        if visited.insert(parent) {
                            queue.push_back(parent);
                        }
                    } else {
                        hit_boundary = true;
                        if !truncated {
                            boundary_commits.insert(parent);
                        }
                    }
                }
            }
            if found {
                break;
            }
        }

        if found {
            results[idx] = Some(true);
        } else if !truncated && !hit_boundary {
            results[idx] = Some(false);
        } else if !truncated {
            ambiguous_indices.push(idx);
        }
    }

    if !truncated && !ambiguous_indices.is_empty() && !boundary_commits.is_empty() {
        let mut step2_input = String::new();
        let mut ambig_old: HashSet<&str> = HashSet::new();
        for &idx in &ambiguous_indices {
            if ambig_old.insert(pairs[idx].0) {
                let _ = writeln!(step2_input, "{}", pairs[idx].0);
            }
        }
        for boundary in &boundary_commits {
            let _ = writeln!(step2_input, "^{boundary}");
        }

        let (step2_out, step2_written) = run_git_with_stdin(
            Some(path),
            &["rev-list", &cap_arg, "--stdin"],
            step2_input.as_bytes(),
            false,
        )?;
        if !step2_out.status.success() {
            return Err(command_error("rev-list", &step2_out));
        }
        step2_written?;

        let not_in_any_boundary: HashSet<&str> = stdout(&step2_out)?.lines().collect();
        for &idx in &ambiguous_indices {
            if not_in_any_boundary.contains(pairs[idx].0) {
                results[idx] = Some(false);
            }
        }
    }

    for (idx, &(old, new)) in pairs.iter().enumerate() {
        if results[idx].is_none() {
            results[idx] = Some(is_ancestor(path, old, new)?);
        }
    }

    Ok(results.into_iter().map(Option::unwrap).collect())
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
    let (output, written) = run_git_with_stdin(
        Some(path),
        &["update-ref", "--stdin"],
        edits.as_bytes(),
        false,
    )?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use std::process::Command;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "sup-mirror-unit-{label}-{}-{}",
                std::process::id(),
                NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn git_ok(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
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

    fn init_work_repo(dir: &Path) -> String {
        git_ok(dir, &["init", "-b", "main"]);
        git_ok(dir, &["config", "user.name", "Test"]);
        git_ok(dir, &["config", "user.email", "test@example.invalid"]);
        git_ok(dir, &["commit", "--allow-empty", "-m", "root"]);
        git_ok(dir, &["rev-parse", "HEAD"])
    }

    #[test]
    fn parse_trace_head_symref_handles_v2_v0_http_and_detached_head() {
        let v2 = "22:19:28.710011 pkt-line.c:85 packet:        fetch< 634e998022fafdd92dad512ec7753934e26b734d HEAD symref-target:refs/heads/project-default\n";
        assert_eq!(
            parse_trace_head_symref(v2).as_deref(),
            Some("refs/heads/project-default")
        );

        let v2_http = "22:19:28.710011 pkt-line.c:85 packet:          git< 634e998022fafdd92dad512ec7753934e26b734d HEAD symref-target:refs/heads/release/v2\n";
        assert_eq!(
            parse_trace_head_symref(v2_http).as_deref(),
            Some("refs/heads/release/v2")
        );

        let v0 = "22:20:03.455856 pkt-line.c:85 packet:        fetch< b674c056214204737fd07ccefe39d40e83d3637a HEAD\\0multi_ack symref=HEAD:refs/heads/trunk agent=git/2.43\n";
        assert_eq!(
            parse_trace_head_symref(v0).as_deref(),
            Some("refs/heads/trunk")
        );

        let detached = "22:19:28.710011 pkt-line.c:85 packet:        fetch< 634e998022fafdd92dad512ec7753934e26b734d HEAD\n";
        assert_eq!(parse_trace_head_symref(detached), None);
    }

    #[test]
    fn batch_is_ancestor_matches_git_merge_base_across_topologies() {
        let root = TempDir::new("ancestry");
        let work = root.0.join("work");
        fs::create_dir(&work).unwrap();
        let base = init_work_repo(&work);

        // Linear fast-forward chain: base -> c1 -> c2
        git_ok(&work, &["commit", "--allow-empty", "-m", "c1"]);
        let c1 = git_ok(&work, &["rev-parse", "HEAD"]);
        git_ok(&work, &["commit", "--allow-empty", "-m", "c2"]);
        let c2 = git_ok(&work, &["rev-parse", "HEAD"]);

        // Diverged branch off base: base -> d1 -> d2
        git_ok(&work, &["checkout", "-b", "div", &base]);
        git_ok(&work, &["commit", "--allow-empty", "-m", "d1"]);
        let d1 = git_ok(&work, &["rev-parse", "HEAD"]);
        git_ok(&work, &["commit", "--allow-empty", "-m", "d2"]);
        let d2 = git_ok(&work, &["rev-parse", "HEAD"]);

        // Diamond merge of c2 and d2
        git_ok(&work, &["checkout", "-b", "merged", &c2]);
        git_ok(&work, &["merge", "--no-ff", "-m", "merge d2", &d2]);
        let merged = git_ok(&work, &["rev-parse", "HEAD"]);

        // Unrelated orphan history
        git_ok(&work, &["checkout", "--orphan", "orphan"]);
        git_ok(&work, &["commit", "--allow-empty", "-m", "orphan"]);
        let orphan = git_ok(&work, &["rev-parse", "HEAD"]);

        let pairs: Vec<(&str, &str)> = vec![
            (&base, &c2),     // fast-forward
            (&c1, &c2),       // direct parent fast-forward
            (&c2, &base),     // rewind (force-push backward)
            (&c2, &d2),       // diverged force-push
            (&d1, &merged),   // ancestor through merge commit
            (&c1, &merged),   // ancestor through merge commit
            (&merged, &d2),   // rewind from merge
            (&d2, &orphan),   // unrelated orphan
            (&orphan, &c2),   // orphan to main
            (&c1, &c1),       // identical commit
            (&base, &merged), // deep ancestor
        ];

        let batched = batch_is_ancestor(&work, &pairs).unwrap();
        let expected: Vec<bool> = pairs
            .iter()
            .map(|(old, new)| is_ancestor(&work, old, new).unwrap())
            .collect();
        assert_eq!(batched, expected);
    }

    #[test]
    fn update_refs_streams_large_transactions_over_128kib_for_success_and_verbose_errors() {
        let root = TempDir::new("large-update-refs");
        let work = root.0.join("work");
        let mirror = root.0.join("mirror.git");
        fs::create_dir(&work).unwrap();
        let head = init_work_repo(&work);
        init_bare_mirror(&mirror).unwrap();
        git_ok(&work, &["push", mirror.to_str().unwrap(), "main"]);

        // Build a valid transaction larger than 128 KiB (350+ branches).
        let mut large_create = String::new();
        let mut branch_count = 0usize;
        while large_create.len() <= 140 * 1024 || branch_count < 350 {
            let ref_name = format!(
                "refs/heads/streamed-pipe-regression/group-{:04}/branch-with-long-name-for-payload-size-{:04}",
                branch_count / 50,
                branch_count
            );
            edit_ref(&mut large_create, &ref_name, None, Some(&head));
            branch_count += 1;
        }
        assert!(
            large_create.len() > 128 * 1024,
            "expected >128 KiB payload, got {} bytes",
            large_create.len()
        );
        assert!(branch_count >= 350);

        update_refs(&mirror, &large_create).unwrap();
        let created = local_refs(&mirror, &["refs/heads/streamed-pipe-regression/"]).unwrap();
        assert_eq!(created.len(), branch_count);

        // Build a failing transaction >128 KiB that triggers verbose stderr from
        // `git update-ref --stdin` and confirm it reports the error without deadlocking.
        let mut failing_edits = String::new();
        let wrong_oid = "0".repeat(head.len());
        let mut fail_count = 0usize;
        while failing_edits.len() <= 140 * 1024 || fail_count < 350 {
            let ref_name = format!(
                "refs/heads/streamed-pipe-regression/group-{:04}/branch-with-long-name-for-payload-size-{:04}",
                fail_count / 50,
                fail_count
            );
            let _ = writeln!(failing_edits, "option no-deref");
            let _ = writeln!(failing_edits, "update {ref_name} {head} {wrong_oid}");
            fail_count += 1;
        }
        assert!(failing_edits.len() > 128 * 1024);
        let err = update_refs(&mirror, &failing_edits).unwrap_err();
        assert!(
            err.reason.contains("git update-ref failed"),
            "unexpected error: {err}"
        );
    }
}
