//! Local mirror scheduler, `fork_maintenance`-guarded retention pruning, and loopback HTTP API.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use forge_core::fork_maintenance::{
    MaintenanceAction, MaintenanceSummary, ObjectMaintenanceCandidate, PinKind,
    dry_run_maintenance, plan_object_removal,
};
use forge_core::mirror::{
    DEFAULT_RETENTION_SECS, MirrorConfig, MirrorState, RepositoryAuthority, mirror_lag,
};
use forge_core::packet::redact_secrets;
use forge_git::mirror as git;
use forge_store::mirror::{RepositoryMirror, RetainedCommit, mirror_repository_name};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

use crate::api::http::{Fault, Query, Request, Result, decode};
use crate::service::{CatchUpPlan, IDLE_MEMORY_BUDGET_BYTES, ServiceCheckpoint};
use crate::{claims, views};

/// Default background poll interval for checking due mirrors (5 seconds).
pub const DEFAULT_MIRROR_POLL_MS: u64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorSyncResult {
    pub repo_id: String,
    pub ok: bool,
    pub updated_refs: usize,
    pub retained: usize,
    pub refs_behind: Option<usize>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueMirrorRunReport {
    pub checked_at_ms: i64,
    pub due_count: usize,
    pub synced_count: usize,
    pub failed_count: usize,
    pub results: Vec<MirrorSyncResult>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorPruneReport {
    pub repo_id: String,
    pub dry_run: bool,
    pub pruned: usize,
    pub summary: MaintenanceSummary,
    pub removed_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchedulerTick {
    pub catch_up: CatchUpPlan,
    pub memory_budget_bytes: u64,
    pub report: DueMirrorRunReport,
}

/// Local background mirror scheduler integrated with `ServiceCheckpoint` catch-up logic
/// and bounded by `IDLE_MEMORY_BUDGET_BYTES`.
#[derive(Debug, Clone)]
pub struct MirrorScheduler {
    checkpoint: ServiceCheckpoint,
    poll_interval_ms: u64,
    memory_budget_bytes: u64,
}

impl MirrorScheduler {
    pub const fn new(initial_now_ms: u64, poll_interval_ms: u64) -> Self {
        Self {
            checkpoint: ServiceCheckpoint::new(initial_now_ms, 0),
            poll_interval_ms,
            memory_budget_bytes: IDLE_MEMORY_BUDGET_BYTES,
        }
    }

    pub const fn checkpoint(&self) -> &ServiceCheckpoint {
        &self.checkpoint
    }

    pub const fn memory_budget_bytes(&self) -> u64 {
        self.memory_budget_bytes
    }

    /// Evaluate catch-up state after sleep/restart and run all mirrors due at `now_ms`.
    pub fn tick(
        &mut self,
        db: &Path,
        now_ms: i64,
    ) -> std::result::Result<SchedulerTick, Box<dyn std::error::Error>> {
        let now_u64 = u64::try_from(now_ms.max(0)).unwrap_or(0);
        let catch_up = self
            .checkpoint
            .plan_catch_up(now_u64, self.poll_interval_ms);
        let report = run_due_mirrors(db, now_ms)?;
        let next_seq = self
            .checkpoint
            .last_observation_seq
            .saturating_add(i64::try_from(report.due_count).unwrap_or(0));
        self.checkpoint.advance(now_u64, next_seq);
        Ok(SchedulerTick {
            catch_up,
            memory_budget_bytes: self.memory_budget_bytes,
            report,
        })
    }
}

/// Execute a single mirror sync and persist the updated state, lag, and next schedule.
pub fn sync_mirror(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    now_ms: i64,
) -> std::result::Result<MirrorSyncResult, Box<dyn std::error::Error>> {
    let repo = &mirror.repo_id;
    let path = Path::new(&mirror.local_path);
    let result = match &mirror.config {
        MirrorConfig::Incoming { source } => {
            git::sync_incoming(path, source, mirror.retention_secs, now_ms)
        }
        MirrorConfig::Outgoing { destination } => {
            git::sync_outgoing(path, destination, &store.mirror_remote_refs(repo)?)
        }
    };
    match result {
        Ok(summary) => {
            let retained: Vec<_> = summary
                .retained
                .into_iter()
                .map(|commit| RetainedCommit {
                    ref_name: commit.ref_name,
                    old_oid: commit.old_oid,
                    change_kind: commit.change_kind.into(),
                    retention_ref: commit.retention_ref,
                    retained_at_ms: commit.retained_at_ms,
                    expires_at_ms: commit.expires_at_ms,
                })
                .collect();
            let outgoing = matches!(mirror.config, MirrorConfig::Outgoing { .. })
                .then_some(&summary.remote_refs);
            store.record_mirror_success(
                repo,
                now_ms,
                summary.source_commit_at_ms,
                &retained,
                outgoing,
            )?;
            Ok(MirrorSyncResult {
                repo_id: redact_secrets(repo),
                ok: true,
                updated_refs: summary.updated_refs,
                retained: retained.len(),
                refs_behind: Some(0),
                error: None,
            })
        }
        Err(err) => {
            let reason = redact_secrets(&err.reason);
            store.record_mirror_stop(repo, now_ms, &reason, err.refs_behind)?;
            Ok(MirrorSyncResult {
                repo_id: redact_secrets(repo),
                ok: false,
                updated_refs: 0,
                retained: 0,
                refs_behind: err.refs_behind,
                error: Some(reason),
            })
        }
    }
}

/// Run all scheduled mirrors whose `next_sync_at_ms <= now_ms`.
pub fn run_due_mirrors(
    db: &Path,
    now_ms: i64,
) -> std::result::Result<DueMirrorRunReport, Box<dyn std::error::Error>> {
    if !db.try_exists()? {
        return Ok(DueMirrorRunReport {
            checked_at_ms: now_ms,
            due_count: 0,
            synced_count: 0,
            failed_count: 0,
            results: Vec::new(),
        });
    }
    let mut store = SqliteStore::open(db)?;
    let due = store.list_due_mirrors(now_ms)?;
    let due_count = due.len();
    let mut results = Vec::with_capacity(due_count);
    let mut synced_count = 0;
    let mut failed_count = 0;
    for mirror in &due {
        let outcome = sync_mirror(&mut store, mirror, now_ms)?;
        if outcome.ok {
            synced_count += 1;
        } else {
            failed_count += 1;
        }
        results.push(outcome);
    }
    Ok(DueMirrorRunReport {
        checked_at_ms: now_ms,
        due_count,
        synced_count,
        failed_count,
        results,
    })
}

/// Evaluate retained mirror commits with `fork_maintenance::dry_run_maintenance` and
/// `plan_object_removal`, enforcing active pins and the 14-day minimum grace floor.
pub fn prune_mirror_retained(
    store: &mut SqliteStore,
    mirror: &RepositoryMirror,
    now_ms: i64,
    pinned_oids: &BTreeSet<String>,
    dry_run: bool,
) -> std::result::Result<MirrorPruneReport, Box<dyn std::error::Error>> {
    let retained = store.list_retained_mirror_commits(&mirror.repo_id)?;
    let now_secs = u64::try_from(now_ms.max(0)).unwrap_or(0) / 1_000;
    let mirror_pin = [PinKind::Mirror];
    let candidates: Vec<ObjectMaintenanceCandidate<'_>> = retained
        .iter()
        .map(|commit| {
            let unreachable_since_secs = u64::try_from(commit.retained_at_ms)
                .ok()
                .map(|ms| ms / 1_000);
            let pins: &[PinKind] = if pinned_oids.contains(&commit.old_oid) {
                &mirror_pin
            } else {
                &[]
            };
            ObjectMaintenanceCandidate {
                oid: &commit.old_oid,
                reachable: false,
                unreachable_since_secs,
                pins,
            }
        })
        .collect();

    let summary = dry_run_maintenance(&candidates, now_secs, mirror.retention_secs);
    let mut removable_refs: Vec<String> = Vec::new();
    for (commit, candidate) in retained.iter().zip(candidates.iter()) {
        if plan_object_removal(candidate, now_secs, mirror.retention_secs)
            == MaintenanceAction::Remove
            && commit.expires_at_ms <= now_ms
        {
            removable_refs.push(commit.retention_ref.clone());
        }
    }

    let pruned = if dry_run || removable_refs.is_empty() {
        0
    } else {
        let ref_strs: Vec<&str> = removable_refs.iter().map(String::as_str).collect();
        let path = Path::new(&mirror.local_path);
        let git_pruned = git::delete_retained_refs(path, &ref_strs)?;
        store.delete_retained_mirror_commits(&mirror.repo_id, &ref_strs)?;
        git_pruned
    };

    Ok(MirrorPruneReport {
        repo_id: redact_secrets(&mirror.repo_id),
        dry_run,
        pruned,
        summary,
        removed_refs: removable_refs,
    })
}

pub fn status_data(mirror: &RepositoryMirror) -> Value {
    let lag = mirror_lag(
        &mirror.state,
        mirror.last_success_at_ms,
        mirror.last_attempt_at_ms,
        mirror.refs_behind,
    );
    let (state, stopped_reason) = match &mirror.state {
        MirrorState::NeverSynced => ("never_synced", None),
        MirrorState::Active => ("active", None),
        MirrorState::Stopped { reason } => ("stopped", Some(redact_secrets(reason))),
    };
    let (authority, address) = match mirror.config.authority() {
        RepositoryAuthority::Remote { address } => ("remote", Some(redact_secrets(address))),
        RepositoryAuthority::Local => ("local", None),
    };
    json!({
        "repo_id": redact_secrets(&mirror.repo_id),
        "direction": mirror.config.direction().as_str(),
        "authority": authority,
        "authoritative_address": address,
        "remote": redact_secrets(mirror.config.remote_address()),
        "path": redact_secrets(&mirror.local_path),
        "retention_secs": mirror.retention_secs,
        "sync_interval_secs": mirror.sync_interval_secs,
        "next_sync_at_ms": mirror.next_sync_at_ms,
        "backoff_secs": mirror.backoff_secs,
        "state": state,
        "stopped_reason": stopped_reason,
        "lag_secs": lag.lag_secs,
        "refs_behind": lag.refs_behind,
        "reason": lag.reason.map(redact_secrets),
        "last_attempt_at_ms": mirror.last_attempt_at_ms,
        "last_success_at_ms": mirror.last_success_at_ms,
        "last_source_commit_at_ms": mirror.last_source_commit_at_ms,
    })
}

pub fn status_text(mirror: &RepositoryMirror) -> String {
    let data = status_data(mirror);
    let reason = data["reason"]
        .as_str()
        .map_or_else(String::new, |reason| format!(" — {reason}"));
    let behind = data["refs_behind"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |refs| refs.to_string());
    let lag = data["lag_secs"]
        .as_u64()
        .map_or_else(|| "unknown".into(), |seconds| format!("{seconds}s"));
    let schedule = mirror
        .sync_interval_secs
        .map_or_else(|| "manual".into(), |interval| format!("every {interval}s"));
    format!(
        "{} ({}, {} authority, {schedule}): {}; refs behind: {behind}; lag: {lag}{reason}",
        data["repo_id"].as_str().unwrap(),
        data["direction"].as_str().unwrap(),
        data["authority"].as_str().unwrap(),
        data["state"].as_str().unwrap()
    )
}

pub fn sync_result_json(result: &MirrorSyncResult) -> Value {
    json!({
        "repo_id": result.repo_id,
        "ok": result.ok,
        "updated_refs": result.updated_refs,
        "refs_behind": result.refs_behind,
        "retained": result.retained,
        "error": result.error,
    })
}

pub fn due_run_json(report: &DueMirrorRunReport) -> Value {
    json!({
        "checked_at_ms": report.checked_at_ms,
        "due_count": report.due_count,
        "synced_count": report.synced_count,
        "failed_count": report.failed_count,
        "results": report.results.iter().map(sync_result_json).collect::<Vec<_>>(),
    })
}

pub fn prune_report_json(report: &MirrorPruneReport) -> Value {
    json!({
        "repo_id": report.repo_id,
        "dry_run": report.dry_run,
        "pruned": report.pruned,
        "maintenance_summary": {
            "keep_reachable": report.summary.keep_reachable,
            "keep_pinned": report.summary.keep_pinned,
            "keep_grace": report.summary.keep_grace,
            "remove": report.summary.remove,
        },
        "removed_refs": report.removed_refs,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Route<'a> {
    List,
    Create,
    RunDue,
    Show(&'a str),
    Remove(&'a str),
    Sync(&'a str),
    Schedule(&'a str),
    Prune(&'a str),
}

pub(crate) fn route<'a>(method: &str, path: &'a str) -> Option<Result<Route<'a>>> {
    let tail = path.strip_prefix("/api/v1/mirrors")?;
    use Route::*;
    let (route, allowed) = if tail.is_empty() {
        if method == "POST" {
            (Create, "POST")
        } else {
            (List, "GET")
        }
    } else {
        let parts: Vec<_> = tail.strip_prefix('/')?.split('/').collect();
        match parts.as_slice() {
            ["run-due"] => (RunDue, "POST"),
            [repo_id] if !repo_id.is_empty() => {
                if method == "DELETE" {
                    (Remove(repo_id), "DELETE")
                } else {
                    (Show(repo_id), "GET")
                }
            }
            [repo_id, "sync"] if !repo_id.is_empty() => (Sync(repo_id), "POST"),
            [repo_id, "schedule"] if !repo_id.is_empty() => (Schedule(repo_id), "POST"),
            [repo_id, "prune"] if !repo_id.is_empty() => (Prune(repo_id), "POST"),
            _ => return Some(Err(Fault::new(404, "not_found", "unknown API path"))),
        }
    };
    Some(if method == allowed {
        Ok(route)
    } else {
        Err(Fault::new(
            405,
            "method_not_allowed",
            "method not supported on this path",
        ))
    })
}

pub(crate) fn reply(
    route: Route<'_>,
    db: &Path,
    request: &Request,
    query: Query,
    body: impl FnOnce() -> Result<Value>,
) -> Result<(u16, Value)> {
    use Route::*;
    query.only(&[])?;
    let has_body = request
        .header("content-length")
        .is_some_and(|length| length != "0");
    match route {
        List => {
            let mirrors = if db.try_exists().map_err(|err| Fault::store(err.into()))? {
                SqliteStore::open_readonly(db)
                    .map_err(Fault::store)?
                    .list_mirrors()
                    .map_err(Fault::store)?
            } else {
                Vec::new()
            };
            Ok((
                200,
                views::envelope(
                    "mirror",
                    true,
                    json!({"mirrors": mirrors.iter().map(status_data).collect::<Vec<_>>()}),
                ),
            ))
        }
        Show(repo_id) => {
            let repo_id = decode(repo_id)?;
            if !db.try_exists().map_err(|err| Fault::store(err.into()))? {
                return Err(Fault::new(404, "not_found", "mirror not found"));
            }
            let mirror = SqliteStore::open_readonly(db)
                .map_err(Fault::store)?
                .get_mirror(&repo_id)
                .map_err(Fault::store)?
                .ok_or_else(|| Fault::new(404, "not_found", "mirror not found"))?;
            Ok((200, views::envelope("mirror", true, status_data(&mirror))))
        }
        Create => {
            let data = body_object(
                body()?,
                &[
                    "repo_id",
                    "direction",
                    "remote",
                    "path",
                    "retention_secs",
                    "retention_days",
                    "sync_interval_secs",
                    "now_ms",
                ],
            )?;
            let repo_id = required_text(&data, "repo_id", "missing repo_id")?;
            let direction = required_text(&data, "direction", "missing direction")?;
            let remote_raw = required_text(&data, "remote", "missing remote")?;
            if !matches!(direction, "incoming" | "outgoing") {
                return Err(Fault::bad_request("direction must be incoming or outgoing"));
            }
            let retention_secs = if let Some(secs) = optional_u64(&data, "retention_secs")? {
                secs
            } else if let Some(days) = optional_u64(&data, "retention_days")? {
                days.checked_mul(24 * 60 * 60)
                    .filter(|s| *s <= i64::MAX as u64 / 1_000)
                    .ok_or_else(|| Fault::bad_request("retention_days out of range"))?
            } else {
                DEFAULT_RETENTION_SECS
            };
            let sync_interval_secs = optional_u64(&data, "sync_interval_secs")?;
            if sync_interval_secs == Some(0) {
                return Err(Fault::bad_request(
                    "sync_interval_secs must be greater than zero",
                ));
            }
            let now = optional_i64(&data, "now_ms")?.unwrap_or_else(claims::now_ms);
            let root = StorageConfig::data_root(Some(db));
            let store = SqliteStore::open(db).map_err(Fault::store)?;
            if store.get_mirror(repo_id).map_err(Fault::store)?.is_some() {
                return Err(Fault::new(
                    409,
                    "mirror_exists",
                    "mirror already configured",
                ));
            }
            let remote = git::resolve_remote(remote_raw)
                .map_err(|_| Fault::bad_request("invalid mirror remote address"))?;
            let config = if direction == "incoming" {
                MirrorConfig::Incoming { source: remote }
            } else {
                MirrorConfig::Outgoing {
                    destination: remote,
                }
            };
            let path = optional_text(&data, "path")?
                .map(PathBuf::from)
                .unwrap_or_else(|| root.join("git").join(mirror_repository_name(repo_id)));
            git::init_bare_mirror(&path)
                .map_err(|_| Fault::bad_request("unable to initialize bare mirror repository"))?;
            let path = path
                .canonicalize()
                .map_err(|_| Fault::bad_request("unable to resolve mirror path"))?;
            let path_str = path
                .to_str()
                .ok_or_else(|| Fault::bad_request("mirror path must be UTF-8"))?;
            if store
                .list_mirrors()
                .map_err(Fault::store)?
                .iter()
                .any(|existing| existing.local_path == path_str)
            {
                return Err(Fault::new(
                    409,
                    "mirror_path_exists",
                    "local bare repository is already configured as a mirror",
                ));
            }
            if let MirrorConfig::Incoming { source } = &config {
                git::protect_incoming(&path, source)
                    .map_err(|_| Fault::bad_request("failed to protect incoming mirror"))?;
            }
            store
                .create_mirror_with_schedule(
                    repo_id,
                    &config,
                    path_str,
                    retention_secs,
                    sync_interval_secs,
                    now,
                )
                .map_err(|_| Fault::bad_request("failed to persist mirror"))?;
            let mirror = store
                .get_mirror(repo_id)
                .map_err(Fault::store)?
                .ok_or_else(|| Fault::new(500, "internal_error", "mirror was not saved"))?;
            Ok((201, views::envelope("mirror", true, status_data(&mirror))))
        }
        Remove(repo_id) => {
            let repo_id = decode(repo_id)?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let removed = store.remove_mirror(&repo_id).map_err(Fault::store)?;
            if !removed {
                return Err(Fault::new(404, "not_found", "mirror not found"));
            }
            Ok((
                200,
                views::envelope(
                    "mirror",
                    true,
                    json!({"repo_id": redact_secrets(&repo_id), "removed": true}),
                ),
            ))
        }
        Schedule(repo_id) => {
            let repo_id = decode(repo_id)?;
            let data = body_object(body()?, &["sync_interval_secs", "now_ms"])?;
            let sync_interval_secs = match data.get("sync_interval_secs") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let secs = n
                        .as_u64()
                        .filter(|&v| v > 0)
                        .ok_or_else(|| Fault::bad_request("sync_interval_secs must be positive"))?;
                    Some(secs)
                }
                Some(_) => {
                    return Err(Fault::bad_request(
                        "sync_interval_secs must be a positive integer or null",
                    ));
                }
            };
            let now = optional_i64(&data, "now_ms")?.unwrap_or_else(claims::now_ms);
            let store = SqliteStore::open(db).map_err(Fault::store)?;
            if store.get_mirror(&repo_id).map_err(Fault::store)?.is_none() {
                return Err(Fault::new(404, "not_found", "mirror not found"));
            }
            store
                .set_mirror_schedule(&repo_id, sync_interval_secs, now)
                .map_err(|_| Fault::bad_request("invalid schedule"))?;
            let mirror = store
                .get_mirror(&repo_id)
                .map_err(Fault::store)?
                .ok_or_else(|| Fault::new(404, "not_found", "mirror not found"))?;
            Ok((200, views::envelope("mirror", true, status_data(&mirror))))
        }
        Sync(repo_id) => {
            let repo_id = decode(repo_id)?;
            let now = if has_body {
                let data = body_object(body()?, &["now_ms"])?;
                optional_i64(&data, "now_ms")?.unwrap_or_else(claims::now_ms)
            } else {
                claims::now_ms()
            };
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let mirror = store
                .get_mirror(&repo_id)
                .map_err(Fault::store)?
                .ok_or_else(|| Fault::new(404, "not_found", "mirror not found"))?;
            let outcome = sync_mirror(&mut store, &mirror, now)
                .map_err(|_| Fault::new(500, "sync_failed", "mirror sync failed"))?;
            let status = if outcome.ok { 200 } else { 409 };
            Ok((
                status,
                views::envelope("mirror", outcome.ok, sync_result_json(&outcome)),
            ))
        }
        RunDue => {
            let now = if has_body {
                let data = body_object(body()?, &["now_ms"])?;
                optional_i64(&data, "now_ms")?.unwrap_or_else(claims::now_ms)
            } else {
                claims::now_ms()
            };
            let report = run_due_mirrors(db, now)
                .map_err(|_| Fault::new(500, "sync_failed", "due mirror sync failed"))?;
            Ok((200, views::envelope("mirror", true, due_run_json(&report))))
        }
        Prune(repo_id) => {
            let repo_id = decode(repo_id)?;
            let data = if has_body {
                body_object(body()?, &["now_ms", "dry_run", "pinned_oids"])?
            } else {
                json!({})
            };
            let now = optional_i64(&data, "now_ms")?.unwrap_or_else(claims::now_ms);
            let dry_run = match data.get("dry_run") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return Err(Fault::bad_request("dry_run must be a boolean")),
            };
            let mut pinned_oids = BTreeSet::new();
            if let Some(pins) = data.get("pinned_oids") {
                let array = pins
                    .as_array()
                    .ok_or_else(|| Fault::bad_request("pinned_oids must be an array of strings"))?;
                for pin in array {
                    let oid = pin
                        .as_str()
                        .ok_or_else(|| Fault::bad_request("pinned_oids entries must be strings"))?;
                    pinned_oids.insert(oid.to_owned());
                }
            }
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            let mirror = store
                .get_mirror(&repo_id)
                .map_err(Fault::store)?
                .ok_or_else(|| Fault::new(404, "not_found", "mirror not found"))?;
            let report = prune_mirror_retained(&mut store, &mirror, now, &pinned_oids, dry_run)
                .map_err(|_| Fault::new(500, "prune_failed", "mirror retention prune failed"))?;
            Ok((
                200,
                views::envelope("mirror", true, prune_report_json(&report)),
            ))
        }
    }
}

fn body_object(value: Value, allowed: &[&str]) -> Result<Value> {
    if value
        .as_object()
        .is_some_and(|object| object.keys().all(|key| allowed.contains(&key.as_str())))
    {
        Ok(value)
    } else {
        Err(Fault::bad_request(
            "expected a mirror request object with supported fields",
        ))
    }
}

fn optional_text<'a>(data: &'a Value, key: &str) -> Result<Option<&'a str>> {
    data.get(key)
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| Fault::bad_request("expected string fields"))
        })
        .transpose()
}

fn required_text<'a>(data: &'a Value, key: &str, message: &'static str) -> Result<&'a str> {
    optional_text(data, key)?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Fault::bad_request(message))
}

fn optional_u64(data: &Value, key: &str) -> Result<Option<u64>> {
    match data.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_u64()
            .map(Some)
            .ok_or_else(|| Fault::bad_request("expected nonnegative integer field")),
    }
}

fn optional_i64(data: &Value, key: &str) -> Result<Option<i64>> {
    match data.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .filter(|&v| v >= 0)
            .map(Some)
            .ok_or_else(|| Fault::bad_request("expected nonnegative integer timestamp")),
    }
}
