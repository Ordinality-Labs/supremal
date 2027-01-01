//! Shared read-only doctor collector used by CLI, HTTP API, and MCP.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use forge_connect::REMOTE_LOW_THRESHOLD;
use forge_core::auth::CredentialStatus;
use forge_core::packet::redact_secrets;
use forge_core::runner::JobStatus;
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{SqliteStore, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::views;

/// Age after which an observation stream with no newer reads is considered stalled (15 minutes).
pub const STALLED_READ_AGE_MS: i64 = 15 * 60 * 1_000;

/// Window before expiry during which an active credential is flagged as expiring soon (24 hours).
pub const CREDENTIAL_EXPIRING_SOON_MS: i64 = 24 * 60 * 60 * 1_000;

/// Per-folder disk usage breakdown under `StorageConfig::data_root()`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskUse {
    pub store_bytes: u64,
    pub mirrors_bytes: u64,
    pub files_bytes: u64,
    pub logs_bytes: u64,
}

impl DiskUse {
    pub const fn total_bytes(self) -> u64 {
        self.store_bytes
            .saturating_add(self.mirrors_bytes)
            .saturating_add(self.files_bytes)
            .saturating_add(self.logs_bytes)
    }

    fn summary(self) -> String {
        format!(
            "{} total (store: {}, mirrors: {}, files: {}, logs: {})",
            format_bytes(self.total_bytes()),
            format_bytes(self.store_bytes),
            format_bytes(self.mirrors_bytes),
            format_bytes(self.files_bytes),
            format_bytes(self.logs_bytes),
        )
    }

    fn to_json(self) -> Value {
        json!({
            "total_bytes": self.total_bytes(),
            "store_bytes": self.store_bytes,
            "mirrors_bytes": self.mirrors_bytes,
            "files_bytes": self.files_bytes,
            "logs_bytes": self.logs_bytes,
        })
    }
}

/// Collect live read-only doctor diagnostics using environment/default store discovery.
pub fn collect_default() -> Value {
    let db_path = SqliteStore::configured_path();
    let data_root = StorageConfig::data_root(db_path.as_deref());
    let config = StorageConfig::load(&data_root);
    collect(db_path.as_deref(), &data_root, config.as_ref(), now_ms())
}

/// Collect live read-only doctor diagnostics for an explicit SQLite database path.
pub fn collect_for_store(db_path: &Path, config: Option<&StorageConfig>) -> Value {
    let data_root = StorageConfig::data_root(Some(db_path));
    match config {
        Some(cfg) => collect(Some(db_path), &data_root, Ok(cfg), now_ms()),
        None => {
            let loaded = StorageConfig::load(&data_root);
            collect(Some(db_path), &data_root, loaded.as_ref(), now_ms())
        }
    }
}

/// Collect live read-only doctor diagnostics with an explicit clock (for deterministic tests).
pub fn collect(
    db_path: Option<&Path>,
    data_root: &Path,
    config: Result<&StorageConfig, &StoreError>,
    now_ms: i64,
) -> Value {
    let backup = BackupState::load_optional(data_root);
    collect_with_backup(db_path, data_root, config, backup, now_ms)
}

pub(crate) fn collect_with_backup(
    db_path: Option<&Path>,
    data_root: &Path,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
    now_ms: i64,
) -> Value {
    let mut findings: Vec<Value> = Vec::new();
    let mut endpoints_contacted: Vec<String> = Vec::new();

    let disk_result = measure_disk_use(data_root, db_path);
    let (disk_finding, disk_json) = match disk_result {
        Ok(disk) => (
            finding("disk_use", "ok", &disk.summary(), "none"),
            disk.to_json(),
        ),
        Err(err) => (
            finding(
                "disk_use",
                "error",
                &redact_secrets(&err.to_string()),
                "check permissions on the Supremal data directory",
            ),
            DiskUse::default().to_json(),
        ),
    };

    let store_state = open_store_if_present(db_path);
    match store_state {
        StoreProbe::Missing => {
            findings.push(finding("stalled_reads", "ok", "0", "none"));
            findings.push(finding("unevaluated_checks", "ok", "0", "none"));
            findings.push(disk_finding);
            findings.push(finding(
                "api_allowance_left",
                "unknown",
                "not_connected",
                "sign in with sup auth login or connect an account with sup profile",
            ));
            findings.push(finding("endpoints_contacted", "ok", "none", "none"));
            findings.push(check_emergency_stop_marker_only(db_path));
            findings.push(finding("credentials", "ok", "0 active", "none"));
            findings.push(finding("unconfirmed_actions", "ok", "0", "none"));
            findings.push(finding("uncertain_runner_jobs", "ok", "0", "none"));
        }
        StoreProbe::Error(err) => {
            let msg = redact_secrets(&err.to_string());
            let next = "inspect or restore the Supremal SQLite database";
            findings.push(finding("store", "error", &msg, next));
            findings.push(finding("stalled_reads", "error", "unavailable", next));
            findings.push(finding("unevaluated_checks", "error", "unavailable", next));
            findings.push(disk_finding);
            findings.push(finding("api_allowance_left", "error", "unavailable", next));
            findings.push(finding("endpoints_contacted", "error", "unavailable", next));
            findings.push(check_emergency_stop_marker_only(db_path));
            findings.push(finding("credentials", "error", "unavailable", next));
            findings.push(finding("unconfirmed_actions", "error", "unavailable", next));
            findings.push(finding(
                "uncertain_runner_jobs",
                "error",
                "unavailable",
                next,
            ));
            findings.push(finding(
                "queue_pause",
                "error",
                "could not read local queue pause state",
                "check access to the Supremal store",
            ));
        }
        StoreProbe::Open(store) => {
            findings.push(check_stalled_reads(&store, now_ms));
            findings.push(check_unevaluated_checks(&store));
            findings.push(disk_finding);
            findings.push(check_api_allowance(&store));
            let (ep_finding, hosts) = check_endpoints_contacted(&store);
            endpoints_contacted = hosts;
            findings.push(ep_finding);
            findings.push(check_emergency_stop(&store));
            findings.push(check_credentials(&store, now_ms));
            findings.push(check_unconfirmed_actions(&store));
            findings.push(check_uncertain_runner_jobs(&store));
            extend_queue_pause_findings(&store, &mut findings);
        }
    }

    let storage: Vec<Value> = match config {
        Ok(config) => config
            .role_statuses()
            .into_iter()
            .map(|status| {
                let authority = if status.authoritative {
                    "authoritative"
                } else {
                    "rebuildable"
                };
                findings.push(finding(
                    &format!("storage_{}", status.role),
                    "ok",
                    &format!("{} ({authority})", status.backend),
                    "none",
                ));
                json!({
                    "role": status.role.as_str(),
                    "backend": status.backend,
                    "authoritative": status.authoritative,
                    "guarantees": status
                        .guarantees
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                })
            })
            .collect(),
        Err(err) => {
            findings.push(finding(
                "storage_config",
                "error",
                &redact_secrets(&err.to_string()),
                "check the Supremal storage configuration",
            ));
            Vec::new()
        }
    };

    let backup_json = match backup {
        Ok(Some(state)) => {
            let tested = match (
                state.last_tested_restore_at_ms,
                state.last_tested_restore_ok,
            ) {
                (Some(ts), Some(true)) => {
                    format!("last tested restore: {} (ok)", format_utc_timestamp(ts))
                }
                (Some(ts), Some(false)) => {
                    format!("last tested restore: {} (failed)", format_utc_timestamp(ts))
                }
                _ => "last tested restore: never".to_owned(),
            };
            let sched = match &state.schedule {
                Some(s) => format!("every {}", format_interval(s.interval_secs)),
                None => "unscheduled".to_owned(),
            };
            let last = match state.last_backup_at_ms {
                Some(ts) => format!("last backup: {}", format_utc_timestamp(ts)),
                None => "last backup: never".to_owned(),
            };
            let (status, next_step) = match state.last_tested_restore_ok {
                Some(true) => ("ok", "none"),
                Some(false) => (
                    "warning",
                    "investigate backup and run sup backup test-restore",
                ),
                None => ("warning", "run sup backup test-restore to verify a restore"),
            };
            findings.push(finding(
                "backups",
                status,
                &format!("{sched}, {last}, {tested}"),
                next_step,
            ));
            state.to_json_value()
        }
        Ok(None) => {
            findings.push(finding(
                "backups",
                "unknown",
                "not configured, last tested restore: never",
                "run sup backup schedule --interval 24h --destination <dir>",
            ));
            Value::Null
        }
        Err(err) => {
            findings.push(finding(
                "backups",
                "error",
                &redact_secrets(&err.to_string()),
                "check backup.json in the Supremal data directory",
            ));
            Value::Null
        }
    };

    let ok = !findings.iter().any(|item| item["status"] == "error");

    views::envelope(
        "doctor",
        ok,
        json!({
            "telemetry": false,
            "endpoints_contacted": endpoints_contacted,
            "disk_use": disk_json,
            "findings": findings,
            "storage": storage,
            "backup": backup_json,
        }),
    )
}

enum StoreProbe {
    Missing,
    Open(SqliteStore),
    Error(StoreError),
}

fn open_store_if_present(db_path: Option<&Path>) -> StoreProbe {
    let Some(path) = db_path else {
        return StoreProbe::Missing;
    };
    match path.try_exists() {
        Ok(false) => StoreProbe::Missing,
        Ok(true) => match SqliteStore::open_readonly(path) {
            Ok(store) => StoreProbe::Open(store),
            Err(err) => StoreProbe::Error(err),
        },
        Err(err) => StoreProbe::Error(StoreError::Io(err)),
    }
}

fn finding(check: &str, status: &str, value: &str, next_step: &str) -> Value {
    json!({
        "check": check,
        "status": status,
        "value": redact_secrets(value),
        "next_step": redact_secrets(next_step),
    })
}

fn check_stalled_reads(store: &SqliteStore, now_ms: i64) -> Value {
    match store.latest_observation_timestamps() {
        Ok(streams) => {
            let stalled: Vec<String> = streams
                .into_iter()
                .filter(|(_, _, _, observed_at_ms)| {
                    now_ms.saturating_sub(*observed_at_ms) > STALLED_READ_AGE_MS
                })
                .map(|(provider, instance, account, _)| {
                    redact_secrets(&format!("{provider}/{instance}/{account}"))
                })
                .collect();
            if stalled.is_empty() {
                finding("stalled_reads", "ok", "0", "none")
            } else {
                finding(
                    "stalled_reads",
                    "warning",
                    &format!("{} ({})", stalled.len(), stalled.join(", ")),
                    "check provider connectivity and refresh sync state",
                )
            }
        }
        Err(err) => finding(
            "stalled_reads",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn check_unevaluated_checks(store: &SqliteStore) -> Value {
    match store.count_unevaluated_ci_results() {
        Ok(0) => finding("unevaluated_checks", "ok", "0", "none"),
        Ok(count) => finding(
            "unevaluated_checks",
            "warning",
            &count.to_string(),
            "inspect unevaluated checks with sup result explain",
        ),
        Err(err) => finding(
            "unevaluated_checks",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn check_api_allowance(store: &SqliteStore) -> Value {
    match store.list_rate_budgets() {
        Ok(records) if records.is_empty() => finding(
            "api_allowance_left",
            "unknown",
            "not_connected",
            "sign in with sup auth login or connect an account with sup profile",
        ),
        Ok(records) => {
            let mut low = false;
            let mut parts = Vec::with_capacity(records.len());
            for rec in records {
                let remaining = rec
                    .last_remaining
                    .unwrap_or_else(|| rec.hourly_limit.saturating_sub(rec.spent));
                let limit = rec.remote_limit.unwrap_or(rec.hourly_limit);
                if remaining <= REMOTE_LOW_THRESHOLD {
                    low = true;
                }
                parts.push(redact_secrets(&format!(
                    "{}/{} ({}): {remaining}/{limit}",
                    rec.provider, rec.instance, rec.account
                )));
            }
            if low {
                finding(
                    "api_allowance_left",
                    "warning",
                    &parts.join("; "),
                    "wait for rate-limit reset or reduce polling frequency",
                )
            } else {
                finding("api_allowance_left", "ok", &parts.join("; "), "none")
            }
        }
        Err(err) => finding(
            "api_allowance_left",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn check_endpoints_contacted(store: &SqliteStore) -> (Value, Vec<String>) {
    match store.distinct_contacted_hosts() {
        Ok(raw_hosts) => {
            let hosts: Vec<String> = raw_hosts
                .into_iter()
                .map(|host| redact_secrets(&host))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let value = if hosts.is_empty() {
                "none".to_owned()
            } else {
                hosts.join(", ")
            };
            (finding("endpoints_contacted", "ok", &value, "none"), hosts)
        }
        Err(err) => (
            finding(
                "endpoints_contacted",
                "error",
                &redact_secrets(&err.to_string()),
                "inspect or restore the Supremal SQLite database",
            ),
            Vec::new(),
        ),
    }
}

fn check_emergency_stop_marker_only(db_path: Option<&Path>) -> Value {
    let Some(path) = db_path else {
        return finding("emergency_stop", "ok", "active", "none");
    };
    match forge_store::has_stop_marker(path) {
        Ok(true) => finding(
            "emergency_stop",
            "warning",
            "stopped (marker file present)",
            "inspect stop status and run sup resume when safe",
        ),
        Ok(false) => finding("emergency_stop", "ok", "active", "none"),
        Err(err) => finding(
            "emergency_stop",
            "error",
            &redact_secrets(&err.to_string()),
            "check access to the Supremal data directory",
        ),
    }
}

fn check_emergency_stop(store: &SqliteStore) -> Value {
    match store.is_automation_stopped() {
        Ok(true) => {
            let reason = store
                .automation_stop_reason()
                .ok()
                .flatten()
                .filter(|r| !r.trim().is_empty());
            let value = match reason {
                Some(reason) => format!("stopped ({})", redact_secrets(&reason)),
                None => "stopped".to_owned(),
            };
            finding(
                "emergency_stop",
                "warning",
                &value,
                "inspect stop status and run sup resume when safe",
            )
        }
        Ok(false) => finding("emergency_stop", "ok", "active", "none"),
        Err(err) => finding(
            "emergency_stop",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn check_credentials(store: &SqliteStore, now_ms: i64) -> Value {
    match store.credential_refs() {
        Ok(creds) => {
            let mut revoked = 0usize;
            let mut missing = 0usize;
            let mut expired = 0usize;
            let mut expiring_soon = 0usize;
            for cred in &creds {
                match cred.status {
                    CredentialStatus::Revoked => revoked += 1,
                    CredentialStatus::Missing => missing += 1,
                    CredentialStatus::Expired => expired += 1,
                    CredentialStatus::Active => {
                        if let Some(exp) = cred.expires_at_ms {
                            if exp <= now_ms {
                                expired += 1;
                            } else if exp <= now_ms.saturating_add(CREDENTIAL_EXPIRING_SOON_MS) {
                                expiring_soon += 1;
                            }
                        }
                    }
                }
            }
            let mut issues = Vec::new();
            if revoked > 0 {
                issues.push(format!("{revoked} revoked"));
            }
            if expired > 0 {
                issues.push(format!("{expired} expired"));
            }
            if missing > 0 {
                issues.push(format!("{missing} missing"));
            }
            if expiring_soon > 0 {
                issues.push(format!("{expiring_soon} expiring soon"));
            }
            if issues.is_empty() {
                finding(
                    "credentials",
                    "ok",
                    &format!("{} active", creds.len()),
                    "none",
                )
            } else {
                finding(
                    "credentials",
                    "warning",
                    &issues.join(", "),
                    "run sup auth status and sign in again with sup auth login",
                )
            }
        }
        Err(err) => finding(
            "credentials",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn check_unconfirmed_actions(store: &SqliteStore) -> Value {
    match store.list_actions() {
        Ok(actions) => {
            let count = actions
                .iter()
                .filter(|action| matches!(action.state.as_str(), "sending" | "unconfirmed"))
                .count();
            if count == 0 {
                finding("unconfirmed_actions", "ok", "0", "none")
            } else {
                finding(
                    "unconfirmed_actions",
                    "warning",
                    &count.to_string(),
                    "run sup stop --json and reconcile unconfirmed actions before retrying",
                )
            }
        }
        Err(err) => finding(
            "unconfirmed_actions",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn check_uncertain_runner_jobs(store: &SqliteStore) -> Value {
    match store.list_runner_jobs() {
        Ok(jobs) => {
            let count = jobs
                .iter()
                .filter(|job| job.status == JobStatus::Uncertain)
                .count();
            if count == 0 {
                finding("uncertain_runner_jobs", "ok", "0", "none")
            } else {
                finding(
                    "uncertain_runner_jobs",
                    "warning",
                    &count.to_string(),
                    "inspect uncertain runner jobs with sup runner status",
                )
            }
        }
        Err(err) => finding(
            "uncertain_runner_jobs",
            "error",
            &redact_secrets(&err.to_string()),
            "inspect or restore the Supremal SQLite database",
        ),
    }
}

fn extend_queue_pause_findings(store: &SqliteStore, findings: &mut Vec<Value>) {
    match store.queue_pause_warnings() {
        Ok(warnings) => {
            for warning in warnings {
                findings.push(finding(
                    "queue_pause",
                    "warning",
                    &warning,
                    "check the Mergify queue with the operator",
                ));
            }
        }
        Err(err) => {
            findings.push(finding(
                "queue_pause",
                "error",
                &redact_secrets(&err.to_string()),
                "check access to the Supremal store",
            ));
        }
    }
}

/// Measure disk usage under `data_root` broken down into `store`, `mirrors`, `files`, and `logs`.
pub fn measure_disk_use(data_root: &Path, db_path: Option<&Path>) -> Result<DiskUse, StoreError> {
    let mut store_bytes = dir_bytes(&data_root.join("store"))?;
    let mirrors_bytes = dir_bytes(&data_root.join("mirrors"))?;
    let files_bytes = dir_bytes(&data_root.join("files"))?;
    let logs_bytes = dir_bytes(&data_root.join("logs"))?;

    let mut counted_files: BTreeSet<PathBuf> = BTreeSet::new();

    // Count SQLite database and sidecar files living directly inside `data_root`.
    match fs::read_dir(data_root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                let file_type = entry.file_type()?;
                if file_type.is_symlink() || !file_type.is_file() {
                    continue;
                }
                let path = entry.path();
                if is_store_file(&path) {
                    let meta = fs::symlink_metadata(&path)?;
                    store_bytes = store_bytes.saturating_add(meta.len());
                    if let Ok(canonical) = fs::canonicalize(&path) {
                        counted_files.insert(canonical);
                    }
                }
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(StoreError::Io(err)),
    }

    // If `db_path` points outside `data_root` (and not inside `data_root/store`), count it and its WAL/SHM files.
    if let Some(db) = db_path {
        let store_dir = data_root.join("store");
        let canonical_store_dir = fs::canonicalize(&store_dir).ok();
        for suffix in ["", "-wal", "-shm"] {
            let mut candidate_os = db.as_os_str().to_os_string();
            candidate_os.push(suffix);
            let candidate = PathBuf::from(candidate_os);
            let meta = match fs::symlink_metadata(&candidate) {
                Ok(m) if !m.file_type().is_symlink() && m.is_file() => m,
                Ok(_) => continue,
                Err(err) if err.kind() == ErrorKind::NotFound => continue,
                Err(err) => return Err(StoreError::Io(err)),
            };
            let canonical = fs::canonicalize(&candidate).unwrap_or(candidate);
            if let Some(ref sd) = canonical_store_dir
                && canonical.starts_with(sd)
            {
                continue;
            }
            if counted_files.insert(canonical) {
                store_bytes = store_bytes.saturating_add(meta.len());
            }
        }
    }

    Ok(DiskUse {
        store_bytes,
        mirrors_bytes,
        files_bytes,
        logs_bytes,
    })
}

fn is_store_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".db")
        || name.ends_with(".db-wal")
        || name.ends_with(".db-shm")
        || name.contains(".db.bak-")
        || name.ends_with(".db.writer.lock")
        || name.ends_with(".db.dispatch.lock")
        || name.ends_with(".db.stopped")
}

fn dir_bytes(root: &Path) -> Result<u64, StoreError> {
    let meta = match fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(StoreError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.is_file() {
        return Ok(meta.len());
    }
    let mut total = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == ErrorKind::NotFound => continue,
            Err(err) => return Err(StoreError::Io(err)),
        };
        for entry in entries {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                let meta = fs::symlink_metadata(entry.path())?;
                total = total.saturating_add(meta.len());
            }
        }
    }
    Ok(total)
}

/// Format a byte count into a concise human-readable string (`0B`, `512B`, `1.5KiB`, `2.0MiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes < KIB {
        format!("{bytes}B")
    } else if bytes < MIB {
        format!("{:.1}KiB", bytes as f64 / KIB as f64)
    } else if bytes < GIB {
        format!("{:.1}MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{:.1}GiB", bytes as f64 / GIB as f64)
    }
}

fn now_ms() -> i64 {
    crate::claims::now_ms()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    use forge_connect::{RateBudget, RateBudgetKey, RateLimitSnapshot};
    use forge_core::action::ActorRole;
    use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
    use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
    use forge_core::claim::Actor;
    use forge_core::routing::TrustClass;
    use forge_core::runner::{
        ChangeRequest, JobBudget, JobSpec, RunnerConstraints, RunnerRecord, RunnerStatus,
        TrunkPolicy, resolve_job_policy,
    };
    use forge_store::ci_evidence::CiScope;
    use forge_store::{NewAction, NewActionLogEntry, ObservationInput, SqliteStore, StorageConfig};

    use super::*;
    use crate::api::Server;
    use crate::mcp::ClaimSession;

    fn find_check<'a>(doc: &'a Value, name: &str) -> &'a Value {
        doc["data"]["findings"]
            .as_array()
            .expect("findings array")
            .iter()
            .find(|f| f["check"] == name)
            .unwrap_or_else(|| panic!("missing finding {name} in {doc}"))
    }

    fn http_get_doctor(addr: std::net::SocketAddr, token: &str) -> Value {
        let mut stream = TcpStream::connect(addr).unwrap();
        let req = format!(
            "GET /api/v1/doctor HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).unwrap();
        let (_, body) = raw.split_once("\r\n\r\n").expect("HTTP response body");
        serde_json::from_str(body).expect("valid JSON doctor response")
    }

    #[test]
    fn live_doctor_reports_all_ten_checks_disk_use_redaction_and_parity() {
        let dir = tempfile::tempdir().unwrap();
        let data_root = dir.path().join(".supremal");
        fs::create_dir_all(data_root.join("mirrors")).unwrap();
        fs::create_dir_all(data_root.join("files")).unwrap();
        fs::create_dir_all(data_root.join("logs")).unwrap();
        fs::write(data_root.join("mirrors").join("repo.pack"), vec![1u8; 1024]).unwrap();
        fs::write(
            data_root.join("files").join("artifact.bin"),
            vec![2u8; 2048],
        )
        .unwrap();
        fs::write(data_root.join("logs").join("service.log"), vec![3u8; 512]).unwrap();

        let db_path = data_root.join("supremal.db");
        let now = now_ms();
        let seeded_secret = concat!("ghp_", "mockDoctorSecretToken1234567890");

        {
            let mut store = SqliteStore::open(&db_path).unwrap();

            // 1. Observations: one fresh, one stalled (> 15 minutes old)
            store
                .append_observation(&ObservationInput {
                    provider: "github".into(),
                    instance: "api.github.com".into(),
                    account: "acct-fresh".into(),
                    native_id: "pr-1".into(),
                    observed_at_ms: now - 60_000,
                    occurred_at_ms: now - 60_000,
                    payload_digest: "d1".into(),
                    payload: "{}".into(),
                })
                .unwrap();
            store
                .append_observation(&ObservationInput {
                    provider: "github".into(),
                    instance: "api.github.com".into(),
                    account: "acct-stalled".into(),
                    native_id: "pr-2".into(),
                    observed_at_ms: now - STALLED_READ_AGE_MS - 60_000,
                    occurred_at_ms: now - STALLED_READ_AGE_MS - 60_000,
                    payload_digest: "d2".into(),
                    payload: "{}".into(),
                })
                .unwrap();

            // 2. CI results: one trusted success, two unevaluated (null conclusion + untrusted)
            let scope = CiScope {
                provider: "github",
                instance: "api.github.com",
                repository: "owner/repo",
            };
            store
                .append_ci_result(
                    scope,
                    &CiResult {
                        binding: CheckBinding {
                            check: Some("build".into()),
                            ..Default::default()
                        },
                        reporter_trust: ReporterTrust::Trusted,
                        attempt: Some(1),
                        conclusion: Some("success".into()),
                    },
                )
                .unwrap();
            store
                .append_ci_result(
                    scope,
                    &CiResult {
                        binding: CheckBinding {
                            check: Some("slow-test".into()),
                            ..Default::default()
                        },
                        reporter_trust: ReporterTrust::Trusted,
                        attempt: Some(1),
                        conclusion: Some("timed_out".into()),
                    },
                )
                .unwrap();
            store
                .append_ci_result(
                    scope,
                    &CiResult {
                        binding: CheckBinding {
                            check: Some("external".into()),
                            ..Default::default()
                        },
                        reporter_trust: ReporterTrust::Untrusted,
                        attempt: Some(1),
                        conclusion: Some("success".into()),
                    },
                )
                .unwrap();

            // 3. Actions: one confirmed, one sending, one unconfirmed
            for (id, state) in [
                ("act-ok", "confirmed"),
                ("act-send", "sending"),
                ("act-unc", "unconfirmed"),
            ] {
                store
                    .record_action_with_log(
                        &NewAction {
                            id: id.into(),
                            idempotency_key: format!("key-{id}"),
                            action_class: "A1".into(),
                            state: state.into(),
                            actor: "agent".into(),
                            account: "acct-1".into(),
                            grant_id: None,
                            payload: "{}".into(),
                            outcome: None,
                            created_at_ms: now,
                            updated_at_ms: now,
                        },
                        &NewActionLogEntry {
                            action_id: id.into(),
                            idempotency_key: format!("key-{id}"),
                            event_kind: state.into(),
                            state: state.into(),
                            initiator: "agent".into(),
                            agent: None,
                            executor: "agent".into(),
                            account: "acct-1".into(),
                            grant_id: None,
                            detail: state.into(),
                            created_at_ms: now,
                        },
                    )
                    .unwrap();
            }

            // 4. Runner job: uncertain after lease timeout on publishing job
            let constraints = RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec!["cargo".into()],
            };
            let resolved_policy = resolve_job_policy(
                &TrunkPolicy {
                    checks: vec!["test".into()],
                    trust_class: TrustClass::Protected,
                    runner: constraints.clone(),
                    budget: JobBudget {
                        max_duration_secs: 60,
                        max_cost_micro_usd: 1_000,
                    },
                    secrets: Vec::new(),
                },
                &ChangeRequest::default(),
                false,
            );
            store
                .register_runner(RunnerRecord {
                    id: "runner-1".into(),
                    status: RunnerStatus::Approved,
                    trust_class: TrustClass::Protected,
                    capabilities: constraints,
                })
                .unwrap();
            store.approve_runner("runner-1").unwrap();
            store
                .enqueue_runner_job(JobSpec {
                    id: "job-uncertain".into(),
                    repository: "owner/repo".into(),
                    policy: resolved_policy,
                    publishes: true,
                    protected_approved: true,
                })
                .unwrap();
            store.lease_runner_job("runner-1", 100, 1_000).unwrap();
            store.expire_runner_leases(2_000).unwrap();

            // 5. Credentials: one revoked, one expiring soon
            store
                .save_credential_ref(&CredentialRef {
                    id: "cred-revoked".into(),
                    provider: Provider::GitHub,
                    instance: "github.com".into(),
                    provider_user_id: "1".into(),
                    login: "alice".into(),
                    scopes: "".into(),
                    store_backend: "keyring".into(),
                    status: CredentialStatus::Revoked,
                    expires_at_ms: None,
                    created_at_ms: now,
                    updated_at_ms: now,
                })
                .unwrap();
            store
                .save_credential_ref(&CredentialRef {
                    id: "cred-expiring".into(),
                    provider: Provider::GitLab,
                    instance: "gitlab.example.com".into(),
                    provider_user_id: "2".into(),
                    login: "bob".into(),
                    scopes: "read_user".into(),
                    store_backend: "keyring".into(),
                    status: CredentialStatus::Active,
                    expires_at_ms: Some(now + 60_000),
                    created_at_ms: now,
                    updated_at_ms: now,
                })
                .unwrap();

            // 6. Rate budget + contacted endpoint via RateBudget::persist
            let mut budget = RateBudget::default_at(now);
            budget.record(
                &RateLimitSnapshot {
                    cost: 10,
                    remaining: 250,
                    limit: 5_000,
                    reset_at: None,
                },
                now,
            );
            let key = RateBudgetKey::new("github", "api.github.com", "acct-1");
            budget.persist(&mut store, &key, now).unwrap();

            // Extra contacted endpoint with a secret in host string to verify redaction
            store
                .record_contacted_endpoint(&format!("mergify.io/{seeded_secret}"), "mergify", now)
                .unwrap();

            // 7. Queue pause
            store
                .record_queue_pause("owner/repo", "trunk broken", now + 60_000)
                .unwrap();
        }

        // 8. Emergency stop with a secret in reason
        SqliteStore::stop_at_path(&db_path, now, "oncall", &format!("stop {seeded_secret}"))
            .unwrap()
            .unwrap();

        let config = StorageConfig::local_defaults();
        let direct = collect_for_store(&db_path, Some(&config));
        let raw_direct = direct.to_string();
        assert!(
            !raw_direct.contains(seeded_secret),
            "secret leaked in doctor output: {raw_direct}"
        );
        assert_eq!(direct["schema"], "ordinality.forge.v1");
        assert_eq!(direct["command"], "doctor");
        assert_eq!(direct["ok"], true);
        assert_eq!(direct["data"]["telemetry"], false);

        // Verify all live findings
        let stalled = find_check(&direct, "stalled_reads");
        assert_eq!(stalled["status"], "warning");
        assert!(stalled["value"].as_str().unwrap().contains("1 ("));

        let uneval = find_check(&direct, "unevaluated_checks");
        assert_eq!(uneval["status"], "warning");
        assert_eq!(uneval["value"], "2");

        let disk = find_check(&direct, "disk_use");
        assert_eq!(disk["status"], "ok");
        assert_eq!(direct["data"]["disk_use"]["mirrors_bytes"], 1024);
        assert_eq!(direct["data"]["disk_use"]["files_bytes"], 2048);
        assert_eq!(direct["data"]["disk_use"]["logs_bytes"], 512);
        assert!(direct["data"]["disk_use"]["store_bytes"].as_u64().unwrap() > 0);
        let disk_val = disk["value"].as_str().unwrap();
        for label in ["store:", "mirrors:", "files:", "logs:"] {
            assert!(disk_val.contains(label), "missing {label} in {disk_val}");
        }

        let allowance = find_check(&direct, "api_allowance_left");
        assert_eq!(allowance["status"], "warning");
        assert!(allowance["value"].as_str().unwrap().contains("250/5000"));

        let ep = find_check(&direct, "endpoints_contacted");
        assert_eq!(ep["status"], "ok");
        let hosts: Vec<&str> = direct["data"]["endpoints_contacted"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(hosts.contains(&"api.github.com"));
        assert!(hosts.contains(&"github.com"));
        assert!(hosts.contains(&"gitlab.example.com"));
        assert!(hosts.contains(&"mergify.io/[REDACTED]"));

        let stop = find_check(&direct, "emergency_stop");
        assert_eq!(stop["status"], "warning");
        assert!(stop["value"].as_str().unwrap().contains("[REDACTED]"));

        let creds = find_check(&direct, "credentials");
        assert_eq!(creds["status"], "warning");
        let creds_val = creds["value"].as_str().unwrap();
        assert!(creds_val.contains("1 revoked"));
        assert!(creds_val.contains("1 expiring soon"));

        let actions = find_check(&direct, "unconfirmed_actions");
        assert_eq!(actions["status"], "warning");
        assert_eq!(actions["value"], "2");

        let jobs = find_check(&direct, "uncertain_runner_jobs");
        assert_eq!(jobs["status"], "warning");
        assert_eq!(jobs["value"], "1");

        let pause = find_check(&direct, "queue_pause");
        assert_eq!(pause["status"], "warning");
        assert!(pause["value"].as_str().unwrap().contains("owner/repo"));

        // Ensure no finding recommends broken `sup init`
        for f in direct["data"]["findings"].as_array().unwrap() {
            assert!(
                !f["next_step"].as_str().unwrap().contains("sup init"),
                "found broken sup init next_step in {f}"
            );
        }

        // Verify parity across direct collector, GET /api/v1/doctor, and MCP forge_doctor
        let claim_store = SqliteStore::open_claims(&db_path).unwrap();
        let mut session = ClaimSession::new(
            claim_store,
            Actor {
                name: "triage-bot",
                role: ActorRole::Agent,
            },
        );
        let server = Server::bind("127.0.0.1:0".parse().unwrap(), &db_path).unwrap();
        let addr = server.local_addr();
        let token = server.session_token().to_owned();

        let direct_parity = collect_for_store(&db_path, Some(&config));
        let http_doc = http_get_doctor(addr, &token);
        let resp_line = session
            .handle_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"forge_doctor","arguments":{}}}"#,
            )
            .unwrap();
        drop(server);

        let rpc: Value = serde_json::from_str(&resp_line).unwrap();
        assert_eq!(rpc["result"]["isError"], false);
        let mcp_doc: Value =
            serde_json::from_str(rpc["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            http_doc["data"]["findings"],
            direct_parity["data"]["findings"]
        );
        assert_eq!(
            http_doc["data"]["endpoints_contacted"],
            direct_parity["data"]["endpoints_contacted"]
        );
        assert_eq!(
            mcp_doc["data"]["findings"],
            direct_parity["data"]["findings"]
        );
        assert_eq!(
            mcp_doc["data"]["endpoints_contacted"],
            direct_parity["data"]["endpoints_contacted"]
        );
    }

    #[test]
    fn corrupt_backup_and_corrupt_store_set_ok_false() {
        let dir = tempfile::tempdir().unwrap();
        let data_root = dir.path().join(".supremal");
        fs::create_dir_all(&data_root).unwrap();

        // Corrupt backup.json
        fs::write(data_root.join("backup.json"), "{not-valid-json").unwrap();
        let config = StorageConfig::local_defaults();
        let doc = collect(None, &data_root, Ok(&config), 1_000);
        assert_eq!(doc["ok"], false);
        assert_eq!(find_check(&doc, "backups")["status"], "error");

        // Remove corrupt backup, create corrupt SQLite file
        fs::remove_file(data_root.join("backup.json")).unwrap();
        let corrupt_db = data_root.join("supremal.db");
        fs::write(&corrupt_db, "not a sqlite database").unwrap();
        let doc = collect(Some(&corrupt_db), &data_root, Ok(&config), 1_000);
        assert_eq!(doc["ok"], false);
        assert_eq!(find_check(&doc, "store")["status"], "error");
    }
}
