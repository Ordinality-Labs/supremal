//! Scheduled backups and tested-restore verification tracking.
//!
//! Implements Design section 22 (Backup) and R20.3:
//! - Consistent offline export on a configured interval.
//! - Tracks the date and outcome of the last tested restore beside the backup status.

use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use crate::export::{
    ExportInventory, ExportManifest, ExportOptions, ExportSource, export_bundle, restore_bundle,
};
use crate::{StoreError, sha256_hex};

/// File name storing backup schedule and restore-test state under `data_root`.
pub const BACKUP_STATE_FILE: &str = "backup.json";
const BACKUP_STATE_SCHEMA_VERSION: u64 = 1;

/// Configured schedule for periodic consistent exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupSchedule {
    pub interval_secs: u64,
    pub destination: PathBuf,
    pub retain: Option<usize>,
    pub configured_at_ms: i64,
}

impl BackupSchedule {
    pub fn to_json_value(&self) -> Value {
        json!({
            "interval_secs": self.interval_secs,
            "interval": format_interval(self.interval_secs),
            "destination": self.destination.display().to_string(),
            "retain": self.retain,
            "configured_at_ms": self.configured_at_ms,
            "configured_at": format_utc_timestamp(self.configured_at_ms),
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value.as_object().ok_or_else(|| {
            StoreError::InvalidInput("backup.json schedule must be a JSON object".into())
        })?;
        let interval_secs = obj
            .get("interval_secs")
            .and_then(Value::as_u64)
            .filter(|&s| s > 0)
            .ok_or_else(|| {
                StoreError::InvalidInput(
                    "backup.json schedule.interval_secs must be positive".into(),
                )
            })?;
        let destination = obj
            .get("destination")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .ok_or_else(|| {
                StoreError::InvalidInput(
                    "backup.json schedule.destination must be a non-empty path".into(),
                )
            })?;
        let retain = match obj.get("retain") {
            Some(Value::Null) | None => None,
            Some(v) => {
                let n = v.as_u64().filter(|&n| n > 0).ok_or_else(|| {
                    StoreError::InvalidInput(
                        "backup.json schedule.retain must be a positive integer".into(),
                    )
                })?;
                Some(usize::try_from(n).map_err(|_| {
                    StoreError::InvalidInput("backup.json schedule.retain out of range".into())
                })?)
            }
        };
        let configured_at_ms = obj
            .get("configured_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                StoreError::InvalidInput(
                    "backup.json schedule.configured_at_ms must be an integer".into(),
                )
            })?;
        Ok(Self {
            interval_secs,
            destination,
            retain,
            configured_at_ms,
        })
    }
}

/// Persisted backup schedule, latest backup, and latest tested-restore record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupState {
    pub schedule: Option<BackupSchedule>,
    pub last_backup_at_ms: Option<i64>,
    pub last_backup_path: Option<PathBuf>,
    pub last_backup_ok: Option<bool>,
    pub last_backup_error: Option<String>,
    pub last_backup_attempt_at_ms: Option<i64>,
    pub last_tested_restore_at_ms: Option<i64>,
    pub last_tested_restore_ok: Option<bool>,
    pub last_tested_restore_bundle: Option<PathBuf>,
    pub last_tested_restore_error: Option<String>,
}

impl BackupState {
    pub fn load_optional(data_root: &Path) -> Result<Option<Self>, StoreError> {
        let path = data_root.join(BACKUP_STATE_FILE);
        match fs::read_to_string(&path) {
            Ok(raw) => Ok(Some(Self::from_json_str(&raw)?)),
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err.into()),
        }
    }

    pub fn load_or_default(data_root: &Path) -> Result<Self, StoreError> {
        Ok(Self::load_optional(data_root)?.unwrap_or_default())
    }

    pub fn save(&self, data_root: &Path) -> Result<(), StoreError> {
        let data_root = normalize_root(data_root);
        fs::create_dir_all(data_root)?;
        let target = data_root.join(BACKUP_STATE_FILE);
        let staged = data_root.join(format!(
            ".backup.json.tmp-{}-{}",
            std::process::id(),
            next_temp_id()
        ));
        let bytes = serde_json::to_vec_pretty(&self.to_json_value()).map_err(|err| {
            StoreError::InvalidInput(format!("failed to encode backup.json: {err}"))
        })?;
        let mut file = create_private_file(&staged)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        if let Err(err) = fs::rename(&staged, &target) {
            // On Windows, rename fails if target exists in some environments; replace cleanly.
            let _ = fs::remove_file(&target);
            fs::rename(&staged, &target).map_err(|_| err)?;
        }
        Ok(())
    }

    /// Re-read `backup.json` under an OS advisory file lock, apply `mutate`, and save
    /// atomically so concurrent schedule edits, backup runs, and restore tests never clobber
    /// each other.
    pub fn update_atomic<F>(data_root: &Path, mutate: F) -> Result<Self, StoreError>
    where
        F: FnOnce(&mut Self),
    {
        let data_root = normalize_root(data_root);
        fs::create_dir_all(data_root)?;
        let _lock = BackupStateLock::acquire(data_root)?;
        Self::update_unlocked(data_root, mutate)
    }

    /// Re-read `backup.json`, apply `mutate`, and save atomically.
    ///
    /// Caller must already hold [`BackupStateLock`] for `data_root`.
    fn update_unlocked<F>(data_root: &Path, mutate: F) -> Result<Self, StoreError>
    where
        F: FnOnce(&mut Self),
    {
        let mut state = Self::load_or_default(data_root)?;
        mutate(&mut state);
        state.save(data_root)?;
        Ok(state)
    }

    pub fn next_due_at_ms(&self) -> Option<i64> {
        let schedule = self.schedule.as_ref()?;
        let interval_ms = i64::try_from(schedule.interval_secs.saturating_mul(1000)).ok()?;
        let base = self.last_backup_at_ms.unwrap_or(schedule.configured_at_ms);
        Some(base.saturating_add(interval_ms))
    }

    pub fn is_due(&self, now_ms: i64) -> bool {
        let Some(schedule) = &self.schedule else {
            return false;
        };
        match self.last_backup_at_ms {
            None => true,
            Some(last) => {
                let interval_ms =
                    i64::try_from(schedule.interval_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
                now_ms.saturating_sub(last) >= interval_ms
            }
        }
    }

    pub fn to_json_value(&self) -> Value {
        let next_due = self.next_due_at_ms();
        json!({
            "schema_version": BACKUP_STATE_SCHEMA_VERSION,
            "schedule": self.schedule.as_ref().map(BackupSchedule::to_json_value),
            "last_backup_at_ms": self.last_backup_at_ms,
            "last_backup_at": self.last_backup_at_ms.map(format_utc_timestamp),
            "last_backup_path": self.last_backup_path.as_ref().map(|p| p.display().to_string()),
            "last_backup_ok": self.last_backup_ok,
            "last_backup_error": self.last_backup_error,
            "last_backup_attempt_at_ms": self.last_backup_attempt_at_ms,
            "last_backup_attempt_at": self.last_backup_attempt_at_ms.map(format_utc_timestamp),
            "next_due_at_ms": next_due,
            "next_due_at": next_due.map(format_utc_timestamp),
            "last_tested_restore_at_ms": self.last_tested_restore_at_ms,
            "last_tested_restore_at": self.last_tested_restore_at_ms.map(format_utc_timestamp),
            "last_tested_restore_ok": self.last_tested_restore_ok,
            "last_tested_restore_bundle": self.last_tested_restore_bundle.as_ref().map(|p| p.display().to_string()),
            "last_tested_restore_error": self.last_tested_restore_error,
        })
    }

    pub fn from_json_str(raw: &str) -> Result<Self, StoreError> {
        let value: Value = serde_json::from_str(raw)
            .map_err(|err| StoreError::InvalidInput(format!("invalid backup.json: {err}")))?;
        let obj = value
            .as_object()
            .ok_or_else(|| StoreError::InvalidInput("backup.json must be a JSON object".into()))?;
        let version = obj
            .get("schema_version")
            .and_then(Value::as_u64)
            .ok_or_else(|| StoreError::InvalidInput("backup.json missing schema_version".into()))?;
        if version != BACKUP_STATE_SCHEMA_VERSION {
            return Err(StoreError::InvalidInput(format!(
                "unsupported backup.json schema_version {version}"
            )));
        }
        let schedule = match obj.get("schedule") {
            Some(Value::Null) | None => None,
            Some(v) => Some(BackupSchedule::from_json_value(v)?),
        };
        let opt_i64 = |key: &str| obj.get(key).and_then(Value::as_i64);
        let opt_path = |key: &str| {
            obj.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        };
        Ok(Self {
            schedule,
            last_backup_at_ms: opt_i64("last_backup_at_ms"),
            last_backup_path: opt_path("last_backup_path"),
            last_backup_ok: obj.get("last_backup_ok").and_then(Value::as_bool),
            last_backup_error: obj
                .get("last_backup_error")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            last_backup_attempt_at_ms: opt_i64("last_backup_attempt_at_ms"),
            last_tested_restore_at_ms: opt_i64("last_tested_restore_at_ms"),
            last_tested_restore_ok: obj.get("last_tested_restore_ok").and_then(Value::as_bool),
            last_tested_restore_bundle: opt_path("last_tested_restore_bundle"),
            last_tested_restore_error: obj
                .get("last_tested_restore_error")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        })
    }
}

/// Outcome of a scheduled or forced backup run.
#[derive(Debug, Clone)]
pub struct BackupRunReport {
    pub ran: bool,
    pub reason: String,
    pub bundle_path: Option<PathBuf>,
    pub manifest: Option<ExportManifest>,
    pub pruned: usize,
    pub state: BackupState,
}

impl BackupRunReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "ran": self.ran,
            "reason": self.reason,
            "bundle_path": self.bundle_path.as_ref().map(|p| p.display().to_string()),
            "counts": self.manifest.as_ref().map(|m| m.counts.to_json_value()),
            "pruned": self.pruned,
            "state": self.state.to_json_value(),
        })
    }
}

/// Outcome of testing an offline restore of a backup bundle.
#[derive(Debug, Clone)]
pub struct TestRestoreReport {
    pub ok: bool,
    pub bundle_path: PathBuf,
    pub tested_at_ms: i64,
    pub inventory: Option<ExportInventory>,
    pub error: Option<String>,
    pub state: BackupState,
}

impl TestRestoreReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "ok": self.ok,
            "bundle_path": self.bundle_path.display().to_string(),
            "tested_at_ms": self.tested_at_ms,
            "tested_at": format_utc_timestamp(self.tested_at_ms),
            "inventory": self.inventory.as_ref().map(ExportInventory::to_json_value),
            "error": self.error,
            "state": self.state.to_json_value(),
        })
    }
}

/// Save a backup schedule under `data_root/backup.json`.
pub fn configure_backup_schedule(
    data_root: &Path,
    interval_secs: u64,
    destination: impl AsRef<Path>,
    retain: Option<usize>,
    now_ms: i64,
) -> Result<BackupState, StoreError> {
    if interval_secs == 0 {
        return Err(StoreError::InvalidInput(
            "backup interval must be greater than zero".into(),
        ));
    }
    if retain == Some(0) {
        return Err(StoreError::InvalidInput(
            "backup retention count must be at least 1".into(),
        ));
    }
    let destination = std::path::absolute(destination.as_ref())?;
    BackupState::update_atomic(data_root, |state| {
        state.schedule = Some(BackupSchedule {
            interval_secs,
            destination,
            retain,
            configured_at_ms: now_ms,
        });
    })
}

/// Run a consistent scheduled backup if due (or immediately when `force` is true).
pub fn run_scheduled_backup(
    source: &ExportSource,
    now_ms: i64,
    force: bool,
    destination_override: Option<&Path>,
) -> Result<BackupRunReport, StoreError> {
    let data_root = normalize_root(&source.data_root);
    fs::create_dir_all(data_root)?;
    let _lock = BackupStateLock::acquire(data_root)?;

    let state = BackupState::load_or_default(data_root)?;
    let is_ad_hoc = destination_override.is_some();
    let destination = if let Some(dest) = destination_override {
        std::path::absolute(dest)?
    } else if let Some(schedule) = &state.schedule {
        schedule.destination.clone()
    } else {
        return Err(StoreError::InvalidInput(
            "no backup schedule configured; run `sup backup schedule` or pass --destination".into(),
        ));
    };

    if !force && !is_ad_hoc && !state.is_due(now_ms) {
        return Ok(BackupRunReport {
            ran: false,
            reason: "backup is not due yet".into(),
            bundle_path: state.last_backup_path.clone(),
            manifest: None,
            pruned: 0,
            state,
        });
    }

    let record_failure = |err: &StoreError| {
        if !is_ad_hoc {
            let msg = err.to_string();
            let _ = BackupState::update_unlocked(data_root, |latest| {
                latest.last_backup_attempt_at_ms = Some(now_ms);
                latest.last_backup_ok = Some(false);
                latest.last_backup_error = Some(msg);
            });
        }
    };

    if let Err(err) = fs::create_dir_all(&destination) {
        let store_err = StoreError::from(err);
        record_failure(&store_err);
        return Err(store_err);
    }
    let tag = match store_backup_tag(data_root) {
        Ok(tag) => tag,
        Err(err) => {
            record_failure(&err);
            return Err(err);
        }
    };
    let bundle_path = match unique_backup_dir(&destination, &tag, now_ms) {
        Ok(path) => path,
        Err(err) => {
            record_failure(&err);
            return Err(err);
        }
    };
    let manifest = match export_bundle(
        source,
        &bundle_path,
        ExportOptions {
            exported_at_ms: now_ms,
        },
    ) {
        Ok(manifest) => manifest,
        Err(err) => {
            let _ = fs::remove_dir_all(&bundle_path);
            record_failure(&err);
            return Err(err);
        }
    };

    let (updated, pruned) = if is_ad_hoc {
        (state, 0)
    } else {
        let updated = BackupState::update_unlocked(data_root, |latest| {
            latest.last_backup_at_ms = Some(now_ms);
            latest.last_backup_path = Some(bundle_path.clone());
            latest.last_backup_attempt_at_ms = Some(now_ms);
            latest.last_backup_ok = Some(true);
            latest.last_backup_error = None;
        })?;
        let pruned = if let Some(retain) = updated
            .schedule
            .as_ref()
            .filter(|s| s.destination == destination)
            .and_then(|s| s.retain)
        {
            prune_old_backups(&destination, &tag, retain)?
        } else {
            0
        };
        (updated, pruned)
    };

    Ok(BackupRunReport {
        ran: true,
        reason: if force {
            "forced backup completed".into()
        } else {
            "scheduled backup completed".into()
        },
        bundle_path: Some(bundle_path),
        manifest: Some(manifest),
        pruned,
        state: updated,
    })
}

/// Test restoring a backup bundle offline into a temporary directory and record the result.
pub fn test_restore_backup(
    data_root: &Path,
    bundle_override: Option<&Path>,
    now_ms: i64,
) -> Result<TestRestoreReport, StoreError> {
    let initial = BackupState::load_or_default(data_root)?;
    let bundle_path = if let Some(path) = bundle_override {
        std::path::absolute(path)?
    } else if let Some(last) = &initial.last_backup_path {
        last.clone()
    } else {
        return Err(StoreError::InvalidInput(
            "no backup found to test; run `sup backup run` or pass --bundle".into(),
        ));
    };

    let temp_dir = std::env::temp_dir().join(format!(
        "sup-test-restore-{}-{}",
        std::process::id(),
        next_temp_id()
    ));
    let outcome = restore_bundle(&bundle_path, &temp_dir);
    let _ = fs::remove_dir_all(&temp_dir);

    let report = match outcome {
        Ok(restored) => {
            let state = BackupState::update_atomic(data_root, |latest| {
                latest.last_tested_restore_at_ms = Some(now_ms);
                latest.last_tested_restore_bundle = Some(bundle_path.clone());
                latest.last_tested_restore_ok = Some(true);
                latest.last_tested_restore_error = None;
            })?;
            TestRestoreReport {
                ok: true,
                bundle_path,
                tested_at_ms: now_ms,
                inventory: Some(restored.inventory),
                error: None,
                state,
            }
        }
        Err(err) => {
            let msg = err.to_string();
            let state = BackupState::update_atomic(data_root, |latest| {
                latest.last_tested_restore_at_ms = Some(now_ms);
                latest.last_tested_restore_bundle = Some(bundle_path.clone());
                latest.last_tested_restore_ok = Some(false);
                latest.last_tested_restore_error = Some(msg.clone());
            })?;
            TestRestoreReport {
                ok: false,
                bundle_path,
                tested_at_ms: now_ms,
                inventory: None,
                error: Some(msg),
                state,
            }
        }
    };

    Ok(report)
}

/// Parse a human duration like `30m`, `6h`, `24h`, `7d`, or `60s` into seconds.
pub fn parse_interval_secs(raw: &str) -> Result<u64, StoreError> {
    let raw = raw.trim();
    if raw.len() < 2 {
        return Err(StoreError::InvalidInput(format!(
            "invalid backup interval '{raw}': expected e.g. 30m, 6h, 24h, 7d"
        )));
    }
    let (digits, unit) = raw.split_at(raw.len() - 1);
    let value: u64 = digits.parse().map_err(|_| {
        StoreError::InvalidInput(format!(
            "invalid backup interval '{raw}': expected a positive integer followed by s, m, h, or d"
        ))
    })?;
    if value == 0 {
        return Err(StoreError::InvalidInput(
            "backup interval must be greater than zero".into(),
        ));
    }
    let mult = match unit {
        "s" => 1u64,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => {
            return Err(StoreError::InvalidInput(format!(
                "invalid backup interval unit '{unit}': expected s, m, h, or d"
            )));
        }
    };
    value
        .checked_mul(mult)
        .ok_or_else(|| StoreError::InvalidInput("backup interval overflow".into()))
}

/// Format seconds into a compact interval string (`7d`, `24h`, `30m`, `45s`).
pub fn format_interval(secs: u64) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else if secs.is_multiple_of(60) {
        format!("{}m", secs / 60)
    } else {
        format!("{secs}s")
    }
}

/// Format a Unix epoch millisecond timestamp as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_timestamp(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(1000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

fn normalize_root(data_root: &Path) -> &Path {
    if data_root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        data_root
    }
}

fn store_backup_tag(data_root: &Path) -> Result<String, StoreError> {
    let abs = std::path::absolute(normalize_root(data_root))?;
    let digest = sha256_hex(abs.to_string_lossy().as_bytes());
    Ok(digest[..8].to_owned())
}

fn unique_backup_dir(
    destination: &Path,
    store_tag: &str,
    now_ms: i64,
) -> Result<PathBuf, StoreError> {
    let base = destination.join(format!("backup-{store_tag}-{now_ms}"));
    if !base.try_exists()? {
        return Ok(base);
    }
    for n in 1u64..10_000 {
        let candidate = destination.join(format!("backup-{store_tag}-{now_ms}-{n}"));
        if !candidate.try_exists()? {
            return Ok(candidate);
        }
    }
    Err(StoreError::InvalidInput(
        "could not allocate unique backup directory name".into(),
    ))
}

fn prune_old_backups(
    destination: &Path,
    store_tag: &str,
    retain: usize,
) -> Result<usize, StoreError> {
    let prefix = format!("backup-{store_tag}-");
    let mut dirs = Vec::new();
    for entry in fs::read_dir(destination)? {
        let entry = entry?;
        if !entry.file_type()?.is_dir() {
            continue;
        }
        // Only count completed backups (those with manifest.json) belonging to this store.
        let path = entry.path();
        if !path.join("manifest.json").is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(rest) = name_str.strip_prefix(&prefix) {
            let mut parts = rest.split('-');
            if let Some(ts) = parts.next().and_then(|s| s.parse::<i64>().ok()) {
                let seq = parts
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                dirs.push(((ts, seq), path));
            }
        }
    }
    if dirs.len() <= retain {
        return Ok(0);
    }
    dirs.sort_by_key(|(key, _)| *key);
    let to_remove = dirs.len() - retain;
    let mut removed = 0usize;
    for (_, path) in dirs.into_iter().take(to_remove) {
        fs::remove_dir_all(path)?;
        removed += 1;
    }
    Ok(removed)
}

fn create_private_file(path: &Path) -> Result<File, StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        Ok(File::create(path)?)
    }
}

struct BackupStateLock {
    _file: File,
}

impl BackupStateLock {
    fn acquire(data_root: &Path) -> Result<Self, StoreError> {
        let dir = if data_root.as_os_str().is_empty() {
            Path::new(".")
        } else {
            data_root
        };
        let path = dir.join(".backup.json.lock");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)?;
        file.lock()?;
        Ok(Self { _file: file })
    }
}

fn next_temp_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_formats_intervals_and_utc_dates() {
        assert_eq!(parse_interval_secs("30m").unwrap(), 1800);
        assert_eq!(parse_interval_secs("24h").unwrap(), 86_400);
        assert_eq!(parse_interval_secs("7d").unwrap(), 604_800);
        assert_eq!(parse_interval_secs("45s").unwrap(), 45);
        assert!(parse_interval_secs("0h").is_err());
        assert!(parse_interval_secs("10w").is_err());
        assert_eq!(format_interval(86_400), "1d");
        assert_eq!(format_interval(21_600), "6h");
        assert_eq!(format_interval(1800), "30m");
        assert_eq!(format_utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_utc_timestamp(1_798_721_155_000),
            "2026-12-31T12:45:55Z"
        );
    }
}
