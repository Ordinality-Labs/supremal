//! Pre-migration `.bak-vN` backup discovery, verification, and atomic rollback.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use crate::error::StoreError;
use crate::migrations::{
    backup_path_for, open_readonly_no_sidecars, read_user_version, validate_schema_version,
};
use crate::{WriterLock, sha256_hex};

/// Metadata for a discovered `.bak-vN` pre-migration backup file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEntry {
    pub version: u32,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub schema_version: Option<u32>,
    pub error: Option<String>,
}

impl BackupEntry {
    pub fn to_json_value(&self) -> Value {
        json!({
            "version": self.version,
            "path": self.path.display().to_string(),
            "size_bytes": self.size_bytes,
            "schema_version": self.schema_version,
            "error": self.error,
        })
    }
}

/// Verified integrity and checksum details for a `.bak-vN` backup file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupVerification {
    pub version: u32,
    pub path: PathBuf,
    pub size_bytes: u64,
    pub sha256: String,
    pub schema_version: u32,
    pub integrity_ok: bool,
}

impl BackupVerification {
    pub fn to_json_value(&self) -> Value {
        json!({
            "version": self.version,
            "path": self.path.display().to_string(),
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "schema_version": self.schema_version,
            "integrity_ok": self.integrity_ok,
        })
    }
}

/// Summary of a completed atomic rollback to a `.bak-vN` backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackReport {
    pub database_path: PathBuf,
    pub restored_from: PathBuf,
    pub restored_version: u32,
    pub sha256: String,
    pub safety_backup: Option<PathBuf>,
}

impl RollbackReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "database_path": self.database_path.display().to_string(),
            "restored_from": self.restored_from.display().to_string(),
            "restored_version": self.restored_version,
            "sha256": self.sha256,
            "safety_backup": self.safety_backup.as_ref().map(|p| p.display().to_string()),
        })
    }
}

/// Discover all `<db>.bak-v<N>` pre-migration backups beside `db_path`, sorted
/// by ascending version number.
pub fn discover_backups(db_path: &Path) -> Result<Vec<BackupEntry>, StoreError> {
    let parent = match db_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if !parent.try_exists()? {
        return Ok(Vec::new());
    }
    let db_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    let prefix = format!("{db_name}.bak-v");

    let mut entries = Vec::new();
    for dir_entry in fs::read_dir(parent)? {
        let dir_entry = dir_entry?;
        let file_name = dir_entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        let Some(suffix) = name_str.strip_prefix(&prefix) else {
            continue;
        };
        let Ok(version) = suffix.parse::<u32>() else {
            continue;
        };
        if version.to_string() != suffix {
            continue;
        }
        let path = dir_entry.path();
        let meta = fs::metadata(&path)?;
        if !meta.is_file() {
            continue;
        }
        let (schema_version, error) =
            match open_readonly_no_sidecars(&path).and_then(|conn| read_user_version(&conn)) {
                Ok(v) => (Some(v), None),
                Err(err) => (None, Some(err.to_string())),
            };
        entries.push(BackupEntry {
            version,
            path,
            size_bytes: meta.len(),
            schema_version,
            error,
        });
    }
    entries.sort_by_key(|entry| entry.version);
    Ok(entries)
}

/// Verify a specific `<db>.bak-v<version>` backup file using SHA-256, SQLite
/// `PRAGMA integrity_check`, and schema version consistency checks without
/// modifying any files on disk.
pub fn verify_backup(db_path: &Path, version: u32) -> Result<BackupVerification, StoreError> {
    let path = backup_path_for(db_path, version);
    if !path.is_file() {
        return Err(StoreError::InvalidInput(format!(
            "pre-migration backup for schema version {version} does not exist: {}",
            path.display()
        )));
    }
    let bytes = fs::read(&path)?;
    let size_bytes = bytes.len() as u64;
    let sha256 = sha256_hex(&bytes);

    let conn = open_readonly_no_sidecars(&path)?;
    check_sqlite_integrity(&conn, &path)?;
    let schema_version = validate_schema_version(&conn)?;
    if schema_version != version {
        return Err(StoreError::Migration {
            version,
            message: format!(
                "backup {} claims version {version} in its filename but contains schema version {schema_version}",
                path.display()
            ),
        });
    }

    Ok(BackupVerification {
        version,
        path,
        size_bytes,
        sha256,
        schema_version,
        integrity_ok: true,
    })
}

/// Verify and atomically restore `<db>.bak-v<version>` onto `db_path`.
///
/// Refuses to run while another writer holds `.writer.lock` and copies the
/// current database to a safety backup before replacing it.
pub fn rollback_to_backup(db_path: &Path, version: u32) -> Result<RollbackReport, StoreError> {
    // 1. Refuse to run while another writer holds `.writer.lock`.
    let _writer_lock = WriterLock::acquire(db_path)?;

    // 2. Verify the target backup before touching the live database.
    let verified = verify_backup(db_path, version)?;

    // 3. Copy current database (and any WAL sidecar) to a safety backup.
    let safety_backup = if db_path.is_file() {
        let safety_path = next_safety_backup_path(db_path)?;
        copy_and_sync(db_path, &safety_path)?;
        let wal = sidecar_path(db_path, "-wal");
        if wal.is_file() {
            let safety_wal = sidecar_path(&safety_path, "-wal");
            copy_and_sync(&wal, &safety_wal)?;
        }
        Some(safety_path)
    } else {
        None
    };

    // 4. Stage the verified backup in the same directory and sync it.
    let staged = next_staged_path(db_path)?;
    if let Err(err) = copy_and_sync(&verified.path, &staged) {
        let _ = fs::remove_file(&staged);
        return Err(err);
    }

    // 5. Remove stale WAL/SHM sidecars so SQLite does not replay newer-schema
    // frames onto the restored backup, then atomically replace db_path.
    for suffix in ["-wal", "-shm"] {
        let sidecar = sidecar_path(db_path, suffix);
        match fs::remove_file(&sidecar) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                let _ = fs::remove_file(&staged);
                return Err(err.into());
            }
        }
    }

    if let Err(err) = replace_file_atomic(&staged, db_path) {
        let _ = fs::remove_file(&staged);
        return Err(err);
    }

    // 6. Re-verify the restored database read-only.
    let conn = open_readonly_no_sidecars(db_path)?;
    check_sqlite_integrity(&conn, db_path)?;
    let restored_version = validate_schema_version(&conn)?;
    if restored_version != version {
        return Err(StoreError::Migration {
            version,
            message: format!(
                "restored database {} has schema version {restored_version}, expected {version}",
                db_path.display()
            ),
        });
    }

    Ok(RollbackReport {
        database_path: db_path.to_path_buf(),
        restored_from: verified.path,
        restored_version,
        sha256: verified.sha256,
        safety_backup,
    })
}

fn check_sqlite_integrity(conn: &rusqlite::Connection, path: &Path) -> Result<(), StoreError> {
    let status: String = conn.query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
    if status != "ok" {
        return Err(StoreError::Backend {
            backend: "rollback".into(),
            message: format!(
                "SQLite integrity check failed for {}: {status}",
                path.display()
            ),
        });
    }
    Ok(())
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn next_safety_backup_path(db_path: &Path) -> Result<PathBuf, StoreError> {
    let db_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    let current_tag = open_readonly_no_sidecars(db_path)
        .and_then(|conn| read_user_version(&conn))
        .map(|v| format!("v{v}"))
        .unwrap_or_else(|_| "unknown".to_owned());

    let candidate = db_path.with_file_name(format!("{db_name}.pre-rollback-{current_tag}"));
    if !candidate.try_exists()? {
        return Ok(candidate);
    }
    for n in 1_u64.. {
        let numbered = db_path.with_file_name(format!("{db_name}.pre-rollback-{current_tag}-{n}"));
        if !numbered.try_exists()? {
            return Ok(numbered);
        }
    }
    unreachable!("unbounded safety backup counter")
}

fn next_staged_path(db_path: &Path) -> Result<PathBuf, StoreError> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let db_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    loop {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = db_path.with_file_name(format!(
            ".{db_name}.rollback.tmp-{}-{id}",
            std::process::id()
        ));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(_) => return Ok(candidate),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

fn copy_and_sync(src: &Path, dst: &Path) -> Result<(), StoreError> {
    fs::copy(src, dst)?;
    let file = File::open(dst)?;
    file.sync_all()?;
    Ok(())
}

fn replace_file_atomic(staged: &Path, target: &Path) -> Result<(), StoreError> {
    if let Err(err) = fs::rename(staged, target) {
        #[cfg(windows)]
        {
            let _ = fs::remove_file(target);
            fs::rename(staged, target).map_err(|_| StoreError::Io(err))?;
            return Ok(());
        }
        #[cfg(not(windows))]
        return Err(err.into());
    }
    Ok(())
}
