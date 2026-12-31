//! Numbered SQLite migrations with pre-migration backups.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::error::StoreError;
use crate::records::RecordKind;

/// Current schema version understood by this build.
pub const CURRENT_SCHEMA_VERSION: u32 = 2;

/// Read `PRAGMA user_version` without modifying the database.
pub(crate) fn read_user_version(conn: &Connection) -> Result<u32, StoreError> {
    let version: u32 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    Ok(version)
}

/// Return the backup file path created before upgrading from `from_version`.
pub fn backup_path_for(db_path: &Path, from_version: u32) -> PathBuf {
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db_path.with_file_name(format!("{file_name}.bak-v{from_version}"))
}

/// Apply all pending numbered migrations, creating a backup before each step on
/// an existing database.
pub(crate) fn migrate(conn: &mut Connection, db_path: &Path) -> Result<(), StoreError> {
    let current = read_user_version(conn)?;
    if current > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: current,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    let mut version = current;
    while version < CURRENT_SCHEMA_VERSION {
        let next = version + 1;
        if current > 0 && version > 0 {
            let backup = backup_path_for(db_path, version);
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            std::fs::copy(db_path, &backup)?;
        }
        apply_migration(conn, next).map_err(|err| StoreError::Migration {
            version: next,
            message: err.to_string(),
        })?;
        version = next;
    }

    Ok(())
}

fn apply_migration(conn: &mut Connection, version: u32) -> Result<(), rusqlite::Error> {
    match version {
        1 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY
                );

                CREATE TABLE IF NOT EXISTS observations (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    account TEXT NOT NULL,
                    native_id TEXT NOT NULL,
                    observed_at_ms INTEGER NOT NULL,
                    occurred_at_ms INTEGER NOT NULL,
                    payload_digest TEXT NOT NULL,
                    payload TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_observations_identity_seq
                    ON observations (provider, instance, account, native_id, seq DESC);

                CREATE TABLE IF NOT EXISTS view_meta (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    view_version INTEGER NOT NULL,
                    last_observation_seq INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS actions (
                    id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    action_class TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    account TEXT NOT NULL,
                    grant_id TEXT,
                    payload TEXT NOT NULL,
                    outcome TEXT,
                    created_at_ms INTEGER NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                );
                "#,
            )?;

            for kind in RecordKind::ALL {
                let table = kind.table_name();
                let sql = format!(
                    "CREATE TABLE IF NOT EXISTS {table} (
                        id TEXT PRIMARY KEY,
                        source_seq INTEGER NOT NULL,
                        payload TEXT NOT NULL
                    );"
                );
                tx.execute_batch(&sql)?;
            }

            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
                [version],
            )?;
            tx.execute_batch(&format!("PRAGMA user_version = {version};"))?;
            tx.commit()?;
            Ok(())
        }
        2 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                r#"
                DROP TABLE IF EXISTS view_grants;
                DROP TABLE IF EXISTS view_claims;

                CREATE TABLE IF NOT EXISTS grants (
                    id TEXT PRIMARY KEY,
                    actor TEXT NOT NULL,
                    repository TEXT NOT NULL,
                    action_class TEXT NOT NULL,
                    allowed_action_kinds TEXT NOT NULL,
                    expires_at_ms INTEGER NOT NULL,
                    rate_limit INTEGER NOT NULL CHECK (rate_limit >= 0),
                    created_at_ms INTEGER NOT NULL,
                    revoked_at_ms INTEGER,
                    revoked_reason TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_grants_active
                    ON grants (actor, repository, action_class, expires_at_ms)
                    WHERE revoked_at_ms IS NULL;

                CREATE TABLE IF NOT EXISTS claims (
                    id TEXT PRIMARY KEY,
                    owner TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    target_kind TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    exclusive INTEGER NOT NULL CHECK (exclusive IN (0, 1)),
                    expires_at_ms INTEGER NOT NULL,
                    heartbeat_at_ms INTEGER NOT NULL,
                    released_at_ms INTEGER,
                    version INTEGER NOT NULL DEFAULT 1 CHECK (version >= 1),
                    CHECK (target_kind != 'incident' OR exclusive = 1)
                );

                CREATE UNIQUE INDEX IF NOT EXISTS idx_claims_exclusive_incident
                    ON claims (target_kind, target_id)
                    WHERE (target_kind = 'incident' OR exclusive = 1) AND released_at_ms IS NULL;

                CREATE INDEX IF NOT EXISTS idx_claims_target_active
                    ON claims (target_kind, target_id, expires_at_ms)
                    WHERE released_at_ms IS NULL;

                CREATE TABLE IF NOT EXISTS emergency_stop (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    halted INTEGER NOT NULL CHECK (halted IN (0, 1)),
                    triggered_by TEXT,
                    triggered_at_ms INTEGER,
                    reason TEXT
                );

                INSERT OR IGNORE INTO emergency_stop
                    (singleton, halted, triggered_by, triggered_at_ms, reason)
                VALUES (1, 0, NULL, NULL, NULL);
                "#,
            )?;

            tx.execute(
                "INSERT OR IGNORE INTO schema_migrations (version) VALUES (?1)",
                [version],
            )?;
            tx.execute_batch(&format!("PRAGMA user_version = {version};"))?;
            tx.commit()?;
            Ok(())
        }
        other => Err(rusqlite::Error::InvalidParameterName(format!(
            "unknown migration version {other}"
        ))),
    }
}
