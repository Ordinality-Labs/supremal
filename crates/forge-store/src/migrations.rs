//! Numbered SQLite migrations with pre-migration backups.

use std::path::{Path, PathBuf};

use rusqlite::Connection;

use crate::error::StoreError;
use crate::records::RecordKind;

/// Current schema version understood by this build.
pub const CURRENT_SCHEMA_VERSION: u32 = 4;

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
                "CREATE TABLE rehearsal_cache (
                    kind TEXT NOT NULL CHECK (kind IN ('trunk', 'pair')),
                    left_commit TEXT NOT NULL,
                    right_commit TEXT NOT NULL,
                    clean INTEGER NOT NULL CHECK (clean IN (0, 1)),
                    tree_oid TEXT,
                    conflict_paths TEXT NOT NULL,
                    computed_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (kind, left_commit, right_commit)
                );
                INSERT INTO schema_migrations (version) VALUES (2);
                PRAGMA user_version = 2;",
            )?;
            tx.commit()
        }
        3 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                "DROP TABLE rehearsal_cache;
                CREATE TABLE rehearsal_cache (
                    kind TEXT NOT NULL CHECK (kind IN ('trunk', 'pair')),
                    left_commit TEXT NOT NULL,
                    right_commit TEXT NOT NULL,
                    attributes TEXT NOT NULL,
                    clean INTEGER NOT NULL CHECK (clean IN (0, 1)),
                    tree_oid TEXT,
                    conflict_paths TEXT NOT NULL,
                    computed_at_ms INTEGER NOT NULL,
                    PRIMARY KEY (kind, left_commit, right_commit, attributes)
                );
                INSERT INTO schema_migrations (version) VALUES (3);
                PRAGMA user_version = 3;",
            )?;
            tx.commit()
        }
        4 => {
            let tx = conn.transaction()?;
            tx.execute_batch(
                r#"
                CREATE TABLE IF NOT EXISTS action_intents (
                    id TEXT PRIMARY KEY CHECK (length(trim(id)) > 0),
                    idempotency_key TEXT NOT NULL UNIQUE CHECK (length(trim(idempotency_key)) > 0),
                    action_class TEXT NOT NULL CHECK (action_class IN ('A0', 'A1', 'A2', 'A3')),
                    initiator TEXT NOT NULL CHECK (length(trim(initiator)) > 0),
                    agent TEXT,
                    executor TEXT,
                    author TEXT,
                    reviewer TEXT,
                    account TEXT NOT NULL CHECK (length(trim(account)) > 0),
                    grant_id TEXT,
                    payload TEXT NOT NULL,
                    created_at_ms INTEGER NOT NULL,
                    CHECK (action_class = 'A0' OR (grant_id IS NOT NULL AND length(trim(grant_id)) > 0))
                );

                CREATE TABLE IF NOT EXISTS action_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    action_id TEXT REFERENCES action_intents(id),
                    action_class TEXT CHECK (action_class IS NULL OR action_class IN ('A0', 'A1', 'A2', 'A3')),
                    state TEXT NOT NULL CHECK (state IN (
                        'drafted',
                        'previewed',
                        'approved',
                        'sending',
                        'confirmed',
                        'unconfirmed',
                        'read_back',
                        'superseded',
                        'refused'
                    )),
                    initiator TEXT NOT NULL CHECK (length(trim(initiator)) > 0),
                    agent TEXT,
                    executor TEXT,
                    author TEXT,
                    reviewer TEXT,
                    account TEXT NOT NULL CHECK (length(trim(account)) > 0),
                    grant_id TEXT,
                    preview_digest TEXT,
                    read_back_confirmation TEXT,
                    outcome TEXT,
                    refusal_reason TEXT,
                    refusal_source TEXT,
                    refusal_age_ms INTEGER CHECK (refusal_age_ms IS NULL OR refusal_age_ms >= 0),
                    occurred_at_ms INTEGER NOT NULL,
                    CHECK (action_id IS NOT NULL OR state = 'refused')
                );

                CREATE INDEX IF NOT EXISTS idx_action_events_action_seq
                    ON action_events (action_id, seq ASC);

                CREATE INDEX IF NOT EXISTS idx_action_events_state_seq
                    ON action_events (state, seq ASC);
                "#,
            )?;

            let has_v1_actions: bool = tx.query_row(
                "SELECT EXISTS(
                    SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'actions'
                )",
                [],
                |row| row.get(0),
            )?;

            if has_v1_actions {
                tx.execute_batch(
                    r#"
                    INSERT INTO action_intents (
                        id, idempotency_key, action_class,
                        initiator, agent, executor, author, reviewer,
                        account, grant_id, payload, created_at_ms
                    )
                    SELECT
                        id,
                        idempotency_key,
                        CASE WHEN action_class IN ('A0', 'A1', 'A2', 'A3') THEN action_class ELSE 'A0' END,
                        CASE WHEN length(trim(actor)) > 0 THEN actor ELSE 'unknown' END,
                        NULL,
                        NULL,
                        NULL,
                        NULL,
                        CASE WHEN length(trim(account)) > 0 THEN account ELSE 'unknown' END,
                        CASE
                            WHEN action_class IN ('A1', 'A2', 'A3') AND (grant_id IS NULL OR length(trim(grant_id)) = 0)
                                THEN 'legacy-v1-untracked'
                            ELSE grant_id
                        END,
                        payload,
                        created_at_ms
                    FROM actions
                    ORDER BY created_at_ms ASC, id ASC;

                    INSERT INTO action_events (
                        action_id, action_class, state,
                        initiator, agent, executor, author, reviewer,
                        account, grant_id,
                        preview_digest, read_back_confirmation, outcome,
                        refusal_reason, refusal_source, refusal_age_ms,
                        occurred_at_ms
                    )
                    SELECT
                        id,
                        CASE WHEN action_class IN ('A0', 'A1', 'A2', 'A3') THEN action_class ELSE 'A0' END,
                        CASE
                            WHEN state IN (
                                'drafted', 'previewed', 'approved', 'sending', 'confirmed',
                                'unconfirmed', 'read_back', 'superseded', 'refused'
                            ) THEN state
                            WHEN state = 'read back' THEN 'read_back'
                            ELSE 'drafted'
                        END,
                        CASE WHEN length(trim(actor)) > 0 THEN actor ELSE 'unknown' END,
                        NULL,
                        NULL,
                        NULL,
                        NULL,
                        CASE WHEN length(trim(account)) > 0 THEN account ELSE 'unknown' END,
                        CASE
                            WHEN action_class IN ('A1', 'A2', 'A3') AND (grant_id IS NULL OR length(trim(grant_id)) = 0)
                                THEN 'legacy-v1-untracked'
                            ELSE grant_id
                        END,
                        NULL,
                        NULL,
                        outcome,
                        CASE WHEN state = 'refused' THEN 'migrated-v1-refusal' ELSE NULL END,
                        CASE WHEN state = 'refused' THEN 'migration-v4' ELSE NULL END,
                        CASE WHEN state = 'refused' THEN 0 ELSE NULL END,
                        CASE WHEN updated_at_ms >= created_at_ms THEN updated_at_ms ELSE created_at_ms END
                    FROM actions
                    ORDER BY created_at_ms ASC, id ASC;

                    DROP TABLE actions;
                    "#,
                )?;
            }

            tx.execute_batch(
                r#"
                CREATE TRIGGER IF NOT EXISTS trg_action_intents_no_update
                BEFORE UPDATE ON action_intents
                BEGIN
                    SELECT RAISE(ABORT, 'action_intents is immutable: UPDATE is forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_action_intents_no_delete
                BEFORE DELETE ON action_intents
                BEGIN
                    SELECT RAISE(ABORT, 'action_intents is immutable: DELETE is forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_action_events_no_update
                BEFORE UPDATE ON action_events
                BEGIN
                    SELECT RAISE(ABORT, 'action_events is append-only: UPDATE is forbidden');
                END;

                CREATE TRIGGER IF NOT EXISTS trg_action_events_no_delete
                BEFORE DELETE ON action_events
                BEGIN
                    SELECT RAISE(ABORT, 'action_events is append-only: DELETE is forbidden');
                END;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_two_preserves_v1_data_and_backup() {
        let db = crate::tests::temp_db("migration-two");
        let mut connection = Connection::open(&db).unwrap();
        apply_migration(&mut connection, 1).unwrap();
        connection
            .execute_batch("INSERT INTO view_meta VALUES (1, 7, 0);")
            .unwrap();
        drop(connection);
        let store = crate::SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let backup = Connection::open(backup_path_for(&db, 1)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), 1);
        for conn in [&backup, &store.conn] {
            assert_eq!(
                conn.query_row("SELECT view_version FROM view_meta", [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                7
            );
        }
        drop((store, backup));
        crate::tests::cleanup(&db);
    }
}
