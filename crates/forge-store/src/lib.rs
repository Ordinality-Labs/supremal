//! Local SQLite storage for Supremal observations, derived views, and actions.
//!
//! All APIs speak in Supremal's own record types so additional backends can be
//! added in F5 without leaking SQLite details.

pub mod error;
pub mod migrations;
pub mod records;
mod rehearsal;

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

pub use error::StoreError;
pub use migrations::{CURRENT_SCHEMA_VERSION, backup_path_for};
pub use records::{
    ActionRecord, DerivedRecord, NewAction, Observation, ObservationInput, RecordKind, ViewMeta,
    sha256_hex,
};
pub use rehearsal::{CachedMerge, RehearsalKey, RehearsalKind};

/// Exclusive OS file lock held for the lifetime of a writer [`SqliteStore`].
struct WriterLock {
    _file: File,
    _path: PathBuf,
}

impl WriterLock {
    fn acquire(db_path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let file_name = db_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("supremal.db");
        let lock_path = db_path.with_file_name(format!("{file_name}.writer.lock"));
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        match file.try_lock() {
            Ok(()) => Ok(Self {
                _file: file,
                _path: lock_path,
            }),
            Err(std::fs::TryLockError::WouldBlock) => {
                Err(StoreError::WriterLocked { path: lock_path })
            }
            Err(std::fs::TryLockError::Error(err)) => Err(StoreError::Io(err)),
        }
    }
}

/// Local SQLite store implementing Supremal's append-only observation log,
/// versioned derived views, and separate action ledger.
pub struct SqliteStore {
    conn: Connection,
    path: PathBuf,
    _writer_lock: Option<WriterLock>,
}

impl SqliteStore {
    /// Open the store for reading and writing, acquiring the single-writer lock.
    ///
    /// Refuses databases whose schema version is newer than
    /// [`CURRENT_SCHEMA_VERSION`] without modifying them.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let writer_lock = WriterLock::acquire(&path)?;

        // Check version read-only first when the file already exists so a newer
        // database is never touched (not even WAL headers or backups).
        if path.exists() && std::fs::metadata(&path)?.len() > 0 {
            let probe = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let found = migrations::read_user_version(&probe)?;
            if found > CURRENT_SCHEMA_VERSION {
                return Err(StoreError::SchemaTooNew {
                    found,
                    supported: CURRENT_SCHEMA_VERSION,
                });
            }
        }

        let mut conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )?;
        migrations::migrate(&mut conn, &path)?;

        Ok(Self {
            conn,
            path,
            _writer_lock: Some(writer_lock),
        })
    }

    /// Open the store read-only without acquiring the writer lock.
    ///
    /// Reading continues to work even if another process holds the writer lock
    /// or the disk is full.
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        let found = migrations::read_user_version(&conn)?;
        if found > CURRENT_SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        Ok(Self {
            conn,
            path,
            _writer_lock: None,
        })
    }

    /// Path to the SQLite database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Schema version stored in the database.
    pub fn schema_version(&self) -> Result<u32, StoreError> {
        migrations::read_user_version(&self.conn)
    }

    /// Append an observation if the latest observation for the same
    /// `(provider, instance, account, native_id)` does not already have the
    /// same `payload_digest`.
    ///
    /// Returns `Ok(Some(seq))` when appended, or `Ok(None)` when unchanged.
    pub fn append_observation(
        &mut self,
        obs: &ObservationInput,
    ) -> Result<Option<i64>, StoreError> {
        if obs.provider.is_empty()
            || obs.instance.is_empty()
            || obs.account.is_empty()
            || obs.native_id.is_empty()
            || obs.payload_digest.is_empty()
        {
            return Err(StoreError::InvalidInput(
                "observation identity fields and payload_digest must not be empty".to_owned(),
            ));
        }

        let tx = self.conn.transaction()?;
        let latest_digest: Option<String> = tx
            .query_row(
                "SELECT payload_digest
                   FROM observations
                  WHERE provider = ?1 AND instance = ?2 AND account = ?3 AND native_id = ?4
                  ORDER BY seq DESC
                  LIMIT 1",
                params![obs.provider, obs.instance, obs.account, obs.native_id],
                |row| row.get(0),
            )
            .optional()?;

        if latest_digest.as_deref() == Some(obs.payload_digest.as_str()) {
            return Ok(None);
        }

        tx.execute(
            "INSERT INTO observations
                (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                obs.provider,
                obs.instance,
                obs.account,
                obs.native_id,
                obs.observed_at_ms,
                obs.occurred_at_ms,
                obs.payload_digest,
                obs.payload,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(Some(seq))
    }

    /// Total number of entries in the append-only observation log.
    pub fn observation_count(&self) -> Result<i64, StoreError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM observations", [], |row| row.get(0))?;
        Ok(count)
    }

    /// Read observations strictly in append order (`seq ASC`).
    pub fn list_observations(&self) -> Result<Vec<Observation>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, provider, instance, account, native_id,
                    observed_at_ms, occurred_at_ms, payload_digest, payload
               FROM observations
              ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(Observation {
                seq: row.get(0)?,
                provider: row.get(1)?,
                instance: row.get(2)?,
                account: row.get(3)?,
                native_id: row.get(4)?,
                observed_at_ms: row.get(5)?,
                occurred_at_ms: row.get(6)?,
                payload_digest: row.get(7)?,
                payload: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Fetch a single observation by its sequence number using the primary key index.
    pub fn observation_by_seq(&self, seq: i64) -> Result<Option<Observation>, StoreError> {
        self.conn
            .query_row(
                "SELECT seq, provider, instance, account, native_id,
                        observed_at_ms, occurred_at_ms, payload_digest, payload
                   FROM observations
                  WHERE seq = ?1",
                params![seq],
                |row| {
                    Ok(Observation {
                        seq: row.get(0)?,
                        provider: row.get(1)?,
                        instance: row.get(2)?,
                        account: row.get(3)?,
                        native_id: row.get(4)?,
                        observed_at_ms: row.get(5)?,
                        occurred_at_ms: row.get(6)?,
                        payload_digest: row.get(7)?,
                        payload: row.get(8)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Return the latest `observed_at_ms` across all observations, or scoped to
    /// a single `provider` when `Some`.
    pub fn latest_observed_at_ms(&self, provider: Option<&str>) -> Result<Option<i64>, StoreError> {
        match provider {
            Some(provider) => self
                .conn
                .query_row(
                    "SELECT observed_at_ms
                       FROM observations
                      WHERE provider = ?1
                      ORDER BY observed_at_ms DESC
                      LIMIT 1",
                    params![provider],
                    |row| row.get(0),
                )
                .optional()
                .map_err(StoreError::from),
            None => self
                .conn
                .query_row(
                    "SELECT observed_at_ms
                       FROM observations
                      ORDER BY observed_at_ms DESC
                      LIMIT 1",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .map_err(StoreError::from),
        }
    }

    /// Clear all derived view tables and rebuild them atomically by replaying
    /// the observation log through the versioned `projector` function.
    ///
    /// Actions are never read or modified during a view rebuild.
    pub fn rebuild_views<F>(
        &mut self,
        view_version: u32,
        projector: F,
    ) -> Result<ViewMeta, StoreError>
    where
        F: Fn(&Observation) -> Vec<DerivedRecord>,
    {
        let observations = self.list_observations()?;
        let last_seq = observations.last().map_or(0, |o| o.seq);
        let last_observed_at_ms = observations.iter().map(|o| o.observed_at_ms).max();

        let tx = self.conn.transaction()?;
        for kind in RecordKind::ALL {
            tx.execute(&format!("DELETE FROM {}", kind.table_name()), [])?;
        }
        tx.execute("DELETE FROM view_meta", [])?;

        for obs in &observations {
            for record in projector(obs) {
                let sql = format!(
                    "INSERT INTO {} (id, source_seq, observed_at_ms, payload)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(id) DO UPDATE SET
                        source_seq = excluded.source_seq,
                        observed_at_ms = excluded.observed_at_ms,
                        payload = excluded.payload",
                    record.kind.table_name()
                );
                tx.execute(
                    &sql,
                    params![
                        record.id,
                        record.source_seq,
                        record.observed_at_ms,
                        record.payload
                    ],
                )?;
            }
        }

        tx.execute(
            "INSERT INTO view_meta (singleton, view_version, last_observation_seq, last_observed_at_ms)
             VALUES (1, ?1, ?2, ?3)",
            params![view_version, last_seq, last_observed_at_ms],
        )?;
        tx.commit()?;

        Ok(ViewMeta {
            view_version,
            last_observation_seq: last_seq,
            last_observed_at_ms,
        })
    }

    /// Delete every derived view table and metadata without rebuilding.
    pub fn clear_views(&mut self) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        for kind in RecordKind::ALL {
            tx.execute(&format!("DELETE FROM {}", kind.table_name()), [])?;
        }
        tx.execute("DELETE FROM view_meta", [])?;
        tx.commit()?;
        Ok(())
    }

    /// Metadata for the currently built derived views, if any.
    pub fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        self.conn
            .query_row(
                "SELECT view_version, last_observation_seq, last_observed_at_ms
                   FROM view_meta
                  WHERE singleton = 1",
                [],
                |row| {
                    Ok(ViewMeta {
                        view_version: row.get(0)?,
                        last_observation_seq: row.get(1)?,
                        last_observed_at_ms: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// List all derived view records of a given [`RecordKind`] ordered by ID.
    pub fn list_view_records(&self, kind: RecordKind) -> Result<Vec<DerivedRecord>, StoreError> {
        let sql = format!(
            "SELECT id, source_seq, observed_at_ms, payload FROM {} ORDER BY id ASC",
            kind.table_name()
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| {
            Ok(DerivedRecord {
                kind,
                id: row.get(0)?,
                source_seq: row.get(1)?,
                observed_at_ms: row.get(2)?,
                payload: row.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record an action in the separate `actions` ledger.
    pub fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        if action.id.is_empty() || action.idempotency_key.is_empty() {
            return Err(StoreError::InvalidInput(
                "action id and idempotency_key must not be empty".to_owned(),
            ));
        }
        self.conn.execute(
            "INSERT INTO actions
                (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                action.id,
                action.idempotency_key,
                action.action_class,
                action.state,
                action.actor,
                action.account,
                action.grant_id,
                action.payload,
                action.outcome,
                action.created_at_ms,
                action.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// List all actions ordered by creation time and ID.
    pub fn list_actions(&self) -> Result<Vec<ActionRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, idempotency_key, action_class, state, actor, account,
                    grant_id, payload, outcome, created_at_ms, updated_at_ms
               FROM actions
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ActionRecord {
                id: row.get(0)?,
                idempotency_key: row.get(1)?,
                action_class: row.get(2)?,
                state: row.get(3)?,
                actor: row.get(4)?,
                account: row.get(5)?,
                grant_id: row.get(6)?,
                payload: row.get(7)?,
                outcome: row.get(8)?,
                created_at_ms: row.get(9)?,
                updated_at_ms: row.get(10)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Run SQLite's `PRAGMA integrity_check` and return `Ok(true)` if `"ok"`.
    pub fn integrity_check(&self) -> Result<bool, StoreError> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result == "ok")
    }

    /// Restrict the SQLite database file to at most `pages` pages (used to
    /// simulate full-disk conditions deterministically in tests).
    #[cfg(test)]
    pub(crate) fn set_max_page_count(&mut self, pages: i64) -> Result<(), StoreError> {
        self.conn
            .execute_batch(&format!("PRAGMA max_page_count = {pages};"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DB_ID: AtomicU64 = AtomicU64::new(0);

    pub(super) fn temp_db(label: &str) -> PathBuf {
        let id = NEXT_DB_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "supremal-store-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("forge.db")
    }

    pub(super) fn cleanup(db: &Path) {
        if let Some(parent) = db.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn obs(native_id: &str, payload: &str, at_ms: i64) -> ObservationInput {
        ObservationInput {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: "acct-1".to_owned(),
            native_id: native_id.to_owned(),
            observed_at_ms: at_ms,
            occurred_at_ms: at_ms,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.to_owned(),
        }
    }

    #[test]
    fn sha256_matches_standard_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn deduplicates_unchanged_observations() {
        let db = temp_db("dedup");
        let mut store = SqliteStore::open(&db).unwrap();

        let first = store
            .append_observation(&obs("pr/1", r#"{"state":"open"}"#, 100))
            .unwrap();
        assert!(first.is_some());
        let dup = store
            .append_observation(&obs("pr/1", r#"{"state":"open"}"#, 200))
            .unwrap();
        assert!(dup.is_none());
        let changed = store
            .append_observation(&obs("pr/1", r#"{"state":"merged"}"#, 300))
            .unwrap();
        assert!(changed.is_some());
        let reverted = store
            .append_observation(&obs("pr/1", r#"{"state":"open"}"#, 400))
            .unwrap();
        assert!(reverted.is_some());

        assert_eq!(store.observation_count().unwrap(), 3);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn rebuild_views_is_deterministic_and_leaves_actions_untouched() {
        let db = temp_db("rebuild");
        let mut store = SqliteStore::open(&db).unwrap();

        store
            .append_observation(&obs("pr/1", r#"{"title":"a"}"#, 10))
            .unwrap();
        store
            .append_observation(&obs("pr/2", r#"{"title":"b"}"#, 20))
            .unwrap();
        store
            .record_action(&NewAction {
                id: "act-1".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                action_class: "A1".to_owned(),
                state: "confirmed".to_owned(),
                actor: "daniel".to_owned(),
                account: "acct-1".to_owned(),
                grant_id: Some("grant-1".to_owned()),
                payload: "{}".to_owned(),
                outcome: Some("ok".to_owned()),
                created_at_ms: 30,
                updated_at_ms: 31,
            })
            .unwrap();

        let projector = |o: &Observation| {
            vec![DerivedRecord {
                kind: RecordKind::Proposal,
                id: o.native_id.clone(),
                source_seq: o.seq,
                observed_at_ms: o.observed_at_ms,
                payload: o.payload.clone(),
            }]
        };

        let meta1 = store.rebuild_views(1, projector).unwrap();
        let rows1 = store.list_view_records(RecordKind::Proposal).unwrap();
        assert_eq!(meta1.last_observed_at_ms, Some(20));
        assert_eq!(rows1.len(), 2);
        assert_eq!(rows1[0].observed_at_ms, 10);
        assert_eq!(rows1[1].observed_at_ms, 20);
        store.clear_views().unwrap();
        assert!(
            store
                .list_view_records(RecordKind::Proposal)
                .unwrap()
                .is_empty()
        );
        assert!(store.view_meta().unwrap().is_none());

        let meta2 = store.rebuild_views(1, projector).unwrap();
        let rows2 = store.list_view_records(RecordKind::Proposal).unwrap();

        assert_eq!(meta1, meta2);
        assert_eq!(store.view_meta().unwrap(), Some(meta2));
        assert_eq!(rows1, rows2);
        assert_eq!(store.list_actions().unwrap().len(), 1);
        assert_eq!(store.list_actions().unwrap()[0].id, "act-1");

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn empty_store_rebuild_and_freshness_queries_return_none() {
        let db = temp_db("empty-rebuild");
        let mut store = SqliteStore::open(&db).unwrap();

        let meta = store.rebuild_views(1, |_| Vec::new()).unwrap();
        assert_eq!(
            meta,
            ViewMeta {
                view_version: 1,
                last_observation_seq: 0,
                last_observed_at_ms: None,
            }
        );
        assert_eq!(store.view_meta().unwrap(), Some(meta));
        assert_eq!(store.latest_observed_at_ms(None).unwrap(), None);
        assert_eq!(store.latest_observed_at_ms(Some("github")).unwrap(), None);
        assert_eq!(store.observation_by_seq(1).unwrap(), None);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn rebuild_views_uses_max_observed_at_ms_for_out_of_order_timestamps() {
        let db = temp_db("out-of-order");
        let mut store = SqliteStore::open(&db).unwrap();

        let seq1 = store
            .append_observation(&obs("pr/1", r#"{"title":"newer-ts"}"#, 500))
            .unwrap()
            .unwrap();
        let seq2 = store
            .append_observation(&obs("pr/2", r#"{"title":"older-ts"}"#, 200))
            .unwrap()
            .unwrap();
        assert!(seq2 > seq1);

        let meta = store
            .rebuild_views(2, |o| {
                vec![DerivedRecord {
                    kind: RecordKind::Proposal,
                    id: o.native_id.clone(),
                    source_seq: o.seq,
                    observed_at_ms: o.observed_at_ms,
                    payload: o.payload.clone(),
                }]
            })
            .unwrap();

        assert_eq!(meta.last_observation_seq, seq2);
        assert_eq!(meta.last_observed_at_ms, Some(500));
        assert_eq!(store.view_meta().unwrap(), Some(meta));

        let rows = store.list_view_records(RecordKind::Proposal).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].id, "pr/1");
        assert_eq!(rows[0].observed_at_ms, 500);
        assert_eq!(rows[1].id, "pr/2");
        assert_eq!(rows[1].observed_at_ms, 200);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn observation_by_seq_fetches_exact_row_or_none() {
        let db = temp_db("by-seq");
        let mut store = SqliteStore::open(&db).unwrap();

        let seq1 = store
            .append_observation(&obs("pr/1", r#"{"state":"open"}"#, 100))
            .unwrap()
            .unwrap();
        let seq2 = store
            .append_observation(&obs("pr/2", r#"{"state":"merged"}"#, 250))
            .unwrap()
            .unwrap();

        let got1 = store.observation_by_seq(seq1).unwrap().unwrap();
        assert_eq!(got1.seq, seq1);
        assert_eq!(got1.native_id, "pr/1");
        assert_eq!(got1.observed_at_ms, 100);
        assert_eq!(got1.payload, r#"{"state":"open"}"#);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        let got2 = reader.observation_by_seq(seq2).unwrap().unwrap();
        assert_eq!(got2.seq, seq2);
        assert_eq!(got2.native_id, "pr/2");
        assert_eq!(got2.observed_at_ms, 250);
        assert_eq!(reader.observation_by_seq(0).unwrap(), None);
        assert_eq!(reader.observation_by_seq(999).unwrap(), None);

        drop(reader);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn latest_observed_at_ms_supports_global_and_per_provider_indexed_lookups() {
        let db = temp_db("latest-obs");
        let mut store = SqliteStore::open(&db).unwrap();

        let mut gh_early = obs("pr/1", r#"{"n":1}"#, 100);
        gh_early.provider = "github".to_owned();
        let mut gh_peak = obs("pr/2", r#"{"n":2}"#, 500);
        gh_peak.provider = "github".to_owned();
        let mut gh_late_seq = obs("pr/3", r#"{"n":3}"#, 300);
        gh_late_seq.provider = "github".to_owned();

        let mut mg_peak = obs("q/1", r#"{"n":4}"#, 400);
        mg_peak.provider = "mergify".to_owned();
        let mut mg_older = obs("q/2", r#"{"n":5}"#, 200);
        mg_older.provider = "mergify".to_owned();

        for input in [&gh_early, &gh_peak, &gh_late_seq, &mg_peak, &mg_older] {
            store.append_observation(input).unwrap();
        }

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reader.latest_observed_at_ms(None).unwrap(), Some(500));
        assert_eq!(
            reader.latest_observed_at_ms(Some("github")).unwrap(),
            Some(500)
        );
        assert_eq!(
            reader.latest_observed_at_ms(Some("mergify")).unwrap(),
            Some(400)
        );
        assert_eq!(reader.latest_observed_at_ms(Some("gitlab")).unwrap(), None);

        let global_plan: String = reader
            .conn
            .query_row(
                "EXPLAIN QUERY PLAN
                 SELECT observed_at_ms
                   FROM observations
                  ORDER BY observed_at_ms DESC
                  LIMIT 1",
                [],
                |row| row.get(3),
            )
            .unwrap();
        assert!(
            global_plan.contains("idx_observations_observed_at"),
            "expected global lookup to use idx_observations_observed_at, got: {global_plan}"
        );

        let provider_plan: String = reader
            .conn
            .query_row(
                "EXPLAIN QUERY PLAN
                 SELECT observed_at_ms
                   FROM observations
                  WHERE provider = ?1
                  ORDER BY observed_at_ms DESC
                  LIMIT 1",
                params!["github"],
                |row| row.get(3),
            )
            .unwrap();
        assert!(
            provider_plan.contains("idx_observations_provider_observed_at"),
            "expected provider lookup to use idx_observations_provider_observed_at, got: {provider_plan}"
        );

        drop(reader);
        drop(store);
        cleanup(&db);
    }

    fn create_v1_database(db: &Path) -> Connection {
        let conn = Connection::open(db).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE schema_migrations (
                version INTEGER PRIMARY KEY
            );
            CREATE TABLE observations (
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
            CREATE INDEX idx_observations_identity_seq
                ON observations (provider, instance, account, native_id, seq DESC);
            CREATE TABLE view_meta (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                view_version INTEGER NOT NULL,
                last_observation_seq INTEGER NOT NULL
            );
            CREATE TABLE actions (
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
        )
        .unwrap();
        for kind in RecordKind::ALL {
            let table = kind.table_name();
            conn.execute_batch(&format!(
                "CREATE TABLE {table} (
                    id TEXT PRIMARY KEY,
                    source_seq INTEGER NOT NULL,
                    payload TEXT NOT NULL
                );"
            ))
            .unwrap();
        }
        conn.execute("INSERT INTO schema_migrations (version) VALUES (1)", [])
            .unwrap();
        conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        conn
    }

    #[test]
    fn migrates_v1_database_to_v4_and_backfills_timestamps() {
        let db = temp_db("migrate-v1-v4");
        {
            let conn = create_v1_database(&db);
            conn.execute(
                "INSERT INTO observations
                    (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    "github",
                    "github.com",
                    "acct-1",
                    "pr/1",
                    500_i64,
                    490_i64,
                    sha256_hex(br#"{"id":1}"#),
                    r#"{"id":1}"#,
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO observations
                    (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    "mergify",
                    "mergify.com",
                    "acct-1",
                    "pr/2",
                    200_i64,
                    190_i64,
                    sha256_hex(br#"{"id":2}"#),
                    r#"{"id":2}"#,
                ],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO view_proposals (id, source_seq, payload) VALUES (?1, ?2, ?3)",
                params!["pr/1", 1_i64, r#"{"id":1}"#],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO view_proposals (id, source_seq, payload) VALUES (?1, ?2, ?3)",
                params!["pr/2", 2_i64, r#"{"id":2}"#],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, 1, 2)",
                [],
            )
            .unwrap();
        }

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, 1).exists());
        assert!(backup_path_for(&db, 3).exists());
        assert!(store.integrity_check().unwrap());

        assert_eq!(
            store.view_meta().unwrap(),
            Some(ViewMeta {
                view_version: 1,
                last_observation_seq: 2,
                last_observed_at_ms: Some(500),
            })
        );

        let proposals = store.list_view_records(RecordKind::Proposal).unwrap();
        assert_eq!(proposals.len(), 2);
        assert_eq!(proposals[0].id, "pr/1");
        assert_eq!(proposals[0].source_seq, 1);
        assert_eq!(proposals[0].observed_at_ms, 500);
        assert_eq!(proposals[1].id, "pr/2");
        assert_eq!(proposals[1].source_seq, 2);
        assert_eq!(proposals[1].observed_at_ms, 200);

        assert_eq!(store.latest_observed_at_ms(None).unwrap(), Some(500));
        assert_eq!(
            store.latest_observed_at_ms(Some("mergify")).unwrap(),
            Some(200)
        );

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn migrates_empty_v1_database_to_v4_with_null_last_observed_at_ms() {
        let db = temp_db("migrate-empty-v1-v4");
        {
            let conn = create_v1_database(&db);
            conn.execute(
                "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, 1, 0)",
                [],
            )
            .unwrap();
        }

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            store.view_meta().unwrap(),
            Some(ViewMeta {
                view_version: 1,
                last_observation_seq: 0,
                last_observed_at_ms: None,
            })
        );
        assert_eq!(store.latest_observed_at_ms(None).unwrap(), None);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn enforces_single_writer_lock_while_allowing_readonly() {
        let db = temp_db("lock");
        let mut writer = SqliteStore::open(&db).unwrap();
        writer.append_observation(&obs("pr/1", "{}", 10)).unwrap();

        let err = match SqliteStore::open(&db) {
            Ok(_) => panic!("second writer should have been rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, StoreError::WriterLocked { .. }));
        assert!(err.to_string().contains("only one writer"));

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reader.observation_count().unwrap(), 1);

        drop(reader);
        drop(writer);
        cleanup(&db);
    }

    #[test]
    fn refuses_newer_schema_version_without_modifying_file() {
        let db = temp_db("newer");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE sentinel (x INTEGER); PRAGMA user_version = 99;")
            .unwrap();
        drop(conn);

        let before = std::fs::read(&db).unwrap();
        let err = match SqliteStore::open(&db) {
            Ok(_) => panic!("newer schema should be refused"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            StoreError::SchemaTooNew {
                found: 99,
                supported: CURRENT_SCHEMA_VERSION
            }
        ));
        assert!(err.to_string().contains("99"));
        let after = std::fs::read(&db).unwrap();
        assert_eq!(before, after);

        let err_ro = match SqliteStore::open_readonly(&db) {
            Ok(_) => panic!("newer schema readonly should be refused"),
            Err(err) => err,
        };
        assert!(matches!(err_ro, StoreError::SchemaTooNew { found: 99, .. }));
        cleanup(&db);
    }

    #[test]
    fn full_disk_stops_writing_cleanly_and_reading_still_works() {
        let db = temp_db("full");
        let mut store = SqliteStore::open(&db).unwrap();
        store.append_observation(&obs("pr/1", "seed", 1)).unwrap();

        // Cap pages right at current size so a large write triggers SQLITE_FULL.
        let current_pages: i64 = store
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        store.set_max_page_count(current_pages).unwrap();

        let big_payload = "x".repeat(256 * 1024);
        let err = store
            .append_observation(&obs("pr/2", &big_payload, 2))
            .unwrap_err();
        assert!(matches!(err, StoreError::DiskFull { .. }), "got {err:?}");

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reader.observation_count().unwrap(), 1);
        assert!(reader.integrity_check().unwrap());

        drop(reader);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn thousand_writes_remain_durable_and_intact() {
        let db = temp_db("thousand");
        {
            let mut store = SqliteStore::open(&db).unwrap();
            for i in 0..1_000_i64 {
                let payload = format!(r#"{{"n":{i}}}"#);
                store
                    .append_observation(&obs(&format!("pr/{i}"), &payload, i))
                    .unwrap();
            }
        }
        let reopened = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reopened.observation_count().unwrap(), 1_000);
        assert!(reopened.integrity_check().unwrap());
        drop(reopened);
        cleanup(&db);
    }
}
