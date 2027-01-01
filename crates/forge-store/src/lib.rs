//! Supremal storage roles and local adapters.
//!
//! Role APIs speak in Supremal's own types without leaking backend details.

mod automation;
pub mod backup;
pub mod budget;
pub mod ci_evidence;
pub mod claim;
pub mod conformance;
mod credentials;
pub mod dispatch;
pub mod error;
pub mod export;
mod filesystem;
mod git_data;
pub mod hosted_repo;
pub mod migrations;
pub mod mirror;
pub mod profile;
pub mod push;
mod queue_pauses;
pub mod records;
mod rehearsal;
pub mod result_applicability;
pub mod review;
pub mod roles;
pub mod runner;
pub mod runner_report;
mod sha256;
mod sqlite_roles;
mod storage_config;

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

pub use automation::{AutomationFence, StopStoreSummary};
pub use error::StoreError;
pub use filesystem::FilesystemFileStore;
pub use git_data::BareGitDataStore;
pub use migrations::{CURRENT_SCHEMA_VERSION, backup_path_for};
pub use queue_pauses::{PersistedQueuePause, QueuePauseUpdate, queue_pause_warnings};
pub use records::{
    ActionLogEntry, ActionRecord, DerivedRecord, GrantRecord, NewAction, NewActionLogEntry,
    Observation, ObservationInput, RateBudgetRecord, RecordKind, SyncState, SyncWatermark,
    ViewMeta, sha256_hex,
};
pub use rehearsal::{CachedMerge, RehearsalKey, RehearsalKind};
pub use sqlite_roles::{SqliteRelationshipStore, SqliteSearchStore};
pub use storage_config::{RoleStatus, StorageConfig};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteBoundary {
    Prepared,
    Durable,
}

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

pub struct ApiEvent {
    pub seq: i64,
    pub kind: String,
    pub source_seq: i64,
    pub changed_id: String,
    pub state: Option<String>,
}

impl SqliteStore {
    fn open_transactional(path: &Path) -> Result<Connection, StoreError> {
        let timeout = Duration::from_secs(5);
        let started = Instant::now();
        loop {
            if path.exists() {
                let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
                conn.busy_timeout(timeout)?;
                let found = migrations::read_user_version(&conn)?;
                if found == CURRENT_SCHEMA_VERSION {
                    conn.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
                    return Ok(conn);
                }
                if found > CURRENT_SCHEMA_VERSION {
                    return Err(StoreError::SchemaTooNew {
                        found,
                        supported: CURRENT_SCHEMA_VERSION,
                    });
                }
            }
            match Self::open(path) {
                Ok(store) => {
                    store.conn.busy_timeout(timeout)?;
                    return Ok(store.conn);
                }
                Err(StoreError::WriterLocked { .. }) if started.elapsed() < timeout => {
                    std::thread::park_timeout(Duration::from_millis(10));
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// Open the store for reading and writing, acquiring the single-writer lock.
    ///
    /// Refuses databases whose schema version is newer than
    /// [`CURRENT_SCHEMA_VERSION`] without modifying them.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let path = path.as_ref().to_path_buf();
        #[cfg(unix)]
        let profile = profile::Profile::from_database(&path);
        #[cfg(unix)]
        if let Some(profile) = &profile {
            profile.secure_directory()?;
        }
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

        #[cfg(unix)]
        if let Some(profile) = &profile {
            profile.secure_database_files()?;
        }
        let mut conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA foreign_keys = ON;",
        )?;
        migrations::migrate(&mut conn, &path)?;

        let mut store = Self {
            conn,
            path,
            _writer_lock: Some(writer_lock),
        };
        store.finish_pending_stop()?;
        store.reconcile_hosted_repos()?;
        Ok(store)
    }

    /// Open the store read-only without acquiring the writer lock.
    ///
    /// Reading continues to work even if another process holds the writer lock
    /// or the disk is full.
    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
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
        self.append_traced(obs, |_| Ok(()))
    }

    pub(crate) fn append_traced(
        &mut self,
        obs: &ObservationInput,
        mut checkpoint: impl FnMut(WriteBoundary) -> Result<(), StoreError>,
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
        let latest: Option<(i64, String)> = tx
            .query_row(
                "SELECT seq, payload_digest
                   FROM observations
                  WHERE provider = ?1 AND instance = ?2 AND account = ?3 AND native_id = ?4
                  ORDER BY seq DESC
                  LIMIT 1",
                params![obs.provider, obs.instance, obs.account, obs.native_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        if let Some((latest_seq, latest_digest)) = latest
            && latest_digest == obs.payload_digest
        {
            upsert_sync_watermark_ok(
                &tx,
                &obs.provider,
                &obs.instance,
                &obs.account,
                &obs.native_id,
                obs.observed_at_ms,
                latest_seq,
            )?;
            checkpoint(WriteBoundary::Prepared)?;
            tx.commit()?;
            checkpoint(WriteBoundary::Durable)?;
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
        upsert_sync_watermark_ok(
            &tx,
            &obs.provider,
            &obs.instance,
            &obs.account,
            &obs.native_id,
            obs.observed_at_ms,
            seq,
        )?;
        checkpoint(WriteBoundary::Prepared)?;
        tx.commit()?;
        checkpoint(WriteBoundary::Durable)?;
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
        self.read_observations(None)
    }

    fn read_observations(&self, after: Option<i64>) -> Result<Vec<Observation>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, provider, instance, account, native_id,
                    observed_at_ms, occurred_at_ms, payload_digest, payload
               FROM observations
              WHERE ?1 IS NULL OR seq > ?1 ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([after], |row| {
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

    /// Read a bounded, ordered segment of the committed API change feed.
    pub fn api_events_after(&self, after: i64, limit: u32) -> Result<Vec<ApiEvent>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT e.seq, e.kind, e.source_seq, COALESCE(a.action_id, o.native_id), a.state
               FROM api_events e
               LEFT JOIN action_log a ON e.kind = 'action' AND a.seq = e.source_seq
               LEFT JOIN observations o ON e.kind = 'observation' AND o.seq = e.source_seq
              WHERE e.seq > ?1 ORDER BY e.seq LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after, limit], |row| {
            Ok(ApiEvent {
                seq: row.get(0)?,
                kind: row.get(1)?,
                source_seq: row.get(2)?,
                changed_id: row.get(3)?,
                state: row.get(4)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn latest_api_event(&self) -> Result<i64, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM api_events", [], |row| {
                row.get(0)
            })?)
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

        let tx = self.conn.transaction()?;
        for kind in RecordKind::ALL {
            tx.execute(&format!("DELETE FROM {}", kind.table_name()), [])?;
        }
        tx.execute("DELETE FROM view_meta", [])?;

        for obs in &observations {
            for record in projector(obs) {
                if record.kind == RecordKind::Claim
                    && !automation::claim_is_current(&tx, &self.path, obs.seq)?
                {
                    continue;
                }
                sqlite_roles::upsert_derived(&tx, &record)?;
            }
        }

        tx.execute(
            "INSERT INTO view_meta (singleton, view_version, last_observation_seq)
             VALUES (1, ?1, ?2)",
            params![view_version, last_seq],
        )?;
        tx.commit()?;

        Ok(ViewMeta {
            view_version,
            last_observation_seq: last_seq,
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
        read_view_meta(&self.conn)
    }

    /// List all derived view records of a given [`RecordKind`] ordered by ID.
    pub fn list_view_records(&self, kind: RecordKind) -> Result<Vec<DerivedRecord>, StoreError> {
        if kind == RecordKind::Claim && self.is_automation_stopped()? {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT id, source_seq, payload FROM {} ORDER BY id ASC",
            kind.table_name()
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| {
            Ok(DerivedRecord {
                kind,
                id: row.get(0)?,
                source_seq: row.get(1)?,
                payload: row.get(2)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record an action in the separate `actions` ledger.
    pub fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        insert_action(&self.conn, action)
    }

    pub fn record_action_with_log(
        &mut self,
        action: &NewAction,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        insert_action(&tx, action)?;
        insert_action_log(&tx, entry)?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_action(&self, id: &str) -> Result<Option<ActionRecord>, StoreError> {
        Ok(self
            .conn
            .query_row(&format!("{ACTION_SELECT} WHERE id = ?1"), [id], action_row)
            .optional()?)
    }

    pub fn get_action_by_idempotency_key(
        &self,
        key: &str,
    ) -> Result<Option<ActionRecord>, StoreError> {
        Ok(self
            .conn
            .query_row(
                &format!("{ACTION_SELECT} WHERE idempotency_key = ?1"),
                [key],
                action_row,
            )
            .optional()?)
    }

    /// Update action state and append its audit event in the same transaction.
    pub fn update_action_state(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        update_action_with_log(&tx, previous_state, outcome, entry)?;
        tx.commit()?;
        Ok(())
    }

    /// List all actions ordered by creation time and ID.
    pub fn list_actions(&self) -> Result<Vec<ActionRecord>, StoreError> {
        let mut stmt = self
            .conn
            .prepare(&format!("{ACTION_SELECT} ORDER BY created_at_ms, id"))?;
        let rows = stmt.query_map([], action_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn save_grant(&mut self, grant: &GrantRecord) -> Result<(), StoreError> {
        self.save_grant_for_generation(grant, self.automation_generation()?)
    }

    pub fn save_grant_for_generation(
        &mut self,
        grant: &GrantRecord,
        generation: i64,
    ) -> Result<(), StoreError> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped);
        }
        let changed = self.conn.execute(
            "INSERT INTO action_grants
                (id, actor, repository, max_class, kinds, expires_at_ms, rate_limit_count,
                 rate_limit_window_ms, issued_by, created_at_ms)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10
             FROM automation_state WHERE singleton = 1 AND NOT stopped AND generation = ?11
             ON CONFLICT(id) DO UPDATE SET
                actor = excluded.actor, repository = excluded.repository,
                max_class = excluded.max_class, kinds = excluded.kinds,
                expires_at_ms = excluded.expires_at_ms, rate_limit_count = excluded.rate_limit_count,
                rate_limit_window_ms = excluded.rate_limit_window_ms, issued_by = excluded.issued_by",
            params![
                grant.id,
                grant.actor,
                grant.repository,
                grant.max_class,
                grant.kinds,
                grant.expires_at_ms,
                grant.rate_limit_count,
                grant.rate_limit_window_ms,
                grant.issued_by,
                grant.created_at_ms,
                generation
            ],
        )?;
        if changed != 1 {
            return Err(StoreError::AutomationStopped);
        }
        Ok(())
    }

    pub fn get_grant(&self, id: &str) -> Result<Option<GrantRecord>, StoreError> {
        if self.is_automation_stopped()? {
            return Ok(None);
        }
        Ok(self
            .conn
            .query_row(&format!("{GRANT_SELECT} WHERE id = ?1"), [id], grant_row)
            .optional()?)
    }

    pub fn list_grants(&self) -> Result<Vec<GrantRecord>, StoreError> {
        if self.is_automation_stopped()? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(&format!("{GRANT_SELECT} ORDER BY id"))?;
        Ok(stmt.query_map([], grant_row)?.collect::<Result<_, _>>()?)
    }

    pub fn count_grant_actions_since(&self, id: &str, since_ms: i64) -> Result<u64, StoreError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT al.action_id)
               FROM action_log AS al
               JOIN actions AS a ON a.id = al.action_id
              WHERE al.grant_id = ?1
                AND al.state = 'sending'
                AND al.created_at_ms > ?2
                AND a.state IN ('sending', 'unconfirmed', 'confirmed')",
            params![id, since_ms],
            |row| row.get(0),
        )?;
        Ok(count.cast_unsigned())
    }

    pub fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        insert_action_log(&self.conn, entry)
    }

    pub fn list_action_log(&self, action_id: &str) -> Result<Vec<ActionLogEntry>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, action_id, idempotency_key, event_kind, state, initiator, agent,
                    executor, account, grant_id, detail, created_at_ms
               FROM action_log WHERE action_id = ?1 ORDER BY seq",
        )?;
        Ok(stmt
            .query_map([action_id], |row| {
                Ok(ActionLogEntry {
                    seq: row.get(0)?,
                    entry: NewActionLogEntry {
                        action_id: row.get(1)?,
                        idempotency_key: row.get(2)?,
                        event_kind: row.get(3)?,
                        state: row.get(4)?,
                        initiator: row.get(5)?,
                        agent: row.get(6)?,
                        executor: row.get(7)?,
                        account: row.get(8)?,
                        grant_id: row.get(9)?,
                        detail: row.get(10)?,
                        created_at_ms: row.get(11)?,
                    },
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    /// Load the persisted rate-budget state for a `(provider, instance, account)` key.
    ///
    /// Works on both read-write and read-only (`open_readonly`) handles.
    pub fn load_rate_budget(
        &self,
        provider: &str,
        instance: &str,
        account: &str,
    ) -> Result<Option<RateBudgetRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT provider, instance, account, hourly_limit, window_start_ms,
                        spent, last_remaining, remote_limit, reset_at_ms, reset_at_raw,
                        updated_at_ms
                   FROM rate_budgets
                  WHERE provider = ?1 AND instance = ?2 AND account = ?3",
                params![provider, instance, account],
                |row| {
                    Ok(RateBudgetRecord {
                        provider: row.get(0)?,
                        instance: row.get(1)?,
                        account: row.get(2)?,
                        hourly_limit: row.get(3)?,
                        window_start_ms: row.get(4)?,
                        spent: row.get(5)?,
                        last_remaining: row.get(6)?,
                        remote_limit: row.get(7)?,
                        reset_at_ms: row.get(8)?,
                        reset_at_raw: row.get(9)?,
                        updated_at_ms: row.get(10)?,
                    })
                },
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Insert or update the persisted rate-budget state for a `(provider, instance, account)` key.
    pub fn upsert_rate_budget(&mut self, record: &RateBudgetRecord) -> Result<(), StoreError> {
        if record.provider.is_empty() || record.instance.is_empty() || record.account.is_empty() {
            return Err(StoreError::InvalidInput(
                "rate budget provider, instance, and account must not be empty".to_owned(),
            ));
        }

        self.conn.execute(
            "INSERT INTO rate_budgets
                (provider, instance, account, hourly_limit, window_start_ms,
                 spent, last_remaining, remote_limit, reset_at_ms, reset_at_raw,
                 updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(provider, instance, account) DO UPDATE SET
                hourly_limit = excluded.hourly_limit,
                window_start_ms = excluded.window_start_ms,
                spent = excluded.spent,
                last_remaining = excluded.last_remaining,
                remote_limit = excluded.remote_limit,
                reset_at_ms = excluded.reset_at_ms,
                reset_at_raw = excluded.reset_at_raw,
                updated_at_ms = excluded.updated_at_ms",
            params![
                record.provider,
                record.instance,
                record.account,
                record.hourly_limit,
                record.window_start_ms,
                record.spent,
                record.last_remaining,
                record.remote_limit,
                record.reset_at_ms,
                record.reset_at_raw,
                record.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// List all persisted per-account rate-budget records ordered by account identity.
    pub fn list_rate_budgets(&self) -> Result<Vec<RateBudgetRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT provider, instance, account, hourly_limit, window_start_ms,
                    spent, last_remaining, remote_limit, reset_at_ms, reset_at_raw,
                    updated_at_ms
               FROM rate_budgets
              ORDER BY provider ASC, instance ASC, account ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RateBudgetRecord {
                provider: row.get(0)?,
                instance: row.get(1)?,
                account: row.get(2)?,
                hourly_limit: row.get(3)?,
                window_start_ms: row.get(4)?,
                spent: row.get(5)?,
                last_remaining: row.get(6)?,
                remote_limit: row.get(7)?,
                reset_at_ms: row.get(8)?,
                reset_at_raw: row.get(9)?,
                updated_at_ms: row.get(10)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record a sync outcome (`ok`, `failed`, `partial`, `denied`, or `rate_limited`)
    /// on `sync_watermarks` for `(provider, instance, account, native_id)`.
    ///
    /// Non-`Ok` outcomes preserve any existing `last_verified_at_ms` and
    /// `last_observation_seq` so callers can still compute accurate evidence age
    /// from the last successful verification.
    #[allow(clippy::too_many_arguments)]
    pub fn record_sync_outcome(
        &mut self,
        provider: &str,
        instance: &str,
        account: &str,
        native_id: &str,
        sync_state: SyncState,
        attempted_at_ms: i64,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        if provider.is_empty() || instance.is_empty() || account.is_empty() || native_id.is_empty()
        {
            return Err(StoreError::InvalidInput(
                "sync watermark identity fields must not be empty".to_owned(),
            ));
        }
        if sync_state == SyncState::Ok {
            self.conn.execute(
                "INSERT INTO sync_watermarks
                    (provider, instance, account, native_id, last_verified_at_ms,
                     last_observation_seq, sync_state, last_attempt_at_ms, last_error)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'ok', ?5, NULL)
                 ON CONFLICT(provider, instance, account, native_id) DO UPDATE SET
                    last_verified_at_ms = CASE
                        WHEN sync_watermarks.last_verified_at_ms IS NULL THEN excluded.last_verified_at_ms
                        ELSE MAX(sync_watermarks.last_verified_at_ms, excluded.last_verified_at_ms)
                    END,
                    sync_state = 'ok',
                    last_attempt_at_ms = MAX(sync_watermarks.last_attempt_at_ms, excluded.last_attempt_at_ms),
                    last_error = NULL",
                params![provider, instance, account, native_id, attempted_at_ms],
            )?;
        } else {
            self.conn.execute(
                "INSERT INTO sync_watermarks
                    (provider, instance, account, native_id, last_verified_at_ms,
                     last_observation_seq, sync_state, last_attempt_at_ms, last_error)
                 VALUES (?1, ?2, ?3, ?4, NULL, NULL, ?5, ?6, ?7)
                 ON CONFLICT(provider, instance, account, native_id) DO UPDATE SET
                    sync_state = excluded.sync_state,
                    last_attempt_at_ms = MAX(sync_watermarks.last_attempt_at_ms, excluded.last_attempt_at_ms),
                    last_error = excluded.last_error",
                params![
                    provider,
                    instance,
                    account,
                    native_id,
                    sync_state.as_str(),
                    attempted_at_ms,
                    detail,
                ],
            )?;
        }
        Ok(())
    }

    /// Read the persisted sync watermark for a single object identity.
    ///
    /// Returns `Ok(None)` when no watermark exists or when reading a pre-v25
    /// database in read-only mode.
    pub fn get_sync_watermark(
        &self,
        provider: &str,
        instance: &str,
        account: &str,
        native_id: &str,
    ) -> Result<Option<SyncWatermark>, StoreError> {
        if self.schema_version()? < migrations::SYNC_WATERMARKS_SCHEMA_VERSION {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT provider, instance, account, native_id, last_verified_at_ms,
                        last_observation_seq, sync_state, last_attempt_at_ms, last_error
                   FROM sync_watermarks
                  WHERE provider = ?1 AND instance = ?2 AND account = ?3 AND native_id = ?4",
                params![provider, instance, account, native_id],
                sync_watermark_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// List sync watermarks for a source scope `(provider, instance, account)`,
    /// ordered by `native_id ASC`.
    pub fn list_sync_watermarks_for_scope(
        &self,
        provider: &str,
        instance: &str,
        account: &str,
    ) -> Result<Vec<SyncWatermark>, StoreError> {
        if self.schema_version()? < migrations::SYNC_WATERMARKS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT provider, instance, account, native_id, last_verified_at_ms,
                    last_observation_seq, sync_state, last_attempt_at_ms, last_error
               FROM sync_watermarks
              WHERE provider = ?1 AND instance = ?2 AND account = ?3
              ORDER BY native_id ASC",
        )?;
        let rows = stmt.query_map(params![provider, instance, account], sync_watermark_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List all persisted sync watermarks ordered by object identity.
    pub fn list_sync_watermarks(&self) -> Result<Vec<SyncWatermark>, StoreError> {
        if self.schema_version()? < migrations::SYNC_WATERMARKS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT provider, instance, account, native_id, last_verified_at_ms,
                    last_observation_seq, sync_state, last_attempt_at_ms, last_error
               FROM sync_watermarks
              ORDER BY provider ASC, instance ASC, account ASC, native_id ASC",
        )?;
        let rows = stmt.query_map([], sync_watermark_row)?;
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

const ACTION_SELECT: &str =
    "SELECT id, idempotency_key, action_class, state, actor, account, grant_id, payload,
            outcome, created_at_ms, updated_at_ms FROM actions";

const GRANT_SELECT: &str =
    "SELECT id, actor, repository, max_class, kinds, expires_at_ms, rate_limit_count,
            rate_limit_window_ms, issued_by, created_at_ms FROM action_grants";

fn read_view_meta(conn: &Connection) -> Result<Option<ViewMeta>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT view_version, last_observation_seq FROM view_meta WHERE singleton = 1",
            [],
            |row| {
                Ok(ViewMeta {
                    view_version: row.get(0)?,
                    last_observation_seq: row.get(1)?,
                })
            },
        )
        .optional()?)
}

fn upsert_sync_watermark_ok(
    conn: &Connection,
    provider: &str,
    instance: &str,
    account: &str,
    native_id: &str,
    verified_at_ms: i64,
    observation_seq: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO sync_watermarks
            (provider, instance, account, native_id, last_verified_at_ms,
             last_observation_seq, sync_state, last_attempt_at_ms, last_error)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'ok', ?5, NULL)
         ON CONFLICT(provider, instance, account, native_id) DO UPDATE SET
            last_verified_at_ms = CASE
                WHEN sync_watermarks.last_verified_at_ms IS NULL THEN excluded.last_verified_at_ms
                ELSE MAX(sync_watermarks.last_verified_at_ms, excluded.last_verified_at_ms)
            END,
            last_observation_seq = excluded.last_observation_seq,
            sync_state = 'ok',
            last_attempt_at_ms = MAX(sync_watermarks.last_attempt_at_ms, excluded.last_attempt_at_ms),
            last_error = NULL",
        params![
            provider,
            instance,
            account,
            native_id,
            verified_at_ms,
            observation_seq,
        ],
    )?;
    Ok(())
}

fn sync_watermark_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncWatermark> {
    let raw_state: String = row.get(6)?;
    let sync_state = SyncState::parse(&raw_state).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            6,
            rusqlite::types::Type::Text,
            format!("unknown sync_state: {raw_state}").into(),
        )
    })?;
    Ok(SyncWatermark {
        provider: row.get(0)?,
        instance: row.get(1)?,
        account: row.get(2)?,
        native_id: row.get(3)?,
        last_verified_at_ms: row.get(4)?,
        last_observation_seq: row.get(5)?,
        sync_state,
        last_attempt_at_ms: row.get(7)?,
        last_error: row.get(8)?,
    })
}

fn action_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActionRecord> {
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
}

fn grant_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<GrantRecord> {
    Ok(GrantRecord {
        id: row.get(0)?,
        actor: row.get(1)?,
        repository: row.get(2)?,
        max_class: row.get(3)?,
        kinds: row.get(4)?,
        expires_at_ms: row.get(5)?,
        rate_limit_count: row.get(6)?,
        rate_limit_window_ms: row.get(7)?,
        issued_by: row.get(8)?,
        created_at_ms: row.get(9)?,
    })
}

fn insert_action(conn: &Connection, action: &NewAction) -> Result<(), StoreError> {
    if action.id.is_empty() || action.idempotency_key.is_empty() {
        return Err(StoreError::InvalidInput(
            "action id and idempotency_key must not be empty".to_owned(),
        ));
    }
    conn.execute(
        "INSERT INTO actions
            (id, idempotency_key, action_class, state, actor, account, grant_id, payload,
             outcome, created_at_ms, updated_at_ms)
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
            action.updated_at_ms
        ],
    )?;
    Ok(())
}

fn update_action_with_log(
    conn: &Connection,
    previous_state: &str,
    outcome: Option<&str>,
    entry: &NewActionLogEntry,
) -> Result<(), StoreError> {
    let changed = conn.execute(
        "UPDATE actions SET state = ?1, outcome = ?2, updated_at_ms = ?3
          WHERE id = ?4 AND idempotency_key = ?5 AND state = ?6",
        params![
            entry.state,
            outcome,
            entry.created_at_ms,
            entry.action_id,
            entry.idempotency_key,
            previous_state
        ],
    )?;
    if changed != 1 {
        return Err(StoreError::InvalidInput(
            "action state or identity does not match".to_owned(),
        ));
    }
    insert_action_log(conn, entry)
}

fn insert_action_log(conn: &Connection, entry: &NewActionLogEntry) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO action_log
            (action_id, idempotency_key, event_kind, state, initiator, agent, executor,
             account, grant_id, detail, created_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            entry.action_id,
            entry.idempotency_key,
            entry.event_kind,
            entry.state,
            entry.initiator,
            entry.agent,
            entry.executor,
            entry.account,
            entry.grant_id,
            entry.detail,
            entry.created_at_ms
        ],
    )?;
    Ok(())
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
                payload: o.payload.clone(),
            }]
        };

        let meta1 = store.rebuild_views(1, projector).unwrap();
        let rows1 = store.list_view_records(RecordKind::Proposal).unwrap();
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
        assert_eq!(rows1, rows2);
        assert_eq!(store.list_actions().unwrap().len(), 1);
        assert_eq!(store.list_actions().unwrap()[0].id, "act-1");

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
    fn upgrades_a_v1_store_and_backs_up_its_original_schema_and_data() {
        let db = temp_db("upgrade");
        let mut v1 = Connection::open(&db).unwrap();
        migrations::apply_migration(&mut v1, 1).unwrap();
        v1.execute(
            "INSERT INTO actions VALUES ('id', 'key', 'A1', 'confirmed',
                       'actor', 'account', NULL, '{}', 'original outcome', 1, 2)",
            [],
        )
        .unwrap();
        drop(v1);

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            store.get_action("id").unwrap().unwrap().outcome.as_deref(),
            Some("original outcome")
        );
        assert!(store.list_action_log("id").unwrap().is_empty());
        assert!(store.list_grants().unwrap().is_empty());

        let backup =
            Connection::open_with_flags(backup_path_for(&db, 1), OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        assert_eq!(migrations::read_user_version(&backup).unwrap(), 1);
        assert_eq!(
            backup
                .query_row("SELECT outcome FROM actions WHERE id = 'id'", [], |row| row
                    .get::<_, String>(0))
                .unwrap(),
            "original outcome"
        );
        assert!(backup.prepare("SELECT * FROM action_log").is_err());
        drop((backup, store));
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

    fn sample_budget(account: &str, spent: u32) -> RateBudgetRecord {
        RateBudgetRecord {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: account.to_owned(),
            hourly_limit: 1_000,
            window_start_ms: 1_798_686_000_000,
            spent,
            last_remaining: Some(4_500_u32.saturating_sub(spent)),
            remote_limit: Some(5_000),
            reset_at_ms: Some(1_798_689_600_000),
            reset_at_raw: Some("2026-12-31T04:00:00Z".to_owned()),
            updated_at_ms: 1_798_686_123_000,
        }
    }

    #[test]
    fn rate_budget_persists_across_reopen_and_readonly_access() {
        let db = temp_db("budget-persist");
        let initial = sample_budget("acct-1", 120);
        let updated = RateBudgetRecord {
            spent: 250,
            last_remaining: Some(4_250),
            updated_at_ms: 1_798_686_500_000,
            ..initial.clone()
        };

        {
            let mut store = SqliteStore::open(&db).unwrap();
            assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
            assert!(!backup_path_for(&db, 1).exists());
            assert!(
                store
                    .load_rate_budget("github", "github.com", "acct-1")
                    .unwrap()
                    .is_none()
            );

            store.upsert_rate_budget(&initial).unwrap();
            assert_eq!(
                store
                    .load_rate_budget("github", "github.com", "acct-1")
                    .unwrap(),
                Some(initial.clone())
            );

            // Concurrent read-only reader sees persisted state while writer holds lock.
            let ro = SqliteStore::open_readonly(&db).unwrap();
            assert_eq!(
                ro.load_rate_budget("github", "github.com", "acct-1")
                    .unwrap(),
                Some(initial)
            );
            drop(ro);

            // Upsert updates existing row in place.
            store.upsert_rate_budget(&updated).unwrap();
            store
                .upsert_rate_budget(&sample_budget("acct-2", 40))
                .unwrap();

            // View rebuilds must not affect rate_budgets.
            store.rebuild_views(1, |_| Vec::new()).unwrap();
            store.clear_views().unwrap();
        }

        // Reopen and verify persistence across restarts.
        let reopened = SqliteStore::open(&db).unwrap();
        assert_eq!(
            reopened
                .load_rate_budget("github", "github.com", "acct-1")
                .unwrap(),
            Some(updated)
        );
        assert_eq!(reopened.list_rate_budgets().unwrap().len(), 2);
        assert!(reopened.integrity_check().unwrap());
        drop(reopened);
        cleanup(&db);
    }

    #[test]
    fn rate_budget_rejects_empty_identity_fields() {
        let db = temp_db("budget-invalid");
        let mut store = SqliteStore::open(&db).unwrap();

        let mut empty_provider = sample_budget("acct-1", 1);
        empty_provider.provider.clear();
        let mut empty_instance = sample_budget("acct-1", 1);
        empty_instance.instance.clear();
        let empty_account = sample_budget("", 1);

        for bad in [empty_provider, empty_instance, empty_account] {
            let err = store.upsert_rate_budget(&bad).unwrap_err();
            assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");
        }

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn upgrades_v1_store_to_v2_with_backup_and_preserves_data() {
        let db = temp_db("v1-to-v2");

        // Build a real schema v1 database directly.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                r#"
                PRAGMA journal_mode = WAL;
                CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY);
                INSERT INTO schema_migrations (version) VALUES (1);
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
                conn.execute_batch(&format!(
                    "CREATE TABLE {} (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);",
                    kind.table_name()
                ))
                .unwrap();
            }
            conn.execute(
                "INSERT INTO observations (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES ('github', 'github.com', 'acct-1', 'pr/7', 100, 100, 'abc', '{\"n\":7}')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO view_proposals (id, source_seq, payload) VALUES ('pr/7', 1, '{\"n\":7}')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, 1, 1)",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO actions (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
                 VALUES ('act-1', 'idem-1', 'A1', 'confirmed', 'user', 'acct-1', NULL, '{}', 'ok', 10, 11)",
                [],
            )
            .unwrap();
            conn.execute_batch("PRAGMA user_version = 1;").unwrap();
        }

        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(store.integrity_check().unwrap());

        // Pre-migration backup .bak-v1 must exist and be a valid v1 database.
        let backup = backup_path_for(&db, 1);
        assert!(
            backup.exists(),
            "expected pre-migration backup at {backup:?}"
        );
        let backup_conn =
            Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let backup_version: u32 = backup_conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(backup_version, 1);
        drop(backup_conn);

        // Existing observations, derived views, and actions must be preserved.
        assert_eq!(store.observation_count().unwrap(), 1);
        assert_eq!(
            store.list_view_records(RecordKind::Proposal).unwrap().len(),
            1
        );
        assert_eq!(store.view_meta().unwrap().unwrap().last_observation_seq, 1);
        assert_eq!(store.list_actions().unwrap().len(), 1);

        // New rate_budgets table must be usable immediately.
        let budget = sample_budget("acct-1", 42);
        store.upsert_rate_budget(&budget).unwrap();
        assert_eq!(
            store
                .load_rate_budget("github", "github.com", "acct-1")
                .unwrap(),
            Some(budget)
        );
        assert!(store.integrity_check().unwrap());

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn full_disk_rate_budget_write_fails_cleanly_while_readonly_works() {
        let db = temp_db("budget-full");
        let mut store = SqliteStore::open(&db).unwrap();
        let seed = sample_budget("acct-1", 10);
        store.upsert_rate_budget(&seed).unwrap();

        let current_pages: i64 = store
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        store.set_max_page_count(current_pages).unwrap();

        let mut big = sample_budget("acct-big", 20);
        big.reset_at_raw = Some("x".repeat(256 * 1024));
        let err = store.upsert_rate_budget(&big).unwrap_err();
        assert!(matches!(err, StoreError::DiskFull { .. }), "got {err:?}");

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            reader
                .load_rate_budget("github", "github.com", "acct-1")
                .unwrap(),
            Some(seed)
        );
        assert!(reader.integrity_check().unwrap());

        drop(reader);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn deduplicated_append_advances_sync_watermark_without_adding_observation_rows() {
        let db = temp_db("watermark-dedup");
        let mut store = SqliteStore::open(&db).unwrap();

        let seq = store
            .append_observation(&obs("pr/42", r#"{"state":"open"}"#, 1_000))
            .unwrap();
        assert_eq!(seq, Some(1));
        assert_eq!(store.observation_count().unwrap(), 1);

        let first = store
            .get_sync_watermark("github", "github.com", "acct-1", "pr/42")
            .unwrap()
            .unwrap();
        assert_eq!(first.last_verified_at_ms, Some(1_000));
        assert_eq!(first.last_observation_seq, Some(1));
        assert_eq!(first.sync_state, SyncState::Ok);
        assert_eq!(first.last_attempt_at_ms, 1_000);
        assert_eq!(first.last_error, None);

        // Identical payload at a newer timestamp must deduplicate observations
        // while advancing last_verified_at_ms in sync_watermarks.
        let dup = store
            .append_observation(&obs("pr/42", r#"{"state":"open"}"#, 7_200_000))
            .unwrap();
        assert_eq!(dup, None);
        assert_eq!(store.observation_count().unwrap(), 1);

        let second = store
            .get_sync_watermark("github", "github.com", "acct-1", "pr/42")
            .unwrap()
            .unwrap();
        assert_eq!(second.last_verified_at_ms, Some(7_200_000));
        assert_eq!(second.last_observation_seq, Some(1));
        assert_eq!(second.sync_state, SyncState::Ok);
        assert_eq!(second.last_attempt_at_ms, 7_200_000);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn sync_outcomes_preserve_last_verified_at_ms_and_scope_queries_filter_cleanly() {
        let db = temp_db("watermark-outcomes");
        let mut store = SqliteStore::open(&db).unwrap();

        let seq = store
            .append_observation(&obs("pr/10", r#"{"v":1}"#, 5_000))
            .unwrap()
            .unwrap();

        for (state, ts, detail) in [
            (SyncState::Failed, 6_000, Some("connection reset")),
            (SyncState::Partial, 7_000, Some("page 2 timed out")),
            (SyncState::Denied, 8_000, Some("403 forbidden")),
            (SyncState::RateLimited, 9_000, Some("429 retry-after 60s")),
        ] {
            store
                .record_sync_outcome("github", "github.com", "acct-1", "pr/10", state, ts, detail)
                .unwrap();
            let wm = store
                .get_sync_watermark("github", "github.com", "acct-1", "pr/10")
                .unwrap()
                .unwrap();
            assert_eq!(wm.last_verified_at_ms, Some(5_000));
            assert_eq!(wm.last_observation_seq, Some(seq));
            assert_eq!(wm.sync_state, state);
            assert_eq!(wm.last_attempt_at_ms, ts);
            assert_eq!(wm.last_error.as_deref(), detail);
        }

        // Unseen object recorded as denied has no last_verified_at_ms yet.
        store
            .record_sync_outcome(
                "github",
                "github.com",
                "acct-1",
                "pr/99",
                SyncState::Denied,
                9_500,
                Some("missing scope"),
            )
            .unwrap();
        let unseen = store
            .get_sync_watermark("github", "github.com", "acct-1", "pr/99")
            .unwrap()
            .unwrap();
        assert_eq!(unseen.last_verified_at_ms, None);
        assert_eq!(unseen.last_observation_seq, None);
        assert_eq!(unseen.sync_state, SyncState::Denied);

        // Separate scope is isolated by list_sync_watermarks_for_scope.
        store
            .record_sync_outcome(
                "gitlab",
                "gitlab.com",
                "acct-2",
                "mr/1",
                SyncState::RateLimited,
                10_000,
                None,
            )
            .unwrap();
        let gh_scope = store
            .list_sync_watermarks_for_scope("github", "github.com", "acct-1")
            .unwrap();
        assert_eq!(gh_scope.len(), 2);
        assert_eq!(gh_scope[0].native_id, "pr/10");
        assert_eq!(gh_scope[1].native_id, "pr/99");
        assert_eq!(store.list_sync_watermarks().unwrap().len(), 3);

        // Subsequent deduplicated poll restores SyncState::Ok and clears error.
        assert_eq!(
            store
                .append_observation(&obs("pr/10", r#"{"v":1}"#, 12_000))
                .unwrap(),
            None
        );
        let recovered = store
            .get_sync_watermark("github", "github.com", "acct-1", "pr/10")
            .unwrap()
            .unwrap();
        assert_eq!(recovered.last_verified_at_ms, Some(12_000));
        assert_eq!(recovered.last_observation_seq, Some(seq));
        assert_eq!(recovered.sync_state, SyncState::Ok);
        assert_eq!(recovered.last_error, None);

        // Empty identity fields are rejected.
        let err = store
            .record_sync_outcome(
                "",
                "github.com",
                "acct-1",
                "pr/10",
                SyncState::Failed,
                1,
                None,
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn clear_views_and_rebuild_views_preserve_sync_watermarks_and_match_view_rows() {
        let db = temp_db("watermark-rebuild");
        let mut store = SqliteStore::open(&db).unwrap();

        store
            .append_observation(&obs("pr/1", r#"{"state":"open"}"#, 1_000))
            .unwrap();
        store
            .append_observation(&obs("pr/1", r#"{"state":"open"}"#, 5_000))
            .unwrap();
        store
            .record_sync_outcome(
                "github",
                "github.com",
                "acct-1",
                "pr/2",
                SyncState::RateLimited,
                6_000,
                Some("quota"),
            )
            .unwrap();

        let project = |o: &Observation| {
            vec![DerivedRecord {
                kind: RecordKind::Proposal,
                id: o.native_id.clone(),
                source_seq: o.seq,
                payload: o.payload.clone(),
            }]
        };
        store.rebuild_views(1, project).unwrap();
        let rows_before = store.list_view_records(RecordKind::Proposal).unwrap();
        let watermarks_before = store.list_sync_watermarks().unwrap();
        assert_eq!(rows_before.len(), 1);
        assert_eq!(watermarks_before.len(), 2);

        store.clear_views().unwrap();
        assert!(
            store
                .list_view_records(RecordKind::Proposal)
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.list_sync_watermarks().unwrap(), watermarks_before);

        store.rebuild_views(1, project).unwrap();
        assert_eq!(
            store.list_view_records(RecordKind::Proposal).unwrap(),
            rows_before
        );
        assert_eq!(store.list_sync_watermarks().unwrap(), watermarks_before);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn upgrade_from_v1_backfills_sync_watermarks_and_creates_backup() {
        let db = temp_db("v1-watermarks");
        let mut conn = Connection::open(&db).unwrap();
        migrations::apply_migration(&mut conn, 1).unwrap();
        conn.execute(
            "INSERT INTO observations (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
             VALUES ('github', 'github.com', 'acct-1', 'pr/7', 42_000, 41_000, 'dig-1', '{\"n\":7}')",
            [],
        )
        .unwrap();
        drop(conn);

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, 1).exists());

        let wm = store
            .get_sync_watermark("github", "github.com", "acct-1", "pr/7")
            .unwrap()
            .unwrap();
        assert_eq!(wm.last_verified_at_ms, Some(42_000));
        assert_eq!(wm.last_observation_seq, Some(1));
        assert_eq!(wm.sync_state, SyncState::Ok);

        drop(store);
        cleanup(&db);
    }

    fn log_entry(
        action_id: &str,
        grant_id: &str,
        state: &str,
        created_at_ms: i64,
    ) -> NewActionLogEntry {
        NewActionLogEntry {
            action_id: action_id.to_owned(),
            idempotency_key: format!("idem-{action_id}"),
            event_kind: state.to_owned(),
            state: state.to_owned(),
            initiator: "person".to_owned(),
            agent: Some("agent".to_owned()),
            executor: "local-process".to_owned(),
            account: "acct-1".to_owned(),
            grant_id: Some(grant_id.to_owned()),
            detail: state.to_owned(),
            created_at_ms,
        }
    }

    fn record_sending_action(
        store: &mut SqliteStore,
        action_id: &str,
        grant_id: &str,
        created_at_ms: i64,
    ) {
        let action = NewAction {
            id: action_id.to_owned(),
            idempotency_key: format!("idem-{action_id}"),
            action_class: "A1".to_owned(),
            state: "sending".to_owned(),
            actor: "agent".to_owned(),
            account: "acct-1".to_owned(),
            grant_id: Some(grant_id.to_owned()),
            payload: "{}".to_owned(),
            outcome: None,
            created_at_ms,
            updated_at_ms: created_at_ms,
        };
        store
            .record_action_with_log(
                &action,
                &log_entry(action_id, grant_id, "sending", created_at_ms),
            )
            .unwrap();
    }

    #[test]
    fn count_grant_actions_since_filters_by_current_state_and_deduplicates_retries() {
        let db = temp_db("grant-rate-limit-count");
        let mut store = SqliteStore::open(&db).unwrap();

        // Active states: sending, unconfirmed, confirmed.
        record_sending_action(&mut store, "act-sending", "grant-1", 100);

        record_sending_action(&mut store, "act-unconfirmed", "grant-1", 101);
        store
            .update_action_state(
                "sending",
                Some("reply lost"),
                &log_entry("act-unconfirmed", "grant-1", "unconfirmed", 102),
            )
            .unwrap();

        // Retried action: sending -> unconfirmed -> not_sent -> sending -> confirmed.
        // Multiple sending rows for the same action_id must be counted once.
        record_sending_action(&mut store, "act-confirmed-retry", "grant-1", 103);
        store
            .update_action_state(
                "sending",
                Some("reply lost"),
                &log_entry("act-confirmed-retry", "grant-1", "unconfirmed", 104),
            )
            .unwrap();
        store
            .update_action_state(
                "unconfirmed",
                Some("absent"),
                &log_entry("act-confirmed-retry", "grant-1", "not_sent", 105),
            )
            .unwrap();
        store
            .update_action_state(
                "not_sent",
                None,
                &log_entry("act-confirmed-retry", "grant-1", "sending", 106),
            )
            .unwrap();
        store
            .update_action_state(
                "sending",
                Some("ok"),
                &log_entry("act-confirmed-retry", "grant-1", "confirmed", 107),
            )
            .unwrap();

        // Excluded states: not_sent and superseded.
        record_sending_action(&mut store, "act-not-sent", "grant-1", 108);
        store
            .update_action_state(
                "sending",
                Some("reply lost"),
                &log_entry("act-not-sent", "grant-1", "unconfirmed", 109),
            )
            .unwrap();
        store
            .update_action_state(
                "unconfirmed",
                Some("absent"),
                &log_entry("act-not-sent", "grant-1", "not_sent", 110),
            )
            .unwrap();

        record_sending_action(&mut store, "act-superseded", "grant-1", 111);
        store
            .update_action_state(
                "sending",
                Some("reply lost"),
                &log_entry("act-superseded", "grant-1", "unconfirmed", 112),
            )
            .unwrap();
        store
            .update_action_state(
                "unconfirmed",
                Some("absent"),
                &log_entry("act-superseded", "grant-1", "not_sent", 113),
            )
            .unwrap();
        store
            .update_action_state(
                "not_sent",
                Some("revision changed"),
                &log_entry("act-superseded", "grant-1", "superseded", 114),
            )
            .unwrap();

        // Outside time window and different grant must not be counted.
        record_sending_action(&mut store, "act-old", "grant-1", 50);
        record_sending_action(&mut store, "act-other-grant", "grant-2", 115);

        assert_eq!(store.count_grant_actions_since("grant-1", 50).unwrap(), 3);
        assert_eq!(store.count_grant_actions_since("grant-1", 100).unwrap(), 2);
        assert_eq!(store.count_grant_actions_since("grant-2", 50).unwrap(), 1);

        drop(store);
        cleanup(&db);
    }
}
