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

use forge_core::packet::redact_secrets;
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

pub use automation::{AutomationFence, StopStoreSummary};
pub use error::StoreError;
pub use filesystem::FilesystemFileStore;
pub use git_data::BareGitDataStore;
pub use migrations::{CURRENT_SCHEMA_VERSION, backup_path_for};
pub use queue_pauses::{PersistedQueuePause, QueuePauseUpdate, queue_pause_warnings};
pub use records::{
    ActionLogEntry, ActionRecord, DerivedRecord, GrantRecord, NewAction, NewActionLogEntry,
    Observation, ObservationInput, RateBudgetDelta, RateBudgetRecord, RecordKind, ViewMeta,
    sha256_hex,
};
pub use rehearsal::{CachedMerge, RehearsalKey, RehearsalKind};
pub use sqlite_roles::{SqliteRelationshipStore, SqliteSearchStore};
pub use storage_config::{RoleStatus, StorageConfig};

pub(crate) fn redact_stored_text(text: &str) -> String {
    if let Ok(mut parsed) = serde_json::from_str::<serde_json::Value>(text) {
        if redact_json_strings(&mut parsed) {
            return serde_json::to_string(&parsed).unwrap_or_else(|_| redact_secrets(text));
        }
        return text.to_owned();
    }
    redact_secrets(text)
}

fn redact_json_strings(value: &mut serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(text) => {
            let scrubbed = redact_secrets(text);
            if scrubbed != *text {
                *text = scrubbed;
                true
            } else {
                false
            }
        }
        serde_json::Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= redact_json_strings(item);
            }
            changed
        }
        serde_json::Value::Object(map) => {
            let mut changed = false;
            for item in map.values_mut() {
                changed |= redact_json_strings(item);
            }
            changed
        }
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteBoundary {
    Prepared,
    Durable,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SynchronousMode {
    Full,
    #[cfg(test)]
    Off,
}

impl SynchronousMode {
    fn pragma_value(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            #[cfg(test)]
            Self::Off => "OFF",
        }
    }
}

/// Exclusive OS file lock held for the lifetime of a writer [`SqliteStore`].
struct WriterLock {
    file: File,
    _path: PathBuf,
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // A process spawned by another thread can briefly inherit this open
        // description before exec closes it. Closing only our handle would
        // leave that copy holding the exclusive lock after the guard drops.
        let _ = self.file.unlock();
    }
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
                file,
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
        Self::open_with_synchronous(path, SynchronousMode::Full)
    }

    /// Open the store for non-durability unit tests with `PRAGMA synchronous = OFF`
    /// to avoid per-transaction fsync overhead during migrations and test writes.
    #[cfg(test)]
    pub(crate) fn open_for_test(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::open_with_synchronous(path, SynchronousMode::Off)
    }

    fn open_with_synchronous(
        path: impl AsRef<Path>,
        synchronous: SynchronousMode,
    ) -> Result<Self, StoreError> {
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
        conn.execute_batch(&format!(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = {};
             PRAGMA foreign_keys = ON;",
            synchronous.pragma_value(),
        ))?;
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

    /// Append a batch of observations in order inside a single transaction,
    /// deduplicating each entry against the latest stored observation for the
    /// same `(provider, instance, account, native_id)`.
    ///
    /// Returns one entry per input: `Some(seq)` when appended, or `None` when
    /// unchanged.
    pub fn append_observations(
        &mut self,
        observations: &[ObservationInput],
    ) -> Result<Vec<Option<i64>>, StoreError> {
        for obs in observations {
            validate_observation(obs)?;
        }
        if observations.is_empty() {
            return Ok(Vec::new());
        }

        let tx = self.conn.transaction()?;
        let mut results = Vec::with_capacity(observations.len());
        {
            let mut latest_stmt = tx.prepare(
                "SELECT payload_digest
                   FROM observations
                  WHERE provider = ?1 AND instance = ?2 AND account = ?3 AND native_id = ?4
                  ORDER BY seq DESC
                  LIMIT 1",
            )?;
            let mut insert_stmt = tx.prepare(
                "INSERT INTO observations
                    (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )?;

            for obs in observations {
                let latest_digest: Option<String> = latest_stmt
                    .query_row(
                        params![obs.provider, obs.instance, obs.account, obs.native_id],
                        |row| row.get(0),
                    )
                    .optional()?;
                if latest_digest.as_deref() == Some(obs.payload_digest.as_str()) {
                    results.push(None);
                    continue;
                }
                insert_stmt.execute(params![
                    obs.provider,
                    obs.instance,
                    obs.account,
                    obs.native_id,
                    obs.observed_at_ms,
                    obs.occurred_at_ms,
                    obs.payload_digest,
                    obs.payload,
                ])?;
                results.push(Some(tx.last_insert_rowid()));
            }
        }
        tx.commit()?;
        Ok(results)
    }

    pub(crate) fn append_traced(
        &mut self,
        obs: &ObservationInput,
        mut checkpoint: impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<Option<i64>, StoreError> {
        validate_observation(obs)?;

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

        let payload = redact_stored_text(&obs.payload);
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
                payload,
            ],
        )?;
        let seq = tx.last_insert_rowid();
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

    /// Open a transactional rate-budget handle with the shared 1ms contention
    /// busy handler so multiple workers can concurrently apply atomic deltas
    /// and compare-and-swap updates without holding the single-writer lock.
    pub fn open_rate_budgets(path: impl AsRef<Path>) -> Result<RateBudgetStoreHandle, StoreError> {
        Self::descriptor().validate()?;
        let mut conn = Self::open_transactional(path.as_ref())?;
        conn.busy_handler(Some(crate::budget::retry_budget_contention))?;
        Ok(RateBudgetStoreHandle(conn))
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
        load_rate_budget_conn(&self.conn, provider, instance, account)
    }

    /// Atomically apply a spend delta and optional remote quota snapshot inside
    /// an `IMMEDIATE` transaction, preserving concurrent spend totals and the
    /// fresher remote quota state.
    pub fn apply_rate_budget_delta(
        &mut self,
        delta: &RateBudgetDelta,
    ) -> Result<RateBudgetRecord, StoreError> {
        apply_rate_budget_delta_conn(&mut self.conn, delta)
    }

    /// Atomically compare-and-swap a rate-budget row inside an `IMMEDIATE`
    /// transaction. When `expected` is `None`, inserts `next` only if no row
    /// exists yet. Returns `Ok(true)` if the swap succeeded.
    pub fn compare_and_swap_rate_budget(
        &mut self,
        expected: Option<&RateBudgetRecord>,
        next: &RateBudgetRecord,
    ) -> Result<bool, StoreError> {
        compare_and_swap_rate_budget_conn(&mut self.conn, expected, next)
    }

    /// Insert or update the persisted rate-budget state for a `(provider, instance, account)` key
    /// using an `IMMEDIATE` transaction that guards against stale overwrites.
    pub fn upsert_rate_budget(&mut self, record: &RateBudgetRecord) -> Result<(), StoreError> {
        upsert_rate_budget_conn(&mut self.conn, record)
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

    /// Run SQLite's `PRAGMA integrity_check` and return `Ok(true)` if `"ok"`.
    pub fn integrity_check(&self) -> Result<bool, StoreError> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result == "ok")
    }
}

const RATE_BUDGET_LOCAL_WINDOW_MS: i64 = 3_600_000;

/// Transactional SQLite handle for concurrent atomic `rate_budgets` updates.
pub struct RateBudgetStoreHandle(Connection);

impl RateBudgetStoreHandle {
    pub fn load(
        &self,
        provider: &str,
        instance: &str,
        account: &str,
    ) -> Result<Option<RateBudgetRecord>, StoreError> {
        load_rate_budget_conn(&self.0, provider, instance, account)
    }

    pub fn apply_delta(&mut self, delta: &RateBudgetDelta) -> Result<RateBudgetRecord, StoreError> {
        apply_rate_budget_delta_conn(&mut self.0, delta)
    }

    pub fn compare_and_swap(
        &mut self,
        expected: Option<&RateBudgetRecord>,
        next: &RateBudgetRecord,
    ) -> Result<bool, StoreError> {
        compare_and_swap_rate_budget_conn(&mut self.0, expected, next)
    }
}

fn validate_rate_budget_key(
    provider: &str,
    instance: &str,
    account: &str,
) -> Result<(), StoreError> {
    if provider.is_empty() || instance.is_empty() || account.is_empty() {
        return Err(StoreError::InvalidInput(
            "rate budget provider, instance, and account must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn load_rate_budget_conn(
    conn: &Connection,
    provider: &str,
    instance: &str,
    account: &str,
) -> Result<Option<RateBudgetRecord>, StoreError> {
    conn.query_row(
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

fn write_rate_budget_row(conn: &Connection, record: &RateBudgetRecord) -> Result<(), StoreError> {
    conn.execute(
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

fn is_newer_window(
    existing_window_start: i64,
    existing_reset_at: Option<i64>,
    incoming_window_start: i64,
    incoming_reset_at: Option<i64>,
) -> bool {
    match (existing_reset_at, incoming_reset_at) {
        (Some(old_r), Some(new_r)) => new_r > old_r,
        (Some(old_r), None) => incoming_window_start >= old_r,
        (None, None) => {
            incoming_window_start.saturating_sub(existing_window_start)
                >= RATE_BUDGET_LOCAL_WINDOW_MS
        }
        (None, Some(_)) => false,
    }
}

fn is_older_window(
    existing_window_start: i64,
    existing_reset_at: Option<i64>,
    incoming_window_start: i64,
    incoming_reset_at: Option<i64>,
) -> bool {
    match (existing_reset_at, incoming_reset_at) {
        (Some(old_r), Some(new_r)) => new_r < old_r,
        (None, None) => {
            existing_window_start.saturating_sub(incoming_window_start)
                >= RATE_BUDGET_LOCAL_WINDOW_MS
        }
        _ => false,
    }
}

fn is_fresher_remote(
    existing: &RateBudgetRecord,
    incoming_remaining: Option<u32>,
    incoming_reset_at: Option<i64>,
    incoming_updated_at: i64,
) -> bool {
    let Some(new_rem) = incoming_remaining else {
        return false;
    };
    match existing.last_remaining {
        None => true,
        Some(old_rem) => {
            (existing.reset_at_ms.is_none() && incoming_reset_at.is_some())
                || incoming_updated_at > existing.updated_at_ms
                || (incoming_updated_at == existing.updated_at_ms && new_rem < old_rem)
        }
    }
}

fn merge_rate_budget_delta(
    existing: Option<RateBudgetRecord>,
    delta: &RateBudgetDelta,
) -> RateBudgetRecord {
    let Some(existing) = existing else {
        return RateBudgetRecord {
            provider: delta.provider.clone(),
            instance: delta.instance.clone(),
            account: delta.account.clone(),
            hourly_limit: delta.hourly_limit,
            window_start_ms: delta.window_start_ms,
            spent: delta.spent_delta,
            last_remaining: delta.last_remaining,
            remote_limit: delta.remote_limit,
            reset_at_ms: delta.reset_at_ms,
            reset_at_raw: delta.reset_at_raw.clone(),
            updated_at_ms: delta.updated_at_ms,
        };
    };

    if is_newer_window(
        existing.window_start_ms,
        existing.reset_at_ms,
        delta.window_start_ms,
        delta.reset_at_ms,
    ) {
        return RateBudgetRecord {
            provider: delta.provider.clone(),
            instance: delta.instance.clone(),
            account: delta.account.clone(),
            hourly_limit: delta.hourly_limit,
            window_start_ms: delta.window_start_ms,
            spent: delta.spent_delta,
            last_remaining: delta.last_remaining,
            remote_limit: delta.remote_limit.or(existing.remote_limit),
            reset_at_ms: delta.reset_at_ms,
            reset_at_raw: delta.reset_at_raw.clone(),
            updated_at_ms: existing.updated_at_ms.max(delta.updated_at_ms),
        };
    }

    if is_older_window(
        existing.window_start_ms,
        existing.reset_at_ms,
        delta.window_start_ms,
        delta.reset_at_ms,
    ) {
        return existing;
    }

    let adopt_remote = is_fresher_remote(
        &existing,
        delta.last_remaining,
        delta.reset_at_ms,
        delta.updated_at_ms,
    );
    let (last_remaining, remote_limit, reset_at_ms, reset_at_raw, window_start_ms) = if adopt_remote
    {
        let window_start = if delta.reset_at_ms.is_some() {
            delta.window_start_ms
        } else {
            existing.window_start_ms
        };
        (
            delta.last_remaining,
            delta.remote_limit.or(existing.remote_limit),
            delta.reset_at_ms.or(existing.reset_at_ms),
            delta.reset_at_raw.clone().or(existing.reset_at_raw),
            window_start,
        )
    } else {
        (
            existing.last_remaining,
            existing.remote_limit.or(delta.remote_limit),
            existing.reset_at_ms.or(delta.reset_at_ms),
            existing.reset_at_raw.or_else(|| delta.reset_at_raw.clone()),
            existing.window_start_ms,
        )
    };

    RateBudgetRecord {
        provider: existing.provider,
        instance: existing.instance,
        account: existing.account,
        hourly_limit: delta.hourly_limit,
        window_start_ms,
        spent: existing.spent.saturating_add(delta.spent_delta),
        last_remaining,
        remote_limit,
        reset_at_ms,
        reset_at_raw,
        updated_at_ms: existing.updated_at_ms.max(delta.updated_at_ms),
    }
}

fn apply_rate_budget_delta_conn(
    conn: &mut Connection,
    delta: &RateBudgetDelta,
) -> Result<RateBudgetRecord, StoreError> {
    validate_rate_budget_key(&delta.provider, &delta.instance, &delta.account)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let existing = load_rate_budget_conn(&tx, &delta.provider, &delta.instance, &delta.account)?;
    let merged = merge_rate_budget_delta(existing, delta);
    write_rate_budget_row(&tx, &merged)?;
    tx.commit()?;
    Ok(merged)
}

fn compare_and_swap_rate_budget_conn(
    conn: &mut Connection,
    expected: Option<&RateBudgetRecord>,
    next: &RateBudgetRecord,
) -> Result<bool, StoreError> {
    validate_rate_budget_key(&next.provider, &next.instance, &next.account)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current = load_rate_budget_conn(&tx, &next.provider, &next.instance, &next.account)?;
    let matched = match (current.as_ref(), expected) {
        (None, None) => true,
        (Some(cur), Some(exp)) => cur == exp,
        _ => false,
    };
    if !matched {
        tx.commit()?;
        return Ok(false);
    }
    write_rate_budget_row(&tx, next)?;
    tx.commit()?;
    Ok(true)
}

fn upsert_rate_budget_conn(
    conn: &mut Connection,
    record: &RateBudgetRecord,
) -> Result<(), StoreError> {
    validate_rate_budget_key(&record.provider, &record.instance, &record.account)?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let merged =
        match load_rate_budget_conn(&tx, &record.provider, &record.instance, &record.account)? {
            None => record.clone(),
            Some(existing) => {
                if is_newer_window(
                    existing.window_start_ms,
                    existing.reset_at_ms,
                    record.window_start_ms,
                    record.reset_at_ms,
                ) {
                    record.clone()
                } else if is_older_window(
                    existing.window_start_ms,
                    existing.reset_at_ms,
                    record.window_start_ms,
                    record.reset_at_ms,
                ) {
                    existing
                } else {
                    let adopt_remote = is_fresher_remote(
                        &existing,
                        record.last_remaining,
                        record.reset_at_ms,
                        record.updated_at_ms,
                    );
                    RateBudgetRecord {
                        provider: existing.provider,
                        instance: existing.instance,
                        account: existing.account,
                        hourly_limit: record.hourly_limit,
                        window_start_ms: if adopt_remote && record.reset_at_ms.is_some() {
                            record.window_start_ms
                        } else {
                            existing.window_start_ms
                        },
                        spent: existing.spent.max(record.spent),
                        last_remaining: if adopt_remote {
                            record.last_remaining
                        } else {
                            existing.last_remaining
                        },
                        remote_limit: if adopt_remote {
                            record.remote_limit.or(existing.remote_limit)
                        } else {
                            existing.remote_limit.or(record.remote_limit)
                        },
                        reset_at_ms: if adopt_remote {
                            record.reset_at_ms.or(existing.reset_at_ms)
                        } else {
                            existing.reset_at_ms.or(record.reset_at_ms)
                        },
                        reset_at_raw: if adopt_remote {
                            record.reset_at_raw.clone().or(existing.reset_at_raw)
                        } else {
                            existing
                                .reset_at_raw
                                .or_else(|| record.reset_at_raw.clone())
                        },
                        updated_at_ms: existing.updated_at_ms.max(record.updated_at_ms),
                    }
                }
            }
        };
    write_rate_budget_row(&tx, &merged)?;
    tx.commit()?;
    Ok(())
}

impl SqliteStore {
    /// Restrict the SQLite database file to at most `pages` pages (used to
    /// simulate full-disk conditions deterministically in tests).
    #[cfg(test)]
    pub(crate) fn set_max_page_count(&mut self, pages: i64) -> Result<(), StoreError> {
        self.conn
            .execute_batch(&format!("PRAGMA max_page_count = {pages};"))?;
        Ok(())
    }
}

fn validate_observation(obs: &ObservationInput) -> Result<(), StoreError> {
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
    Ok(())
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
    let payload = redact_stored_text(&action.payload);
    let outcome = action.outcome.as_deref().map(redact_stored_text);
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
            payload,
            outcome,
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
    let outcome = outcome.map(redact_stored_text);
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
    let detail = redact_stored_text(&entry.detail);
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
            detail,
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
        let mut store = SqliteStore::open_for_test(&db).unwrap();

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
        let mut store = SqliteStore::open_for_test(&db).unwrap();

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
        let mut writer = SqliteStore::open_for_test(&db).unwrap();
        writer.append_observation(&obs("pr/1", "{}", 10)).unwrap();

        let err = match SqliteStore::open_for_test(&db) {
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
    fn writer_lock_drop_unlocks_even_with_cloned_handle() {
        let db = temp_db("lock-drop-cloned");
        let lock = WriterLock::acquire(&db).unwrap();
        let inherited = lock.file.try_clone().unwrap();

        let err = match WriterLock::acquire(&db) {
            Ok(_) => panic!("second lock should fail while first is held"),
            Err(err) => err,
        };
        assert!(matches!(err, StoreError::WriterLocked { .. }));

        drop(lock);

        let reacquired = WriterLock::acquire(&db)
            .expect("dropping WriterLock should unlock even while a cloned handle stays open");
        drop(reacquired);
        drop(inherited);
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

        let store = SqliteStore::open_for_test(&db).unwrap();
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
        let mut store = SqliteStore::open_for_test(&db).unwrap();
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
            let batch: Vec<ObservationInput> = (0..1_000_i64)
                .map(|i| {
                    let payload = format!(r#"{{"n":{i}}}"#);
                    obs(&format!("pr/{i}"), &payload, i)
                })
                .collect();
            let seqs = store.append_observations(&batch).unwrap();
            assert_eq!(seqs.len(), 1_000);
            assert!(seqs.iter().all(Option::is_some));
        }
        let reopened = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reopened.observation_count().unwrap(), 1_000);
        assert!(reopened.integrity_check().unwrap());
        drop(reopened);
        cleanup(&db);
    }

    #[test]
    fn full_sync_individual_writes_remain_durable_across_reopen() {
        let db = temp_db("full-sync");
        {
            let mut store = SqliteStore::open(&db).unwrap();
            let synchronous: i64 = store
                .conn
                .query_row("PRAGMA synchronous", [], |row| row.get(0))
                .unwrap();
            assert_eq!(synchronous, 2, "production open must enforce FULL sync");

            for i in 0..5_i64 {
                let payload = format!(r#"{{"n":{i}}}"#);
                assert!(
                    store
                        .append_observation(&obs(&format!("pr/{i}"), &payload, i))
                        .unwrap()
                        .is_some()
                );
            }
        }
        let reopened = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reopened.observation_count().unwrap(), 5);
        assert!(reopened.integrity_check().unwrap());
        drop(reopened);
        cleanup(&db);
    }

    #[test]
    fn append_observations_batches_and_deduplicates_atomically() {
        let db = temp_db("batch-dedup");
        let mut store = SqliteStore::open_for_test(&db).unwrap();

        assert!(store.append_observations(&[]).unwrap().is_empty());

        let first_batch = vec![
            obs("pr/1", r#"{"state":"open"}"#, 100),
            obs("pr/1", r#"{"state":"open"}"#, 200),
            obs("pr/1", r#"{"state":"merged"}"#, 300),
            obs("pr/1", r#"{"state":"open"}"#, 400),
            obs("pr/2", r#"{"state":"open"}"#, 500),
        ];
        let results = store.append_observations(&first_batch).unwrap();
        assert_eq!(results.len(), 5);
        assert!(results[0].is_some());
        assert!(results[1].is_none());
        assert!(results[2].is_some());
        assert!(results[3].is_some());
        assert!(results[4].is_some());
        assert_eq!(store.observation_count().unwrap(), 4);

        let second_batch = vec![
            obs("pr/1", r#"{"state":"open"}"#, 600),
            obs("pr/2", r#"{"state":"closed"}"#, 700),
        ];
        let second_results = store.append_observations(&second_batch).unwrap();
        assert!(second_results[0].is_none());
        assert!(second_results[1].is_some());
        assert_eq!(store.observation_count().unwrap(), 5);

        let mut invalid = obs("pr/3", r#"{"state":"open"}"#, 800);
        invalid.native_id.clear();
        let err = store
            .append_observations(&[obs("pr/3", r#"{"state":"open"}"#, 800), invalid])
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");
        assert_eq!(store.observation_count().unwrap(), 5);

        drop(store);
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
            let mut store = SqliteStore::open_for_test(&db).unwrap();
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
        let reopened = SqliteStore::open_for_test(&db).unwrap();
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
        let mut store = SqliteStore::open_for_test(&db).unwrap();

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
    fn concurrent_rate_budget_deltas_and_cas_preserve_totals_and_fresher_remote_quota() {
        use std::sync::{Arc, Barrier};

        let db = temp_db("budget-concurrent-delta-cas");
        let reset_ms = 1_798_689_600_000_i64;
        let window_start = reset_ms - 3_600_000;
        let init = SqliteStore::open_for_test(&db).unwrap();
        drop(init);

        let barrier = Arc::new(Barrier::new(2));
        let path_a = db.clone();
        let barrier_a = Arc::clone(&barrier);
        let thread_a = std::thread::spawn(move || {
            let mut handle = SqliteStore::open_rate_budgets(&path_a).unwrap();
            barrier_a.wait();
            // Worker A: older timestamp, higher remaining (4850), spends 50.
            handle
                .apply_delta(&RateBudgetDelta {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "acct-race".into(),
                    hourly_limit: 1_000,
                    window_start_ms: window_start,
                    spent_delta: 50,
                    last_remaining: Some(4_850),
                    remote_limit: Some(5_000),
                    reset_at_ms: Some(reset_ms),
                    reset_at_raw: Some("2026-12-31T04:00:00Z".into()),
                    updated_at_ms: window_start + 10_000,
                })
                .unwrap()
        });

        let path_b = db.clone();
        let barrier_b = Arc::clone(&barrier);
        let thread_b = std::thread::spawn(move || {
            let mut handle = SqliteStore::open_rate_budgets(&path_b).unwrap();
            barrier_b.wait();
            // Worker B: fresher timestamp, lower remaining (4820), spends 30.
            handle
                .apply_delta(&RateBudgetDelta {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "acct-race".into(),
                    hourly_limit: 1_000,
                    window_start_ms: window_start,
                    spent_delta: 30,
                    last_remaining: Some(4_820),
                    remote_limit: Some(5_000),
                    reset_at_ms: Some(reset_ms),
                    reset_at_raw: Some("2026-12-31T04:00:00Z".into()),
                    updated_at_ms: window_start + 15_000,
                })
                .unwrap()
        });

        thread_a.join().unwrap();
        thread_b.join().unwrap();

        let mut handle = SqliteStore::open_rate_budgets(&db).unwrap();
        let combined = handle
            .load("github", "github.com", "acct-race")
            .unwrap()
            .unwrap();
        assert_eq!(combined.spent, 80);
        assert_eq!(combined.last_remaining, Some(4_820));
        assert_eq!(combined.updated_at_ms, window_start + 15_000);

        // CAS succeeds when expected matches current, and fails on stale snapshot.
        let mut updated = combined.clone();
        updated.spent = 95;
        updated.last_remaining = Some(4_805);
        updated.updated_at_ms = window_start + 20_000;
        assert!(handle.compare_and_swap(Some(&combined), &updated).unwrap());
        assert!(!handle.compare_and_swap(Some(&combined), &updated).unwrap());
        assert_eq!(
            handle.load("github", "github.com", "acct-race").unwrap(),
            Some(updated)
        );
        drop(handle);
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

        let mut store = SqliteStore::open_for_test(&db).unwrap();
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
        let mut store = SqliteStore::open_for_test(&db).unwrap();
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
