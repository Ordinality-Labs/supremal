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
    ActionLogEntry, ActionRecord, ClaimRecord, DerivedRecord, EmergencyStopOutcome,
    EmergencyStopRecord, EmergencyStopRequest, GrantRecord, LocalGrantRecord, NewAction,
    NewActionLogEntry, NewClaim, NewGrant, Observation, ObservationInput, RateBudgetRecord,
    RecordKind, ViewMeta, sha256_hex,
};
pub use rehearsal::{CachedMerge, RehearsalKey, RehearsalKind};
pub use sqlite_roles::{SqliteRelationshipStore, SqliteSearchStore};
pub use storage_config::{RoleStatus, StorageConfig};

/// Return the sidecar single-writer lock path associated with `db_path`.
pub fn writer_lock_path(db_path: &Path) -> PathBuf {
    let file_name = db_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("supremal.db");
    db_path.with_file_name(format!("{file_name}.writer.lock"))
}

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
        let lock_path = writer_lock_path(db_path);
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
            "SELECT COUNT(*) FROM action_log
              WHERE grant_id = ?1 AND state = 'sending' AND created_at_ms > ?2",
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

    /// Run SQLite's `PRAGMA integrity_check` and return `Ok(true)` if `"ok"`.
    pub fn integrity_check(&self) -> Result<bool, StoreError> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))?;
        Ok(result == "ok")
    }

    /// Record an active authorization grant.
    pub fn create_grant(&mut self, grant: &NewGrant) -> Result<(), StoreError> {
        if grant.id.is_empty()
            || grant.actor.is_empty()
            || grant.repository.is_empty()
            || grant.action_class.is_empty()
        {
            return Err(StoreError::InvalidInput(
                "grant id, actor, repository, and action_class must not be empty".to_owned(),
            ));
        }
        self.conn.execute(
            "INSERT INTO grants (id, actor, repository, action_class, status, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, 'active', ?5)",
            params![
                grant.id,
                grant.actor,
                grant.repository,
                grant.action_class,
                grant.created_at_ms,
            ],
        )?;
        Ok(())
    }

    /// List all local grants (both active and revoked) ordered by creation time and ID.
    pub fn list_local_grants(&self) -> Result<Vec<LocalGrantRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, actor, repository, action_class, status,
                    revoked_at_ms, revocation_reason, created_at_ms
               FROM grants
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(LocalGrantRecord {
                id: row.get(0)?,
                actor: row.get(1)?,
                repository: row.get(2)?,
                action_class: row.get(3)?,
                status: row.get(4)?,
                revoked_at_ms: row.get(5)?,
                revocation_reason: row.get(6)?,
                created_at_ms: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List currently active local grants.
    pub fn list_active_grants(&self) -> Result<Vec<LocalGrantRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, actor, repository, action_class, status,
                    revoked_at_ms, revocation_reason, created_at_ms
               FROM grants
              WHERE status = 'active'
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(LocalGrantRecord {
                id: row.get(0)?,
                actor: row.get(1)?,
                repository: row.get(2)?,
                action_class: row.get(3)?,
                status: row.get(4)?,
                revoked_at_ms: row.get(5)?,
                revocation_reason: row.get(6)?,
                created_at_ms: row.get(7)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Record an active local agent claim.
    pub fn create_claim(&mut self, claim: &NewClaim) -> Result<(), StoreError> {
        if claim.id.is_empty() || claim.owner.is_empty() || claim.scope.is_empty() {
            return Err(StoreError::InvalidInput(
                "claim id, owner, and scope must not be empty".to_owned(),
            ));
        }
        self.conn.execute(
            "INSERT INTO local_claims (id, owner, scope, status, created_at_ms)
             VALUES (?1, ?2, ?3, 'active', ?4)",
            params![claim.id, claim.owner, claim.scope, claim.created_at_ms],
        )?;
        Ok(())
    }

    /// List all local claims (both active and released) ordered by creation time and ID.
    pub fn list_local_claims(&self) -> Result<Vec<ClaimRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, owner, scope, status, released_at_ms, release_reason, created_at_ms
               FROM local_claims
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ClaimRecord {
                id: row.get(0)?,
                owner: row.get(1)?,
                scope: row.get(2)?,
                status: row.get(3)?,
                released_at_ms: row.get(4)?,
                release_reason: row.get(5)?,
                created_at_ms: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List currently active local claims.
    pub fn list_active_claims(&self) -> Result<Vec<ClaimRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, owner, scope, status, released_at_ms, release_reason, created_at_ms
               FROM local_claims
              WHERE status = 'active'
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ClaimRecord {
                id: row.get(0)?,
                owner: row.get(1)?,
                scope: row.get(2)?,
                status: row.get(3)?,
                released_at_ms: row.get(4)?,
                release_reason: row.get(5)?,
                created_at_ms: row.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Look up a previously committed emergency stop by its idempotency key.
    pub fn find_emergency_stop(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<EmergencyStopRecord>, StoreError> {
        query_emergency_stop_by_key(&self.conn, idempotency_key)
    }

    /// Return the most recently committed emergency stop, if any.
    pub fn latest_emergency_stop(&self) -> Result<Option<EmergencyStopRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, idempotency_key, reason, actor, mode,
                        revoked_grants, released_claims, halted_workers, forced_kills, created_at_ms
                   FROM emergency_stops
                  ORDER BY created_at_ms DESC, rowid DESC
                  LIMIT 1",
                [],
                row_to_emergency_stop,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Return `true` if at least one emergency stop has been committed.
    pub fn is_emergency_stopped(&self) -> Result<bool, StoreError> {
        let count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM emergency_stops", [], |row| row.get(0))?;
        Ok(count > 0)
    }

    /// Atomically persist the emergency stop state, revoke every active grant,
    /// release every active claim, and append an audit entry to `actions`.
    ///
    /// If `req.idempotency_key` has already been committed, returns the
    /// existing [`EmergencyStopRecord`] with `idempotent_replay: true` without
    /// duplicating any side effects.
    pub fn commit_emergency_stop(
        &mut self,
        req: &EmergencyStopRequest,
    ) -> Result<EmergencyStopOutcome, StoreError> {
        if req.idempotency_key.is_empty() {
            return Err(StoreError::InvalidInput(
                "emergency stop idempotency_key must not be empty".to_owned(),
            ));
        }
        if req.actor.is_empty() || req.mode.is_empty() {
            return Err(StoreError::InvalidInput(
                "emergency stop actor and mode must not be empty".to_owned(),
            ));
        }

        let tx = self.conn.transaction()?;
        if let Some(existing) = query_emergency_stop_by_key(&tx, &req.idempotency_key)? {
            return Ok(EmergencyStopOutcome {
                record: existing,
                idempotent_replay: true,
            });
        }

        let now_ms: i64 = match req.timestamp_ms {
            Some(ts) => ts,
            None => tx.query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |row| row.get(0),
            )?,
        };

        tx.execute(
            "UPDATE automation_state
                SET generation = generation + (stopped = 0),
                    stopped = 1,
                    stopped_at_ms = ?1,
                    stopped_by = ?2,
                    reason = ?3,
                    claim_seq = MAX(claim_seq, COALESCE((SELECT MAX(seq) FROM observations), 0))
              WHERE singleton = 1",
            params![now_ms, req.actor, req.reason],
        )?;

        let revoked_grants = tx.execute(
            "UPDATE grants
                SET status = 'revoked',
                    revoked_at_ms = ?1,
                    revocation_reason = ?2
              WHERE status = 'active'",
            params![now_ms, req.reason],
        )? + tx.execute("DELETE FROM action_grants", [])?;

        let released_claims = tx.execute(
            "UPDATE local_claims
                SET status = 'released',
                    released_at_ms = ?1,
                    release_reason = ?2
              WHERE status = 'active'",
            params![now_ms, req.reason],
        )? + tx.execute("DELETE FROM view_claims", [])?
            + tx.execute(
                "UPDATE claims SET expires_at_ms = ?1 WHERE expires_at_ms > ?2",
                params![i64::MIN, now_ms],
            )?;

        let key_hash = sha256_hex(req.idempotency_key.as_bytes());
        let stop_id = format!("stop-{}", &key_hash[..16]);

        tx.execute(
            "INSERT INTO emergency_stops
                (id, idempotency_key, reason, actor, mode,
                 revoked_grants, released_claims, halted_workers, forced_kills, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                stop_id,
                req.idempotency_key,
                req.reason,
                req.actor,
                req.mode,
                revoked_grants as i64,
                released_claims as i64,
                req.halted_workers as i64,
                req.forced_kills as i64,
                now_ms,
            ],
        )?;

        let action_id = format!("act-{stop_id}");
        let action_idem = format!("emergency-stop:{}", req.idempotency_key);
        let action_payload = format!(
            r#"{{"type":"emergency_stop","mode":"{}","revoked_grants":{},"released_claims":{},"halted_workers":{},"forced_kills":{}}}"#,
            req.mode, revoked_grants, released_claims, req.halted_workers, req.forced_kills
        );
        tx.execute(
            "INSERT INTO actions
                (id, idempotency_key, action_class, state, actor, account,
                 grant_id, payload, outcome, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, 'A1', 'confirmed', ?3, 'local', NULL, ?4, 'stopped', ?5, ?5)",
            params![action_id, action_idem, req.actor, action_payload, now_ms],
        )?;

        tx.commit()?;

        Ok(EmergencyStopOutcome {
            record: EmergencyStopRecord {
                id: stop_id,
                idempotency_key: req.idempotency_key.clone(),
                reason: req.reason.clone(),
                actor: req.actor.clone(),
                mode: req.mode.clone(),
                revoked_grants,
                released_claims,
                halted_workers: req.halted_workers,
                forced_kills: req.forced_kills,
                created_at_ms: now_ms,
            },
            idempotent_replay: false,
        })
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

fn query_emergency_stop_by_key(
    conn: &Connection,
    idempotency_key: &str,
) -> Result<Option<EmergencyStopRecord>, StoreError> {
    conn.query_row(
        "SELECT id, idempotency_key, reason, actor, mode,
                revoked_grants, released_claims, halted_workers, forced_kills, created_at_ms
           FROM emergency_stops
          WHERE idempotency_key = ?1",
        params![idempotency_key],
        row_to_emergency_stop,
    )
    .optional()
    .map_err(StoreError::from)
}

fn row_to_emergency_stop(row: &rusqlite::Row<'_>) -> Result<EmergencyStopRecord, rusqlite::Error> {
    let revoked_grants: i64 = row.get(5)?;
    let released_claims: i64 = row.get(6)?;
    let halted_workers: i64 = row.get(7)?;
    let forced_kills: i64 = row.get(8)?;
    Ok(EmergencyStopRecord {
        id: row.get(0)?,
        idempotency_key: row.get(1)?,
        reason: row.get(2)?,
        actor: row.get(3)?,
        mode: row.get(4)?,
        revoked_grants: usize::try_from(revoked_grants).unwrap_or(0),
        released_claims: usize::try_from(released_claims).unwrap_or(0),
        halted_workers: usize::try_from(halted_workers).unwrap_or(0),
        forced_kills: usize::try_from(forced_kills).unwrap_or(0),
        created_at_ms: row.get(9)?,
    })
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

    #[test]
    fn emergency_stop_atomically_revokes_grants_releases_claims_and_is_idempotent() {
        let db = temp_db("emergency-stop");
        let mut store = SqliteStore::open(&db).unwrap();
        assert!(!store.is_emergency_stopped().unwrap());

        store
            .create_grant(&NewGrant {
                id: "grant-1".to_owned(),
                actor: "agent-a".to_owned(),
                repository: "Ordinality-Labs/ordinality".to_owned(),
                action_class: "A1".to_owned(),
                created_at_ms: 100,
            })
            .unwrap();
        store
            .create_grant(&NewGrant {
                id: "grant-2".to_owned(),
                actor: "agent-b".to_owned(),
                repository: "Ordinality-Labs/supremal".to_owned(),
                action_class: "A2".to_owned(),
                created_at_ms: 101,
            })
            .unwrap();
        store
            .create_claim(&NewClaim {
                id: "claim-1".to_owned(),
                owner: "agent-a".to_owned(),
                scope: "incident-42".to_owned(),
                created_at_ms: 102,
            })
            .unwrap();

        assert_eq!(store.list_active_grants().unwrap().len(), 2);
        assert_eq!(store.list_active_claims().unwrap().len(), 1);

        let req = EmergencyStopRequest {
            idempotency_key: "stop-key-1".to_owned(),
            reason: "incident".to_owned(),
            actor: "operator".to_owned(),
            mode: "server".to_owned(),
            halted_workers: 3,
            forced_kills: 1,
            timestamp_ms: Some(500),
        };
        let first = store.commit_emergency_stop(&req).unwrap();
        assert!(!first.idempotent_replay);
        assert_eq!(first.record.revoked_grants, 2);
        assert_eq!(first.record.released_claims, 1);
        assert_eq!(first.record.halted_workers, 3);
        assert_eq!(first.record.forced_kills, 1);
        assert_eq!(first.record.created_at_ms, 500);
        assert!(store.is_emergency_stopped().unwrap());
        assert!(store.list_active_grants().unwrap().is_empty());
        assert!(store.list_active_claims().unwrap().is_empty());

        // Add another grant after stop to prove idempotent replay does not mutate state.
        store
            .create_grant(&NewGrant {
                id: "grant-3".to_owned(),
                actor: "agent-c".to_owned(),
                repository: "Ordinality-Labs/supremal".to_owned(),
                action_class: "A1".to_owned(),
                created_at_ms: 600,
            })
            .unwrap();

        let replay = store.commit_emergency_stop(&req).unwrap();
        assert!(replay.idempotent_replay);
        assert_eq!(replay.record, first.record);
        assert_eq!(store.list_active_grants().unwrap().len(), 1);
        assert_eq!(store.list_actions().unwrap().len(), 1);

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
}
