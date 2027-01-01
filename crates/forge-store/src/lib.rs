//! Supremal storage roles and local adapters, including SQLite storage for
//! observations, derived views, actions, and authoritative grants, claims,
//! and emergency stop state.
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

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, TransactionBehavior, params};

pub use automation::{AutomationFence, StopStoreSummary};
pub use error::StoreError;
pub use filesystem::FilesystemFileStore;
pub use git_data::BareGitDataStore;
pub use migrations::{CURRENT_SCHEMA_VERSION, backup_path_for};
pub use queue_pauses::{PersistedQueuePause, QueuePauseUpdate, queue_pause_warnings};
pub use records::{
    ActionLogEntry, ActionRecord, AuthorityGrantRecord, ClaimRecord, DerivedRecord,
    EmergencyStopOutcome, EmergencyStopState, GrantRecord, NewAction, NewActionLogEntry, NewClaim,
    NewGrant, Observation, ObservationInput, RateBudgetRecord, RecordKind, ViewMeta, sha256_hex,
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
    /// Authoritative tables (`actions`, `grants`, `claims`, `emergency_stop`)
    /// are never read or modified during a view rebuild.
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
    ///
    /// Authoritative tables (`actions`, `grants`, `claims`, `emergency_stop`)
    /// are never modified.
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

    /// Create an authoritative grant record.
    pub fn create_grant(&mut self, grant: &NewGrant) -> Result<AuthorityGrantRecord, StoreError> {
        if grant.id.is_empty()
            || grant.actor.is_empty()
            || grant.repository.is_empty()
            || grant.action_class.is_empty()
        {
            return Err(StoreError::InvalidInput(
                "grant id, actor, repository, and action_class must not be empty".to_owned(),
            ));
        }
        if grant.allowed_action_kinds.is_empty()
            || grant.allowed_action_kinds.iter().any(String::is_empty)
        {
            return Err(StoreError::InvalidInput(
                "grant allowed_action_kinds must contain at least one non-empty kind".to_owned(),
            ));
        }
        if grant.expires_at_ms <= grant.created_at_ms {
            return Err(StoreError::InvalidInput(
                "grant expires_at_ms must be greater than created_at_ms".to_owned(),
            ));
        }

        let kinds_json = records::encode_string_list(&grant.allowed_action_kinds);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO grants
                (id, actor, repository, action_class, allowed_action_kinds,
                 expires_at_ms, rate_limit, created_at_ms, revoked_at_ms, revoked_reason)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, NULL)",
            params![
                grant.id,
                grant.actor,
                grant.repository,
                grant.action_class,
                kinds_json,
                grant.expires_at_ms,
                grant.rate_limit,
                grant.created_at_ms,
            ],
        )
        .map_err(|err| map_constraint_err(err, "grant already exists"))?;
        tx.commit()?;

        Ok(AuthorityGrantRecord {
            id: grant.id.clone(),
            actor: grant.actor.clone(),
            repository: grant.repository.clone(),
            action_class: grant.action_class.clone(),
            allowed_action_kinds: grant.allowed_action_kinds.clone(),
            expires_at_ms: grant.expires_at_ms,
            rate_limit: grant.rate_limit,
            created_at_ms: grant.created_at_ms,
            revoked_at_ms: None,
            revoked_reason: None,
        })
    }

    /// Fetch a single authoritative grant by its Supremal ID.
    pub fn get_authority_grant(
        &self,
        grant_id: &str,
    ) -> Result<Option<AuthorityGrantRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, actor, repository, action_class, allowed_action_kinds,
                        expires_at_ms, rate_limit, created_at_ms, revoked_at_ms, revoked_reason
                   FROM grants
                  WHERE id = ?1",
                [grant_id],
                row_to_authority_grant,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// List all authoritative grants (including revoked and expired ones) ordered by creation time and ID.
    pub fn list_authority_grants(&self) -> Result<Vec<AuthorityGrantRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, actor, repository, action_class, allowed_action_kinds,
                    expires_at_ms, rate_limit, created_at_ms, revoked_at_ms, revoked_reason
               FROM grants
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_authority_grant)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List all currently active (unrevoked and unexpired at `now_ms`) authoritative grants.
    pub fn list_active_grants(&self, now_ms: i64) -> Result<Vec<AuthorityGrantRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, actor, repository, action_class, allowed_action_kinds,
                    expires_at_ms, rate_limit, created_at_ms, revoked_at_ms, revoked_reason
               FROM grants
              WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([now_ms], row_to_authority_grant)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Revoke a grant in place without deleting its row so actions retain traceability.
    pub fn revoke_grant(
        &mut self,
        grant_id: &str,
        revoked_at_ms: i64,
        reason: &str,
    ) -> Result<AuthorityGrantRecord, StoreError> {
        if grant_id.is_empty() || reason.is_empty() {
            return Err(StoreError::InvalidInput(
                "grant_id and reason must not be empty".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<AuthorityGrantRecord> = tx
            .query_row(
                "SELECT id, actor, repository, action_class, allowed_action_kinds,
                        expires_at_ms, rate_limit, created_at_ms, revoked_at_ms, revoked_reason
                   FROM grants
                  WHERE id = ?1",
                [grant_id],
                row_to_authority_grant,
            )
            .optional()?;

        let mut grant = match existing {
            Some(grant) => grant,
            None => {
                return Err(StoreError::NotFound(format!(
                    "grant '{grant_id}' not found"
                )));
            }
        };
        if grant.revoked_at_ms.is_some() {
            return Err(StoreError::Conflict(format!(
                "grant '{grant_id}' is already revoked"
            )));
        }

        let updated = tx.execute(
            "UPDATE grants
                SET revoked_at_ms = ?1,
                    revoked_reason = ?2
              WHERE id = ?3
                AND revoked_at_ms IS NULL",
            params![revoked_at_ms, reason, grant_id],
        )?;
        if updated == 0 {
            return Err(StoreError::Conflict(format!(
                "grant '{grant_id}' could not be revoked due to concurrent modification"
            )));
        }
        tx.commit()?;

        grant.revoked_at_ms = Some(revoked_at_ms);
        grant.revoked_reason = Some(reason.to_owned());
        Ok(grant)
    }

    /// Acquire an authoritative claim.
    ///
    /// Incident claims are always exclusive: if another unreleased claim exists
    /// for the same exclusive target and has not expired at `now_ms`, this
    /// returns [`StoreError::Conflict`]. If the prior claim has expired at
    /// `now_ms`, it is atomically released via compare-and-set before inserting
    /// the new claim.
    pub fn acquire_claim(
        &mut self,
        claim: &NewClaim,
        now_ms: i64,
    ) -> Result<ClaimRecord, StoreError> {
        if claim.id.is_empty()
            || claim.owner.is_empty()
            || claim.scope.is_empty()
            || claim.target_kind.is_empty()
            || claim.target_id.is_empty()
        {
            return Err(StoreError::InvalidInput(
                "claim id, owner, scope, target_kind, and target_id must not be empty".to_owned(),
            ));
        }
        if claim.expires_at_ms <= now_ms {
            return Err(StoreError::InvalidInput(
                "claim expires_at_ms must be greater than now_ms".to_owned(),
            ));
        }
        if claim.target_kind == "incident" && !claim.exclusive {
            return Err(StoreError::InvalidInput(
                "incident claims must be exclusive".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        if claim.exclusive || claim.target_kind == "incident" {
            let existing: Option<(String, String, i64, i64)> = tx
                .query_row(
                    "SELECT id, owner, expires_at_ms, version
                       FROM authority_claims
                      WHERE target_kind = ?1
                        AND target_id = ?2
                        AND released_at_ms IS NULL
                      LIMIT 1",
                    params![claim.target_kind, claim.target_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;

            if let Some((existing_id, existing_owner, existing_expires_at_ms, existing_version)) =
                existing
            {
                if existing_expires_at_ms > now_ms {
                    return Err(StoreError::Conflict(format!(
                        "target {}/{} is actively claimed by {} (claim {}) until {}",
                        claim.target_kind,
                        claim.target_id,
                        existing_owner,
                        existing_id,
                        existing_expires_at_ms
                    )));
                }
                let expired = tx.execute(
                    "UPDATE authority_claims
                        SET released_at_ms = ?1,
                            version = version + 1
                      WHERE id = ?2
                        AND version = ?3
                        AND released_at_ms IS NULL
                        AND expires_at_ms <= ?1",
                    params![now_ms, existing_id, existing_version],
                )?;
                if expired == 0 {
                    return Err(StoreError::Conflict(format!(
                        "claim '{existing_id}' changed concurrently while expiring"
                    )));
                }
            }
        }

        tx.execute(
            "INSERT INTO authority_claims
                (id, owner, scope, target_kind, target_id, exclusive,
                 expires_at_ms, heartbeat_at_ms, released_at_ms, version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 1)",
            params![
                claim.id,
                claim.owner,
                claim.scope,
                claim.target_kind,
                claim.target_id,
                i64::from(claim.exclusive),
                claim.expires_at_ms,
                claim.heartbeat_at_ms,
            ],
        )
        .map_err(|err| map_constraint_err(err, "claim conflict"))?;
        tx.commit()?;

        Ok(ClaimRecord {
            id: claim.id.clone(),
            owner: claim.owner.clone(),
            scope: claim.scope.clone(),
            target_kind: claim.target_kind.clone(),
            target_id: claim.target_id.clone(),
            exclusive: claim.exclusive,
            expires_at_ms: claim.expires_at_ms,
            heartbeat_at_ms: claim.heartbeat_at_ms,
            released_at_ms: None,
            version: 1,
        })
    }

    /// Fetch a single claim by its ID.
    pub fn get_claim(&self, claim_id: &str) -> Result<Option<ClaimRecord>, StoreError> {
        self.conn
            .query_row(
                "SELECT id, owner, scope, target_kind, target_id, exclusive,
                        expires_at_ms, heartbeat_at_ms, released_at_ms, version
                   FROM authority_claims
                  WHERE id = ?1",
                [claim_id],
                row_to_claim,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// List all claims (including released and expired ones) ordered by heartbeat time and ID.
    pub fn list_claims(&self) -> Result<Vec<ClaimRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, owner, scope, target_kind, target_id, exclusive,
                    expires_at_ms, heartbeat_at_ms, released_at_ms, version
               FROM authority_claims
              ORDER BY heartbeat_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], row_to_claim)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List all active (unreleased and unexpired at `now_ms`) claims.
    pub fn list_active_claims(&self, now_ms: i64) -> Result<Vec<ClaimRecord>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, owner, scope, target_kind, target_id, exclusive,
                    expires_at_ms, heartbeat_at_ms, released_at_ms, version
               FROM authority_claims
              WHERE released_at_ms IS NULL AND expires_at_ms > ?1
              ORDER BY heartbeat_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([now_ms], row_to_claim)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Renew an active claim's heartbeat and expiry using compare-and-set on
    /// `owner`, `expected_version`, and unexpired status at `now_ms`.
    pub fn heartbeat_claim(
        &mut self,
        claim_id: &str,
        owner: &str,
        expected_version: i64,
        now_ms: i64,
        new_expires_at_ms: i64,
    ) -> Result<ClaimRecord, StoreError> {
        if claim_id.is_empty() || owner.is_empty() {
            return Err(StoreError::InvalidInput(
                "claim_id and owner must not be empty".to_owned(),
            ));
        }
        if expected_version < 1 {
            return Err(StoreError::InvalidInput(
                "expected_version must be >= 1".to_owned(),
            ));
        }
        if new_expires_at_ms <= now_ms {
            return Err(StoreError::InvalidInput(
                "new_expires_at_ms must be greater than now_ms".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<ClaimRecord> = tx
            .query_row(
                "SELECT id, owner, scope, target_kind, target_id, exclusive,
                        expires_at_ms, heartbeat_at_ms, released_at_ms, version
                   FROM authority_claims
                  WHERE id = ?1",
                [claim_id],
                row_to_claim,
            )
            .optional()?;

        let mut claim = match existing {
            Some(claim) => claim,
            None => {
                return Err(StoreError::NotFound(format!(
                    "claim '{claim_id}' not found"
                )));
            }
        };
        if claim.owner != owner {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' is owned by '{}', not '{owner}'",
                claim.owner
            )));
        }
        if claim.released_at_ms.is_some() {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' has already been released"
            )));
        }
        if claim.expires_at_ms <= now_ms {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' expired at {}",
                claim.expires_at_ms
            )));
        }
        if claim.version != expected_version {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' version mismatch: expected {expected_version}, found {}",
                claim.version
            )));
        }

        let updated = tx.execute(
            "UPDATE authority_claims
                SET heartbeat_at_ms = ?1,
                    expires_at_ms = ?2,
                    version = version + 1
              WHERE id = ?3
                AND owner = ?4
                AND version = ?5
                AND released_at_ms IS NULL
                AND expires_at_ms > ?1",
            params![now_ms, new_expires_at_ms, claim_id, owner, expected_version],
        )?;
        if updated == 0 {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' compare-and-set heartbeat failed"
            )));
        }
        tx.commit()?;

        claim.heartbeat_at_ms = now_ms;
        claim.expires_at_ms = new_expires_at_ms;
        claim.version += 1;
        Ok(claim)
    }

    /// Release a claim using compare-and-set on `owner` and `expected_version`.
    pub fn release_claim(
        &mut self,
        claim_id: &str,
        owner: &str,
        expected_version: i64,
        released_at_ms: i64,
    ) -> Result<ClaimRecord, StoreError> {
        if claim_id.is_empty() || owner.is_empty() {
            return Err(StoreError::InvalidInput(
                "claim_id and owner must not be empty".to_owned(),
            ));
        }
        if expected_version < 1 {
            return Err(StoreError::InvalidInput(
                "expected_version must be >= 1".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<ClaimRecord> = tx
            .query_row(
                "SELECT id, owner, scope, target_kind, target_id, exclusive,
                        expires_at_ms, heartbeat_at_ms, released_at_ms, version
                   FROM authority_claims
                  WHERE id = ?1",
                [claim_id],
                row_to_claim,
            )
            .optional()?;

        let mut claim = match existing {
            Some(claim) => claim,
            None => {
                return Err(StoreError::NotFound(format!(
                    "claim '{claim_id}' not found"
                )));
            }
        };
        if claim.owner != owner {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' is owned by '{}', not '{owner}'",
                claim.owner
            )));
        }
        if claim.released_at_ms.is_some() {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' has already been released"
            )));
        }
        if claim.version != expected_version {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' version mismatch: expected {expected_version}, found {}",
                claim.version
            )));
        }

        let updated = tx.execute(
            "UPDATE authority_claims
                SET released_at_ms = ?1,
                    version = version + 1
              WHERE id = ?2
                AND owner = ?3
                AND version = ?4
                AND released_at_ms IS NULL",
            params![released_at_ms, claim_id, owner, expected_version],
        )?;
        if updated == 0 {
            return Err(StoreError::Conflict(format!(
                "claim '{claim_id}' compare-and-set release failed"
            )));
        }
        tx.commit()?;

        claim.released_at_ms = Some(released_at_ms);
        claim.version += 1;
        Ok(claim)
    }

    /// Read the singleton emergency-stop state.
    pub fn emergency_stop_state(&self) -> Result<EmergencyStopState, StoreError> {
        let row = self
            .conn
            .query_row(
                "SELECT halted, triggered_by, triggered_at_ms, reason
                   FROM emergency_stop
                  WHERE singleton = 1",
                [],
                |row| {
                    let halted: i64 = row.get(0)?;
                    Ok(EmergencyStopState {
                        halted: halted != 0,
                        triggered_by: row.get(1)?,
                        triggered_at_ms: row.get(2)?,
                        reason: row.get(3)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or(EmergencyStopState {
            halted: false,
            triggered_by: None,
            triggered_at_ms: None,
            reason: None,
        }))
    }

    /// Atomically set emergency stop, revoke every unrevoked grant, and release
    /// every active claim in a single SQLite transaction.
    pub fn trigger_emergency_stop(
        &mut self,
        triggered_by: &str,
        triggered_at_ms: i64,
        reason: &str,
    ) -> Result<EmergencyStopOutcome, StoreError> {
        if triggered_by.is_empty() || reason.is_empty() {
            return Err(StoreError::InvalidInput(
                "triggered_by and reason must not be empty".to_owned(),
            ));
        }

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        tx.execute(
            "INSERT INTO emergency_stop
                (singleton, halted, triggered_by, triggered_at_ms, reason)
             VALUES (1, 1, ?1, ?2, ?3)
             ON CONFLICT(singleton) DO UPDATE SET
                halted = 1,
                triggered_by = excluded.triggered_by,
                triggered_at_ms = excluded.triggered_at_ms,
                reason = excluded.reason",
            params![triggered_by, triggered_at_ms, reason],
        )?;

        let revoked_grants = tx.execute(
            "UPDATE grants
                SET revoked_at_ms = ?1,
                    revoked_reason = ?2
              WHERE revoked_at_ms IS NULL",
            params![triggered_at_ms, reason],
        )?;

        let released_claims = tx.execute(
            "UPDATE authority_claims
                SET released_at_ms = ?1,
                    version = version + 1
              WHERE released_at_ms IS NULL",
            params![triggered_at_ms],
        )?;

        tx.commit()?;

        Ok(EmergencyStopOutcome {
            state: EmergencyStopState {
                halted: true,
                triggered_by: Some(triggered_by.to_owned()),
                triggered_at_ms: Some(triggered_at_ms),
                reason: Some(reason.to_owned()),
            },
            revoked_grants,
            released_claims,
        })
    }

    /// Clear the emergency-stop halt flag without restoring previously revoked grants or claims.
    pub fn clear_emergency_stop(&mut self) -> Result<EmergencyStopState, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO emergency_stop
                (singleton, halted, triggered_by, triggered_at_ms, reason)
             VALUES (1, 0, NULL, NULL, NULL)
             ON CONFLICT(singleton) DO UPDATE SET
                halted = 0,
                triggered_by = NULL,
                triggered_at_ms = NULL,
                reason = NULL",
            [],
        )?;
        tx.commit()?;
        Ok(EmergencyStopState {
            halted: false,
            triggered_by: None,
            triggered_at_ms: None,
            reason: None,
        })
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

fn map_constraint_err(err: rusqlite::Error, context: &str) -> StoreError {
    if let rusqlite::Error::SqliteFailure(inner, msg) = &err
        && inner.code == rusqlite::ErrorCode::ConstraintViolation
    {
        return StoreError::Conflict(format!(
            "{context}: {}",
            msg.as_deref().unwrap_or("constraint violation")
        ));
    }
    StoreError::from(err)
}

fn row_to_authority_grant(row: &Row<'_>) -> Result<AuthorityGrantRecord, rusqlite::Error> {
    let raw_kinds: String = row.get(4)?;
    let allowed_action_kinds = records::decode_string_list(&raw_kinds).map_err(|msg| {
        rusqlite::Error::FromSqlConversionFailure(
            4,
            rusqlite::types::Type::Text,
            Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, msg)),
        )
    })?;
    Ok(AuthorityGrantRecord {
        id: row.get(0)?,
        actor: row.get(1)?,
        repository: row.get(2)?,
        action_class: row.get(3)?,
        allowed_action_kinds,
        expires_at_ms: row.get(5)?,
        rate_limit: row.get(6)?,
        created_at_ms: row.get(7)?,
        revoked_at_ms: row.get(8)?,
        revoked_reason: row.get(9)?,
    })
}

fn row_to_claim(row: &Row<'_>) -> Result<ClaimRecord, rusqlite::Error> {
    let exclusive: i64 = row.get(5)?;
    Ok(ClaimRecord {
        id: row.get(0)?,
        owner: row.get(1)?,
        scope: row.get(2)?,
        target_kind: row.get(3)?,
        target_id: row.get(4)?,
        exclusive: exclusive != 0,
        expires_at_ms: row.get(6)?,
        heartbeat_at_ms: row.get(7)?,
        released_at_ms: row.get(8)?,
        version: row.get(9)?,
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

    fn table_exists(conn: &Connection, table: &str) -> bool {
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |row| row.get(0),
            )
            .unwrap();
        count == 1
    }

    fn sample_grant(id: &str, actor: &str, created_at_ms: i64, expires_at_ms: i64) -> NewGrant {
        NewGrant {
            id: id.to_owned(),
            actor: actor.to_owned(),
            repository: "Ordinality-Labs/supremal".to_owned(),
            action_class: "A1".to_owned(),
            allowed_action_kinds: vec![
                "label".to_owned(),
                "queue.pause".to_owned(),
                "comment \"quoted\"".to_owned(),
            ],
            expires_at_ms,
            rate_limit: 30,
            created_at_ms,
        }
    }

    fn sample_claim(
        id: &str,
        owner: &str,
        target_kind: &str,
        target_id: &str,
        exclusive: bool,
        heartbeat_at_ms: i64,
        expires_at_ms: i64,
    ) -> NewClaim {
        NewClaim {
            id: id.to_owned(),
            owner: owner.to_owned(),
            scope: "repair".to_owned(),
            target_kind: target_kind.to_owned(),
            target_id: target_id.to_owned(),
            exclusive,
            expires_at_ms,
            heartbeat_at_ms,
        }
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
    fn record_kind_contains_only_ten_host_derived_kinds_and_no_view_grants_or_claims() {
        assert_eq!(RecordKind::ALL.len(), 10);
        assert!(RecordKind::parse("grant").is_none());
        assert!(RecordKind::parse("claim").is_none());
        for kind in RecordKind::ALL {
            assert_eq!(RecordKind::parse(kind.as_str()), Some(kind));
        }

        let db = temp_db("schema-v4-tables");
        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(!backup_path_for(&db, 1).exists());
        assert!(!backup_path_for(&db, 2).exists());
        assert!(!backup_path_for(&db, 3).exists());
        assert!(!table_exists(&store.conn, "view_grants"));
        assert!(!table_exists(&store.conn, "view_claims"));
        assert!(table_exists(&store.conn, "rehearsal_cache"));
        assert!(table_exists(&store.conn, "rate_budgets"));
        assert!(table_exists(&store.conn, "grants"));
        assert!(table_exists(&store.conn, "claims"));
        assert!(table_exists(&store.conn, "authority_claims"));
        assert!(table_exists(&store.conn, "emergency_stop"));
        for kind in RecordKind::ALL {
            assert!(table_exists(&store.conn, kind.table_name()));
        }
        assert!(store.integrity_check().unwrap());

        drop(store);
        cleanup(&db);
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
    fn upgrades_v1_database_to_current_with_backup_and_integrity() {
        let db = temp_db("upgrade-v1-v4");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                r#"
                CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY);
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
                CREATE TABLE view_repositories (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_changes (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_revisions (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_proposals (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_candidates (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_checks (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_verdicts (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_attempts (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_incidents (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_landings (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_grants (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                CREATE TABLE view_claims (id TEXT PRIMARY KEY, source_seq INTEGER NOT NULL, payload TEXT NOT NULL);
                INSERT INTO observations
                    (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                VALUES ('github', 'github.com', 'acct-1', 'pr/42', 100, 100, 'abc', '{}');
                INSERT INTO actions
                    (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
                VALUES ('act-v1', 'idem-v1', 'A1', 'confirmed', 'alice', 'acct-1', 'grant-old', '{}', 'ok', 100, 101);
                INSERT INTO view_grants (id, source_seq, payload) VALUES ('g-old', 1, '{}');
                INSERT INTO view_claims (id, source_seq, payload) VALUES ('c-old', 1, '{}');
                INSERT INTO schema_migrations (version) VALUES (1);
                PRAGMA user_version = 1;
                "#,
            )
            .unwrap();
        }

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(store.integrity_check().unwrap());
        assert!(!table_exists(&store.conn, "view_grants"));
        assert!(!table_exists(&store.conn, "view_claims"));
        assert!(table_exists(&store.conn, "rehearsal_cache"));
        assert!(table_exists(&store.conn, "rate_budgets"));
        assert!(table_exists(&store.conn, "grants"));
        assert!(table_exists(&store.conn, "claims"));
        assert!(table_exists(&store.conn, "authority_claims"));
        assert!(table_exists(&store.conn, "emergency_stop"));
        assert_eq!(store.observation_count().unwrap(), 1);
        assert_eq!(store.list_actions().unwrap().len(), 1);
        assert!(!store.emergency_stop_state().unwrap().halted);

        let backup = backup_path_for(&db, 1);
        assert!(
            backup.exists(),
            "expected pre-migration backup at {backup:?}"
        );
        let backup_conn =
            Connection::open_with_flags(&backup, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let backup_version: u32 = backup_conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .unwrap();
        assert_eq!(backup_version, 1);
        assert!(table_exists(&backup_conn, "view_grants"));
        assert!(table_exists(&backup_conn, "view_claims"));

        drop(backup_conn);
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
    fn clear_views_and_rebuild_views_preserve_authoritative_tables() {
        let db = temp_db("preserve-authority");
        let mut store = SqliteStore::open(&db).unwrap();

        store
            .append_observation(&obs("pr/1", r#"{"title":"one"}"#, 10))
            .unwrap();
        store
            .record_action(&NewAction {
                id: "act-1".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                action_class: "A1".to_owned(),
                state: "confirmed".to_owned(),
                actor: "agent-1".to_owned(),
                account: "acct-1".to_owned(),
                grant_id: Some("grant-1".to_owned()),
                payload: "{}".to_owned(),
                outcome: Some("ok".to_owned()),
                created_at_ms: 20,
                updated_at_ms: 21,
            })
            .unwrap();

        store
            .create_grant(&sample_grant("grant-1", "agent-1", 100, 10_000))
            .unwrap();
        store
            .create_grant(&sample_grant("grant-2", "agent-2", 110, 10_000))
            .unwrap();
        store.revoke_grant("grant-2", 200, "manual revoke").unwrap();
        store
            .acquire_claim(
                &sample_claim("claim-1", "agent-1", "incident", "inc-1", true, 150, 5_000),
                150,
            )
            .unwrap();
        store
            .trigger_emergency_stop("operator", 300, "halt before rebuild")
            .unwrap();

        let grants_before = store.list_authority_grants().unwrap();
        let claims_before = store.list_claims().unwrap();
        let stop_before = store.emergency_stop_state().unwrap();
        let actions_before = store.list_actions().unwrap();

        let projector = |o: &Observation| {
            vec![DerivedRecord {
                kind: RecordKind::Proposal,
                id: o.native_id.clone(),
                source_seq: o.seq,
                payload: o.payload.clone(),
            }]
        };

        store.rebuild_views(1, projector).unwrap();
        assert_eq!(store.list_authority_grants().unwrap(), grants_before);
        assert_eq!(store.list_claims().unwrap(), claims_before);
        assert_eq!(store.emergency_stop_state().unwrap(), stop_before);
        assert_eq!(store.list_actions().unwrap(), actions_before);

        store.clear_views().unwrap();
        assert_eq!(store.list_authority_grants().unwrap(), grants_before);
        assert_eq!(store.list_claims().unwrap(), claims_before);
        assert_eq!(store.emergency_stop_state().unwrap(), stop_before);
        assert_eq!(store.list_actions().unwrap(), actions_before);

        store.rebuild_views(2, projector).unwrap();
        assert_eq!(store.list_authority_grants().unwrap(), grants_before);
        assert_eq!(store.list_claims().unwrap(), claims_before);
        assert_eq!(store.emergency_stop_state().unwrap(), stop_before);
        assert_eq!(store.list_actions().unwrap(), actions_before);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn grant_lifecycle_preserves_revoked_rows_for_audit() {
        let db = temp_db("grant-lifecycle");
        let mut store = SqliteStore::open(&db).unwrap();

        let g1 = store
            .create_grant(&sample_grant("grant-1", "agent-a", 100, 1_000))
            .unwrap();
        let g2 = store
            .create_grant(&sample_grant("grant-2", "agent-b", 110, 500))
            .unwrap();
        assert_eq!(
            store.get_authority_grant("grant-1").unwrap(),
            Some(g1.clone())
        );

        let dup = store
            .create_grant(&sample_grant("grant-1", "agent-c", 120, 2_000))
            .unwrap_err();
        assert!(matches!(dup, StoreError::Conflict(_)));

        assert_eq!(store.list_active_grants(200).unwrap().len(), 2);
        assert_eq!(store.list_active_grants(600).unwrap(), vec![g1.clone()]);

        let revoked = store
            .revoke_grant("grant-1", 300, "operator revoked")
            .unwrap();
        assert_eq!(revoked.revoked_at_ms, Some(300));
        assert_eq!(revoked.revoked_reason.as_deref(), Some("operator revoked"));

        // Row is retained for auditability.
        assert_eq!(store.get_authority_grant("grant-1").unwrap(), Some(revoked));
        assert_eq!(store.list_authority_grants().unwrap().len(), 2);
        assert_eq!(store.list_active_grants(350).unwrap(), vec![g2]);

        let double_revoke = store
            .revoke_grant("grant-1", 350, "second revoke")
            .unwrap_err();
        assert!(matches!(double_revoke, StoreError::Conflict(_)));

        let missing = store
            .revoke_grant("grant-missing", 350, "nope")
            .unwrap_err();
        assert!(matches!(missing, StoreError::NotFound(_)));

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn exclusive_incident_claims_enforce_uniqueness_and_cas() {
        let db = temp_db("claim-exclusivity");
        let mut store = SqliteStore::open(&db).unwrap();

        // Non-exclusive incident claims are invalid.
        let invalid = store
            .acquire_claim(
                &sample_claim("c-bad", "agent-a", "incident", "inc-1", false, 100, 500),
                100,
            )
            .unwrap_err();
        assert!(matches!(invalid, StoreError::InvalidInput(_)));

        // First agent claims incident/inc-1.
        let c1 = store
            .acquire_claim(
                &sample_claim("c-1", "agent-a", "incident", "inc-1", true, 100, 500),
                100,
            )
            .unwrap();
        assert_eq!(c1.version, 1);

        // Second agent cannot claim the same active incident.
        let conflict = store
            .acquire_claim(
                &sample_claim("c-2", "agent-b", "incident", "inc-1", true, 200, 800),
                200,
            )
            .unwrap_err();
        assert!(matches!(conflict, StoreError::Conflict(_)));

        // CAS heartbeat rejects wrong owner or wrong version, accepts matching version.
        assert!(matches!(
            store.heartbeat_claim("c-1", "agent-b", 1, 250, 700),
            Err(StoreError::Conflict(_))
        ));
        assert!(matches!(
            store.heartbeat_claim("c-1", "agent-a", 2, 250, 700),
            Err(StoreError::Conflict(_))
        ));
        let c1_renewed = store
            .heartbeat_claim("c-1", "agent-a", 1, 250, 700)
            .unwrap();
        assert_eq!(c1_renewed.version, 2);
        assert_eq!(c1_renewed.expires_at_ms, 700);

        // Still blocked before the renewed expiry.
        assert!(matches!(
            store.acquire_claim(
                &sample_claim("c-2", "agent-b", "incident", "inc-1", true, 650, 1_000),
                650,
            ),
            Err(StoreError::Conflict(_))
        ));

        // Once expired at t=700, old owner cannot heartbeat and new agent can take over.
        assert!(matches!(
            store.heartbeat_claim("c-1", "agent-a", 2, 700, 900),
            Err(StoreError::Conflict(_))
        ));
        let c2 = store
            .acquire_claim(
                &sample_claim("c-2", "agent-b", "incident", "inc-1", true, 700, 1_200),
                700,
            )
            .unwrap();
        assert_eq!(c2.version, 1);

        let c1_after = store.get_claim("c-1").unwrap().unwrap();
        assert_eq!(c1_after.released_at_ms, Some(700));
        assert_eq!(c1_after.version, 3);

        // Release with CAS allows a third agent to acquire immediately.
        assert!(matches!(
            store.release_claim("c-2", "agent-b", 99, 800),
            Err(StoreError::Conflict(_))
        ));
        let c2_released = store.release_claim("c-2", "agent-b", 1, 800).unwrap();
        assert_eq!(c2_released.released_at_ms, Some(800));
        assert_eq!(c2_released.version, 2);

        let c3 = store
            .acquire_claim(
                &sample_claim("c-3", "agent-c", "incident", "inc-1", true, 800, 1_500),
                800,
            )
            .unwrap();
        assert_eq!(c3.owner, "agent-c");

        // Advisory claims on ordinary changes allow multiple concurrent holders.
        store
            .acquire_claim(
                &sample_claim("adv-1", "agent-a", "change", "chg-1", false, 800, 1_500),
                800,
            )
            .unwrap();
        store
            .acquire_claim(
                &sample_claim("adv-2", "agent-b", "change", "chg-1", false, 810, 1_500),
                810,
            )
            .unwrap();
        assert_eq!(store.list_active_claims(850).unwrap().len(), 3);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn trigger_emergency_stop_atomically_halts_grants_and_claims() {
        let db = temp_db("emergency-stop");
        let mut store = SqliteStore::open(&db).unwrap();

        assert!(!store.emergency_stop_state().unwrap().halted);

        store
            .create_grant(&sample_grant("g-active-1", "agent-1", 100, 10_000))
            .unwrap();
        store
            .create_grant(&sample_grant("g-active-2", "agent-2", 110, 10_000))
            .unwrap();
        store
            .create_grant(&sample_grant("g-prior-revoked", "agent-3", 120, 10_000))
            .unwrap();
        store
            .revoke_grant("g-prior-revoked", 200, "earlier revoke")
            .unwrap();

        store
            .acquire_claim(
                &sample_claim(
                    "c-active-1",
                    "agent-1",
                    "incident",
                    "inc-1",
                    true,
                    150,
                    10_000,
                ),
                150,
            )
            .unwrap();
        store
            .acquire_claim(
                &sample_claim(
                    "c-active-2",
                    "agent-2",
                    "change",
                    "chg-9",
                    false,
                    160,
                    10_000,
                ),
                160,
            )
            .unwrap();
        store
            .acquire_claim(
                &sample_claim(
                    "c-prior-released",
                    "agent-3",
                    "incident",
                    "inc-2",
                    true,
                    170,
                    10_000,
                ),
                170,
            )
            .unwrap();
        store
            .release_claim("c-prior-released", "agent-3", 1, 250)
            .unwrap();

        let outcome = store
            .trigger_emergency_stop("operator-1", 5_000, "runaway queue")
            .unwrap();
        assert_eq!(
            outcome.state,
            EmergencyStopState {
                halted: true,
                triggered_by: Some("operator-1".to_owned()),
                triggered_at_ms: Some(5_000),
                reason: Some("runaway queue".to_owned()),
            }
        );
        assert_eq!(outcome.revoked_grants, 2);
        assert_eq!(outcome.released_claims, 2);
        assert_eq!(store.emergency_stop_state().unwrap(), outcome.state);

        // Active grants and claims are now empty, while historical rows remain intact.
        assert!(store.list_active_grants(5_000).unwrap().is_empty());
        assert!(store.list_active_claims(5_000).unwrap().is_empty());
        assert_eq!(store.list_authority_grants().unwrap().len(), 3);
        assert_eq!(store.list_claims().unwrap().len(), 3);

        // Already-revoked grant preserves its original revocation metadata.
        let prior_grant = store
            .get_authority_grant("g-prior-revoked")
            .unwrap()
            .unwrap();
        assert_eq!(prior_grant.revoked_at_ms, Some(200));
        assert_eq!(
            prior_grant.revoked_reason.as_deref(),
            Some("earlier revoke")
        );

        // Newly revoked grants carry the emergency-stop timestamp and reason.
        let g1 = store.get_authority_grant("g-active-1").unwrap().unwrap();
        assert_eq!(g1.revoked_at_ms, Some(5_000));
        assert_eq!(g1.revoked_reason.as_deref(), Some("runaway queue"));

        // Active claims were released and their versions incremented.
        let c1 = store.get_claim("c-active-1").unwrap().unwrap();
        assert_eq!(c1.released_at_ms, Some(5_000));
        assert_eq!(c1.version, 2);

        // Clearing emergency stop clears only the halt flag, never un-revoking grants.
        let cleared = store.clear_emergency_stop().unwrap();
        assert!(!cleared.halted);
        assert!(store.list_active_grants(5_000).unwrap().is_empty());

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
