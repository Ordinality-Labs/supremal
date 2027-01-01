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

use forge_core::account::{AccountId, validate_permanent_user_id};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

pub use automation::{AutomationFence, StopStoreSummary};
pub use error::StoreError;
pub use filesystem::FilesystemFileStore;
pub use git_data::BareGitDataStore;
pub use migrations::{CURRENT_SCHEMA_VERSION, backup_path_for};
pub use queue_pauses::{PersistedQueuePause, QueuePauseUpdate, queue_pause_warnings};
pub use records::{
    ActionLogEntry, ActionRecord, DerivedRecord, GrantRecord, NewAction, NewActionLogEntry,
    Observation, ObservationInput, RateBudgetRecord, RecordKind, RegisteredAccount,
    RepositoryAccountBinding, ViewMeta, sha256_hex,
};
pub use rehearsal::{CachedMerge, RehearsalKey, RehearsalKind};
pub use sqlite_roles::{SqliteRelationshipStore, SqliteSearchStore};
pub use storage_config::{RoleStatus, StorageConfig};

fn validate_action_account(account: &str) -> Result<(), StoreError> {
    if account.contains('/') || account.contains(':') {
        AccountId::parse_canonical(account)
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
    } else {
        validate_permanent_user_id(account)
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
    }
    Ok(())
}

fn validate_credential_ref(credential_ref: &str) -> Result<(), StoreError> {
    let trimmed = credential_ref.trim();
    if trimmed.is_empty() {
        return Err(StoreError::InvalidInput(
            "account credential_ref must not be empty".to_owned(),
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    let looks_like_raw_token = lower.starts_with("ghp_")
        || lower.starts_with("gho_")
        || lower.starts_with("ghu_")
        || lower.starts_with("ghs_")
        || lower.starts_with("ghr_")
        || lower.starts_with("github_pat_")
        || lower.starts_with("glpat-")
        || lower.starts_with("bearer ");
    if looks_like_raw_token {
        return Err(StoreError::InvalidInput(
            "credential_ref must store a reference, never a raw token".to_owned(),
        ));
    }
    Ok(())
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

const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(30);

/// Busy handler with a 10ms sleep cap (instead of SQLite's default 100ms cap)
/// so high-contention transactional writers resume promptly once the active
/// writer commits without starving past the busy timeout.
fn transactional_busy_handler(attempts: i32) -> bool {
    const MAX_ATTEMPTS: i32 = 3_000;
    if attempts >= MAX_ATTEMPTS {
        return false;
    }
    let sleep_ms = match attempts {
        0 => 1,
        1 => 2,
        2 => 5,
        _ => 10,
    };
    std::thread::park_timeout(Duration::from_millis(sleep_ms));
    true
}

impl SqliteStore {
    fn open_transactional(path: &Path) -> Result<Connection, StoreError> {
        let timeout = SQLITE_BUSY_TIMEOUT;
        let started = Instant::now();
        loop {
            if path.exists() {
                let mut conn =
                    Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
                conn.busy_handler(Some(transactional_busy_handler))?;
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
                Ok(mut store) => {
                    store.conn.busy_handler(Some(transactional_busy_handler))?;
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
            probe.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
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
        conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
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
        AccountId::try_new(&obs.provider, &obs.instance, &obs.account)
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        if obs.native_id.is_empty() || obs.payload_digest.is_empty() {
            return Err(StoreError::InvalidInput(
                "observation native_id and payload_digest must not be empty".to_owned(),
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

    /// Insert or update a registered account (metadata and credential reference only).
    pub fn upsert_account(&mut self, account: &RegisteredAccount) -> Result<(), StoreError> {
        AccountId::try_new(
            &account.provider,
            &account.instance,
            &account.permanent_user_id,
        )
        .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        if account.profile.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "account profile must not be empty".to_owned(),
            ));
        }
        validate_credential_ref(&account.credential_ref)?;

        self.conn.execute(
            "INSERT INTO accounts
                (provider, instance, permanent_user_id, profile, display_label, credential_ref, config_dir, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(provider, instance, permanent_user_id) DO UPDATE SET
                profile = excluded.profile,
                display_label = excluded.display_label,
                credential_ref = excluded.credential_ref,
                config_dir = excluded.config_dir,
                updated_at_ms = excluded.updated_at_ms",
            params![
                account.provider,
                account.instance,
                account.permanent_user_id,
                account.profile,
                account.display_label,
                account.credential_ref,
                account.config_dir,
                account.created_at_ms,
                account.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// List all registered accounts in deterministic identity order.
    pub fn list_accounts(&self) -> Result<Vec<RegisteredAccount>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT provider, instance, permanent_user_id, profile, display_label,
                    credential_ref, config_dir, created_at_ms, updated_at_ms
               FROM accounts
              ORDER BY provider ASC, instance ASC, permanent_user_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RegisteredAccount {
                provider: row.get(0)?,
                instance: row.get(1)?,
                permanent_user_id: row.get(2)?,
                profile: row.get(3)?,
                display_label: row.get(4)?,
                credential_ref: row.get(5)?,
                config_dir: row.get(6)?,
                created_at_ms: row.get(7)?,
                updated_at_ms: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// List registered accounts for a specific `(provider, instance)` host.
    pub fn list_accounts_for_host(
        &self,
        provider: &str,
        instance: &str,
    ) -> Result<Vec<RegisteredAccount>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT provider, instance, permanent_user_id, profile, display_label,
                    credential_ref, config_dir, created_at_ms, updated_at_ms
               FROM accounts
              WHERE provider = ?1 AND instance = ?2
              ORDER BY permanent_user_id ASC",
        )?;
        let rows = stmt.query_map(params![provider, instance], |row| {
            Ok(RegisteredAccount {
                provider: row.get(0)?,
                instance: row.get(1)?,
                permanent_user_id: row.get(2)?,
                profile: row.get(3)?,
                display_label: row.get(4)?,
                credential_ref: row.get(5)?,
                config_dir: row.get(6)?,
                created_at_ms: row.get(7)?,
                updated_at_ms: row.get(8)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Bind a repository on a host to a registered account.
    pub fn bind_repository_account(
        &mut self,
        binding: &RepositoryAccountBinding,
    ) -> Result<(), StoreError> {
        AccountId::try_new(
            &binding.provider,
            &binding.instance,
            &binding.permanent_user_id,
        )
        .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        if binding.repository.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "repository binding target must not be empty".to_owned(),
            ));
        }
        self.conn.execute(
            "INSERT INTO repository_account_bindings
                (provider, instance, repository, permanent_user_id, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(provider, instance, repository) DO UPDATE SET
                permanent_user_id = excluded.permanent_user_id,
                updated_at_ms = excluded.updated_at_ms",
            params![
                binding.provider,
                binding.instance,
                binding.repository,
                binding.permanent_user_id,
                binding.created_at_ms,
                binding.updated_at_ms,
            ],
        )?;
        Ok(())
    }

    /// List repository-to-account bindings for a specific repository.
    pub fn list_repository_bindings(
        &self,
        provider: &str,
        instance: &str,
        repository: &str,
    ) -> Result<Vec<RepositoryAccountBinding>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT provider, instance, repository, permanent_user_id, created_at_ms, updated_at_ms
               FROM repository_account_bindings
              WHERE provider = ?1 AND instance = ?2 AND repository = ?3
              ORDER BY permanent_user_id ASC",
        )?;
        let rows = stmt.query_map(params![provider, instance, repository], |row| {
            Ok(RepositoryAccountBinding {
                provider: row.get(0)?,
                instance: row.get(1)?,
                repository: row.get(2)?,
                permanent_user_id: row.get(3)?,
                created_at_ms: row.get(4)?,
                updated_at_ms: row.get(5)?,
            })
        })?;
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

fn insert_action(conn: &Connection, action: &NewAction) -> Result<(), StoreError> {
    if action.id.is_empty() || action.idempotency_key.is_empty() {
        return Err(StoreError::InvalidInput(
            "action id and idempotency_key must not be empty".to_owned(),
        ));
    }
    validate_action_account(&action.account)?;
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
    fn migrates_v1_database_to_v2_with_backup_and_preserves_existing_rows() {
        let db = temp_db("migrate-v1-v2");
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
                INSERT INTO schema_migrations (version) VALUES (1);
                INSERT INTO observations
                    (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                VALUES ('github', 'github.com', 'U_v1_user', 'pr/10', 100, 100, 'digest-1', '{}');
                INSERT INTO actions
                    (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
                VALUES ('act-v1', 'idem-v1', 'A1', 'confirmed', 'daniel', 'github/github.com/U_v1_user', NULL, '{}', 'ok', 100, 101);
                PRAGMA user_version = 1;
                "#,
            )
            .unwrap();
        }

        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(backup_path_for(&db, 1).exists());

        let observations = store.list_observations().unwrap();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].account, "U_v1_user");

        let actions = store.list_actions().unwrap();
        assert_eq!(actions.len(), 1);
        assert_eq!(actions[0].id, "act-v1");

        store
            .upsert_account(&RegisteredAccount {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                permanent_user_id: "U_v1_user".to_owned(),
                profile: "work".to_owned(),
                display_label: Some("Work GitHub".to_owned()),
                credential_ref: "gh-cli:work".to_owned(),
                config_dir: Some("/tmp/gh-work".to_owned()),
                created_at_ms: 200,
                updated_at_ms: 200,
            })
            .unwrap();
        store
            .bind_repository_account(&RepositoryAccountBinding {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                repository: "Ordinality-Labs/supremal".to_owned(),
                permanent_user_id: "U_v1_user".to_owned(),
                created_at_ms: 201,
                updated_at_ms: 201,
            })
            .unwrap();

        let accounts = store
            .list_accounts_for_host("github", "github.com")
            .unwrap();
        assert_eq!(accounts.len(), 1);
        assert_eq!(accounts[0].config_dir.as_deref(), Some("/tmp/gh-work"));

        let bindings = store
            .list_repository_bindings("github", "github.com", "Ordinality-Labs/supremal")
            .unwrap();
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].permanent_user_id, "U_v1_user");

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn rejects_empty_and_malformed_accounts_in_observations_actions_and_registrations() {
        let db = temp_db("invalid-accounts");
        let mut store = SqliteStore::open(&db).unwrap();

        for bad_account in [
            "",
            "   ",
            "alice@example.com",
            "Alice <alice@example.com>",
            "Alice Smith",
        ] {
            let mut bad_obs = obs("pr/1", "{}", 10);
            bad_obs.account = bad_account.to_owned();
            let err = store.append_observation(&bad_obs).unwrap_err();
            assert!(
                matches!(err, StoreError::InvalidInput(_)),
                "expected InvalidInput for observation account '{bad_account}', got {err:?}"
            );
        }

        for bad_account in [
            "",
            "   ",
            "alice@example.com",
            "Alice <alice@example.com>",
            "github//U_123",
            "github/github.com/",
            "github/github.com/alice@example.com",
            "github/github.com",
        ] {
            let err = store
                .record_action(&NewAction {
                    id: format!("act-{bad_account}"),
                    idempotency_key: format!("idem-{bad_account}"),
                    action_class: "A1".to_owned(),
                    state: "drafted".to_owned(),
                    actor: "daniel".to_owned(),
                    account: bad_account.to_owned(),
                    grant_id: None,
                    payload: "{}".to_owned(),
                    outcome: None,
                    created_at_ms: 10,
                    updated_at_ms: 10,
                })
                .unwrap_err();
            assert!(
                matches!(err, StoreError::InvalidInput(_)),
                "expected InvalidInput for action account '{bad_account}', got {err:?}"
            );
        }

        // Canonical AccountId is accepted on record_action.
        store
            .record_action(&NewAction {
                id: "act-canonical".to_owned(),
                idempotency_key: "idem-canonical".to_owned(),
                action_class: "A1".to_owned(),
                state: "confirmed".to_owned(),
                actor: "daniel".to_owned(),
                account: "github/github.com/U_kgDOA123".to_owned(),
                grant_id: Some("grant-1".to_owned()),
                payload: "{}".to_owned(),
                outcome: Some("ok".to_owned()),
                created_at_ms: 20,
                updated_at_ms: 21,
            })
            .unwrap();

        // Raw token values are rejected in credential_ref.
        let synthetic_pat = format!("{}_{}", "ghp", "0".repeat(36));
        let err = store
            .upsert_account(&RegisteredAccount {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                permanent_user_id: "U_kgDOA123".to_owned(),
                profile: "default".to_owned(),
                display_label: None,
                credential_ref: synthetic_pat,
                config_dir: None,
                created_at_ms: 20,
                updated_at_ms: 20,
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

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
