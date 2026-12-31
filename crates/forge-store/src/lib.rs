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
    ActionClass, ActionEvent, ActionIntent, ActionState, ActionSummary, ActorAttribution,
    DerivedRecord, NewActionEvent, NewActionIntent, NewRefusal, Observation, ObservationInput,
    RecordKind, RefusalDetails, ViewMeta, is_valid_sha256_hex, sha256_hex,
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
                let sql = format!(
                    "INSERT INTO {} (id, source_seq, payload)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(id) DO UPDATE SET
                        source_seq = excluded.source_seq,
                        payload = excluded.payload",
                    record.kind.table_name()
                );
                tx.execute(&sql, params![record.id, record.source_seq, record.payload])?;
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
        self.conn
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
            .optional()
            .map_err(StoreError::from)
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

    /// Record a new immutable action intent and atomically append its initial
    /// `drafted` event to `action_events`.
    ///
    /// Returns the monotonic `seq` of the initial `drafted` event.
    pub fn create_action_intent(&mut self, intent: &NewActionIntent) -> Result<i64, StoreError> {
        validate_non_empty("action id", &intent.id)?;
        validate_non_empty("idempotency_key", &intent.idempotency_key)?;
        validate_non_empty("account", &intent.account)?;
        validate_actors(&intent.actors)?;
        validate_grant(intent.action_class, intent.grant_id.as_deref())?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO action_intents
                (id, idempotency_key, action_class,
                 initiator, agent, executor, author, reviewer,
                 account, grant_id, payload, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                intent.id,
                intent.idempotency_key,
                intent.action_class.as_str(),
                intent.actors.initiator,
                intent.actors.agent,
                intent.actors.executor,
                intent.actors.author,
                intent.actors.reviewer,
                intent.account,
                intent.grant_id,
                intent.payload,
                intent.created_at_ms,
            ],
        )?;

        tx.execute(
            "INSERT INTO action_events
                (action_id, action_class, state,
                 initiator, agent, executor, author, reviewer,
                 account, grant_id,
                 preview_digest, read_back_confirmation, outcome,
                 refusal_reason, refusal_source, refusal_age_ms,
                 occurred_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, NULL, NULL, NULL, NULL, ?11)",
            params![
                intent.id,
                intent.action_class.as_str(),
                ActionState::Drafted.as_str(),
                intent.actors.initiator,
                intent.actors.agent,
                intent.actors.executor,
                intent.actors.author,
                intent.actors.reviewer,
                intent.account,
                intent.grant_id,
                intent.created_at_ms,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(seq)
    }

    /// Append a lifecycle event for an existing action intent.
    ///
    /// Enforces state machine transitions, actor attribution, grant requirements,
    /// preview digest matching on `sending`, host read-back confirmation before
    /// resolving or retrying an `unconfirmed` action, and structured refusal
    /// metadata on `refused`.
    pub fn append_action_event(&mut self, event: &NewActionEvent) -> Result<i64, StoreError> {
        validate_non_empty("action_id", &event.action_id)?;
        validate_non_empty("account", &event.account)?;
        validate_actors(&event.actors)?;

        if event.state == ActionState::Drafted {
            return Err(StoreError::InvalidInput(
                "drafted events are recorded automatically when creating an action intent"
                    .to_owned(),
            ));
        }

        let tx = self.conn.transaction()?;
        let intent = fetch_intent(&tx, &event.action_id)?.ok_or_else(|| {
            StoreError::InvalidInput(format!("unknown action_id: {}", event.action_id))
        })?;

        if event.account != intent.account {
            return Err(StoreError::InvalidInput(format!(
                "event account '{}' does not match intent account '{}'",
                event.account, intent.account
            )));
        }

        if event.state != ActionState::Refused {
            validate_grant(intent.action_class, event.grant_id.as_deref())?;
        } else if let Some(grant_id) = event.grant_id.as_deref() {
            validate_non_empty("grant_id", grant_id)?;
        }

        let latest_state = fetch_latest_state(&tx, &event.action_id)?.ok_or_else(|| {
            StoreError::InvalidInput(format!(
                "action '{}' has no prior lifecycle event",
                event.action_id
            ))
        })?;

        validate_transition(latest_state, event.state)?;

        match event.state {
            ActionState::Previewed => {
                let digest = event.preview_digest.as_deref().ok_or_else(|| {
                    StoreError::InvalidInput(
                        "previewed events must include a SHA-256 preview_digest".to_owned(),
                    )
                })?;
                if !is_valid_sha256_hex(digest) {
                    return Err(StoreError::InvalidInput(
                        "preview_digest must be a 64-character lowercase hex SHA-256 digest"
                            .to_owned(),
                    ));
                }
            }
            ActionState::Sending => {
                let digest = event.preview_digest.as_deref().ok_or_else(|| {
                    StoreError::InvalidInput(
                        "sending events must include a preview_digest matching the latest previewed event"
                            .to_owned(),
                    )
                })?;
                let latest_preview = fetch_latest_preview_digest(&tx, &event.action_id)?
                    .ok_or_else(|| {
                        StoreError::InvalidInput(
                            "cannot transition to sending without a prior previewed event"
                                .to_owned(),
                        )
                    })?;
                if digest != latest_preview {
                    return Err(StoreError::InvalidInput(format!(
                        "sending preview_digest '{digest}' does not match latest previewed digest '{latest_preview}'"
                    )));
                }
            }
            ActionState::ReadBack => {
                let confirmation = event.read_back_confirmation.as_deref().ok_or_else(|| {
                    StoreError::InvalidInput(
                        "read_back events must include non-empty read_back_confirmation".to_owned(),
                    )
                })?;
                validate_non_empty("read_back_confirmation", confirmation)?;
            }
            ActionState::Refused => {
                let refusal = event.refusal.as_ref().ok_or_else(|| {
                    StoreError::InvalidInput(
                        "refused events must include refusal reason, source, and age_ms".to_owned(),
                    )
                })?;
                validate_refusal(refusal)?;
            }
            _ => {}
        }

        if let Some(refusal) = event.refusal.as_ref()
            && event.state != ActionState::Refused
        {
            validate_refusal(refusal)?;
        }

        let (refusal_reason, refusal_source, refusal_age_ms) = match event.refusal.as_ref() {
            Some(r) => (
                Some(r.reason.as_str()),
                Some(r.source.as_str()),
                Some(r.age_ms),
            ),
            None => (None, None, None),
        };

        tx.execute(
            "INSERT INTO action_events
                (action_id, action_class, state,
                 initiator, agent, executor, author, reviewer,
                 account, grant_id,
                 preview_digest, read_back_confirmation, outcome,
                 refusal_reason, refusal_source, refusal_age_ms,
                 occurred_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            params![
                event.action_id,
                intent.action_class.as_str(),
                event.state.as_str(),
                event.actors.initiator,
                event.actors.agent,
                event.actors.executor,
                event.actors.author,
                event.actors.reviewer,
                event.account,
                event.grant_id,
                event.preview_digest,
                event.read_back_confirmation,
                event.outcome,
                refusal_reason,
                refusal_source,
                refusal_age_ms,
                event.occurred_at_ms,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(seq)
    }

    /// Record a `refused` event with structured reason, source, and age.
    ///
    /// Supports both existing non-terminal action intents (`action_id: Some(...)`)
    /// and standalone pre-intent refusals (`action_id: None`), including refusals
    /// caused by a missing grant.
    pub fn record_refusal(&mut self, refusal: &NewRefusal) -> Result<i64, StoreError> {
        validate_non_empty("account", &refusal.account)?;
        validate_actors(&refusal.actors)?;
        validate_refusal(&refusal.refusal)?;
        if let Some(grant_id) = refusal.grant_id.as_deref() {
            validate_non_empty("grant_id", grant_id)?;
        }

        let tx = self.conn.transaction()?;
        let action_class = if let Some(action_id) = refusal.action_id.as_deref() {
            validate_non_empty("action_id", action_id)?;
            let intent = fetch_intent(&tx, action_id)?.ok_or_else(|| {
                StoreError::InvalidInput(format!("unknown action_id: {action_id}"))
            })?;
            if refusal.account != intent.account {
                return Err(StoreError::InvalidInput(format!(
                    "refusal account '{}' does not match intent account '{}'",
                    refusal.account, intent.account
                )));
            }
            let latest_state = fetch_latest_state(&tx, action_id)?.ok_or_else(|| {
                StoreError::InvalidInput(format!(
                    "action '{action_id}' has no prior lifecycle event"
                ))
            })?;
            validate_transition(latest_state, ActionState::Refused)?;
            Some(intent.action_class)
        } else {
            refusal.action_class
        };

        tx.execute(
            "INSERT INTO action_events
                (action_id, action_class, state,
                 initiator, agent, executor, author, reviewer,
                 account, grant_id,
                 preview_digest, read_back_confirmation, outcome,
                 refusal_reason, refusal_source, refusal_age_ms,
                 occurred_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL, NULL, NULL, ?11, ?12, ?13, ?14)",
            params![
                refusal.action_id,
                action_class.map(ActionClass::as_str),
                ActionState::Refused.as_str(),
                refusal.actors.initiator,
                refusal.actors.agent,
                refusal.actors.executor,
                refusal.actors.author,
                refusal.actors.reviewer,
                refusal.account,
                refusal.grant_id,
                refusal.refusal.reason,
                refusal.refusal.source,
                refusal.refusal.age_ms,
                refusal.occurred_at_ms,
            ],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(seq)
    }

    /// List all immutable action intents ordered by creation time and ID.
    pub fn list_action_intents(&self) -> Result<Vec<ActionIntent>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, idempotency_key, action_class,
                    initiator, agent, executor, author, reviewer,
                    account, grant_id, payload, created_at_ms
               FROM action_intents
              ORDER BY created_at_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], map_action_intent)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Fetch a single immutable action intent by `action_id`.
    pub fn get_action_intent(&self, action_id: &str) -> Result<Option<ActionIntent>, StoreError> {
        fetch_intent(&self.conn, action_id)
    }

    /// List append-only action events strictly in monotonic `seq ASC` order,
    /// optionally filtered to a single `action_id`.
    pub fn list_action_events(
        &self,
        action_id: Option<&str>,
    ) -> Result<Vec<ActionEvent>, StoreError> {
        if let Some(id) = action_id {
            let mut stmt = self.conn.prepare(
                "SELECT seq, action_id, action_class, state,
                        initiator, agent, executor, author, reviewer,
                        account, grant_id,
                        preview_digest, read_back_confirmation, outcome,
                        refusal_reason, refusal_source, refusal_age_ms,
                        occurred_at_ms
                   FROM action_events
                  WHERE action_id = ?1
                  ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([id], map_action_event)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT seq, action_id, action_class, state,
                        initiator, agent, executor, author, reviewer,
                        account, grant_id,
                        preview_digest, read_back_confirmation, outcome,
                        refusal_reason, refusal_source, refusal_age_ms,
                        occurred_at_ms
                   FROM action_events
                  ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([], map_action_event)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
    }

    /// Reconstruct current action state for `action_id` from `action_intents`
    /// and its ordered `action_events` without reading derived views.
    pub fn get_action_state(&self, action_id: &str) -> Result<Option<ActionSummary>, StoreError> {
        let Some(intent) = self.get_action_intent(action_id)? else {
            return Ok(None);
        };
        let events = self.list_action_events(Some(action_id))?;
        let Some(latest) = events.last() else {
            return Ok(None);
        };

        let latest_preview_digest = events.iter().rev().find_map(|e| e.preview_digest.clone());
        let latest_read_back_confirmation = events
            .iter()
            .rev()
            .find_map(|e| e.read_back_confirmation.clone());
        let latest_outcome = events.iter().rev().find_map(|e| e.outcome.clone());
        let latest_refusal = events.iter().rev().find_map(|e| e.refusal.clone());

        Ok(Some(ActionSummary {
            intent,
            current_state: latest.state,
            latest_seq: latest.seq,
            latest_preview_digest,
            latest_read_back_confirmation,
            latest_outcome,
            latest_refusal,
            event_count: events.len(),
        }))
    }

    /// List `refused` events in monotonic `seq ASC` order, optionally filtered
    /// by `action_id`.
    pub fn list_refusals(&self, action_id: Option<&str>) -> Result<Vec<ActionEvent>, StoreError> {
        if let Some(id) = action_id {
            let mut stmt = self.conn.prepare(
                "SELECT seq, action_id, action_class, state,
                        initiator, agent, executor, author, reviewer,
                        account, grant_id,
                        preview_digest, read_back_confirmation, outcome,
                        refusal_reason, refusal_source, refusal_age_ms,
                        occurred_at_ms
                   FROM action_events
                  WHERE state = 'refused' AND action_id = ?1
                  ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([id], map_action_event)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT seq, action_id, action_class, state,
                        initiator, agent, executor, author, reviewer,
                        account, grant_id,
                        preview_digest, read_back_confirmation, outcome,
                        refusal_reason, refusal_source, refusal_age_ms,
                        occurred_at_ms
                   FROM action_events
                  WHERE state = 'refused'
                  ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([], map_action_event)?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)
        }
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

fn validate_non_empty(field: &str, value: &str) -> Result<(), StoreError> {
    if value.trim().is_empty() {
        return Err(StoreError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    Ok(())
}

fn validate_optional_non_empty(field: &str, value: Option<&str>) -> Result<(), StoreError> {
    if let Some(v) = value
        && v.trim().is_empty()
    {
        return Err(StoreError::InvalidInput(format!(
            "{field} must not be blank when provided"
        )));
    }
    Ok(())
}

fn validate_actors(actors: &ActorAttribution) -> Result<(), StoreError> {
    validate_non_empty("initiator", &actors.initiator)?;
    validate_optional_non_empty("agent", actors.agent.as_deref())?;
    validate_optional_non_empty("executor", actors.executor.as_deref())?;
    validate_optional_non_empty("author", actors.author.as_deref())?;
    validate_optional_non_empty("reviewer", actors.reviewer.as_deref())?;
    Ok(())
}

fn validate_grant(action_class: ActionClass, grant_id: Option<&str>) -> Result<(), StoreError> {
    if action_class.requires_grant() {
        match grant_id {
            Some(id) if !id.trim().is_empty() => Ok(()),
            _ => Err(StoreError::InvalidInput(format!(
                "action class {action_class} requires a non-empty grant_id"
            ))),
        }
    } else {
        validate_optional_non_empty("grant_id", grant_id)
    }
}

fn validate_refusal(refusal: &RefusalDetails) -> Result<(), StoreError> {
    validate_non_empty("refusal_reason", &refusal.reason)?;
    validate_non_empty("refusal_source", &refusal.source)?;
    if refusal.age_ms < 0 {
        return Err(StoreError::InvalidInput(
            "refusal_age_ms must be non-negative".to_owned(),
        ));
    }
    Ok(())
}

fn validate_transition(from: ActionState, to: ActionState) -> Result<(), StoreError> {
    if from.is_terminal() {
        return Err(StoreError::InvalidInput(format!(
            "cannot transition from terminal state '{from}' to '{to}'"
        )));
    }

    let allowed = matches!(
        (from, to),
        (
            ActionState::Drafted,
            ActionState::Previewed | ActionState::Superseded | ActionState::Refused
        ) | (
            ActionState::Previewed,
            ActionState::Previewed
                | ActionState::Approved
                | ActionState::Superseded
                | ActionState::Refused
        ) | (
            ActionState::Approved,
            ActionState::Sending | ActionState::Superseded | ActionState::Refused
        ) | (
            ActionState::Sending,
            ActionState::Confirmed | ActionState::Unconfirmed | ActionState::Refused
        ) | (ActionState::Unconfirmed, ActionState::ReadBack)
            | (
                ActionState::ReadBack,
                ActionState::Confirmed
                    | ActionState::Sending
                    | ActionState::Superseded
                    | ActionState::Refused
            )
    );

    if !allowed {
        return Err(StoreError::InvalidInput(format!(
            "invalid action state transition from '{from}' to '{to}'"
        )));
    }
    Ok(())
}

fn fetch_intent(conn: &Connection, action_id: &str) -> Result<Option<ActionIntent>, StoreError> {
    conn.query_row(
        "SELECT id, idempotency_key, action_class,
                initiator, agent, executor, author, reviewer,
                account, grant_id, payload, created_at_ms
           FROM action_intents
          WHERE id = ?1",
        [action_id],
        map_action_intent,
    )
    .optional()
    .map_err(StoreError::from)
}

fn fetch_latest_state(
    conn: &Connection,
    action_id: &str,
) -> Result<Option<ActionState>, StoreError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT state
               FROM action_events
              WHERE action_id = ?1
              ORDER BY seq DESC
              LIMIT 1",
            [action_id],
            |row| row.get(0),
        )
        .optional()?;
    match raw {
        Some(value) => ActionState::parse(&value).map(Some).ok_or_else(|| {
            StoreError::InvalidInput(format!("stored invalid action state '{value}'"))
        }),
        None => Ok(None),
    }
}

fn fetch_latest_preview_digest(
    conn: &Connection,
    action_id: &str,
) -> Result<Option<String>, StoreError> {
    conn.query_row(
        "SELECT preview_digest
           FROM action_events
          WHERE action_id = ?1
            AND state = 'previewed'
            AND preview_digest IS NOT NULL
          ORDER BY seq DESC
          LIMIT 1",
        [action_id],
        |row| row.get(0),
    )
    .optional()
    .map_err(StoreError::from)
}

fn parse_sql_action_class(col: usize, raw: String) -> rusqlite::Result<ActionClass> {
    ActionClass::parse(&raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            col,
            rusqlite::types::Type::Text,
            format!("invalid action_class '{raw}'").into(),
        )
    })
}

fn parse_sql_action_state(col: usize, raw: String) -> rusqlite::Result<ActionState> {
    ActionState::parse(&raw).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            col,
            rusqlite::types::Type::Text,
            format!("invalid action state '{raw}'").into(),
        )
    })
}

fn map_action_intent(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActionIntent> {
    let raw_class: String = row.get(2)?;
    let action_class = parse_sql_action_class(2, raw_class)?;
    Ok(ActionIntent {
        id: row.get(0)?,
        idempotency_key: row.get(1)?,
        action_class,
        actors: ActorAttribution {
            initiator: row.get(3)?,
            agent: row.get(4)?,
            executor: row.get(5)?,
            author: row.get(6)?,
            reviewer: row.get(7)?,
        },
        account: row.get(8)?,
        grant_id: row.get(9)?,
        payload: row.get(10)?,
        created_at_ms: row.get(11)?,
    })
}

fn map_action_event(row: &rusqlite::Row<'_>) -> rusqlite::Result<ActionEvent> {
    let raw_class: Option<String> = row.get(2)?;
    let action_class = match raw_class {
        Some(value) => Some(parse_sql_action_class(2, value)?),
        None => None,
    };
    let raw_state: String = row.get(3)?;
    let state = parse_sql_action_state(3, raw_state)?;

    let refusal_reason: Option<String> = row.get(14)?;
    let refusal_source: Option<String> = row.get(15)?;
    let refusal_age_ms: Option<i64> = row.get(16)?;
    let refusal = match (refusal_reason, refusal_source, refusal_age_ms) {
        (Some(reason), Some(source), Some(age_ms)) => Some(RefusalDetails {
            reason,
            source,
            age_ms,
        }),
        _ => None,
    };

    Ok(ActionEvent {
        seq: row.get(0)?,
        action_id: row.get(1)?,
        action_class,
        state,
        actors: ActorAttribution {
            initiator: row.get(4)?,
            agent: row.get(5)?,
            executor: row.get(6)?,
            author: row.get(7)?,
            reviewer: row.get(8)?,
        },
        account: row.get(9)?,
        grant_id: row.get(10)?,
        preview_digest: row.get(11)?,
        read_back_confirmation: row.get(12)?,
        outcome: row.get(13)?,
        refusal,
        occurred_at_ms: row.get(17)?,
    })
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

    fn sample_actors() -> ActorAttribution {
        ActorAttribution {
            initiator: "daniel".to_owned(),
            agent: Some("coder-agent".to_owned()),
            executor: Some("supremal-worker".to_owned()),
            author: Some("coder-agent".to_owned()),
            reviewer: Some("daniel".to_owned()),
        }
    }

    fn sample_intent(
        id: &str,
        action_class: ActionClass,
        grant_id: Option<&str>,
    ) -> NewActionIntent {
        NewActionIntent {
            id: id.to_owned(),
            idempotency_key: format!("idem-{id}"),
            action_class,
            actors: sample_actors(),
            account: "acct-1".to_owned(),
            grant_id: grant_id.map(str::to_owned),
            payload: r#"{"op":"pause_queue"}"#.to_owned(),
            created_at_ms: 100,
        }
    }

    fn sample_event(action_id: &str, state: ActionState, occurred_at_ms: i64) -> NewActionEvent {
        NewActionEvent {
            action_id: action_id.to_owned(),
            state,
            actors: sample_actors(),
            account: "acct-1".to_owned(),
            grant_id: Some("grant-1".to_owned()),
            preview_digest: None,
            read_back_confirmation: None,
            outcome: None,
            refusal: None,
            occurred_at_ms,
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

        let preview_digest = sha256_hex(br#"{"op":"pause_queue"}"#);
        store
            .create_action_intent(&sample_intent("act-1", ActionClass::A1, Some("grant-1")))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(preview_digest.clone()),
                ..sample_event("act-1", ActionState::Previewed, 101)
            })
            .unwrap();
        store
            .append_action_event(&sample_event("act-1", ActionState::Approved, 102))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(preview_digest),
                ..sample_event("act-1", ActionState::Sending, 103)
            })
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                outcome: Some("queue paused".to_owned()),
                ..sample_event("act-1", ActionState::Confirmed, 104)
            })
            .unwrap();

        let intents_before = store.list_action_intents().unwrap();
        let events_before = store.list_action_events(None).unwrap();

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
        assert_eq!(store.list_action_intents().unwrap(), intents_before);
        assert_eq!(store.list_action_events(None).unwrap(), events_before);

        let meta2 = store.rebuild_views(1, projector).unwrap();
        let rows2 = store.list_view_records(RecordKind::Proposal).unwrap();

        assert_eq!(meta1, meta2);
        assert_eq!(rows1, rows2);
        assert_eq!(store.list_action_intents().unwrap(), intents_before);
        assert_eq!(store.list_action_events(None).unwrap(), events_before);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn immutability_triggers_block_update_and_delete_on_action_tables() {
        let db = temp_db("triggers");
        let mut store = SqliteStore::open(&db).unwrap();
        let seq = store
            .create_action_intent(&sample_intent(
                "act-immut",
                ActionClass::A1,
                Some("grant-1"),
            ))
            .unwrap();

        let err = store
            .conn
            .execute(
                "UPDATE action_intents SET payload = '{}' WHERE id = 'act-immut'",
                [],
            )
            .unwrap_err();
        assert!(err.to_string().contains("UPDATE is forbidden"), "got {err}");

        let err = store
            .conn
            .execute("DELETE FROM action_intents WHERE id = 'act-immut'", [])
            .unwrap_err();
        assert!(err.to_string().contains("DELETE is forbidden"), "got {err}");

        let err = store
            .conn
            .execute(
                "UPDATE action_events SET state = 'confirmed' WHERE seq = ?1",
                [seq],
            )
            .unwrap_err();
        assert!(err.to_string().contains("UPDATE is forbidden"), "got {err}");

        let err = store
            .conn
            .execute("DELETE FROM action_events WHERE seq = ?1", [seq])
            .unwrap_err();
        assert!(err.to_string().contains("DELETE is forbidden"), "got {err}");

        assert_eq!(store.list_action_intents().unwrap().len(), 1);
        assert_eq!(
            store.list_action_events(Some("act-immut")).unwrap().len(),
            1
        );

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn enforces_actor_attribution_and_grant_requirements() {
        let db = temp_db("attribution-grants");
        let mut store = SqliteStore::open(&db).unwrap();

        // A0 is allowed without a grant.
        store
            .create_action_intent(&sample_intent("act-a0", ActionClass::A0, None))
            .unwrap();

        // A1, A2, A3 must have a non-empty grant_id.
        for (idx, class) in [ActionClass::A1, ActionClass::A2, ActionClass::A3]
            .into_iter()
            .enumerate()
        {
            let err = store
                .create_action_intent(&sample_intent(&format!("no-grant-{idx}"), class, None))
                .unwrap_err();
            assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");

            let err = store
                .create_action_intent(&sample_intent(
                    &format!("blank-grant-{idx}"),
                    class,
                    Some("   "),
                ))
                .unwrap_err();
            assert!(matches!(err, StoreError::InvalidInput(_)), "got {err:?}");
        }

        // Empty account rejected.
        let mut empty_acct = sample_intent("empty-acct", ActionClass::A0, None);
        empty_acct.account = "  ".to_owned();
        assert!(matches!(
            store.create_action_intent(&empty_acct).unwrap_err(),
            StoreError::InvalidInput(_)
        ));

        // Empty initiator rejected.
        let mut empty_init = sample_intent("empty-init", ActionClass::A0, None);
        empty_init.actors.initiator = String::new();
        assert!(matches!(
            store.create_action_intent(&empty_init).unwrap_err(),
            StoreError::InvalidInput(_)
        ));

        // Blank optional actor role rejected.
        let mut blank_agent = sample_intent("blank-agent", ActionClass::A0, None);
        blank_agent.actors.agent = Some(" ".to_owned());
        assert!(matches!(
            store.create_action_intent(&blank_agent).unwrap_err(),
            StoreError::InvalidInput(_)
        ));

        // Separated actor roles are preserved faithfully.
        let intent = store.get_action_intent("act-a0").unwrap().unwrap();
        assert_eq!(intent.actors.initiator, "daniel");
        assert_eq!(intent.actors.agent.as_deref(), Some("coder-agent"));
        assert_eq!(intent.actors.executor.as_deref(), Some("supremal-worker"));
        assert_eq!(intent.actors.author.as_deref(), Some("coder-agent"));
        assert_eq!(intent.actors.reviewer.as_deref(), Some("daniel"));

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn enforces_preview_digest_matching_on_sending() {
        let db = temp_db("preview-digest");
        let mut store = SqliteStore::open(&db).unwrap();
        store
            .create_action_intent(&sample_intent("act-prev", ActionClass::A2, Some("grant-2")))
            .unwrap();

        // Non-SHA256 preview_digest rejected.
        let err = store
            .append_action_event(&NewActionEvent {
                preview_digest: Some("not-a-sha256".to_owned()),
                ..sample_event("act-prev", ActionState::Previewed, 101)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        let digest_v1 = sha256_hex(b"preview-v1");
        let digest_v2 = sha256_hex(b"preview-v2");
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest_v1.clone()),
                ..sample_event("act-prev", ActionState::Previewed, 102)
            })
            .unwrap();
        // Re-preview updates the latest expected digest.
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest_v2.clone()),
                ..sample_event("act-prev", ActionState::Previewed, 103)
            })
            .unwrap();
        store
            .append_action_event(&sample_event("act-prev", ActionState::Approved, 104))
            .unwrap();

        // Sending with stale or missing digest is rejected.
        let err = store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest_v1),
                ..sample_event("act-prev", ActionState::Sending, 105)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        let err = store
            .append_action_event(&sample_event("act-prev", ActionState::Sending, 105))
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        // Sending with latest preview digest succeeds.
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest_v2.clone()),
                ..sample_event("act-prev", ActionState::Sending, 106)
            })
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                outcome: Some("pushed".to_owned()),
                ..sample_event("act-prev", ActionState::Confirmed, 107)
            })
            .unwrap();

        let summary = store.get_action_state("act-prev").unwrap().unwrap();
        assert_eq!(summary.current_state, ActionState::Confirmed);
        assert_eq!(
            summary.latest_preview_digest.as_deref(),
            Some(digest_v2.as_str())
        );
        assert_eq!(summary.latest_outcome.as_deref(), Some("pushed"));
        assert_eq!(summary.event_count, 6);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn enforces_read_back_confirmation_before_retry_or_confirm() {
        let db = temp_db("read-back");
        let mut store = SqliteStore::open(&db).unwrap();
        let digest = sha256_hex(b"push-branch");

        store
            .create_action_intent(&sample_intent("act-rb", ActionClass::A2, Some("grant-2")))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest.clone()),
                ..sample_event("act-rb", ActionState::Previewed, 101)
            })
            .unwrap();
        store
            .append_action_event(&sample_event("act-rb", ActionState::Approved, 102))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest.clone()),
                ..sample_event("act-rb", ActionState::Sending, 103)
            })
            .unwrap();
        store
            .append_action_event(&sample_event("act-rb", ActionState::Unconfirmed, 104))
            .unwrap();

        // Direct retry (unconfirmed -> sending) is rejected without read_back.
        let err = store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest.clone()),
                ..sample_event("act-rb", ActionState::Sending, 105)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        // Direct confirm (unconfirmed -> confirmed) is rejected without read_back.
        let err = store
            .append_action_event(&sample_event("act-rb", ActionState::Confirmed, 105))
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        // read_back without confirmation payload is rejected.
        let err = store
            .append_action_event(&sample_event("act-rb", ActionState::ReadBack, 105))
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        // Record host read-back establishing nothing happened, then retry and confirm.
        store
            .append_action_event(&NewActionEvent {
                read_back_confirmation: Some("host ref unchanged at abc123".to_owned()),
                ..sample_event("act-rb", ActionState::ReadBack, 106)
            })
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest),
                ..sample_event("act-rb", ActionState::Sending, 107)
            })
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                outcome: Some("confirmed after retry".to_owned()),
                ..sample_event("act-rb", ActionState::Confirmed, 108)
            })
            .unwrap();

        let summary = store.get_action_state("act-rb").unwrap().unwrap();
        assert_eq!(summary.current_state, ActionState::Confirmed);
        assert_eq!(
            summary.latest_read_back_confirmation.as_deref(),
            Some("host ref unchanged at abc123")
        );

        // No further transitions allowed after terminal state.
        let err = store
            .append_action_event(&sample_event("act-rb", ActionState::Superseded, 109))
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn records_and_queries_intent_and_standalone_refusals() {
        let db = temp_db("refusals");
        let mut store = SqliteStore::open(&db).unwrap();

        // Standalone pre-intent refusal (e.g., missing grant on A2 action).
        let standalone_seq = store
            .record_refusal(&NewRefusal {
                action_id: None,
                action_class: Some(ActionClass::A2),
                actors: sample_actors(),
                account: "acct-1".to_owned(),
                grant_id: None,
                refusal: RefusalDetails {
                    reason: "missing grant for A2 push".to_owned(),
                    source: "policy-engine".to_owned(),
                    age_ms: 42,
                },
                occurred_at_ms: 200,
            })
            .unwrap();

        // Intent-linked refusal (e.g., head revision changed after preview).
        let digest = sha256_hex(b"preview-before-head-move");
        store
            .create_action_intent(&sample_intent("act-ref", ActionClass::A2, Some("grant-2")))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest),
                ..sample_event("act-ref", ActionState::Previewed, 201)
            })
            .unwrap();
        let intent_refusal_seq = store
            .record_refusal(&NewRefusal {
                action_id: Some("act-ref".to_owned()),
                action_class: Some(ActionClass::A2),
                actors: sample_actors(),
                account: "acct-1".to_owned(),
                grant_id: Some("grant-2".to_owned()),
                refusal: RefusalDetails {
                    reason: "head revision moved before send".to_owned(),
                    source: "github-head-check".to_owned(),
                    age_ms: 15,
                },
                occurred_at_ms: 202,
            })
            .unwrap();

        // Negative refusal_age_ms rejected.
        let err = store
            .record_refusal(&NewRefusal {
                action_id: None,
                action_class: Some(ActionClass::A1),
                actors: sample_actors(),
                account: "acct-1".to_owned(),
                grant_id: None,
                refusal: RefusalDetails {
                    reason: "bad age".to_owned(),
                    source: "policy".to_owned(),
                    age_ms: -1,
                },
                occurred_at_ms: 203,
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        let all_refusals = store.list_refusals(None).unwrap();
        assert_eq!(all_refusals.len(), 2);
        assert_eq!(all_refusals[0].seq, standalone_seq);
        assert_eq!(all_refusals[0].action_id, None);
        assert_eq!(
            all_refusals[0].refusal.as_ref().unwrap(),
            &RefusalDetails {
                reason: "missing grant for A2 push".to_owned(),
                source: "policy-engine".to_owned(),
                age_ms: 42,
            }
        );

        let filtered = store.list_refusals(Some("act-ref")).unwrap();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].seq, intent_refusal_seq);

        let summary = store.get_action_state("act-ref").unwrap().unwrap();
        assert_eq!(summary.current_state, ActionState::Refused);
        assert_eq!(
            summary.latest_refusal.as_ref().unwrap().reason,
            "head revision moved before send"
        );

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn migrates_v1_database_with_backup_and_preserves_actions() {
        let db = temp_db("migrate-v1-v2");
        {
            // Seed a genuine v1 schema database with an existing action row.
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
                INSERT INTO actions
                    (id, idempotency_key, action_class, state, actor, account, grant_id, payload, outcome, created_at_ms, updated_at_ms)
                VALUES
                    ('legacy-1', 'idem-legacy-1', 'A1', 'confirmed', 'daniel', 'acct-1', 'grant-legacy', '{"op":"label"}', 'ok', 50, 55);
                INSERT INTO schema_migrations (version) VALUES (1);
                PRAGMA user_version = 1;
                "#,
            )
            .unwrap();
        }

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(CURRENT_SCHEMA_VERSION, 4);

        // Pre-migration backup must exist.
        let backup = backup_path_for(&db, 1);
        assert!(backup.exists(), "expected backup at {}", backup.display());

        // Legacy v1 row must be preserved as intent + event.
        let intent = store.get_action_intent("legacy-1").unwrap().unwrap();
        assert_eq!(intent.idempotency_key, "idem-legacy-1");
        assert_eq!(intent.action_class, ActionClass::A1);
        assert_eq!(intent.actors.initiator, "daniel");
        assert_eq!(intent.account, "acct-1");
        assert_eq!(intent.grant_id.as_deref(), Some("grant-legacy"));

        let summary = store.get_action_state("legacy-1").unwrap().unwrap();
        assert_eq!(summary.current_state, ActionState::Confirmed);
        assert_eq!(summary.latest_outcome.as_deref(), Some("ok"));

        // Immutability triggers must be active on migrated rows.
        let err = store
            .conn
            .execute("DELETE FROM action_intents WHERE id = 'legacy-1'", [])
            .unwrap_err();
        assert!(err.to_string().contains("DELETE is forbidden"));

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn rejects_invalid_state_transitions_and_ambiguous_accounts() {
        let db = temp_db("transitions");
        let mut store = SqliteStore::open(&db).unwrap();
        let digest = sha256_hex(b"preview-body");

        // Unknown action_id is rejected.
        let err = store
            .append_action_event(&sample_event("missing-action", ActionState::Previewed, 100))
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        store
            .create_action_intent(&sample_intent("act-tr", ActionClass::A1, Some("grant-1")))
            .unwrap();

        // Skipping previewed/approved to go straight to sending is rejected.
        let err = store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest.clone()),
                ..sample_event("act-tr", ActionState::Sending, 101)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        // Cross-account event is rejected.
        let err = store
            .append_action_event(&NewActionEvent {
                account: "other-account".to_owned(),
                preview_digest: Some(digest.clone()),
                ..sample_event("act-tr", ActionState::Previewed, 102)
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)));

        // Valid progression through unconfirmed -> read_back -> confirmed.
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest.clone()),
                ..sample_event("act-tr", ActionState::Previewed, 103)
            })
            .unwrap();
        store
            .append_action_event(&sample_event("act-tr", ActionState::Approved, 104))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                preview_digest: Some(digest),
                ..sample_event("act-tr", ActionState::Sending, 105)
            })
            .unwrap();
        store
            .append_action_event(&sample_event("act-tr", ActionState::Unconfirmed, 106))
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                read_back_confirmation: Some("host already applied change".to_owned()),
                ..sample_event("act-tr", ActionState::ReadBack, 107)
            })
            .unwrap();
        store
            .append_action_event(&NewActionEvent {
                outcome: Some("confirmed via read-back".to_owned()),
                ..sample_event("act-tr", ActionState::Confirmed, 108)
            })
            .unwrap();

        let events = store.list_action_events(Some("act-tr")).unwrap();
        assert_eq!(
            events.iter().map(|e| e.state).collect::<Vec<_>>(),
            vec![
                ActionState::Drafted,
                ActionState::Previewed,
                ActionState::Approved,
                ActionState::Sending,
                ActionState::Unconfirmed,
                ActionState::ReadBack,
                ActionState::Confirmed,
            ]
        );
        // Monotonic seq ordering.
        assert!(events.windows(2).all(|w| w[0].seq < w[1].seq));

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
