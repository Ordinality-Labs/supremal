use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use forge_core::action::{ActorRole, validate_automation_resume};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};

use crate::{ActionRecord, NewActionLogEntry, QueuePauseUpdate, SqliteStore, StoreError};

/// Held only through local dispatch, never while waiting for a host response.
pub struct AutomationFence(File);

impl Drop for AutomationFence {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[derive(Debug, Default)]
pub struct StopStoreSummary {
    pub revoked_grants: usize,
    pub revoked_claims: usize,
    pub revoked_delegations: usize,
}

fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let path = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let mut name = path.into_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn marker(path: &Path) -> PathBuf {
    sidecar(path, ".stopped")
}

fn open_fence(path: &Path) -> Result<File, StoreError> {
    Ok(OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(sidecar(path, ".dispatch.lock"))?)
}

#[allow(clippy::disallowed_methods)]
fn exclusive_fence(path: &Path) -> Result<AutomationFence, StoreError> {
    let file = open_fence(path)?;
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(AutomationFence(file)),
            Err(TryLockError::Error(error)) => return Err(error.into()),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(TryLockError::WouldBlock) => return Err(StoreError::DispatchBusy),
        }
    }
}

fn set_marker(path: &Path, at_ms: i64, operator: &str, reason: &str) -> Result<(), StoreError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let path = marker(path);
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&path)?;
    file.write_all(
        serde_json::json!([at_ms, operator, reason])
            .to_string()
            .as_bytes(),
    )?;
    file.sync_all()?;
    #[cfg(unix)]
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

fn persist_marker(conn: &mut Connection, path: &Path) -> Result<(), StoreError> {
    let data = fs::read(marker(path))?;
    let (at_ms, operator, reason): (_, String, String) = serde_json::from_slice(&data)
        .unwrap_or_else(|_| {
            (
                0,
                "local operator".to_owned(),
                "automation stopped".to_owned(),
            )
        });
    persist_stop(conn, at_ms, &operator, &reason)?;
    Ok(())
}

fn persist_stop(
    conn: &mut Connection,
    at_ms: i64,
    operator: &str,
    reason: &str,
) -> Result<StopStoreSummary, StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let schema_version = crate::migrations::read_user_version(&tx)?;
    tx.execute(
        "UPDATE automation_state SET generation = generation + (stopped = 0),
            stopped = 1, stopped_at_ms = ?1, stopped_by = ?2, reason = ?3,
            claim_seq = MAX(claim_seq, COALESCE((SELECT MAX(seq) FROM observations), 0))
            WHERE singleton = 1",
        params![at_ms, operator, reason],
    )?;
    let revoked_grants = tx.execute("DELETE FROM action_grants", [])?;
    let revoked_claims = tx.execute("DELETE FROM view_claims", [])?
        + tx.execute(
            "UPDATE claims SET expires_at_ms = ?1 WHERE expires_at_ms > ?2",
            params![i64::MIN, at_ms],
        )?;
    let revoked_delegations =
        if schema_version >= crate::migrations::DELEGATION_REVOCATION_SCHEMA_VERSION {
            tx.execute(
                "UPDATE delegations SET revoked_at_ms = ?1, revoked_reason = ?2
                 WHERE revoked_at_ms IS NULL AND expires_at_ms > ?1",
                params![at_ms, reason],
            )?
        } else {
            tx.execute(
                "UPDATE delegations SET expires_at_ms = ?1 WHERE expires_at_ms > ?2",
                params![i64::MIN, at_ms],
            )?
        };
    tx.execute(
        "INSERT INTO action_log (action_id, idempotency_key, event_kind, state, initiator,
            agent, executor, account, grant_id, detail, created_at_ms)
         SELECT a.id, a.idempotency_key, 'automation_stopped',
            CASE WHEN a.state IN ('drafted', 'previewed') THEN 'refused'
                 WHEN a.state = 'approved' THEN 'superseded' ELSE a.state END,
            COALESCE(l.initiator, a.actor), l.agent, COALESCE(l.executor, ?2),
            a.account, a.grant_id, ?3, ?1
         FROM actions a LEFT JOIN action_log l ON l.seq = (
            SELECT MIN(seq) FROM action_log WHERE action_id = a.id
         )
         WHERE a.state IN ('drafted', 'previewed', 'approved', 'not_sent', 'sending', 'unconfirmed')
           AND NOT EXISTS (SELECT 1 FROM action_log WHERE action_id = a.id AND event_kind = 'automation_stopped')",
        params![at_ms, operator, reason],
    )?;
    tx.execute(
        "UPDATE actions SET state = CASE WHEN state IN ('drafted', 'previewed') THEN 'refused'
                        ELSE 'superseded' END, outcome = ?2, updated_at_ms = ?1
         WHERE state IN ('drafted', 'previewed', 'approved')",
        params![at_ms, reason],
    )?;
    tx.commit()?;
    Ok(StopStoreSummary {
        revoked_grants,
        revoked_claims,
        revoked_delegations,
    })
}

pub(crate) fn claim_is_current(
    conn: &Connection,
    path: &Path,
    seq: i64,
) -> Result<bool, StoreError> {
    Ok(!marker(path).try_exists()?
        && conn.query_row(
            "SELECT NOT stopped AND ?1 > claim_seq FROM automation_state WHERE singleton = 1",
            [seq],
            |row| row.get(0),
        )?)
}

pub(crate) fn is_stopped(conn: &Connection, path: &Path) -> Result<bool, StoreError> {
    Ok(marker(path).try_exists()?
        || conn.query_row(
            "SELECT stopped FROM automation_state WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?)
}

impl SqliteStore {
    pub fn new_action_id(&self) -> Result<String, StoreError> {
        Ok(self
            .conn
            .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?)
    }

    pub fn is_automation_stopped(&self) -> Result<bool, StoreError> {
        is_stopped(&self.conn, &self.path)
    }

    pub fn automation_generation(&self) -> Result<i64, StoreError> {
        Ok(self.conn.query_row(
            "SELECT generation FROM automation_state WHERE singleton = 1",
            [],
            |row| row.get(0),
        )?)
    }

    pub fn automation_fence(&self, generation: i64) -> Result<AutomationFence, StoreError> {
        let file = open_fence(&self.path)?;
        match file.try_lock_shared() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StoreError::AutomationStopped),
            Err(TryLockError::Error(err)) => return Err(err.into()),
        }
        if self.is_automation_stopped()? || self.automation_generation()? != generation {
            return Err(StoreError::AutomationStopped);
        }
        Ok(AutomationFence(file))
    }

    /// Latch first, then synchronize with local dispatch. SQLite's own short
    /// writer lock serializes the revocation with an already-open service.
    /// The nested result distinguishes a durable latch from deferred cleanup.
    pub fn stop_at_path(
        path: &Path,
        at_ms: i64,
        operator: &str,
        reason: &str,
    ) -> Result<Result<StopStoreSummary, StoreError>, StoreError> {
        if !path.is_file() {
            return Err(StoreError::InvalidInput(format!(
                "automation database does not exist or is not a file: {}",
                path.display()
            )));
        }
        set_marker(path, at_ms, operator, reason)?;
        let _fence = exclusive_fence(path)?;
        // A concurrent resume may have cleared the first marker.
        set_marker(path, at_ms, operator, reason)?;
        Ok(Self::stop_connection(path)
            .and_then(|mut conn| persist_stop(&mut conn, at_ms, operator, reason)))
    }

    pub fn open_stop_report(path: &Path) -> Result<Self, StoreError> {
        Ok(Self {
            conn: Self::stop_connection(path)?,
            path: path.to_owned(),
            _writer_lock: None,
        })
    }

    pub fn writer_is_open(&self) -> Result<bool, StoreError> {
        match crate::WriterLock::acquire(&self.path) {
            Ok(_) => Ok(false),
            Err(StoreError::WriterLocked { .. }) => Ok(true),
            Err(error) => Err(error),
        }
    }

    pub fn record_stop_read_back(
        &mut self,
        action: &ActionRecord,
        state: &str,
        now_ms: i64,
        queue: Option<QueuePauseUpdate<'_>>,
    ) -> Result<(), StoreError> {
        if !self.is_automation_stopped()? {
            return Ok(());
        }
        let original = self.list_action_log(&action.id)?.into_iter().next();
        let detail = if state == "confirmed" {
            "effect confirmed by stop read-back"
        } else {
            "effect absent on stop read-back"
        };
        let entry = NewActionLogEntry {
            action_id: action.id.clone(),
            idempotency_key: action.idempotency_key.clone(),
            event_kind: "stop_read_back".to_owned(),
            state: state.to_owned(),
            initiator: original
                .as_ref()
                .map_or_else(|| action.actor.clone(), |log| log.entry.initiator.clone()),
            agent: original.as_ref().and_then(|log| log.entry.agent.clone()),
            executor: original
                .map_or_else(|| "local operator".to_owned(), |log| log.entry.executor),
            account: action.account.clone(),
            grant_id: action.grant_id.clone(),
            detail: detail.to_owned(),
            created_at_ms: now_ms,
        };
        match queue {
            Some(update) => self.update_action_state_and_queue_pause(
                &action.state,
                Some(detail),
                &entry,
                update,
            ),
            None => self.update_action_state(&action.state, Some(detail), &entry),
        }
    }

    fn stop_connection(path: &Path) -> Result<Connection, StoreError> {
        Self::descriptor().validate()?;
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
        conn.busy_timeout(Duration::from_millis(25))?;
        let found = crate::migrations::read_user_version(&conn)?;
        if found > crate::CURRENT_SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found,
                supported: crate::CURRENT_SCHEMA_VERSION,
            });
        }
        Ok(conn)
    }

    pub(crate) fn finish_pending_stop(&mut self) -> Result<(), StoreError> {
        if marker(&self.path).try_exists()? {
            let _fence = exclusive_fence(&self.path)?;
            if marker(&self.path).try_exists()?
                && !self.conn.query_row(
                    "SELECT stopped FROM automation_state WHERE singleton = 1",
                    [],
                    |row| row.get::<_, bool>(0),
                )?
            {
                persist_marker(&mut self.conn, &self.path)?;
            }
        }
        Ok(())
    }

    /// Use the bounded control connection for a current store. A latched
    /// legacy store needs the normal writer open to migrate and revoke first.
    pub fn resume_at_path(path: &Path, role: ActorRole) -> Result<(), StoreError> {
        require_human_resume(role)?;
        let mut store = Self::open_stop_report(path)?;
        if store.schema_version()? < crate::CURRENT_SCHEMA_VERSION {
            if !marker(path).try_exists()? {
                return Ok(());
            }
            drop(store);
            store = Self::open(path)?;
        }
        store.resume_automation(role)
    }

    /// The caller must authenticate the local operator before invoking this.
    pub fn resume_automation(&mut self, role: ActorRole) -> Result<(), StoreError> {
        require_human_resume(role)?;
        let _fence = exclusive_fence(&self.path)?;
        if self.is_automation_stopped()? {
            // Finish any deferred cleanup before reopening the fence.
            if !self.conn.query_row(
                "SELECT stopped FROM automation_state WHERE singleton = 1",
                [],
                |row| row.get::<_, bool>(0),
            )? {
                persist_marker(&mut self.conn, &self.path)?;
            }
            self.conn.execute(
                "UPDATE automation_state SET stopped = 0 WHERE singleton = 1",
                [],
            )?;
            if let Err(error) = fs::remove_file(marker(&self.path))
                && error.kind() != ErrorKind::NotFound
            {
                return Err(error.into());
            }
        }
        Ok(())
    }
}

fn require_human_resume(role: ActorRole) -> Result<(), StoreError> {
    validate_automation_resume(role)
        .map_err(|_| StoreError::InvalidInput("a person must resume automation".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DerivedRecord, ObservationInput, RecordKind};

    #[test]
    fn human_can_resume_without_releasing_the_service_writer() {
        let db = crate::tests::temp_db("resume-service-writer");
        let store = SqliteStore::open_for_test(&db).unwrap();
        SqliteStore::stop_at_path(&db, 42, "operator", "test")
            .unwrap()
            .unwrap();
        assert!(SqliteStore::resume_at_path(&db, ActorRole::Agent).is_err());
        assert!(store.is_automation_stopped().unwrap());
        SqliteStore::resume_at_path(&db, ActorRole::Human).unwrap();
        assert!(!store.is_automation_stopped().unwrap());
        drop(store);
        let _ = fs::remove_file(sidecar(&db, ".dispatch.lock"));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn human_can_resume_a_latched_v5_store_and_revoke_old_grants() {
        let db = crate::tests::temp_db("resume-v5");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=5 {
            crate::migrations::apply_migration(&mut conn, version).unwrap();
        }
        conn.execute(
            "INSERT INTO action_grants (id, actor, repository, max_class, kinds, expires_at_ms,
                rate_limit_count, rate_limit_window_ms, issued_by, created_at_ms)
             VALUES ('old', 'agent', 'owner/repo', 'A1', '[]', 100, 1, 100, 'operator', 1)",
            [],
        )
        .unwrap();
        drop(conn);

        assert!(
            SqliteStore::stop_at_path(&db, 42, "operator", "legacy")
                .unwrap()
                .is_err()
        );
        assert!(marker(&db).exists());
        assert!(SqliteStore::resume_at_path(&db, ActorRole::Agent).is_err());
        assert_eq!(
            SqliteStore::open_stop_report(&db)
                .unwrap()
                .schema_version()
                .unwrap(),
            5
        );

        SqliteStore::resume_at_path(&db, ActorRole::Human).unwrap();
        assert!(!marker(&db).exists());
        let store = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        assert!(!store.is_automation_stopped().unwrap());
        assert!(store.get_grant("old").unwrap().is_none());
        assert!(crate::backup_path_for(&db, 5).exists());
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn locked_sqlite_defers_cleanup_but_never_reenables_automation() {
        let db = crate::tests::temp_db("locked-stop");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let tx = store
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        let start = Instant::now();
        assert!(
            SqliteStore::stop_at_path(&db, 42, "operator", "outage")
                .unwrap()
                .is_err()
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(tx);
        assert!(store.is_automation_stopped().unwrap());
        drop(store);
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        assert!(store.is_automation_stopped().unwrap());
        let reason: String = store
            .conn
            .query_row("SELECT reason FROM automation_state", [], |row| row.get(0))
            .unwrap();
        assert_eq!(reason, "outage");
        store.resume_automation(ActorRole::Human).unwrap();
        assert!(!store.is_automation_stopped().unwrap());
        drop(store);
        let _ = fs::remove_file(sidecar(&db, ".dispatch.lock"));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn a_revoked_claim_cannot_reappear_after_view_rebuild_and_resume() {
        let db = crate::tests::temp_db("revoked-claim");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let add = |store: &mut SqliteStore, payload: &str| {
            store
                .append_observation(&ObservationInput {
                    provider: "local".to_owned(),
                    instance: "test".to_owned(),
                    account: "test".to_owned(),
                    native_id: payload.to_owned(),
                    observed_at_ms: 1,
                    occurred_at_ms: 1,
                    payload_digest: crate::sha256_hex(payload.as_bytes()),
                    payload: payload.to_owned(),
                })
                .unwrap();
        };
        let project = |obs: &crate::Observation| {
            vec![DerivedRecord {
                kind: RecordKind::Claim,
                id: obs.native_id.clone(),
                source_seq: obs.seq,
                payload: obs.payload.clone(),
            }]
        };
        add(&mut store, "old");
        store.rebuild_views(1, project).unwrap();
        assert_eq!(store.list_view_records(RecordKind::Claim).unwrap().len(), 1);
        assert_eq!(
            SqliteStore::stop_at_path(&db, 2, "operator", "test")
                .unwrap()
                .unwrap()
                .revoked_claims,
            1
        );
        assert!(
            store
                .list_view_records(RecordKind::Claim)
                .unwrap()
                .is_empty()
        );
        store.resume_automation(ActorRole::Human).unwrap();
        add(&mut store, "new");
        store.rebuild_views(1, project).unwrap();
        let claims = store.list_view_records(RecordKind::Claim).unwrap();
        assert_eq!(claims.len(), 1);
        assert_eq!(claims[0].id, "new");
        drop(store);
        let _ = fs::remove_file(sidecar(&db, ".dispatch.lock"));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn stop_is_idempotent_and_preserves_first_delegation_revocation_timestamp() {
        let db = crate::tests::temp_db("stop-idempotent-delegations");
        let mut claims = SqliteStore::open_claims(&db).unwrap();
        let human = forge_core::claim::Actor {
            name: "oncall",
            role: ActorRole::Human,
        };
        let active = forge_core::claim::Delegation {
            id: "d-active".into(),
            agent: "bot".into(),
            work: forge_core::claim::Work {
                scope: forge_core::claim::Scope::Incident,
                repository: "org/repo".into(),
                target: "1".into(),
            },
            expires_at_ms: 500,
            max_attempts: 2,
        };
        let already_expired = forge_core::claim::Delegation {
            id: "d-expired".into(),
            expires_at_ms: 50,
            ..active.clone()
        };
        claims.issue_delegation(human, &active, || 1).unwrap();
        claims
            .issue_delegation(human, &already_expired, || 1)
            .unwrap();

        let first = SqliteStore::stop_at_path(&db, 100, "oncall", "first stop")
            .unwrap()
            .unwrap();
        assert_eq!(first.revoked_delegations, 1);

        let second = SqliteStore::stop_at_path(&db, 200, "oncall", "second stop")
            .unwrap()
            .unwrap();
        assert_eq!(second.revoked_delegations, 0);

        let record = claims.delegation("d-active").unwrap().unwrap();
        assert_eq!(record.revoked_at_ms, Some(100));
        assert_eq!(record.revoked_reason.as_deref(), Some("first stop"));
        assert_eq!(record.delegation.expires_at_ms, 500);

        let expired_record = claims.delegation("d-expired").unwrap().unwrap();
        assert_eq!(expired_record.revoked_at_ms, None);
        assert_eq!(expired_record.revoked_reason, None);
        assert_eq!(expired_record.delegation.expires_at_ms, 50);

        drop(claims);
        let _ = fs::remove_file(sidecar(&db, ".dispatch.lock"));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn stop_on_v24_database_invalidates_active_delegations_without_missing_column_error() {
        let db = crate::tests::temp_db("stop-v24-delegations");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            crate::migrations::apply_migration(&mut conn, version).unwrap();
        }
        // Apply v10 manually without needing canonicalize helper visibility
        conn.execute_batch(
            "ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;
             ALTER TABLE profile_accounts DROP COLUMN credential_owned;
             INSERT INTO schema_migrations (version) VALUES (10);
             PRAGMA user_version = 10;",
        )
        .unwrap();
        for version in 11..=crate::migrations::CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION {
            crate::migrations::apply_migration(&mut conn, version).unwrap();
        }
        conn.execute(
            "INSERT INTO delegations
                (id, agent, scope, repository, target, issued_by, issued_at_ms, expires_at_ms, max_attempts, attempts_used)
             VALUES
                ('d-v24', 'bot', 'incident', 'org/repo', '1', 'oncall', 1, 500, 2, 0)",
            [],
        )
        .unwrap();
        drop(conn);

        let summary = SqliteStore::stop_at_path(&db, 100, "oncall", "incident")
            .unwrap()
            .unwrap();
        assert_eq!(summary.revoked_delegations, 1);

        SqliteStore::resume_at_path(&db, ActorRole::Human).unwrap();
        let mut claims = SqliteStore::open_claims(&db).unwrap();
        let record = claims.delegation("d-v24").unwrap().unwrap();
        assert_eq!(record.delegation.expires_at_ms, i64::MIN);
        assert!(matches!(
            claims.claim(
                forge_core::claim::Actor {
                    name: "bot",
                    role: ActorRole::Agent,
                },
                &record.delegation.work,
                "d-v24",
                50,
                || 101,
            ),
            Err(crate::claim::ClaimError::Refused(
                forge_core::claim::Refusal::DelegationExpired
            ))
        ));
        drop(claims);
        let _ = fs::remove_file(sidecar(&db, ".dispatch.lock"));
        crate::tests::cleanup(&db);
    }
}
