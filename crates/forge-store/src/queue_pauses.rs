use std::path::PathBuf;

use rusqlite::{OptionalExtension, Row, params};

use crate::{NewActionLogEntry, SqliteStore, StoreError, update_action_with_log};

pub enum QueuePauseUpdate<'a> {
    Confirm {
        repository: &'a str,
        reason: &'a str,
        at: &'a str,
    },
    Clear {
        repository: &'a str,
        reason: &'a str,
    },
    DiscardPending {
        repository: &'a str,
        reason: &'a str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedQueuePause {
    pub repository: String,
    pub deadline_ms: i64,
    pub reason: String,
    pub host_paused_at: Option<String>,
}

impl PersistedQueuePause {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            repository: row.get(0)?,
            deadline_ms: row.get(1)?,
            reason: row.get(2)?,
            host_paused_at: row.get(3)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedTrunkFixLabel {
    pub repository: String,
    pub pull_request: u64,
    pub head_sha: String,
    pub applied_at_ms: i64,
}

impl PersistedTrunkFixLabel {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let pr: i64 = row.get(1)?;
        Ok(Self {
            repository: row.get(0)?,
            pull_request: u64::try_from(pr).unwrap_or(0),
            head_sha: row.get(2)?,
            applied_at_ms: row.get(3)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedRequeueAttempt {
    pub repository: String,
    pub pull_request: u64,
    pub head_sha: String,
    pub attempts: u32,
    pub last_attempt_ms: i64,
    pub unproven_stacked_batch: bool,
}

impl PersistedRequeueAttempt {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let pr: i64 = row.get(1)?;
        let attempts: i64 = row.get(3)?;
        let unproven: i64 = row.get(5)?;
        Ok(Self {
            repository: row.get(0)?,
            pull_request: u64::try_from(pr).unwrap_or(0),
            head_sha: row.get(2)?,
            attempts: u32::try_from(attempts).unwrap_or(u32::MAX),
            last_attempt_ms: row.get(4)?,
            unproven_stacked_batch: unproven != 0,
        })
    }
}

impl SqliteStore {
    pub fn update_action_state_and_queue_pause(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
        update: QueuePauseUpdate<'_>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        update_action_with_log(&tx, previous_state, outcome, entry)?;
        match update {
            QueuePauseUpdate::Confirm {
                repository,
                reason,
                at,
            } => {
                let changed = tx.execute(
                    "UPDATE queue_pauses SET host_paused_at = ?3
                     WHERE repository = ?1 AND reason = ?2
                       AND (host_paused_at IS NULL OR host_paused_at = ?3)",
                    params![repository, reason, at],
                )?;
                if changed != 1 {
                    return Err(StoreError::InvalidInput(
                        "no matching queue pause to confirm".to_owned(),
                    ));
                }
            }
            QueuePauseUpdate::Clear { repository, reason } => {
                tx.execute(
                    "DELETE FROM queue_pauses WHERE repository = ?1 AND reason = ?2",
                    params![repository, reason],
                )?;
            }
            QueuePauseUpdate::DiscardPending { repository, reason } => {
                tx.execute(
                    "DELETE FROM queue_pauses
                     WHERE repository = ?1 AND reason = ?2 AND host_paused_at IS NULL",
                    params![repository, reason],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn queue_pause(&self, repository: &str) -> Result<Option<PersistedQueuePause>, StoreError> {
        self.conn
            .query_row(
                "SELECT repository, deadline_ms, reason, host_paused_at
                   FROM queue_pauses WHERE repository = ?1",
                [repository],
                PersistedQueuePause::read,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Save the intent before attempting the remote pause. The request reason
    /// carries an operation ID, so ordinary incident reasons cannot claim ownership.
    pub fn record_queue_pause(
        &mut self,
        repository: &str,
        incident_reason: &str,
        deadline_ms: i64,
    ) -> Result<String, StoreError> {
        let id = self.new_action_id()?;
        let prefix = format!("Supremal {id}: ");
        let reason: String = incident_reason.chars().take(255 - prefix.len()).collect();
        let reason = prefix + &reason;
        self.conn.execute(
            "INSERT INTO queue_pauses (repository, deadline_ms, reason) VALUES (?1, ?2, ?3)",
            params![repository, deadline_ms, reason],
        )?;
        Ok(reason)
    }

    pub fn confirm_queue_pause(
        &mut self,
        repository: &str,
        host_paused_at: &str,
    ) -> Result<(), StoreError> {
        let updated = self.conn.execute(
            "UPDATE queue_pauses SET host_paused_at = ?2 WHERE repository = ?1 AND host_paused_at IS NULL",
            params![repository, host_paused_at],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidInput(
                "no pending queue pause to confirm".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn clear_queue_pause(&mut self, repository: &str) -> Result<(), StoreError> {
        self.conn.execute(
            "DELETE FROM queue_pauses WHERE repository = ?1",
            [repository],
        )?;
        Ok(())
    }

    pub fn list_queue_pauses(&self) -> Result<Vec<PersistedQueuePause>, StoreError> {
        let has_queue_pauses: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'queue_pauses')",
            [],
            |row| row.get(0),
        )?;
        if !has_queue_pauses {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT repository, deadline_ms, reason, host_paused_at FROM queue_pauses ORDER BY repository",
        )?;
        let rows = stmt.query_map([], PersistedQueuePause::read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn queue_pause_warnings(&self) -> Result<Vec<String>, StoreError> {
        Ok(self
            .list_queue_pauses()?
            .into_iter()
            .map(|pause| {
                let message = if pause.host_paused_at.is_some() {
                    "Supremal recorded a queue pause that has not been cleared"
                } else {
                    "Supremal sent or prepared a queue pause whose outcome is unconfirmed"
                };
                format!("{}: {message}", pause.repository.escape_default())
            })
            .collect())
    }

    fn has_table(&self, name: &str) -> Result<bool, StoreError> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
                [name],
                |row| row.get(0),
            )
            .map_err(StoreError::from)
    }

    pub fn record_trunk_fix_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        head_sha: &str,
        applied_at_ms: i64,
    ) -> Result<(), StoreError> {
        let pr = i64::try_from(pull_request)
            .map_err(|_| StoreError::InvalidInput("pull request number out of range".to_owned()))?;
        self.conn.execute(
            "INSERT INTO queue_trunk_fix_labels (repository, pull_request, head_sha, applied_at_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(repository, pull_request) DO UPDATE SET
               head_sha = excluded.head_sha,
               applied_at_ms = excluded.applied_at_ms",
            params![repository, pr, head_sha, applied_at_ms],
        )?;
        Ok(())
    }

    pub fn remove_trunk_fix_label(
        &mut self,
        repository: &str,
        pull_request: u64,
    ) -> Result<bool, StoreError> {
        let pr = i64::try_from(pull_request)
            .map_err(|_| StoreError::InvalidInput("pull request number out of range".to_owned()))?;
        let changed = self.conn.execute(
            "DELETE FROM queue_trunk_fix_labels WHERE repository = ?1 AND pull_request = ?2",
            params![repository, pr],
        )?;
        Ok(changed > 0)
    }

    pub fn list_trunk_fix_labels(
        &self,
        repository: &str,
    ) -> Result<Vec<PersistedTrunkFixLabel>, StoreError> {
        if !self.has_table("queue_trunk_fix_labels")? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT repository, pull_request, head_sha, applied_at_ms
               FROM queue_trunk_fix_labels
              WHERE repository = ?1
              ORDER BY pull_request ASC",
        )?;
        let rows = stmt.query_map([repository], PersistedTrunkFixLabel::read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn requeue_attempt(
        &self,
        repository: &str,
        pull_request: u64,
        head_sha: &str,
    ) -> Result<Option<PersistedRequeueAttempt>, StoreError> {
        if !self.has_table("queue_requeue_attempts")? {
            return Ok(None);
        }
        let pr = i64::try_from(pull_request)
            .map_err(|_| StoreError::InvalidInput("pull request number out of range".to_owned()))?;
        self.conn
            .query_row(
                "SELECT repository, pull_request, head_sha, attempts, last_attempt_ms, unproven_stacked_batch
                   FROM queue_requeue_attempts
                  WHERE repository = ?1 AND pull_request = ?2 AND head_sha = ?3",
                params![repository, pr, head_sha],
                PersistedRequeueAttempt::read,
            )
            .optional()
            .map_err(StoreError::from)
    }

    pub fn record_requeue_attempt(
        &mut self,
        repository: &str,
        pull_request: u64,
        head_sha: &str,
        attempted_at_ms: i64,
        unproven_stacked_batch: bool,
    ) -> Result<PersistedRequeueAttempt, StoreError> {
        let pr = i64::try_from(pull_request)
            .map_err(|_| StoreError::InvalidInput("pull request number out of range".to_owned()))?;
        let unproven = i64::from(unproven_stacked_batch);
        self.conn.execute(
            "INSERT INTO queue_requeue_attempts
                (repository, pull_request, head_sha, attempts, last_attempt_ms, unproven_stacked_batch)
             VALUES (?1, ?2, ?3, 1, ?4, ?5)
             ON CONFLICT(repository, pull_request, head_sha) DO UPDATE SET
               attempts = queue_requeue_attempts.attempts + 1,
               last_attempt_ms = excluded.last_attempt_ms,
               unproven_stacked_batch = excluded.unproven_stacked_batch",
            params![repository, pr, head_sha, attempted_at_ms, unproven],
        )?;
        self.requeue_attempt(repository, pull_request, head_sha)?
            .ok_or_else(|| StoreError::InvalidInput("recorded requeue attempt missing".to_owned()))
    }

    pub fn list_requeue_attempts(
        &self,
        repository: &str,
    ) -> Result<Vec<PersistedRequeueAttempt>, StoreError> {
        if !self.has_table("queue_requeue_attempts")? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT repository, pull_request, head_sha, attempts, last_attempt_ms, unproven_stacked_batch
               FROM queue_requeue_attempts
              WHERE repository = ?1
              ORDER BY pull_request ASC, head_sha ASC",
        )?;
        let rows = stmt.query_map([repository], PersistedRequeueAttempt::read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// Read pause warnings without creating a database or taking the writer lock.
pub fn queue_pause_warnings() -> Result<Vec<String>, StoreError> {
    let Some(path) = SqliteStore::configured_path() else {
        return Ok(Vec::new());
    };
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    SqliteStore::open_readonly(path)?.queue_pause_warnings()
}

impl SqliteStore {
    /// Shared by the queue controller, startup and `sup doctor`.
    pub fn configured_path() -> Option<PathBuf> {
        std::env::var_os("SUP_STORE_PATH")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_pause_update_rolls_back_action_confirmation() {
        let db = crate::tests::temp_db("atomic-pause");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let reason = store
            .record_queue_pause("owner/repo", "incident", 40)
            .unwrap();
        store
            .conn
            .execute_batch(
                "INSERT INTO actions VALUES ('action', 'key', 'A1', 'sending', 'operator',
              'account', NULL, '{}', NULL, 1, 1);
             CREATE TRIGGER fail_pause_update BEFORE UPDATE ON queue_pauses
             BEGIN SELECT RAISE(ABORT, 'pause update failed'); END;",
            )
            .unwrap();
        let entry = NewActionLogEntry {
            action_id: "action".to_owned(),
            idempotency_key: "key".to_owned(),
            event_kind: "confirmed".to_owned(),
            state: "confirmed".to_owned(),
            initiator: "operator".to_owned(),
            agent: None,
            executor: "operator".to_owned(),
            account: "account".to_owned(),
            grant_id: None,
            detail: "confirmed".to_owned(),
            created_at_ms: 2,
        };
        assert!(
            store
                .update_action_state_and_queue_pause(
                    "sending",
                    Some("confirmed"),
                    &entry,
                    QueuePauseUpdate::Confirm {
                        repository: "owner/repo",
                        reason: &reason,
                        at: "host time"
                    },
                )
                .is_err()
        );
        assert_eq!(
            store.get_action("action").unwrap().unwrap().state,
            "sending"
        );
        assert!(store.list_action_log("action").unwrap().is_empty());
        assert!(
            store
                .queue_pause("owner/repo")
                .unwrap()
                .unwrap()
                .host_paused_at
                .is_none()
        );
        store
            .conn
            .execute_batch("DROP TRIGGER fail_pause_update;")
            .unwrap();
        assert!(
            store
                .update_action_state_and_queue_pause(
                    "sending",
                    Some("confirmed"),
                    &entry,
                    QueuePauseUpdate::Confirm {
                        repository: "owner/repo",
                        reason: "another pause",
                        at: "host time"
                    },
                )
                .is_err()
        );
        assert_eq!(
            store.get_action("action").unwrap().unwrap().state,
            "sending"
        );
        assert!(store.list_action_log("action").unwrap().is_empty());
        store
            .update_action_state_and_queue_pause(
                "sending",
                Some("confirmed"),
                &entry,
                QueuePauseUpdate::Confirm {
                    repository: "owner/repo",
                    reason: &reason,
                    at: "host time",
                },
            )
            .unwrap();
        assert_eq!(
            store.get_action("action").unwrap().unwrap().state,
            "confirmed"
        );
        assert_eq!(
            store
                .queue_pause("owner/repo")
                .unwrap()
                .unwrap()
                .host_paused_at
                .as_deref(),
            Some("host time")
        );
        drop(store);
        crate::tests::cleanup(&db);
    }
}
