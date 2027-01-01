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
    pub freeze_window_id: Option<String>,
}

impl PersistedQueuePause {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        let reason: String = row.get(2)?;
        let freeze_window_id = parse_freeze_window_id(&reason).map(str::to_owned);
        Ok(Self {
            repository: row.get(0)?,
            deadline_ms: row.get(1)?,
            reason,
            host_paused_at: row.get(3)?,
            freeze_window_id,
        })
    }
}

/// Extract the scheduled freeze window ID from a Supremal-formatted pause reason, if present.
pub fn parse_freeze_window_id(reason: &str) -> Option<&str> {
    let rest = reason.strip_prefix("Supremal ")?;
    let (_, after_id) = rest.split_once(" [freeze:")?;
    let (window_id, _) = after_id.split_once("]: ")?;
    (!window_id.is_empty()).then_some(window_id)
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

    /// Save the intent before attempting a scheduled freeze pause. The request reason
    /// carries both an operation ID and the freeze window ID so automation only lifts
    /// its own freeze pause and never overrides a human pause.
    pub fn record_freeze_pause(
        &mut self,
        repository: &str,
        window_id: &str,
        freeze_reason: &str,
        deadline_ms: i64,
    ) -> Result<String, StoreError> {
        if window_id.is_empty()
            || window_id.len() > 64
            || !window_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(StoreError::InvalidInput(format!(
                "invalid freeze window id: {window_id}"
            )));
        }
        let id = self.new_action_id()?;
        let prefix = format!("Supremal {id} [freeze:{window_id}]: ");
        let max_reason = 255_usize.saturating_sub(prefix.len());
        let reason: String = freeze_reason.chars().take(max_reason).collect();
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
        let mut store = SqliteStore::open(&db).unwrap();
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

    #[test]
    fn freeze_pause_records_and_parses_window_id() {
        let db = crate::tests::temp_db("freeze-pause");
        let mut store = SqliteStore::open(&db).unwrap();
        let reason = store
            .record_freeze_pause("owner/repo", "weekend-freeze", "Weekend merge freeze", 999)
            .unwrap();
        assert!(reason.contains("[freeze:weekend-freeze]: Weekend merge freeze"));
        let pause = store.queue_pause("owner/repo").unwrap().unwrap();
        assert_eq!(pause.freeze_window_id.as_deref(), Some("weekend-freeze"));
        assert_eq!(pause.deadline_ms, 999);
        assert!(
            store
                .record_freeze_pause("owner/other", "bad id!", "reason", 999)
                .is_err()
        );
        drop(store);
        crate::tests::cleanup(&db);
    }
}
