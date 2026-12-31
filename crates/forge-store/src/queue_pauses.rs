use std::path::PathBuf;

use rusqlite::{OptionalExtension, Row, params};

use crate::{SqliteStore, StoreError};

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

impl SqliteStore {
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
        let id: String = self
            .conn
            .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?;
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

    pub fn queue_pause_warnings(&self) -> Result<Vec<String>, StoreError> {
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
        rows.map(|row| {
            let pause = row?;
            let message = if pause.host_paused_at.is_some() {
                "Supremal recorded a queue pause that has not been cleared"
            } else {
                "Supremal sent or prepared a queue pause whose outcome is unconfirmed"
            };
            Ok(format!("{}: {message}", pause.repository.escape_default()))
        })
        .collect()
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
