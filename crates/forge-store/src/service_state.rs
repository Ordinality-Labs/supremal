//! Persistent background service checkpoint and ingestion health state.

use rusqlite::{OptionalExtension, params};

use crate::migrations::SERVICE_CHECKPOINT_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

/// Persisted checkpoint and health state for the background ingestion worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceCheckpointRecord {
    pub last_poll_ms: i64,
    pub last_observation_seq: i64,
    pub status: String,
    pub last_error: Option<String>,
    pub endpoints_contacted: Vec<String>,
    pub updated_at_ms: i64,
}

impl SqliteStore {
    /// Load the persisted service checkpoint, if any.
    ///
    /// Works on both read-write and read-only (`open_readonly`) handles, and
    /// gracefully returns `Ok(None)` on older databases before v24.
    pub fn load_service_checkpoint(&self) -> Result<Option<ServiceCheckpointRecord>, StoreError> {
        if self.schema_version()? < SERVICE_CHECKPOINT_SCHEMA_VERSION {
            return Ok(None);
        }
        let row = self
            .conn
            .query_row(
                "SELECT last_poll_ms, last_observation_seq, status, last_error,
                        endpoints_contacted, updated_at_ms
                   FROM service_checkpoints
                  WHERE singleton = 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.map(
            |(
                last_poll_ms,
                last_observation_seq,
                status,
                last_error,
                endpoints_json,
                updated_at_ms,
            )| {
                let endpoints_contacted: Vec<String> =
                    serde_json::from_str(&endpoints_json).unwrap_or_default();
                ServiceCheckpointRecord {
                    last_poll_ms,
                    last_observation_seq,
                    status,
                    last_error,
                    endpoints_contacted,
                    updated_at_ms,
                }
            },
        ))
    }

    /// Persist or monotonically advance the service checkpoint.
    pub fn save_service_checkpoint(
        &mut self,
        record: &ServiceCheckpointRecord,
    ) -> Result<(), StoreError> {
        let endpoints_json = serde_json::to_string(&record.endpoints_contacted)
            .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
        self.conn.execute(
            "INSERT INTO service_checkpoints
                (singleton, last_poll_ms, last_observation_seq, status, last_error,
                 endpoints_contacted, updated_at_ms)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(singleton) DO UPDATE SET
                last_poll_ms = MAX(service_checkpoints.last_poll_ms, excluded.last_poll_ms),
                last_observation_seq = MAX(service_checkpoints.last_observation_seq, excluded.last_observation_seq),
                status = excluded.status,
                last_error = excluded.last_error,
                endpoints_contacted = excluded.endpoints_contacted,
                updated_at_ms = excluded.updated_at_ms",
            params![
                record.last_poll_ms,
                record.last_observation_seq,
                record.status,
                record.last_error,
                endpoints_json,
                record.updated_at_ms,
            ],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_checkpoint_persists_and_advances_monotonically() {
        let db = crate::tests::temp_db("service-checkpoint");
        let mut store = SqliteStore::open(&db).unwrap();
        assert!(store.load_service_checkpoint().unwrap().is_none());

        let first = ServiceCheckpointRecord {
            last_poll_ms: 10_000,
            last_observation_seq: 42,
            status: "healthy".to_owned(),
            last_error: None,
            endpoints_contacted: vec!["https://api.github.com/graphql".to_owned()],
            updated_at_ms: 10_000,
        };
        store.save_service_checkpoint(&first).unwrap();

        let readonly = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(readonly.load_service_checkpoint().unwrap(), Some(first));
        drop(readonly);

        // Stale values must not regress last_poll_ms or last_observation_seq.
        let stale = ServiceCheckpointRecord {
            last_poll_ms: 5_000,
            last_observation_seq: 10,
            status: "partial".to_owned(),
            last_error: Some("rate limited".to_owned()),
            endpoints_contacted: vec!["https://api.github.com/graphql".to_owned()],
            updated_at_ms: 11_000,
        };
        store.save_service_checkpoint(&stale).unwrap();
        let loaded = store.load_service_checkpoint().unwrap().unwrap();
        assert_eq!(loaded.last_poll_ms, 10_000);
        assert_eq!(loaded.last_observation_seq, 42);
        assert_eq!(loaded.status, "partial");
        assert_eq!(loaded.last_error.as_deref(), Some("rate limited"));

        drop(store);
        crate::tests::cleanup(&db);
    }
}
