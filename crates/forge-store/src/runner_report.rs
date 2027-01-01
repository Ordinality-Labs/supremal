//! Durable delivery attempts, serialized by the store's single writer lock.

use rusqlite::OptionalExtension;

use crate::migrations::RUNNER_REPORT_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

#[derive(Debug, PartialEq, Eq)]
pub struct Delivery {
    pub attempt: u32,
    pub payload_id: String,
    pub tries: u32,
    pub delivered: bool,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartDelivery {
    Send,
    AlreadyDelivered,
    Superseded,
}

impl SqliteStore {
    pub fn latest_runner_delivery(&self, stream_id: &str) -> Result<Option<Delivery>, StoreError> {
        if self.schema_version()? < RUNNER_REPORT_SCHEMA_VERSION {
            return Ok(None);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT attempt, payload_id, tries, delivered, last_error
              FROM runner_report_deliveries WHERE stream_id = ?1 ORDER BY attempt DESC LIMIT 1",
                [stream_id],
                |row| {
                    Ok(Delivery {
                        attempt: row.get(0)?,
                        payload_id: row.get(1)?,
                        tries: row.get(2)?,
                        delivered: row.get(3)?,
                        last_error: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn start_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        payload_id: &str,
    ) -> Result<StartDelivery, StoreError> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped);
        }
        if let Some(latest) = self.latest_runner_delivery(stream_id)? {
            if latest.attempt > attempt {
                return Ok(StartDelivery::Superseded);
            }
            if latest.attempt == attempt {
                if latest.payload_id != payload_id {
                    return Err(StoreError::InvalidInput(
                        "runner attempt already has a different result".into(),
                    ));
                }
                if latest.delivered {
                    return Ok(StartDelivery::AlreadyDelivered);
                }
            }
        }
        self.conn.execute(
            "INSERT INTO runner_report_deliveries (stream_id, attempt, payload_id, tries)
              VALUES (?1, ?2, ?3, 1)
              ON CONFLICT (stream_id, attempt) DO UPDATE SET tries = tries + 1",
            (stream_id, attempt, payload_id),
        )?;
        Ok(StartDelivery::Send)
    }

    pub fn finish_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped);
        }
        let changed = self.conn.execute(
            "UPDATE runner_report_deliveries SET delivered = ?3, last_error = ?4
              WHERE stream_id = ?1 AND attempt = ?2 AND delivered = 0",
            (stream_id, attempt, error.is_none(), error),
        )?;
        if changed != 1 {
            return Err(StoreError::InvalidInput(
                "no pending runner report delivery".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{CURRENT_SCHEMA_VERSION, RUNNER_SCHEMA_VERSION, read_user_version};
    use crate::tests::{cleanup, temp_db};
    use rusqlite::Connection;

    #[test]
    fn upgrades_v18_preserving_runners_budget_evidence_and_reuse_data() {
        let db = temp_db("runner-report");
        let old = SqliteStore::open(&db).unwrap();
        old.conn
            .execute_batch(
                "DROP TABLE IF EXISTS hosted_repo_redirects;
              DROP TABLE IF EXISTS hosted_repos;
              DROP TABLE IF EXISTS mirror_remote_refs;
              DROP TABLE IF EXISTS mirror_retained_commits;
              DROP TABLE IF EXISTS repository_mirrors;
              DROP TABLE IF EXISTS push_outbox;
              DROP TABLE IF EXISTS push_record_refs;
              DROP TABLE IF EXISTS push_records;
              DROP TABLE IF EXISTS repo_refs;
              DROP TABLE IF EXISTS rate_budgets;
              DROP TABLE runner_report_deliveries;
              DELETE FROM schema_migrations WHERE version > 18;
              PRAGMA user_version = 18;
              INSERT INTO runners (id, status, trust_class, capabilities)
              VALUES ('runner-1', 'approved', 'trusted', '{}');
              INSERT INTO spending_credits (provider, account, balance, expires_at_ms)
              VALUES ('github', 'account', 100, 12345);
              INSERT INTO ci_results (provider, instance, repository, reporter_trust)
              VALUES ('github', 'github.com', 'owner/repo', 'trusted');
              INSERT INTO result_reuse_log
                (check_name, source_result_id, source_tree, target_tree, matched_inputs)
              VALUES ('lint', 'result', 'old-tree', 'new-tree', '[]');",
            )
            .unwrap();
        drop(old);
        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reader.schema_version().unwrap(), RUNNER_SCHEMA_VERSION);
        assert_eq!(reader.latest_runner_delivery("stream").unwrap(), None);
        drop(reader);
        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let backup = Connection::open(crate::backup_path_for(&db, RUNNER_SCHEMA_VERSION)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), RUNNER_SCHEMA_VERSION);
        let runner_status: String = store
            .conn
            .query_row(
                "SELECT status FROM runners WHERE id = 'runner-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(runner_status, "approved");
        let balance: i64 = store
            .conn
            .query_row(
                "SELECT balance FROM spending_credits WHERE provider = 'github' AND account = 'account'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(balance, 100);
        let results: i64 = store
            .conn
            .query_row("SELECT count(*) FROM ci_results", [], |row| row.get(0))
            .unwrap();
        assert_eq!(results, 1);
        let source: String = store
            .conn
            .query_row("SELECT source_result_id FROM result_reuse_log", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(source, "result");
        assert_eq!(store.latest_runner_delivery("stream").unwrap(), None);
        assert_eq!(
            store.start_runner_delivery("stream", 1, "result").unwrap(),
            StartDelivery::Send
        );
        store
            .finish_runner_delivery("stream", 1, Some("offline"))
            .unwrap();
        drop(store);
        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store
                .latest_runner_delivery("stream")
                .unwrap()
                .unwrap()
                .last_error
                .as_deref(),
            Some("offline")
        );
        assert_eq!(
            store.start_runner_delivery("stream", 1, "result").unwrap(),
            StartDelivery::Send
        );
        store.finish_runner_delivery("stream", 1, None).unwrap();
        assert_eq!(
            store
                .latest_runner_delivery("stream")
                .unwrap()
                .unwrap()
                .tries,
            2
        );
        assert_eq!(
            store.start_runner_delivery("stream", 1, "result").unwrap(),
            StartDelivery::AlreadyDelivered
        );
        assert!(
            store
                .start_runner_delivery("stream", 1, "different")
                .is_err()
        );
        assert_eq!(
            store.start_runner_delivery("stream", 2, "new").unwrap(),
            StartDelivery::Send
        );
        assert_eq!(
            store.start_runner_delivery("stream", 1, "result").unwrap(),
            StartDelivery::Superseded
        );
        drop(backup);
        drop(store);
        cleanup(&db);
    }
}
