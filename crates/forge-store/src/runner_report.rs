//! Thin attempt-monotonicity index for runner reports, linked to `actions`.

use rusqlite::OptionalExtension;

use crate::migrations::{RUNNER_REPORT_ACTION_SCHEMA_VERSION, RUNNER_REPORT_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

#[derive(Debug, PartialEq, Eq)]
pub struct Delivery {
    pub attempt: u32,
    pub payload_id: String,
    pub action_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartDelivery {
    Send,
    AlreadyDelivered,
    Superseded,
}

impl SqliteStore {
    pub fn latest_runner_delivery(&self, stream_id: &str) -> Result<Option<Delivery>, StoreError> {
        let version = self.schema_version()?;
        if version < RUNNER_REPORT_SCHEMA_VERSION {
            return Ok(None);
        }
        let sql = if version < RUNNER_REPORT_ACTION_SCHEMA_VERSION {
            "SELECT attempt, payload_id, NULL
               FROM runner_report_deliveries WHERE stream_id = ?1 ORDER BY attempt DESC LIMIT 1"
        } else {
            "SELECT attempt, payload_id, action_id
               FROM runner_report_deliveries WHERE stream_id = ?1 ORDER BY attempt DESC LIMIT 1"
        };
        Ok(self
            .conn
            .query_row(sql, [stream_id], |row| {
                Ok(Delivery {
                    attempt: row.get(0)?,
                    payload_id: row.get(1)?,
                    action_id: row.get(2)?,
                })
            })
            .optional()?)
    }

    pub fn check_runner_delivery_attempt(
        &self,
        stream_id: &str,
        attempt: u32,
        payload_id: &str,
    ) -> Result<StartDelivery, StoreError> {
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
                if let Some(action_id) = latest.action_id.as_deref()
                    && self
                        .get_action(action_id)?
                        .is_some_and(|record| record.state == "confirmed")
                {
                    return Ok(StartDelivery::AlreadyDelivered);
                }
            }
        }
        Ok(StartDelivery::Send)
    }

    pub fn record_runner_delivery_action(
        &mut self,
        stream_id: &str,
        attempt: u32,
        payload_id: &str,
        action_id: &str,
    ) -> Result<(), StoreError> {
        if stream_id.trim().is_empty()
            || payload_id.trim().is_empty()
            || action_id.trim().is_empty()
            || attempt == 0
        {
            return Err(StoreError::InvalidInput(
                "invalid runner report delivery index entry".into(),
            ));
        }
        if let Some(latest) = self.latest_runner_delivery(stream_id)? {
            if latest.attempt > attempt {
                return Err(StoreError::InvalidInput(
                    "runner attempt is superseded by a newer attempt".into(),
                ));
            }
            if latest.attempt == attempt {
                if latest.payload_id != payload_id {
                    return Err(StoreError::InvalidInput(
                        "runner attempt already has a different result".into(),
                    ));
                }
                if latest.action_id.as_deref() == Some(action_id) {
                    return Ok(());
                }
                if latest.action_id.is_some() {
                    return Err(StoreError::InvalidInput(
                        "runner attempt is already linked to a different action".into(),
                    ));
                }
            }
        }
        self.conn.execute(
            "INSERT INTO runner_report_deliveries (stream_id, attempt, payload_id, action_id)
              VALUES (?1, ?2, ?3, ?4)
              ON CONFLICT (stream_id, attempt) DO UPDATE SET action_id = excluded.action_id
              WHERE runner_report_deliveries.payload_id = excluded.payload_id
                AND runner_report_deliveries.action_id IS NULL",
            (stream_id, attempt, payload_id, action_id),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{CURRENT_SCHEMA_VERSION, RUNNER_SCHEMA_VERSION, read_user_version};
    use crate::tests::{cleanup, temp_db};
    use crate::{NewAction, NewActionLogEntry};
    use rusqlite::Connection;

    fn record_action(store: &mut SqliteStore, id: &str, state: &str) {
        let log = NewActionLogEntry {
            action_id: id.into(),
            idempotency_key: id.into(),
            event_kind: state.into(),
            state: state.into(),
            initiator: "controller".into(),
            agent: None,
            executor: "sup".into(),
            account: "forgejo:forge.example:token".into(),
            grant_id: Some("grant-1".into()),
            detail: "test".into(),
            created_at_ms: 100,
        };
        store
            .record_action_with_log(
                &NewAction {
                    id: id.into(),
                    idempotency_key: id.into(),
                    action_class: "A1".into(),
                    state: state.into(),
                    actor: "controller".into(),
                    account: "forgejo:forge.example:token".into(),
                    grant_id: Some("grant-1".into()),
                    payload: "{}".into(),
                    outcome: None,
                    created_at_ms: 100,
                    updated_at_ms: 100,
                },
                &log,
            )
            .unwrap();
    }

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
            store
                .check_runner_delivery_attempt("stream", 1, "result")
                .unwrap(),
            StartDelivery::Send
        );
        record_action(&mut store, "act-1", "unconfirmed");
        store
            .record_runner_delivery_action("stream", 1, "result", "act-1")
            .unwrap();
        drop(store);
        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.latest_runner_delivery("stream").unwrap(),
            Some(Delivery {
                attempt: 1,
                payload_id: "result".into(),
                action_id: Some("act-1".into()),
            })
        );
        assert_eq!(
            store
                .check_runner_delivery_attempt("stream", 1, "result")
                .unwrap(),
            StartDelivery::Send
        );
        store
            .update_action_state(
                "unconfirmed",
                Some("confirmed"),
                &NewActionLogEntry {
                    action_id: "act-1".into(),
                    idempotency_key: "act-1".into(),
                    event_kind: "confirmed".into(),
                    state: "confirmed".into(),
                    initiator: "controller".into(),
                    agent: None,
                    executor: "sup".into(),
                    account: "forgejo:forge.example:token".into(),
                    grant_id: Some("grant-1".into()),
                    detail: "confirmed".into(),
                    created_at_ms: 101,
                },
            )
            .unwrap();
        assert_eq!(
            store
                .check_runner_delivery_attempt("stream", 1, "result")
                .unwrap(),
            StartDelivery::AlreadyDelivered
        );
        assert!(
            store
                .check_runner_delivery_attempt("stream", 1, "different")
                .is_err()
        );
        assert!(
            store
                .record_runner_delivery_action("stream", 1, "different", "act-1")
                .is_err()
        );
        record_action(&mut store, "act-2", "confirmed");
        assert_eq!(
            store
                .check_runner_delivery_attempt("stream", 2, "new")
                .unwrap(),
            StartDelivery::Send
        );
        store
            .record_runner_delivery_action("stream", 2, "new", "act-2")
            .unwrap();
        assert_eq!(
            store
                .check_runner_delivery_attempt("stream", 1, "result")
                .unwrap(),
            StartDelivery::Superseded
        );
        drop(backup);
        drop(store);
        cleanup(&db);
    }
}
