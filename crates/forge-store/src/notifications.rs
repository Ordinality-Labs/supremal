//! Persistent notification ledger, deduplication keys, and service checkpoints.

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::migrations::NOTIFICATIONS_SCHEMA_VERSION;
use crate::{Observation, SqliteStore, StoreError};

/// A persisted user notification stored in the profile's SQLite ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationRecord {
    pub seq: i64,
    pub id: String,
    pub account: String,
    pub kind: String,
    pub dedup_key: String,
    pub summary: String,
    pub created_at_ms: i64,
    pub acknowledged_at_ms: Option<i64>,
}

impl SqliteStore {
    /// Atomically record a notification if `(account, kind, dedup_key)` is not
    /// currently active in `notification_dedup`.
    ///
    /// Returns `Ok(Some(record))` on first insert and `Ok(None)` for duplicates.
    pub fn record_notification_if_new(
        &mut self,
        account: &str,
        kind: &str,
        dedup_key: &str,
        summary: &str,
        created_at_ms: i64,
    ) -> Result<Option<NotificationRecord>, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(
                SELECT 1 FROM notification_dedup
                 WHERE account = ?1 AND kind = ?2 AND dedup_key = ?3
            )",
            params![account, kind, dedup_key],
            |row| row.get(0),
        )?;
        if exists {
            return Ok(None);
        }

        let next_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM notifications",
            [],
            |row| row.get(0),
        )?;
        let id = format!("notif-{next_seq}");
        tx.execute(
            "INSERT INTO notifications (seq, id, account, kind, dedup_key, summary, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                next_seq,
                id,
                account,
                kind,
                dedup_key,
                summary,
                created_at_ms
            ],
        )?;
        tx.execute(
            "INSERT INTO notification_dedup (account, kind, dedup_key, notification_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![account, kind, dedup_key, id, created_at_ms],
        )?;
        tx.commit()?;

        Ok(Some(NotificationRecord {
            seq: next_seq,
            id,
            account: account.to_owned(),
            kind: kind.to_owned(),
            dedup_key: dedup_key.to_owned(),
            summary: summary.to_owned(),
            created_at_ms,
            acknowledged_at_ms: None,
        }))
    }

    /// Clear a resolved deduplication key so a future recurrence can notify again.
    pub fn clear_notification_dedup(
        &mut self,
        account: &str,
        kind: &str,
        dedup_key: &str,
    ) -> Result<bool, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM notification_dedup
              WHERE account = ?1 AND kind = ?2 AND dedup_key = ?3",
            params![account, kind, dedup_key],
        )?;
        Ok(deleted > 0)
    }

    /// Clear all active deduplication keys for an account (e.g. after disconnect).
    pub fn clear_account_notification_dedup(&mut self, account: &str) -> Result<usize, StoreError> {
        let deleted = self.conn.execute(
            "DELETE FROM notification_dedup WHERE account = ?1",
            [account],
        )?;
        Ok(deleted)
    }

    /// Count active deduplication keys for an account.
    pub fn active_notification_dedup_count(&self, account: &str) -> Result<usize, StoreError> {
        if self.schema_version()? < NOTIFICATIONS_SCHEMA_VERSION {
            return Ok(0);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM notification_dedup WHERE account = ?1",
            [account],
            |row| row.get(0),
        )?;
        Ok(usize::try_from(count).unwrap_or(0))
    }

    /// List persisted notifications in ascending `seq` order.
    ///
    /// When `unread_only` is true, returns only unacknowledged notifications.
    pub fn list_notifications(
        &self,
        unread_only: bool,
    ) -> Result<Vec<NotificationRecord>, StoreError> {
        if self.schema_version()? < NOTIFICATIONS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if unread_only {
            "SELECT seq, id, account, kind, dedup_key, summary, created_at_ms, acknowledged_at_ms
               FROM notifications
              WHERE acknowledged_at_ms IS NULL
              ORDER BY seq ASC"
        } else {
            "SELECT seq, id, account, kind, dedup_key, summary, created_at_ms, acknowledged_at_ms
               FROM notifications
              ORDER BY seq ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], map_notification_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Look up one persisted notification by its stable ID.
    pub fn get_notification(&self, id: &str) -> Result<Option<NotificationRecord>, StoreError> {
        if self.schema_version()? < NOTIFICATIONS_SCHEMA_VERSION {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT seq, id, account, kind, dedup_key, summary, created_at_ms, acknowledged_at_ms
                   FROM notifications
                  WHERE id = ?1",
                [id],
                map_notification_row,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// Acknowledge a persisted notification by ID. Idempotent if already acknowledged.
    pub fn acknowledge_notification(
        &mut self,
        id: &str,
        acknowledged_at_ms: i64,
    ) -> Result<Option<NotificationRecord>, StoreError> {
        let updated = self.conn.execute(
            "UPDATE notifications
                SET acknowledged_at_ms = COALESCE(acknowledged_at_ms, ?1)
              WHERE id = ?2",
            params![acknowledged_at_ms, id],
        )?;
        if updated == 0 {
            return Ok(None);
        }
        self.get_notification(id)
    }

    /// Load a persisted background service checkpoint by name.
    pub fn load_service_checkpoint(&self, name: &str) -> Result<Option<(u64, i64)>, StoreError> {
        if self.schema_version()? < NOTIFICATIONS_SCHEMA_VERSION {
            return Ok(None);
        }
        let row: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT last_poll_ms, last_observation_seq
                   FROM service_checkpoints
                  WHERE name = ?1",
                [name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(poll_ms, seq)| (u64::try_from(poll_ms).unwrap_or(0), seq)))
    }

    /// Persist a background service checkpoint monotonically.
    pub fn save_service_checkpoint(
        &mut self,
        name: &str,
        last_poll_ms: u64,
        last_observation_seq: i64,
    ) -> Result<(), StoreError> {
        let poll_ms = i64::try_from(last_poll_ms).unwrap_or(i64::MAX);
        self.conn.execute(
            "INSERT INTO service_checkpoints (name, last_poll_ms, last_observation_seq)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (name) DO UPDATE SET
                last_poll_ms = MAX(service_checkpoints.last_poll_ms, excluded.last_poll_ms),
                last_observation_seq = MAX(service_checkpoints.last_observation_seq, excluded.last_observation_seq)",
            params![name, poll_ms, last_observation_seq],
        )?;
        Ok(())
    }

    /// Read a bounded batch of observations strictly after `after_seq`.
    pub fn observations_after(
        &self,
        after_seq: i64,
        limit: u32,
    ) -> Result<Vec<Observation>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, provider, instance, account, native_id,
                    observed_at_ms, occurred_at_ms, payload_digest, payload
               FROM observations
              WHERE seq > ?1
              ORDER BY seq ASC
              LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after_seq, limit], |row| {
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

    /// List all active account IDs in this profile database.
    pub fn active_accounts(&self) -> Result<Vec<String>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM profile_accounts WHERE active = 1 ORDER BY id ASC")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Return whether any account (active or disconnected) is registered in this profile database.
    pub fn has_any_profile_account(&self) -> Result<bool, StoreError> {
        let exists: bool =
            self.conn
                .query_row("SELECT EXISTS(SELECT 1 FROM profile_accounts)", [], |row| {
                    row.get(0)
                })?;
        Ok(exists)
    }
}

fn map_notification_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<NotificationRecord> {
    Ok(NotificationRecord {
        seq: row.get(0)?,
        id: row.get(1)?,
        account: row.get(2)?,
        kind: row.get(3)?,
        dedup_key: row.get(4)?,
        summary: row.get(5)?,
        created_at_ms: row.get(6)?,
        acknowledged_at_ms: row.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{
        CURRENT_SCHEMA_VERSION, HOSTED_REPOS_SCHEMA_VERSION, NOTIFICATIONS_SCHEMA_VERSION,
        apply_migration,
    };

    #[test]
    fn dedup_persists_across_reopen_and_triggers_api_event() {
        let db = crate::tests::temp_db("notifications-dedup");
        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(CURRENT_SCHEMA_VERSION, NOTIFICATIONS_SCHEMA_VERSION);

        let first = store
            .record_notification_if_new(
                "github:github.com:42",
                "new_incident",
                "ratchet:4568",
                "Main broken by #4568",
                1_000,
            )
            .unwrap()
            .expect("first notification should persist");
        assert_eq!(first.id, "notif-1");
        assert_eq!(first.seq, 1);

        // Repeat 200 times in the same handle and across a reopen.
        for _ in 0..100 {
            assert!(
                store
                    .record_notification_if_new(
                        "github:github.com:42",
                        "new_incident",
                        "ratchet:4568",
                        "Main broken by #4568",
                        2_000,
                    )
                    .unwrap()
                    .is_none()
            );
        }
        drop(store);

        let mut reopened = SqliteStore::open(&db).unwrap();
        for _ in 0..100 {
            assert!(
                reopened
                    .record_notification_if_new(
                        "github:github.com:42",
                        "new_incident",
                        "ratchet:4568",
                        "Main broken by #4568",
                        3_000,
                    )
                    .unwrap()
                    .is_none()
            );
        }

        let all = reopened.list_notifications(false).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, "notif-1");
        assert_eq!(reopened.list_notifications(true).unwrap().len(), 1);

        let events = reopened.api_events_after(0, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "notification");
        assert_eq!(events[0].changed_id, "notif-1");
        assert_eq!(events[0].state.as_deref(), Some("new_incident"));
        assert_eq!(events[0].account.as_deref(), Some("github:github.com:42"));
        assert_eq!(events[0].summary.as_deref(), Some("Main broken by #4568"));

        // Clearing the dedup key allows a subsequent recurrence.
        assert!(
            reopened
                .clear_notification_dedup("github:github.com:42", "new_incident", "ratchet:4568")
                .unwrap()
        );
        let second = reopened
            .record_notification_if_new(
                "github:github.com:42",
                "new_incident",
                "ratchet:4568",
                "Main broken again",
                4_000,
            )
            .unwrap()
            .expect("cleared key should allow new notification");
        assert_eq!(second.id, "notif-2");

        // Acknowledging marks only the targeted notification.
        let acked = reopened
            .acknowledge_notification("notif-1", 5_000)
            .unwrap()
            .expect("existing notification should acknowledge");
        assert_eq!(acked.acknowledged_at_ms, Some(5_000));
        assert_eq!(reopened.list_notifications(true).unwrap().len(), 1);
        assert_eq!(reopened.list_notifications(true).unwrap()[0].id, "notif-2");
        assert!(
            reopened
                .acknowledge_notification("notif-missing", 5_000)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn service_checkpoint_persists_monotonically() {
        let db = crate::tests::temp_db("notifications-checkpoint");
        let mut store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.load_service_checkpoint("notifications").unwrap(),
            None
        );

        store
            .save_service_checkpoint("notifications", 10_000, 42)
            .unwrap();
        store
            .save_service_checkpoint("notifications", 5_000, 10)
            .unwrap();
        assert_eq!(
            store.load_service_checkpoint("notifications").unwrap(),
            Some((10_000, 42))
        );
        store
            .save_service_checkpoint("notifications", 20_000, 99)
            .unwrap();
        drop(store);

        let reopened = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            reopened.load_service_checkpoint("notifications").unwrap(),
            Some((20_000, 99))
        );
    }

    #[test]
    fn pre_notification_schema_reads_empty_and_upgrades_cleanly() {
        let db = crate::tests::temp_db("notifications-upgrade");
        let mut conn = rusqlite::Connection::open(&db).unwrap();
        for version in 1..=HOSTED_REPOS_SCHEMA_VERSION {
            if version == 10 {
                conn.execute_batch(
                    "ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;
                     ALTER TABLE profile_accounts DROP COLUMN credential_owned;
                     INSERT INTO schema_migrations (version) VALUES (10);
                     PRAGMA user_version = 10;",
                )
                .unwrap();
            } else {
                apply_migration(&mut conn, version).unwrap();
            }
        }
        drop(conn);

        let ro = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(ro.schema_version().unwrap(), HOSTED_REPOS_SCHEMA_VERSION);
        assert!(ro.list_notifications(false).unwrap().is_empty());
        assert!(ro.api_events_after(0, 10).unwrap().is_empty());
        drop(ro);

        let upgraded = SqliteStore::open(&db).unwrap();
        assert_eq!(upgraded.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(crate::backup_path_for(&db, HOSTED_REPOS_SCHEMA_VERSION).exists());
    }
}
