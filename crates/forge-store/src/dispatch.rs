//! Durable tracking of dispatched GitHub Actions runs, cancellation state, and minutes used.

use rusqlite::{OptionalExtension, params};

use crate::migrations::{DISPATCH_BASELINE_SCHEMA_VERSION, DISPATCH_RUNS_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

/// Durable record of a workflow run dispatched by Supremal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedRunRecord {
    pub id: String,
    pub idempotency_key: String,
    pub repository: String,
    pub workflow: String,
    pub target_ref: String,
    pub head_sha: String,
    pub runner_label: String,
    pub destination_id: String,
    pub github_run_id: Option<u64>,
    pub status: String,
    pub conclusion: Option<String>,
    pub superseded_by: Option<String>,
    pub duration_secs: u64,
    pub minutes_used: u64,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
    pub baseline_run_ids: Vec<u64>,
}

impl SqliteStore {
    /// Insert or update a dispatched run record by its action/dispatch ID.
    pub fn upsert_dispatched_run(&self, record: &DispatchedRunRecord) -> Result<(), StoreError> {
        if record.id.trim().is_empty()
            || record.idempotency_key.trim().is_empty()
            || record.repository.trim().is_empty()
            || record.workflow.trim().is_empty()
            || record.target_ref.trim().is_empty()
            || record.head_sha.trim().is_empty()
        {
            return Err(StoreError::InvalidInput(
                "dispatched run record is missing required fields".into(),
            ));
        }
        let github_run_id = record
            .github_run_id
            .map(|id| {
                i64::try_from(id).map_err(|_| StoreError::InvalidInput("run_id overflow".into()))
            })
            .transpose()?;
        let duration_secs = i64::try_from(record.duration_secs)
            .map_err(|_| StoreError::InvalidInput("duration_secs overflow".into()))?;
        let minutes_used = i64::try_from(record.minutes_used)
            .map_err(|_| StoreError::InvalidInput("minutes_used overflow".into()))?;
        let baseline_run_ids = serde_json::to_string(&record.baseline_run_ids)
            .map_err(|err| StoreError::InvalidInput(format!("invalid baseline_run_ids: {err}")))?;

        self.conn.execute(
            "INSERT INTO dispatched_runs
             (id, idempotency_key, repository, workflow, target_ref, head_sha,
              runner_label, destination_id, github_run_id, status, conclusion,
              superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
              baseline_run_ids)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT(id) DO UPDATE SET
              github_run_id = COALESCE(excluded.github_run_id, dispatched_runs.github_run_id),
              status = excluded.status,
              conclusion = COALESCE(excluded.conclusion, dispatched_runs.conclusion),
              superseded_by = COALESCE(excluded.superseded_by, dispatched_runs.superseded_by),
              duration_secs = excluded.duration_secs,
              minutes_used = excluded.minutes_used,
              updated_at_ms = excluded.updated_at_ms,
              baseline_run_ids = CASE
                  WHEN dispatched_runs.baseline_run_ids = '[]' THEN excluded.baseline_run_ids
                  ELSE dispatched_runs.baseline_run_ids
              END",
            params![
                record.id,
                record.idempotency_key,
                record.repository,
                record.workflow,
                record.target_ref,
                record.head_sha,
                record.runner_label,
                record.destination_id,
                github_run_id,
                record.status,
                record.conclusion,
                record.superseded_by,
                duration_secs,
                minutes_used,
                record.created_at_ms,
                record.updated_at_ms,
                baseline_run_ids,
            ],
        )?;
        Ok(())
    }

    /// Look up a dispatched run by its Supremal dispatch/action ID.
    pub fn get_dispatched_run(&self, id: &str) -> Result<Option<DispatchedRunRecord>, StoreError> {
        let schema_version = self.schema_version()?;
        if schema_version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(None);
        }
        let sql = if schema_version >= DISPATCH_BASELINE_SCHEMA_VERSION {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    baseline_run_ids
             FROM dispatched_runs WHERE id = ?1"
        } else {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    '[]'
             FROM dispatched_runs WHERE id = ?1"
        };
        self.conn
            .query_row(sql, [id], row_to_record)
            .optional()
            .map_err(StoreError::from)
    }

    /// List all dispatched runs for a repository ordered by creation time.
    pub fn list_dispatched_runs(
        &self,
        repository: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        let schema_version = self.schema_version()?;
        if schema_version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if schema_version >= DISPATCH_BASELINE_SCHEMA_VERSION {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    baseline_run_ids
             FROM dispatched_runs
             WHERE repository = ?1
             ORDER BY created_at_ms, id"
        } else {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    '[]'
             FROM dispatched_runs
             WHERE repository = ?1
             ORDER BY created_at_ms, id"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([repository], row_to_record)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// List active (non-terminal) dispatched runs for `(repository, target_ref)`.
    pub fn list_active_dispatched_runs(
        &self,
        repository: &str,
        target_ref: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        let schema_version = self.schema_version()?;
        if schema_version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if schema_version >= DISPATCH_BASELINE_SCHEMA_VERSION {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    baseline_run_ids
             FROM dispatched_runs
             WHERE repository = ?1 AND target_ref = ?2
               AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded')
             ORDER BY created_at_ms, id"
        } else {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    '[]'
             FROM dispatched_runs
             WHERE repository = ?1 AND target_ref = ?2
               AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded')
             ORDER BY created_at_ms, id"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![repository, target_ref], row_to_record)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Mark a dispatched run cancelled and record its elapsed seconds and billable minutes.
    pub fn record_run_cancellation(
        &self,
        github_run_id: u64,
        superseded_by: &str,
        duration_secs: u64,
        minutes_used: u64,
        updated_at_ms: i64,
    ) -> Result<usize, StoreError> {
        let run_id = i64::try_from(github_run_id)
            .map_err(|_| StoreError::InvalidInput("run_id overflow".into()))?;
        let duration = i64::try_from(duration_secs)
            .map_err(|_| StoreError::InvalidInput("duration_secs overflow".into()))?;
        let minutes = i64::try_from(minutes_used)
            .map_err(|_| StoreError::InvalidInput("minutes_used overflow".into()))?;
        let updated = self.conn.execute(
            "UPDATE dispatched_runs
             SET status = 'cancelled',
                 conclusion = 'cancelled',
                 superseded_by = ?2,
                 duration_secs = ?3,
                 minutes_used = ?4,
                 updated_at_ms = ?5
             WHERE github_run_id = ?1",
            params![run_id, superseded_by, duration, minutes, updated_at_ms],
        )?;
        Ok(updated)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchedRunRecord> {
    let github_run_id: Option<i64> = row.get(8)?;
    let duration_secs: i64 = row.get(12)?;
    let minutes_used: i64 = row.get(13)?;
    let baseline_json: String = row
        .get::<_, Option<String>>(16)?
        .unwrap_or_else(|| "[]".to_owned());
    let baseline_run_ids: Vec<u64> = serde_json::from_str(&baseline_json).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(16, rusqlite::types::Type::Text, Box::new(err))
    })?;
    Ok(DispatchedRunRecord {
        id: row.get(0)?,
        idempotency_key: row.get(1)?,
        repository: row.get(2)?,
        workflow: row.get(3)?,
        target_ref: row.get(4)?,
        head_sha: row.get(5)?,
        runner_label: row.get(6)?,
        destination_id: row.get(7)?,
        github_run_id: github_run_id.and_then(|v| u64::try_from(v).ok()),
        status: row.get(9)?,
        conclusion: row.get(10)?,
        superseded_by: row.get(11)?,
        duration_secs: u64::try_from(duration_secs).unwrap_or(0),
        minutes_used: u64::try_from(minutes_used).unwrap_or(0),
        created_at_ms: row.get(14)?,
        updated_at_ms: row.get(15)?,
        baseline_run_ids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{
        CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION, RESULT_APPLICABILITY_SCHEMA_VERSION,
        read_user_version,
    };
    use crate::tests::{cleanup, temp_db};
    use rusqlite::Connection;

    fn sample(id: &str, run_id: u64, head_sha: &str) -> DispatchedRunRecord {
        DispatchedRunRecord {
            id: id.into(),
            idempotency_key: format!("key-{id}"),
            repository: "Ordinality-Labs/ordinality".into(),
            workflow: "check.yml".into(),
            target_ref: "refs/heads/feat".into(),
            head_sha: head_sha.into(),
            runner_label: "ord-local".into(),
            destination_id: "ord-local".into(),
            github_run_id: Some(run_id),
            status: "in_progress".into(),
            conclusion: None,
            superseded_by: None,
            duration_secs: 0,
            minutes_used: 0,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
            baseline_run_ids: Vec::new(),
        }
    }

    #[test]
    fn migration_sixteen_preserves_prior_tables_and_records_cancellation_minutes() {
        let db = temp_db("dispatched-runs");
        let old = SqliteStore::open(&db).unwrap();
        old.conn
            .execute_batch(
                "DROP TABLE IF EXISTS mirror_remote_refs;
                 DROP TABLE IF EXISTS mirror_retained_commits;
                 DROP TABLE IF EXISTS repository_mirrors;
                 DROP TABLE IF EXISTS push_outbox;
                 DROP TABLE IF EXISTS push_record_refs;
                 DROP TABLE IF EXISTS push_records;
                 DROP TABLE IF EXISTS repo_refs;
                 DROP TABLE runner_report_deliveries;
                 DROP TABLE runner_job_logs;
                 DROP TABLE runner_jobs;
                 DROP TABLE runners;
                 DROP TABLE spending_jobs;
                 DROP TABLE spending_credits;
                 DROP TABLE spending_budgets;
                 DROP TABLE dispatched_runs;
                 DELETE FROM schema_migrations WHERE version >= 16;
                 PRAGMA user_version = 15;",
            )
            .unwrap();
        drop(old);

        let readonly = SqliteStore::open_readonly(&db).unwrap();
        assert!(
            readonly
                .list_dispatched_runs("Ordinality-Labs/ordinality")
                .unwrap()
                .is_empty()
        );
        assert!(readonly.get_dispatched_run("dispatch-1").unwrap().is_none());
        drop(readonly);
        let conn = Connection::open(&db).unwrap();
        assert_eq!(
            read_user_version(&conn).unwrap(),
            RESULT_APPLICABILITY_SCHEMA_VERSION
        );
        drop(conn);

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        assert!(crate::backup_path_for(&db, RESULT_APPLICABILITY_SCHEMA_VERSION).exists());

        store
            .upsert_dispatched_run(&sample("dispatch-1", 5001, "old-sha"))
            .unwrap();
        let active = store
            .list_active_dispatched_runs("Ordinality-Labs/ordinality", "refs/heads/feat")
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].github_run_id, Some(5001));

        let updated = store
            .record_run_cancellation(5001, "new-sha", 125, 3, 2_000)
            .unwrap();
        assert_eq!(updated, 1);

        let active_after = store
            .list_active_dispatched_runs("Ordinality-Labs/ordinality", "refs/heads/feat")
            .unwrap();
        assert!(active_after.is_empty());

        let mut waiting = sample("dispatch-waiting", 5002, "old-sha");
        waiting.status = "waiting".into();
        store.upsert_dispatched_run(&waiting).unwrap();
        let active_with_waiting = store
            .list_active_dispatched_runs("Ordinality-Labs/ordinality", "refs/heads/feat")
            .unwrap();
        assert_eq!(active_with_waiting.len(), 1);
        assert_eq!(active_with_waiting[0].github_run_id, Some(5002));

        let record = store.get_dispatched_run("dispatch-1").unwrap().unwrap();
        assert_eq!(record.status, "cancelled");
        assert_eq!(record.conclusion.as_deref(), Some("cancelled"));
        assert_eq!(record.superseded_by.as_deref(), Some("new-sha"));
        assert_eq!(record.duration_secs, 125);
        assert_eq!(record.minutes_used, 3);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn migration_twenty_five_persists_baseline_run_ids_and_preserves_readonly_v24() {
        let db = temp_db("dispatched-runs-v25");
        let old = SqliteStore::open(&db).unwrap();
        old.conn
            .execute_batch(
                "DROP TABLE dispatched_runs;
                 CREATE TABLE dispatched_runs (
                     id TEXT PRIMARY KEY,
                     idempotency_key TEXT NOT NULL UNIQUE,
                     repository TEXT NOT NULL,
                     workflow TEXT NOT NULL,
                     target_ref TEXT NOT NULL,
                     head_sha TEXT NOT NULL,
                     runner_label TEXT NOT NULL,
                     destination_id TEXT NOT NULL,
                     github_run_id INTEGER,
                     status TEXT NOT NULL,
                     conclusion TEXT,
                     superseded_by TEXT,
                     duration_secs INTEGER NOT NULL DEFAULT 0,
                     minutes_used INTEGER NOT NULL DEFAULT 0,
                     created_at_ms INTEGER NOT NULL,
                     updated_at_ms INTEGER NOT NULL
                 );
                 INSERT INTO dispatched_runs (
                     id, idempotency_key, repository, workflow, target_ref, head_sha,
                     runner_label, destination_id, github_run_id, status, created_at_ms, updated_at_ms
                 ) VALUES (
                     'legacy-dispatch', 'key-legacy', 'Ordinality-Labs/ordinality', 'check.yml',
                     'refs/heads/feat', 'legacy-sha', 'ord-local', 'ord-local', 4001, 'dispatched',
                     1000, 1000
                 );
                 DELETE FROM schema_migrations WHERE version >= 25;
                 PRAGMA user_version = 24;",
            )
            .unwrap();
        drop(old);

        let readonly = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            readonly.schema_version().unwrap(),
            CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION
        );
        let legacy = readonly
            .get_dispatched_run("legacy-dispatch")
            .unwrap()
            .unwrap();
        assert_eq!(legacy.github_run_id, Some(4001));
        assert!(legacy.baseline_run_ids.is_empty());
        assert_eq!(
            readonly
                .list_dispatched_runs("Ordinality-Labs/ordinality")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            readonly
                .list_active_dispatched_runs("Ordinality-Labs/ordinality", "refs/heads/feat")
                .unwrap()
                .len(),
            1
        );
        drop(readonly);

        let conn = Connection::open(&db).unwrap();
        assert_eq!(
            read_user_version(&conn).unwrap(),
            CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION
        );
        drop(conn);

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        let backup = crate::backup_path_for(&db, CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION);
        assert!(backup.exists());
        let backup_conn = Connection::open(&backup).unwrap();
        assert_eq!(
            read_user_version(&backup_conn).unwrap(),
            CLAIM_TARGET_NORMALIZATION_SCHEMA_VERSION
        );
        drop(backup_conn);

        let migrated_legacy = store
            .get_dispatched_run("legacy-dispatch")
            .unwrap()
            .unwrap();
        assert_eq!(migrated_legacy.github_run_id, Some(4001));
        assert!(migrated_legacy.baseline_run_ids.is_empty());

        let mut with_baseline = sample("dispatch-baseline", 5010, "new-sha");
        with_baseline.status = "pending".into();
        with_baseline.github_run_id = None;
        with_baseline.created_at_ms = 1_500;
        with_baseline.updated_at_ms = 1_500;
        with_baseline.baseline_run_ids = vec![1001, 1002, 1003];
        store.upsert_dispatched_run(&with_baseline).unwrap();

        let fetched = store
            .get_dispatched_run("dispatch-baseline")
            .unwrap()
            .unwrap();
        assert_eq!(fetched.baseline_run_ids, vec![1001, 1002, 1003]);

        // Subsequent status update preserves persisted non-empty baseline_run_ids.
        let mut updated = fetched.clone();
        updated.status = "dispatched".into();
        updated.github_run_id = Some(5010);
        updated.baseline_run_ids = Vec::new();
        updated.updated_at_ms = 2_000;
        store.upsert_dispatched_run(&updated).unwrap();

        let after_update = store
            .get_dispatched_run("dispatch-baseline")
            .unwrap()
            .unwrap();
        assert_eq!(after_update.status, "dispatched");
        assert_eq!(after_update.github_run_id, Some(5010));
        assert_eq!(after_update.baseline_run_ids, vec![1001, 1002, 1003]);

        let listed = store
            .list_dispatched_runs("Ordinality-Labs/ordinality")
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[1].baseline_run_ids, vec![1001, 1002, 1003]);

        let active = store
            .list_active_dispatched_runs("Ordinality-Labs/ordinality", "refs/heads/feat")
            .unwrap();
        assert_eq!(active.len(), 2);
        assert_eq!(active[1].baseline_run_ids, vec![1001, 1002, 1003]);

        drop(store);
        cleanup(&db);
    }
}
