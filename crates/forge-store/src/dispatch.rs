//! Durable tracking of dispatched GitHub Actions runs, cancellation state, and minutes used.

use rusqlite::{OptionalExtension, params};

use crate::migrations::{DISPATCH_RUNS_SCHEMA_VERSION, DISPATCH_TRUNK_SNAPSHOT_SCHEMA_VERSION};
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
    pub trunk_commit_sha: String,
    pub trunk_workflow_digest: String,
    pub required_checks: Vec<String>,
    pub price_per_min_micro_usd: u64,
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
        let price_per_min = i64::try_from(record.price_per_min_micro_usd)
            .map_err(|_| StoreError::InvalidInput("price_per_min_micro_usd overflow".into()))?;
        let required_checks_json = serde_json::to_string(&record.required_checks)
            .map_err(|err| StoreError::InvalidInput(format!("invalid required_checks: {err}")))?;

        self.conn.execute(
            "INSERT INTO dispatched_runs
             (id, idempotency_key, repository, workflow, target_ref, head_sha,
              runner_label, destination_id, github_run_id, status, conclusion,
              superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
              trunk_commit_sha, trunk_workflow_digest, required_checks, price_per_min_micro_usd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20)
             ON CONFLICT(id) DO UPDATE SET
              github_run_id = COALESCE(excluded.github_run_id, dispatched_runs.github_run_id),
              status = excluded.status,
              conclusion = COALESCE(excluded.conclusion, dispatched_runs.conclusion),
              superseded_by = COALESCE(excluded.superseded_by, dispatched_runs.superseded_by),
              duration_secs = excluded.duration_secs,
              minutes_used = excluded.minutes_used,
              updated_at_ms = excluded.updated_at_ms",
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
                record.trunk_commit_sha,
                record.trunk_workflow_digest,
                required_checks_json,
                price_per_min,
            ],
        )?;
        Ok(())
    }

    /// Look up a dispatched run by its Supremal dispatch/action ID.
    pub fn get_dispatched_run(&self, id: &str) -> Result<Option<DispatchedRunRecord>, StoreError> {
        let version = self.schema_version()?;
        if version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(None);
        }
        if version < DISPATCH_TRUNK_SNAPSHOT_SCHEMA_VERSION {
            return self
                .conn
                .query_row(
                    "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                            runner_label, destination_id, github_run_id, status, conclusion,
                            superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms
                     FROM dispatched_runs WHERE id = ?1",
                    [id],
                    row_to_legacy_record,
                )
                .optional()
                .map_err(StoreError::from);
        }
        self.conn
            .query_row(
                "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                        runner_label, destination_id, github_run_id, status, conclusion,
                        superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                        trunk_commit_sha, trunk_workflow_digest, required_checks,
                        price_per_min_micro_usd
                 FROM dispatched_runs WHERE id = ?1",
                [id],
                row_to_record,
            )
            .optional()
            .map_err(StoreError::from)
    }

    /// List all dispatched runs for a repository ordered by creation time.
    pub fn list_dispatched_runs(
        &self,
        repository: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        let version = self.schema_version()?;
        if version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        if version < DISPATCH_TRUNK_SNAPSHOT_SCHEMA_VERSION {
            let mut stmt = self.conn.prepare(
                "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                        runner_label, destination_id, github_run_id, status, conclusion,
                        superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms
                 FROM dispatched_runs
                 WHERE repository = ?1
                 ORDER BY created_at_ms, id",
            )?;
            let rows = stmt.query_map([repository], row_to_legacy_record)?;
            return Ok(rows.collect::<Result<_, _>>()?);
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    trunk_commit_sha, trunk_workflow_digest, required_checks,
                    price_per_min_micro_usd
             FROM dispatched_runs
             WHERE repository = ?1
             ORDER BY created_at_ms, id",
        )?;
        let rows = stmt.query_map([repository], row_to_record)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// List active (non-terminal) dispatched runs for `(repository, target_ref)`.
    pub fn list_active_dispatched_runs(
        &self,
        repository: &str,
        target_ref: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        let version = self.schema_version()?;
        if version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        if version < DISPATCH_TRUNK_SNAPSHOT_SCHEMA_VERSION {
            let mut stmt = self.conn.prepare(
                "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                        runner_label, destination_id, github_run_id, status, conclusion,
                        superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms
                 FROM dispatched_runs
                 WHERE repository = ?1 AND target_ref = ?2
                   AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded', 'audit_failed')
                 ORDER BY created_at_ms, id",
            )?;
            let rows = stmt.query_map(params![repository, target_ref], row_to_legacy_record)?;
            return Ok(rows.collect::<Result<_, _>>()?);
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    trunk_commit_sha, trunk_workflow_digest, required_checks,
                    price_per_min_micro_usd
             FROM dispatched_runs
             WHERE repository = ?1 AND target_ref = ?2
               AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded', 'audit_failed')
             ORDER BY created_at_ms, id",
        )?;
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

fn row_to_legacy_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchedRunRecord> {
    let github_run_id: Option<i64> = row.get(8)?;
    let duration_secs: i64 = row.get(12)?;
    let minutes_used: i64 = row.get(13)?;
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
        trunk_commit_sha: String::new(),
        trunk_workflow_digest: String::new(),
        required_checks: Vec::new(),
        price_per_min_micro_usd: 0,
    })
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchedRunRecord> {
    let mut record = row_to_legacy_record(row)?;
    record.trunk_commit_sha = row.get(16)?;
    record.trunk_workflow_digest = row.get(17)?;
    let required_checks_raw: String = row.get(18)?;
    record.required_checks = serde_json::from_str(&required_checks_raw).map_err(|err| {
        rusqlite::Error::FromSqlConversionFailure(18, rusqlite::types::Type::Text, Box::new(err))
    })?;
    let price_per_min: i64 = row.get(19)?;
    record.price_per_min_micro_usd = u64::try_from(price_per_min).unwrap_or(0);
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{RESULT_APPLICABILITY_SCHEMA_VERSION, read_user_version};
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
            trunk_commit_sha: "trunk-sha-001".into(),
            trunk_workflow_digest: "sha256:trunk-workflow".into(),
            required_checks: vec!["check (linux)".into()],
            price_per_min_micro_usd: 6_000,
        }
    }

    #[test]
    fn migration_sixteen_preserves_prior_tables_and_records_cancellation_minutes() {
        let db = temp_db("dispatched-runs");
        let old = SqliteStore::open_for_test(&db).unwrap();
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

        let store = SqliteStore::open_for_test(&db).unwrap();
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
}
