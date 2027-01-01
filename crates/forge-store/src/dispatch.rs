//! Durable tracking of dispatched GitHub Actions runs, cancellation state, and minutes used.

use rusqlite::{OptionalExtension, params};

use crate::migrations::{DISPATCH_RUNS_SCHEMA_VERSION, DISPATCH_TRUNK_REF_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

/// Durable record of a workflow run dispatched by Supremal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedRunRecord {
    pub id: String,
    pub idempotency_key: String,
    pub repository: String,
    pub workflow: String,
    pub target_ref: String,
    pub trunk_ref: Option<String>,
    pub trunk_sha: Option<String>,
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

        self.conn.execute(
            "INSERT INTO dispatched_runs
             (id, idempotency_key, repository, workflow, target_ref, head_sha,
              runner_label, destination_id, github_run_id, status, conclusion,
              superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
              trunk_ref, trunk_sha)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
             ON CONFLICT(id) DO UPDATE SET
              github_run_id = COALESCE(excluded.github_run_id, dispatched_runs.github_run_id),
              status = excluded.status,
              conclusion = COALESCE(excluded.conclusion, dispatched_runs.conclusion),
              superseded_by = COALESCE(excluded.superseded_by, dispatched_runs.superseded_by),
              duration_secs = excluded.duration_secs,
              minutes_used = excluded.minutes_used,
              updated_at_ms = excluded.updated_at_ms,
              trunk_ref = COALESCE(excluded.trunk_ref, dispatched_runs.trunk_ref),
              trunk_sha = COALESCE(excluded.trunk_sha, dispatched_runs.trunk_sha)",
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
                record.trunk_ref,
                record.trunk_sha,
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
        let sql = if version < DISPATCH_TRUNK_REF_SCHEMA_VERSION {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    NULL, NULL
             FROM dispatched_runs WHERE id = ?1"
        } else {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    trunk_ref, trunk_sha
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
        let version = self.schema_version()?;
        if version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if version < DISPATCH_TRUNK_REF_SCHEMA_VERSION {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    NULL, NULL
             FROM dispatched_runs
             WHERE repository = ?1
             ORDER BY created_at_ms, id"
        } else {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    trunk_ref, trunk_sha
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
        let version = self.schema_version()?;
        if version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if version < DISPATCH_TRUNK_REF_SCHEMA_VERSION {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    NULL, NULL
             FROM dispatched_runs
             WHERE repository = ?1 AND target_ref = ?2
               AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded')
             ORDER BY created_at_ms, id"
        } else {
            "SELECT id, idempotency_key, repository, workflow, target_ref, head_sha,
                    runner_label, destination_id, github_run_id, status, conclusion,
                    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
                    trunk_ref, trunk_sha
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
    Ok(DispatchedRunRecord {
        id: row.get(0)?,
        idempotency_key: row.get(1)?,
        repository: row.get(2)?,
        workflow: row.get(3)?,
        target_ref: row.get(4)?,
        trunk_ref: row.get(16)?,
        trunk_sha: row.get(17)?,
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
    })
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
            trunk_ref: None,
            trunk_sha: None,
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
        assert_eq!(record.trunk_ref, None);
        assert_eq!(record.trunk_sha, None);

        let mut trunk_record = sample("dispatch-trunk", 5003, "candidate-sha");
        trunk_record.trunk_ref = Some("refs/heads/main".into());
        trunk_record.trunk_sha = Some("trunk-tip-sha".into());
        store.upsert_dispatched_run(&trunk_record).unwrap();
        let loaded_trunk = store.get_dispatched_run("dispatch-trunk").unwrap().unwrap();
        assert_eq!(loaded_trunk.trunk_ref.as_deref(), Some("refs/heads/main"));
        assert_eq!(loaded_trunk.trunk_sha.as_deref(), Some("trunk-tip-sha"));
        assert_eq!(loaded_trunk.head_sha, "candidate-sha");
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn migration_twenty_four_reads_v23_readonly_and_adds_trunk_columns() {
        let db = temp_db("dispatched-runs-v24");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=23 {
            if version == 10 {
                conn.execute_batch(
                    "ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;
                     ALTER TABLE profile_accounts DROP COLUMN credential_owned;
                     INSERT INTO schema_migrations (version) VALUES (10);
                     PRAGMA user_version = 10;",
                )
                .unwrap();
            } else {
                crate::migrations::apply_migration(&mut conn, version).unwrap();
            }
        }
        conn.execute(
            "INSERT INTO dispatched_runs
             (id, idempotency_key, repository, workflow, target_ref, head_sha,
              runner_label, destination_id, github_run_id, status, created_at_ms, updated_at_ms)
             VALUES ('legacy-1', 'legacy-key', 'Ordinality-Labs/ordinality', 'check.yml',
                     'refs/heads/feat', 'legacy-sha', 'ord-local', 'ord-local', 7001,
                     'in_progress', 1000, 1000)",
            [],
        )
        .unwrap();
        drop(conn);

        let readonly = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            readonly.schema_version().unwrap(),
            crate::migrations::HOSTED_REPOS_SCHEMA_VERSION
        );
        let legacy = readonly.get_dispatched_run("legacy-1").unwrap().unwrap();
        assert_eq!(legacy.head_sha, "legacy-sha");
        assert_eq!(legacy.trunk_ref, None);
        assert_eq!(legacy.trunk_sha, None);
        assert_eq!(
            readonly
                .list_active_dispatched_runs("Ordinality-Labs/ordinality", "refs/heads/feat")
                .unwrap()
                .len(),
            1
        );
        drop(readonly);

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        assert!(
            crate::backup_path_for(&db, crate::migrations::HOSTED_REPOS_SCHEMA_VERSION).exists()
        );
        let preserved = store.get_dispatched_run("legacy-1").unwrap().unwrap();
        assert_eq!(preserved.trunk_ref, None);
        assert_eq!(preserved.trunk_sha, None);

        let mut fork_rec = sample("fork-1", 7002, "candidate-sha");
        fork_rec.target_ref = "pull/42".into();
        fork_rec.trunk_ref = Some("refs/heads/main".into());
        fork_rec.trunk_sha = Some("trunk-sha".into());
        store.upsert_dispatched_run(&fork_rec).unwrap();
        let loaded = store.get_dispatched_run("fork-1").unwrap().unwrap();
        assert_eq!(loaded.trunk_ref.as_deref(), Some("refs/heads/main"));
        assert_eq!(loaded.trunk_sha.as_deref(), Some("trunk-sha"));
        assert_eq!(loaded.head_sha, "candidate-sha");
        drop(store);
        cleanup(&db);
    }
}
