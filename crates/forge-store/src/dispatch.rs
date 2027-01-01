//! Durable tracking of dispatched GitHub Actions runs, cancellation state, and minutes used.

use rusqlite::{OptionalExtension, params};

use crate::migrations::{
    BUDGET_SCHEMA_VERSION, DISPATCH_RUNS_SCHEMA_VERSION, DISPATCH_TELEMETRY_SCHEMA_VERSION,
};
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
    pub spending_job_id: Option<String>,
    pub price_per_min_micro_usd: Option<u64>,
    pub predicted_wait_secs: Option<u64>,
    pub predicted_run_secs: Option<u64>,
    pub predicted_cost_micro_usd: Option<u64>,
    pub actual_wait_secs: Option<u64>,
    pub actual_cost_micro_usd: Option<u64>,
}

/// Dispatched run telemetry joined with optional linked `spending_jobs` accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedRunComparison {
    pub run: DispatchedRunRecord,
    pub spending_job_state: Option<String>,
    pub spending_estimate_money_micro_usd: Option<u64>,
    pub spending_estimate_minutes: Option<u64>,
    pub spending_actual_money_micro_usd: Option<u64>,
    pub spending_actual_minutes: Option<u64>,
    pub spending_actual_net_micro_usd: Option<u64>,
}

const LEGACY_SELECT_COLUMNS: &str =
    "id, idempotency_key, repository, workflow, target_ref, head_sha,
    runner_label, destination_id, github_run_id, status, conclusion,
    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms";

const TELEMETRY_SELECT_COLUMNS: &str =
    "id, idempotency_key, repository, workflow, target_ref, head_sha,
    runner_label, destination_id, github_run_id, status, conclusion,
    superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
    spending_job_id, price_per_min_micro_usd, predicted_wait_secs, predicted_run_secs,
    predicted_cost_micro_usd, actual_wait_secs, actual_cost_micro_usd";

fn opt_u64_to_i64(value: Option<u64>, field: &str) -> Result<Option<i64>, StoreError> {
    value
        .map(|v| {
            i64::try_from(v).map_err(|_| StoreError::InvalidInput(format!("{field} overflow")))
        })
        .transpose()
}

fn opt_i64_to_u64(value: Option<i64>) -> Option<u64> {
    value.and_then(|v| u64::try_from(v).ok())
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
        let github_run_id = opt_u64_to_i64(record.github_run_id, "run_id")?;
        let duration_secs = i64::try_from(record.duration_secs)
            .map_err(|_| StoreError::InvalidInput("duration_secs overflow".into()))?;
        let minutes_used = i64::try_from(record.minutes_used)
            .map_err(|_| StoreError::InvalidInput("minutes_used overflow".into()))?;
        let price_per_min_micro_usd =
            opt_u64_to_i64(record.price_per_min_micro_usd, "price_per_min_micro_usd")?;
        let predicted_wait_secs =
            opt_u64_to_i64(record.predicted_wait_secs, "predicted_wait_secs")?;
        let predicted_run_secs = opt_u64_to_i64(record.predicted_run_secs, "predicted_run_secs")?;
        let predicted_cost_micro_usd =
            opt_u64_to_i64(record.predicted_cost_micro_usd, "predicted_cost_micro_usd")?;
        let actual_wait_secs = opt_u64_to_i64(record.actual_wait_secs, "actual_wait_secs")?;
        let actual_cost_micro_usd =
            opt_u64_to_i64(record.actual_cost_micro_usd, "actual_cost_micro_usd")?;

        self.conn.execute(
            "INSERT INTO dispatched_runs
             (id, idempotency_key, repository, workflow, target_ref, head_sha,
              runner_label, destination_id, github_run_id, status, conclusion,
              superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms,
              spending_job_id, price_per_min_micro_usd, predicted_wait_secs,
              predicted_run_secs, predicted_cost_micro_usd, actual_wait_secs,
              actual_cost_micro_usd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                     ?17, ?18, ?19, ?20, ?21, ?22, ?23)
             ON CONFLICT(id) DO UPDATE SET
              github_run_id = COALESCE(excluded.github_run_id, dispatched_runs.github_run_id),
              status = excluded.status,
              conclusion = COALESCE(excluded.conclusion, dispatched_runs.conclusion),
              superseded_by = COALESCE(excluded.superseded_by, dispatched_runs.superseded_by),
              duration_secs = excluded.duration_secs,
              minutes_used = excluded.minutes_used,
              updated_at_ms = excluded.updated_at_ms,
              spending_job_id = COALESCE(excluded.spending_job_id, dispatched_runs.spending_job_id),
              price_per_min_micro_usd = COALESCE(excluded.price_per_min_micro_usd, dispatched_runs.price_per_min_micro_usd),
              predicted_wait_secs = COALESCE(excluded.predicted_wait_secs, dispatched_runs.predicted_wait_secs),
              predicted_run_secs = COALESCE(excluded.predicted_run_secs, dispatched_runs.predicted_run_secs),
              predicted_cost_micro_usd = COALESCE(excluded.predicted_cost_micro_usd, dispatched_runs.predicted_cost_micro_usd),
              actual_wait_secs = COALESCE(excluded.actual_wait_secs, dispatched_runs.actual_wait_secs),
              actual_cost_micro_usd = COALESCE(excluded.actual_cost_micro_usd, dispatched_runs.actual_cost_micro_usd)",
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
                record.spending_job_id,
                price_per_min_micro_usd,
                predicted_wait_secs,
                predicted_run_secs,
                predicted_cost_micro_usd,
                actual_wait_secs,
                actual_cost_micro_usd,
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
        if version < DISPATCH_TELEMETRY_SCHEMA_VERSION {
            return self
                .conn
                .query_row(
                    &format!("SELECT {LEGACY_SELECT_COLUMNS} FROM dispatched_runs WHERE id = ?1"),
                    [id],
                    legacy_row_to_record,
                )
                .optional()
                .map_err(StoreError::from);
        }
        self.conn
            .query_row(
                &format!("SELECT {TELEMETRY_SELECT_COLUMNS} FROM dispatched_runs WHERE id = ?1"),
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
        if version < DISPATCH_TELEMETRY_SCHEMA_VERSION {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {LEGACY_SELECT_COLUMNS}
                 FROM dispatched_runs
                 WHERE repository = ?1
                 ORDER BY created_at_ms, id"
            ))?;
            let rows = stmt.query_map([repository], legacy_row_to_record)?;
            return Ok(rows.collect::<Result<_, _>>()?);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {TELEMETRY_SELECT_COLUMNS}
             FROM dispatched_runs
             WHERE repository = ?1
             ORDER BY created_at_ms, id"
        ))?;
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
        if version < DISPATCH_TELEMETRY_SCHEMA_VERSION {
            let mut stmt = self.conn.prepare(&format!(
                "SELECT {LEGACY_SELECT_COLUMNS}
                 FROM dispatched_runs
                 WHERE repository = ?1 AND target_ref = ?2
                   AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded')
                 ORDER BY created_at_ms, id"
            ))?;
            let rows = stmt.query_map(params![repository, target_ref], legacy_row_to_record)?;
            return Ok(rows.collect::<Result<_, _>>()?);
        }
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {TELEMETRY_SELECT_COLUMNS}
             FROM dispatched_runs
             WHERE repository = ?1 AND target_ref = ?2
               AND status NOT IN ('completed', 'cancelled', 'failed', 'superseded')
             ORDER BY created_at_ms, id"
        ))?;
        let rows = stmt.query_map(params![repository, target_ref], row_to_record)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Return distinct runner labels recorded locally for `(repository, head_sha)`.
    pub fn dispatched_runner_labels_for_commit(
        &self,
        repository: &str,
        head_sha: &str,
    ) -> Result<Vec<String>, StoreError> {
        if self.schema_version()? < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT DISTINCT runner_label
             FROM dispatched_runs
             WHERE repository = ?1 AND head_sha = ?2 AND runner_label != ''
             ORDER BY runner_label",
        )?;
        let rows = stmt.query_map(params![repository, head_sha], |row| row.get::<_, String>(0))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// List dispatched runs joined with linked `spending_jobs` rows for predicted-vs-actual comparison.
    pub fn list_dispatched_run_comparisons(
        &self,
        repository: Option<&str>,
    ) -> Result<Vec<DispatchedRunComparison>, StoreError> {
        let version = self.schema_version()?;
        if version < DISPATCH_RUNS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        if version < DISPATCH_TELEMETRY_SCHEMA_VERSION {
            let runs = match repository {
                Some(repo) => self.list_dispatched_runs(repo)?,
                None => {
                    let mut stmt = self.conn.prepare(&format!(
                        "SELECT {LEGACY_SELECT_COLUMNS}
                         FROM dispatched_runs
                         ORDER BY created_at_ms, id"
                    ))?;
                    let rows = stmt.query_map([], legacy_row_to_record)?;
                    rows.collect::<Result<Vec<_>, _>>()?
                }
            };
            return Ok(runs
                .into_iter()
                .map(|run| DispatchedRunComparison {
                    run,
                    spending_job_state: None,
                    spending_estimate_money_micro_usd: None,
                    spending_estimate_minutes: None,
                    spending_actual_money_micro_usd: None,
                    spending_actual_minutes: None,
                    spending_actual_net_micro_usd: None,
                })
                .collect());
        }

        let join_clause = if version >= BUDGET_SCHEMA_VERSION {
            "LEFT JOIN spending_jobs sj ON sj.id = dr.spending_job_id"
        } else {
            ""
        };
        let spending_cols = if version >= BUDGET_SCHEMA_VERSION {
            "sj.state, sj.estimate_money, sj.estimate_minutes, sj.actual_money, sj.actual_minutes, sj.actual_net"
        } else {
            "NULL, NULL, NULL, NULL, NULL, NULL"
        };
        let where_clause = if repository.is_some() {
            "WHERE dr.repository = ?1"
        } else {
            ""
        };
        let sql = format!(
            "SELECT dr.id, dr.idempotency_key, dr.repository, dr.workflow, dr.target_ref,
                    dr.head_sha, dr.runner_label, dr.destination_id, dr.github_run_id,
                    dr.status, dr.conclusion, dr.superseded_by, dr.duration_secs,
                    dr.minutes_used, dr.created_at_ms, dr.updated_at_ms,
                    dr.spending_job_id, dr.price_per_min_micro_usd,
                    dr.predicted_wait_secs, dr.predicted_run_secs,
                    dr.predicted_cost_micro_usd, dr.actual_wait_secs,
                    dr.actual_cost_micro_usd,
                    {spending_cols}
             FROM dispatched_runs dr
             {join_clause}
             {where_clause}
             ORDER BY dr.created_at_ms, dr.id"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let map_row = |row: &rusqlite::Row<'_>| {
            let run = row_to_record(row)?;
            Ok(DispatchedRunComparison {
                run,
                spending_job_state: row.get(23)?,
                spending_estimate_money_micro_usd: opt_i64_to_u64(row.get(24)?),
                spending_estimate_minutes: opt_i64_to_u64(row.get(25)?),
                spending_actual_money_micro_usd: opt_i64_to_u64(row.get(26)?),
                spending_actual_minutes: opt_i64_to_u64(row.get(27)?),
                spending_actual_net_micro_usd: opt_i64_to_u64(row.get(28)?),
            })
        };
        let rows = if let Some(repo) = repository {
            stmt.query_map([repo], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        } else {
            stmt.query_map([], map_row)?
                .collect::<Result<Vec<_>, _>>()?
        };
        Ok(rows)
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
        self.record_run_cancellation_with_telemetry(
            github_run_id,
            superseded_by,
            duration_secs,
            minutes_used,
            None,
            None,
            updated_at_ms,
        )
    }

    /// Mark a dispatched run cancelled and record elapsed seconds, billable minutes,
    /// actual wait seconds, and actual cost in micro-USD.
    #[allow(clippy::too_many_arguments)]
    pub fn record_run_cancellation_with_telemetry(
        &self,
        github_run_id: u64,
        superseded_by: &str,
        duration_secs: u64,
        minutes_used: u64,
        actual_wait_secs: Option<u64>,
        actual_cost_micro_usd: Option<u64>,
        updated_at_ms: i64,
    ) -> Result<usize, StoreError> {
        let run_id = i64::try_from(github_run_id)
            .map_err(|_| StoreError::InvalidInput("run_id overflow".into()))?;
        let duration = i64::try_from(duration_secs)
            .map_err(|_| StoreError::InvalidInput("duration_secs overflow".into()))?;
        let minutes = i64::try_from(minutes_used)
            .map_err(|_| StoreError::InvalidInput("minutes_used overflow".into()))?;
        let wait = opt_u64_to_i64(actual_wait_secs, "actual_wait_secs")?;
        let cost = opt_u64_to_i64(actual_cost_micro_usd, "actual_cost_micro_usd")?;
        let updated = self.conn.execute(
            "UPDATE dispatched_runs
             SET status = 'cancelled',
                 conclusion = 'cancelled',
                 superseded_by = ?2,
                 duration_secs = ?3,
                 minutes_used = ?4,
                 actual_wait_secs = COALESCE(?5, actual_wait_secs),
                 actual_cost_micro_usd = COALESCE(?6, actual_cost_micro_usd),
                 updated_at_ms = ?7
             WHERE github_run_id = ?1",
            params![
                run_id,
                superseded_by,
                duration,
                minutes,
                wait,
                cost,
                updated_at_ms
            ],
        )?;
        Ok(updated)
    }
}

fn legacy_row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchedRunRecord> {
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
        github_run_id: opt_i64_to_u64(github_run_id),
        status: row.get(9)?,
        conclusion: row.get(10)?,
        superseded_by: row.get(11)?,
        duration_secs: u64::try_from(duration_secs).unwrap_or(0),
        minutes_used: u64::try_from(minutes_used).unwrap_or(0),
        created_at_ms: row.get(14)?,
        updated_at_ms: row.get(15)?,
        spending_job_id: None,
        price_per_min_micro_usd: None,
        predicted_wait_secs: None,
        predicted_run_secs: None,
        predicted_cost_micro_usd: None,
        actual_wait_secs: None,
        actual_cost_micro_usd: None,
    })
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<DispatchedRunRecord> {
    let mut record = legacy_row_to_record(row)?;
    record.spending_job_id = row.get(16)?;
    record.price_per_min_micro_usd = opt_i64_to_u64(row.get(17)?);
    record.predicted_wait_secs = opt_i64_to_u64(row.get(18)?);
    record.predicted_run_secs = opt_i64_to_u64(row.get(19)?);
    record.predicted_cost_micro_usd = opt_i64_to_u64(row.get(20)?);
    record.actual_wait_secs = opt_i64_to_u64(row.get(21)?);
    record.actual_cost_micro_usd = opt_i64_to_u64(row.get(22)?);
    Ok(record)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{
        HOSTED_REPOS_SCHEMA_VERSION, RESULT_APPLICABILITY_SCHEMA_VERSION, read_user_version,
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
            spending_job_id: None,
            price_per_min_micro_usd: None,
            predicted_wait_secs: None,
            predicted_run_secs: None,
            predicted_cost_micro_usd: None,
            actual_wait_secs: None,
            actual_cost_micro_usd: None,
        }
    }

    #[test]
    fn migration_sixteen_preserves_prior_tables_and_records_cancellation_minutes() {
        let db = temp_db("dispatched-runs");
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
    fn telemetry_migration_upgrades_legacy_rows_and_joins_spending_jobs() {
        let db = temp_db("dispatched-runs-telemetry");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=HOSTED_REPOS_SCHEMA_VERSION {
            if version == 10 {
                // Skip credential migration on empty table by adding column directly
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
              runner_label, destination_id, github_run_id, status, conclusion,
              superseded_by, duration_secs, minutes_used, created_at_ms, updated_at_ms)
             VALUES ('legacy-1', 'key-legacy-1', 'Ordinality-Labs/ordinality', 'check.yml',
                     'refs/heads/main', 'sha-legacy', 'ubuntu-latest', 'github-linux-x64',
                     7001, 'completed', 'success', NULL, 42, 1, 1000, 2000)",
            [],
        )
        .unwrap();
        drop(conn);

        // Read-only access on pre-telemetry v23 DB succeeds with None telemetry fields.
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            readonly.schema_version().unwrap(),
            HOSTED_REPOS_SCHEMA_VERSION
        );
        let legacy = readonly.get_dispatched_run("legacy-1").unwrap().unwrap();
        assert_eq!(legacy.duration_secs, 42);
        assert_eq!(legacy.predicted_wait_secs, None);
        assert_eq!(legacy.actual_cost_micro_usd, None);
        assert_eq!(
            readonly
                .dispatched_runner_labels_for_commit("Ordinality-Labs/ordinality", "sha-legacy")
                .unwrap(),
            vec!["ubuntu-latest".to_owned()]
        );
        let pre_upgrade_comparisons = readonly
            .list_dispatched_run_comparisons(Some("Ordinality-Labs/ordinality"))
            .unwrap();
        assert_eq!(pre_upgrade_comparisons.len(), 1);
        assert_eq!(pre_upgrade_comparisons[0].run.id, "legacy-1");
        drop(readonly);

        // Opening read-write upgrades to v24 with backup and preserves legacy data.
        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(
            store.schema_version().unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        assert!(crate::backup_path_for(&db, HOSTED_REPOS_SCHEMA_VERSION).exists());
        let upgraded_legacy = store.get_dispatched_run("legacy-1").unwrap().unwrap();
        assert_eq!(upgraded_legacy.duration_secs, 42);
        assert_eq!(upgraded_legacy.spending_job_id, None);

        // Insert a linked spending_jobs row and a run with full telemetry.
        store
            .conn
            .execute(
                "INSERT INTO spending_jobs
                 (id, day, repository, provider, agent, account, state,
                  estimate_money, estimate_minutes, estimate_net,
                  actual_money, actual_minutes, actual_net)
                 VALUES ('spend-1', 1, 'Ordinality-Labs/ordinality', 'github', 'ci', 'acct',
                         'settled', 12000, 2, 12000, 18000, 3, 18000)",
                [],
            )
            .unwrap();

        let mut tracked = sample("dispatch-telemetry", 7002, "sha-new");
        tracked.spending_job_id = Some("spend-1".into());
        tracked.price_per_min_micro_usd = Some(6_000);
        tracked.predicted_wait_secs = Some(10);
        tracked.predicted_run_secs = Some(110);
        tracked.predicted_cost_micro_usd = Some(12_000);
        tracked.actual_wait_secs = Some(14);
        tracked.duration_secs = 130;
        tracked.minutes_used = 3;
        tracked.actual_cost_micro_usd = Some(18_000);
        tracked.status = "completed".into();
        tracked.conclusion = Some("success".into());
        store.upsert_dispatched_run(&tracked).unwrap();

        let fetched = store
            .get_dispatched_run("dispatch-telemetry")
            .unwrap()
            .unwrap();
        assert_eq!(fetched, tracked);

        let comparisons = store
            .list_dispatched_run_comparisons(Some("Ordinality-Labs/ordinality"))
            .unwrap();
        assert_eq!(comparisons.len(), 2);
        let linked = comparisons
            .iter()
            .find(|c| c.run.id == "dispatch-telemetry")
            .unwrap();
        assert_eq!(linked.spending_job_state.as_deref(), Some("settled"));
        assert_eq!(linked.spending_estimate_money_micro_usd, Some(12_000));
        assert_eq!(linked.spending_estimate_minutes, Some(2));
        assert_eq!(linked.spending_actual_money_micro_usd, Some(18_000));
        assert_eq!(linked.spending_actual_minutes, Some(3));
        assert_eq!(linked.spending_actual_net_micro_usd, Some(18_000));

        // Cancellation telemetry persists wait and cost.
        let mut cancel_target = sample("dispatch-cancel", 7003, "sha-cancel");
        cancel_target.price_per_min_micro_usd = Some(6_000);
        store.upsert_dispatched_run(&cancel_target).unwrap();
        assert_eq!(
            store
                .record_run_cancellation_with_telemetry(
                    7003,
                    "sha-newer",
                    75,
                    2,
                    Some(9),
                    Some(12_000),
                    5_000,
                )
                .unwrap(),
            1
        );
        let cancelled = store
            .get_dispatched_run("dispatch-cancel")
            .unwrap()
            .unwrap();
        assert_eq!(cancelled.actual_wait_secs, Some(9));
        assert_eq!(cancelled.actual_cost_micro_usd, Some(12_000));
        assert_eq!(cancelled.duration_secs, 75);
        assert_eq!(cancelled.minutes_used, 2);

        drop(store);
        cleanup(&db);
    }
}
