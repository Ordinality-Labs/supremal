use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use rusqlite::params;

use crate::migrations::{CI_EVIDENCE_METADATA_SCHEMA_VERSION, CI_EVIDENCE_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

/// The repository from whose provider the result was observed.
#[derive(Debug, Clone, Copy)]
pub struct CiScope<'a> {
    pub provider: &'a str,
    pub instance: &'a str,
    pub repository: &'a str,
}

impl<'a> CiScope<'a> {
    fn fields(self) -> Result<[&'a str; 3], StoreError> {
        let fields = [self.provider, self.instance, self.repository];
        if fields.iter().any(|field| field.trim().is_empty()) {
            return Err(StoreError::InvalidInput(
                "incomplete CI repository scope".into(),
            ));
        }
        Ok(fields)
    }
}

impl SqliteStore {
    /// Append the observation without replacing a prior attempt or dropping
    /// results that cannot satisfy a rule. Deduplicates identical
    /// `(run_id, job_id, attempt)` observations when all three are present.
    pub fn append_ci_result(
        &self,
        scope: CiScope<'_>,
        result: &CiResult,
    ) -> Result<(), StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        let binding = &result.binding;
        let reporter_trust = match result.reporter_trust {
            ReporterTrust::Trusted => "trusted",
            ReporterTrust::Untrusted => "untrusted",
            ReporterTrust::Unknown => "unknown",
        };
        let attempt = result.attempt.filter(|attempt| *attempt > 0);
        let run_id = result
            .run_id
            .filter(|id| *id > 0)
            .map(|id| {
                i64::try_from(id).map_err(|_| StoreError::InvalidInput("run_id overflow".into()))
            })
            .transpose()?;
        let job_id = result
            .job_id
            .filter(|id| *id > 0)
            .map(|id| {
                i64::try_from(id).map_err(|_| StoreError::InvalidInput("job_id overflow".into()))
            })
            .transpose()?;
        self.conn.execute(
            "INSERT INTO ci_results
             (provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
              workflow_digest, environment, reporter, event_name, workflow_scope,
              reporter_trust, attempt, conclusion, run_id, job_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
             ON CONFLICT (provider, instance, repository, run_id, job_id, attempt)
             WHERE run_id IS NOT NULL AND job_id IS NOT NULL AND attempt IS NOT NULL
             DO NOTHING",
            params![
                provider,
                instance,
                repository,
                binding.tree,
                binding.commit,
                binding.base,
                binding.check,
                binding.workflow_digest,
                binding.environment,
                binding.reporter,
                binding.event,
                binding.scope,
                reporter_trust,
                attempt,
                result.conclusion,
                run_id,
                job_id,
            ],
        )?;
        Ok(())
    }

    pub fn list_ci_results(&self, scope: CiScope<'_>) -> Result<Vec<CiResult>, StoreError> {
        let fields = scope.fields()?;
        let version = self.schema_version()?;
        if version < CI_EVIDENCE_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        if version < CI_EVIDENCE_METADATA_SCHEMA_VERSION {
            let mut query = self.conn.prepare(
                "SELECT tree_oid, commit_oid, base_oid, check_name, workflow_digest, environment,
                        reporter, reporter_trust, attempt, conclusion
                 FROM ci_results WHERE provider = ?1 AND instance = ?2 AND repository = ?3
                 ORDER BY seq",
            )?;
            let results = query.query_map(fields, |row| {
                let reporter_trust = parse_reporter_trust(&row.get::<_, String>(7)?);
                Ok(CiResult {
                    binding: CheckBinding {
                        tree: row.get(0)?,
                        commit: row.get(1)?,
                        base: row.get(2)?,
                        check: row.get(3)?,
                        workflow_digest: row.get(4)?,
                        environment: row.get(5)?,
                        reporter: row.get(6)?,
                        event: None,
                        scope: None,
                    },
                    reporter_trust,
                    attempt: row.get(8)?,
                    conclusion: row.get(9)?,
                    run_id: None,
                    job_id: None,
                })
            })?;
            return Ok(results.collect::<Result<_, _>>()?);
        }
        let mut query = self.conn.prepare(
            "SELECT tree_oid, commit_oid, base_oid, check_name, workflow_digest, environment,
                    reporter, event_name, workflow_scope, reporter_trust, attempt, conclusion,
                    run_id, job_id
             FROM ci_results WHERE provider = ?1 AND instance = ?2 AND repository = ?3
             ORDER BY seq",
        )?;
        let results = query.query_map(fields, |row| {
            let reporter_trust = parse_reporter_trust(&row.get::<_, String>(9)?);
            let run_id = row
                .get::<_, Option<i64>>(12)?
                .and_then(|id| u64::try_from(id).ok());
            let job_id = row
                .get::<_, Option<i64>>(13)?
                .and_then(|id| u64::try_from(id).ok());
            Ok(CiResult {
                binding: CheckBinding {
                    tree: row.get(0)?,
                    commit: row.get(1)?,
                    base: row.get(2)?,
                    check: row.get(3)?,
                    workflow_digest: row.get(4)?,
                    environment: row.get(5)?,
                    reporter: row.get(6)?,
                    event: row.get(7)?,
                    scope: row.get(8)?,
                },
                reporter_trust,
                attempt: row.get(10)?,
                conclusion: row.get(11)?,
                run_id,
                job_id,
            })
        })?;
        Ok(results.collect::<Result<_, _>>()?)
    }
}

fn parse_reporter_trust(raw: &str) -> ReporterTrust {
    match raw {
        "trusted" => ReporterTrust::Trusted,
        "untrusted" => ReporterTrust::Untrusted,
        _ => ReporterTrust::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{REVIEW_SCHEMA_VERSION, apply_migration, read_user_version};
    use crate::tests::{cleanup, temp_db};
    use rusqlite::Connection;

    const SCOPE: CiScope<'static> = CiScope {
        provider: "github",
        instance: "github.com",
        repository: "owner/repo",
    };

    #[test]
    fn migration_preserves_reviews_and_append_preserves_all_attempts() {
        let db = temp_db("ci-evidence");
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
             DROP TABLE result_reuse_log;
             DROP TABLE check_input_declarations;
             DROP TABLE ci_results;
             DELETE FROM schema_migrations WHERE version > 13;
             PRAGMA user_version = 13;
             INSERT INTO review_drafts VALUES ('existing-draft', '{}');",
            )
            .unwrap();
        drop(old);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert!(reader.list_ci_results(SCOPE).unwrap().is_empty());
        assert_eq!(reader.schema_version().unwrap(), REVIEW_SCHEMA_VERSION);
        drop(reader);

        let store = SqliteStore::open(&db).unwrap();
        let backup = Connection::open(crate::backup_path_for(&db, REVIEW_SCHEMA_VERSION)).unwrap();
        assert_eq!(read_user_version(&backup).unwrap(), REVIEW_SCHEMA_VERSION);
        let drafts: i64 = store
            .conn
            .query_row("SELECT count(*) FROM review_drafts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(drafts, 1);

        let binding = CheckBinding {
            tree: Some("tree".into()),
            commit: Some("tested commit".into()),
            base: Some("base".into()),
            check: Some("check".into()),
            workflow_digest: Some("digest".into()),
            environment: Some("runner".into()),
            reporter: Some("github-app:1".into()),
            event: Some("pull_request".into()),
            scope: Some("full".into()),
        };
        let unknown = CiResult::default();
        let first = CiResult {
            binding: binding.clone(),
            reporter_trust: ReporterTrust::Untrusted,
            attempt: Some(1),
            conclusion: Some("success".into()),
            run_id: Some(500),
            job_id: Some(600),
        };
        let second = CiResult {
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(2),
            conclusion: Some("success".into()),
            binding: binding.clone(),
            run_id: Some(500),
            job_id: Some(600),
        };
        for result in [&unknown, &first, &second] {
            store.append_ci_result(SCOPE, result).unwrap();
        }
        let invalid = CiScope {
            repository: "",
            ..SCOPE
        };
        assert!(matches!(
            store.append_ci_result(invalid, &second),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.list_ci_results(invalid),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(
            store
                .list_ci_results(CiScope {
                    repository: "other/repo",
                    ..SCOPE
                })
                .unwrap()
                .is_empty()
        );
        drop(store);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        let saved = reader.list_ci_results(SCOPE).unwrap();
        assert_eq!(saved, [unknown, first, second]);
        assert_eq!(
            saved
                .iter()
                .filter(|result| result.compare(&binding).satisfies())
                .map(|result| result.attempt)
                .collect::<Vec<_>>(),
            [Some(2)]
        );
        drop((reader, backup));
        cleanup(&db);
    }

    #[test]
    fn deduplicates_run_job_attempt_while_keeping_null_ids_append_only() {
        let db = temp_db("ci-evidence-dedup");
        let store = SqliteStore::open(&db).unwrap();
        let binding = CheckBinding {
            tree: Some("tree".into()),
            commit: Some("commit".into()),
            base: Some("base".into()),
            check: Some("check".into()),
            workflow_digest: Some("digest".into()),
            environment: Some("ubuntu-latest".into()),
            reporter: Some("github-app:15368".into()),
            event: Some("workflow_dispatch".into()),
            scope: Some("full".into()),
        };
        let keyed = CiResult {
            binding: binding.clone(),
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(1),
            conclusion: Some("success".into()),
            run_id: Some(9001),
            job_id: Some(101),
        };
        // Duplicate (run_id, job_id, attempt) is ignored.
        store.append_ci_result(SCOPE, &keyed).unwrap();
        store.append_ci_result(SCOPE, &keyed).unwrap();

        // Different attempt or different job_id is preserved.
        let attempt_two = CiResult {
            attempt: Some(2),
            ..keyed.clone()
        };
        let other_job = CiResult {
            job_id: Some(102),
            ..keyed.clone()
        };
        store.append_ci_result(SCOPE, &attempt_two).unwrap();
        store.append_ci_result(SCOPE, &other_job).unwrap();

        // Legacy rows without run_id or job_id remain append-only.
        let legacy = CiResult {
            run_id: None,
            job_id: None,
            ..keyed.clone()
        };
        store.append_ci_result(SCOPE, &legacy).unwrap();
        store.append_ci_result(SCOPE, &legacy).unwrap();

        let saved = store.list_ci_results(SCOPE).unwrap();
        assert_eq!(
            saved,
            [keyed, attempt_two, other_job, legacy.clone(), legacy]
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn readonly_pre_v24_store_reads_legacy_ci_results_safely() {
        let db = temp_db("ci-evidence-pre-v24");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;
             ALTER TABLE profile_accounts DROP COLUMN credential_owned;
             INSERT INTO schema_migrations (version) VALUES (10);
             PRAGMA user_version = 10;",
        )
        .unwrap();
        for version in 11..=CI_EVIDENCE_SCHEMA_VERSION {
            apply_migration(&mut conn, version).unwrap();
        }
        conn.execute(
            "INSERT INTO ci_results
             (provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
              workflow_digest, environment, reporter, reporter_trust, attempt, conclusion)
             VALUES ('github', 'github.com', 'owner/repo', 't', 'c', 'b', 'lint',
                     'wf', 'ubuntu-latest', 'github-app:15368', 'trusted', 1, 'success')",
            [],
        )
        .unwrap();
        drop(conn);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(reader.schema_version().unwrap(), CI_EVIDENCE_SCHEMA_VERSION);
        let saved = reader.list_ci_results(SCOPE).unwrap();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].binding.check.as_deref(), Some("lint"));
        assert_eq!(saved[0].binding.event, None);
        assert_eq!(saved[0].binding.scope, None);
        assert_eq!(saved[0].run_id, None);
        assert_eq!(saved[0].job_id, None);
        drop(reader);

        let upgraded = SqliteStore::open(&db).unwrap();
        assert_eq!(
            upgraded.schema_version().unwrap(),
            crate::CURRENT_SCHEMA_VERSION
        );
        let after = upgraded.list_ci_results(SCOPE).unwrap();
        assert_eq!(after, saved);
        drop(upgraded);
        cleanup(&db);
    }
}
