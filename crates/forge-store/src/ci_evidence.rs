use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use rusqlite::params;

use crate::migrations::CI_EVIDENCE_SCHEMA_VERSION;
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

/// A stored CI result row with its sequence number and repository scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCiResult {
    pub seq: i64,
    pub provider: String,
    pub instance: String,
    pub repository: String,
    pub result: CiResult,
}

impl SqliteStore {
    /// List all recorded CI results across repositories in append order.
    pub fn list_all_ci_results(&self) -> Result<Vec<StoredCiResult>, StoreError> {
        if self.schema_version()? < CI_EVIDENCE_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self.conn.prepare(
            "SELECT seq, provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
                    workflow_digest, environment, reporter, reporter_trust, attempt, conclusion
             FROM ci_results
             ORDER BY seq ASC",
        )?;
        let results = query.query_map([], |row| {
            let reporter_trust = match row.get::<_, String>(11)?.as_str() {
                "trusted" => ReporterTrust::Trusted,
                "untrusted" => ReporterTrust::Untrusted,
                _ => ReporterTrust::Unknown,
            };
            Ok(StoredCiResult {
                seq: row.get(0)?,
                provider: row.get(1)?,
                instance: row.get(2)?,
                repository: row.get(3)?,
                result: CiResult {
                    binding: CheckBinding {
                        tree: row.get(4)?,
                        commit: row.get(5)?,
                        base: row.get(6)?,
                        check: row.get(7)?,
                        workflow_digest: row.get(8)?,
                        environment: row.get(9)?,
                        reporter: row.get(10)?,
                    },
                    reporter_trust,
                    attempt: row.get(12)?,
                    conclusion: row.get(13)?,
                },
            })
        })?;
        Ok(results.collect::<Result<_, _>>()?)
    }

    /// Append the observation without replacing a prior attempt or dropping
    /// results that cannot satisfy a rule.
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
        self.conn.execute(
            "INSERT INTO ci_results
             (provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
              workflow_digest, environment, reporter, reporter_trust, attempt, conclusion)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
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
                reporter_trust,
                result.attempt.filter(|attempt| *attempt > 0),
                result.conclusion,
            ],
        )?;
        Ok(())
    }

    pub fn list_ci_results(&self, scope: CiScope<'_>) -> Result<Vec<CiResult>, StoreError> {
        let fields = scope.fields()?;
        if self.schema_version()? < CI_EVIDENCE_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self.conn.prepare(
            "SELECT tree_oid, commit_oid, base_oid, check_name, workflow_digest, environment,
                    reporter, reporter_trust, attempt, conclusion
             FROM ci_results WHERE provider = ?1 AND instance = ?2 AND repository = ?3
             ORDER BY seq",
        )?;
        let results = query.query_map(fields, |row| {
            let reporter_trust = match row.get::<_, String>(7)?.as_str() {
                "trusted" => ReporterTrust::Trusted,
                "untrusted" => ReporterTrust::Untrusted,
                _ => ReporterTrust::Unknown,
            };
            Ok(CiResult {
                binding: CheckBinding {
                    tree: row.get(0)?,
                    commit: row.get(1)?,
                    base: row.get(2)?,
                    check: row.get(3)?,
                    workflow_digest: row.get(4)?,
                    environment: row.get(5)?,
                    reporter: row.get(6)?,
                },
                reporter_trust,
                attempt: row.get(8)?,
                conclusion: row.get(9)?,
            })
        })?;
        Ok(results.collect::<Result<_, _>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{REVIEW_SCHEMA_VERSION, read_user_version};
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
        };
        let unknown = CiResult::default();
        let first = CiResult {
            binding: binding.clone(),
            reporter_trust: ReporterTrust::Untrusted,
            attempt: Some(1),
            conclusion: Some("success".into()),
        };
        let second = CiResult {
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(2),
            conclusion: Some("success".into()),
            binding: binding.clone(),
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
}
