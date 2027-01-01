use forge_core::ci_evidence::{
    BoundCiResult, CheckBinding, CiResult, Claim, IdentityClaims, ReporterTrust,
};
use forge_core::failure_class::ExitReason;
use forge_core::result_applicability::InputFingerprints;
use forge_core::trunk::CheckVerdict;
use rusqlite::params;
use serde_json::{Value, json};

use crate::migrations::{BOUND_CI_RESULTS_SCHEMA_VERSION, CI_EVIDENCE_SCHEMA_VERSION};
use crate::result_applicability::{fingerprints_json, parse_fingerprints};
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

pub(crate) fn exit_reason_as_str(reason: ExitReason) -> &'static str {
    match reason {
        ExitReason::Passed => "passed",
        ExitReason::Failed => "failed",
        ExitReason::Infrastructure => "infrastructure",
        ExitReason::Quota => "quota",
        ExitReason::Unknown => "unknown",
    }
}

pub(crate) fn parse_exit_reason(value: &str) -> Option<ExitReason> {
    match value {
        "passed" => Some(ExitReason::Passed),
        "failed" => Some(ExitReason::Failed),
        "infrastructure" => Some(ExitReason::Infrastructure),
        "quota" => Some(ExitReason::Quota),
        "unknown" => Some(ExitReason::Unknown),
        _ => None,
    }
}

pub(crate) fn claim_as_str(claim: Claim) -> &'static str {
    match claim {
        Claim::Same => "same",
        Claim::Different => "different",
        Claim::Unknown => "unknown",
    }
}

pub(crate) fn parse_claim(value: &str) -> Option<Claim> {
    match value {
        "same" => Some(Claim::Same),
        "different" => Some(Claim::Different),
        "unknown" => Some(Claim::Unknown),
        _ => None,
    }
}

pub(crate) fn identity_claims_json(claims: &IdentityClaims) -> Option<Value> {
    if claims == &IdentityClaims::default() {
        return None;
    }
    Some(json!({
        "intent": claim_as_str(claims.intent),
        "content": claim_as_str(claims.content),
        "review": claim_as_str(claims.review),
        "tested_candidate": claim_as_str(claims.tested_candidate),
    }))
}

pub(crate) fn parse_identity_claims(value: &Value) -> Result<IdentityClaims, StoreError> {
    let object = value
        .as_object()
        .ok_or_else(|| StoreError::InvalidInput("identity_claims must be an object".into()))?;
    let claim_field = |key: &str| -> Result<Claim, StoreError> {
        match object.get(key) {
            None | Some(Value::Null) => Ok(Claim::Unknown),
            Some(Value::String(s)) => parse_claim(s).ok_or_else(|| {
                StoreError::InvalidInput(format!(
                    "identity_claims.{key} must be same, different, or unknown"
                ))
            }),
            _ => Err(StoreError::InvalidInput(format!(
                "identity_claims.{key} must be a string"
            ))),
        }
    };
    Ok(IdentityClaims {
        intent: claim_field("intent")?,
        content: claim_field("content")?,
        review: claim_field("review")?,
        tested_candidate: claim_field("tested_candidate")?,
    })
}

fn decode_string_vec(raw: Option<String>, field: &str) -> Result<Vec<String>, StoreError> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let value: Value = serde_json::from_str(&raw)
        .map_err(|err| StoreError::InvalidInput(format!("invalid {field}: {err}")))?;
    let array = value
        .as_array()
        .ok_or_else(|| StoreError::InvalidInput(format!("{field} must be an array")))?;
    array
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| StoreError::InvalidInput(format!("{field} entries must be strings")))
        })
        .collect()
}

fn decode_identity_claims(raw: Option<String>) -> Result<IdentityClaims, StoreError> {
    let Some(raw) = raw else {
        return Ok(IdentityClaims::default());
    };
    let value: Value = serde_json::from_str(&raw)
        .map_err(|err| StoreError::InvalidInput(format!("invalid identity_claims_json: {err}")))?;
    parse_identity_claims(&value)
}

fn decode_inputs(raw: Option<String>) -> Result<InputFingerprints, StoreError> {
    let Some(raw) = raw else {
        return Ok(InputFingerprints::new());
    };
    let value: Value = serde_json::from_str(&raw)
        .map_err(|err| StoreError::InvalidInput(format!("invalid inputs_json: {err}")))?;
    parse_fingerprints(&value)
}

fn derive_verdict(conclusion: Option<&str>, exit_reason: ExitReason) -> CheckVerdict {
    if conclusion.is_some() {
        BoundCiResult::verdict_from_conclusion(conclusion)
    } else {
        match exit_reason {
            ExitReason::Passed => CheckVerdict::Pass,
            ExitReason::Failed | ExitReason::Infrastructure | ExitReason::Quota => {
                CheckVerdict::Fail
            }
            ExitReason::Unknown => CheckVerdict::NotEvaluated,
        }
    }
}

impl SqliteStore {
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
        let result_id = (!result.id.is_empty()).then_some(result.id.as_str());
        let exit_reason = exit_reason_as_str(result.exit_reason);
        let diagnostics_json =
            (!result.diagnostics.is_empty()).then(|| json!(&result.diagnostics).to_string());
        let passed_tests_json =
            (!result.passed_tests.is_empty()).then(|| json!(&result.passed_tests).to_string());
        let identity_claims_json =
            identity_claims_json(&result.identity_claims).map(|value| value.to_string());
        let inputs_json =
            (!result.inputs.is_empty()).then(|| fingerprints_json(&result.inputs).to_string());

        self.conn.execute(
            "INSERT INTO ci_results
             (provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
              workflow_digest, environment, reporter, reporter_trust, attempt, conclusion,
              result_id, exit_reason, diagnostics_json, passed_tests_json, identity_claims_json,
              inputs_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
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
                result_id,
                exit_reason,
                diagnostics_json,
                passed_tests_json,
                identity_claims_json,
                inputs_json,
            ],
        )?;
        Ok(())
    }

    pub fn list_ci_scopes(&self) -> Result<Vec<(String, String, String)>, StoreError> {
        if self.schema_version()? < CI_EVIDENCE_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self.conn.prepare(
            "SELECT DISTINCT provider, instance, repository
             FROM ci_results
             ORDER BY provider, instance, repository",
        )?;
        let rows = query.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn list_ci_results(&self, scope: CiScope<'_>) -> Result<Vec<BoundCiResult>, StoreError> {
        let fields = scope.fields()?;
        let version = self.schema_version()?;
        if version < CI_EVIDENCE_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        if version < BOUND_CI_RESULTS_SCHEMA_VERSION {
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
                let conclusion: Option<String> = row.get(9)?;
                let exit_reason = BoundCiResult::exit_reason_from_conclusion(conclusion.as_deref());
                let verdict = BoundCiResult::verdict_from_conclusion(conclusion.as_deref());
                Ok(BoundCiResult {
                    id: String::new(),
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
                    conclusion,
                    verdict,
                    exit_reason,
                    diagnostics: Vec::new(),
                    passed_tests: Vec::new(),
                    delayed_landings: Vec::new(),
                    identity_claims: IdentityClaims::default(),
                    inputs: InputFingerprints::new(),
                })
            })?;
            return Ok(results.collect::<Result<_, _>>()?);
        }

        let mut query = self.conn.prepare(
            "SELECT tree_oid, commit_oid, base_oid, check_name, workflow_digest, environment,
                    reporter, reporter_trust, attempt, conclusion, result_id, exit_reason,
                    diagnostics_json, passed_tests_json, identity_claims_json, inputs_json
             FROM ci_results WHERE provider = ?1 AND instance = ?2 AND repository = ?3
             ORDER BY seq",
        )?;
        let mut rows = query.query(fields)?;
        let mut out = Vec::new();
        while let Some(row) = rows.next()? {
            let reporter_trust = match row.get::<_, String>(7)?.as_str() {
                "trusted" => ReporterTrust::Trusted,
                "untrusted" => ReporterTrust::Untrusted,
                _ => ReporterTrust::Unknown,
            };
            let conclusion: Option<String> = row.get(9)?;
            let id: Option<String> = row.get(10)?;
            let exit_reason_raw: Option<String> = row.get(11)?;
            let exit_reason = exit_reason_raw
                .as_deref()
                .and_then(parse_exit_reason)
                .unwrap_or_else(|| {
                    BoundCiResult::exit_reason_from_conclusion(conclusion.as_deref())
                });
            let verdict = derive_verdict(conclusion.as_deref(), exit_reason);
            let diagnostics = decode_string_vec(row.get(12)?, "diagnostics_json")?;
            let passed_tests = decode_string_vec(row.get(13)?, "passed_tests_json")?;
            let identity_claims = decode_identity_claims(row.get(14)?)?;
            let inputs = decode_inputs(row.get(15)?)?;
            out.push(BoundCiResult {
                id: id.unwrap_or_default(),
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
                conclusion,
                verdict,
                exit_reason,
                diagnostics,
                passed_tests,
                delayed_landings: Vec::new(),
                identity_claims,
                inputs,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{
        CURRENT_SCHEMA_VERSION, HOSTED_REPOS_SCHEMA_VERSION, REVIEW_SCHEMA_VERSION,
        read_user_version,
    };
    use crate::tests::{cleanup, temp_db};
    use forge_core::result_applicability::{InputKey, InputKind};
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
        let unknown = BoundCiResult::default();
        let first = BoundCiResult {
            id: "run-1".into(),
            binding: binding.clone(),
            reporter_trust: ReporterTrust::Untrusted,
            attempt: Some(1),
            conclusion: Some("success".into()),
            verdict: CheckVerdict::Pass,
            exit_reason: ExitReason::Passed,
            ..BoundCiResult::default()
        };
        let mut inputs = InputFingerprints::new();
        inputs.insert(
            InputKey {
                kind: InputKind::Path,
                name: "src/lib.rs".into(),
            },
            "sha256:abc".into(),
        );
        let second = BoundCiResult {
            id: "run-2".into(),
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(2),
            conclusion: Some("success".into()),
            verdict: CheckVerdict::Pass,
            exit_reason: ExitReason::Passed,
            binding: binding.clone(),
            diagnostics: vec!["ok".into()],
            passed_tests: vec!["test::one".into()],
            identity_claims: IdentityClaims {
                intent: Claim::Same,
                content: Claim::Different,
                review: Claim::Unknown,
                tested_candidate: Claim::Same,
            },
            inputs,
            ..BoundCiResult::default()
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
        assert_eq!(
            store.list_ci_scopes().unwrap(),
            vec![(
                "github".to_owned(),
                "github.com".to_owned(),
                "owner/repo".to_owned()
            )]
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
    fn migration_v24_preserves_v23_rows_and_readonly_v23_reads_legacy_schema() {
        let db = temp_db("ci-evidence-v24");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=9 {
            crate::migrations::apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "ALTER TABLE profile_accounts ADD COLUMN credential_key TEXT;
             ALTER TABLE profile_accounts DROP COLUMN credential_owned;
             INSERT INTO schema_migrations (version) VALUES (10);
             PRAGMA user_version = 10;",
        )
        .unwrap();
        for version in 11..=HOSTED_REPOS_SCHEMA_VERSION {
            crate::migrations::apply_migration(&mut conn, version).unwrap();
        }
        conn.execute_batch(
            "INSERT INTO ci_results
                (provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
                 workflow_digest, environment, reporter, reporter_trust, attempt, conclusion)
             VALUES
                ('github', 'github.com', 'owner/repo', 't1', 'c1', 'b1', 'test',
                 'wf1', 'ubuntu', 'github-app:1', 'trusted', 1, 'success');",
        )
        .unwrap();
        drop(conn);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            reader.schema_version().unwrap(),
            HOSTED_REPOS_SCHEMA_VERSION
        );
        let legacy = reader.list_ci_results(SCOPE).unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].verdict, CheckVerdict::Pass);
        assert_eq!(legacy[0].exit_reason, ExitReason::Passed);
        assert_eq!(legacy[0].binding.check.as_deref(), Some("test"));
        drop(reader);

        let store = SqliteStore::open(&db).unwrap();
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let upgraded = store.list_ci_results(SCOPE).unwrap();
        assert_eq!(upgraded, legacy);
        drop(store);
        cleanup(&db);
    }
}
