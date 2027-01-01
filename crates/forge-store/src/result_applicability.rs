//! Local declarations and append-only audit records for cross-tree CI reuse.

use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::check_class::CheckClass;
use forge_core::result_applicability::{
    Applicability, CandidateSpec, CheckInputDeclaration, DeclarationContradiction, HistoricalRun,
    InputFingerprints, InputKey, InputKind, ResultBinding, ReuseLogEntry, ReusePolicy,
    compare_result, verify_declaration_against_history,
};
use forge_core::trunk::CheckVerdict;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::ci_evidence::CiScope;
use crate::{SqliteStore, StoreError, migrations::SCOPED_RESULT_APPLICABILITY_SCHEMA_VERSION};

#[derive(Debug)]
pub enum SaveDeclarationError {
    Contradiction(DeclarationContradiction),
    Store(StoreError),
}

struct StoredDeclaration {
    declaration: CheckInputDeclaration,
    history: Vec<HistoricalRun>,
    policy: ReusePolicy,
}

impl SqliteStore {
    /// Replacing a declaration or its evidence requires a new opt-in.
    pub fn save_check_input_declaration(
        &self,
        scope: CiScope<'_>,
        declaration: &CheckInputDeclaration,
        history: &[HistoricalRun],
    ) -> Result<(), SaveDeclarationError> {
        let [provider, instance, repository] =
            scope.fields().map_err(SaveDeclarationError::Store)?;
        if let Err(contradiction) = verify_declaration_against_history(declaration, history) {
            self.conn
                .execute(
                    "UPDATE check_input_declarations SET reuse_enabled = 0
                     WHERE provider = ?1 AND instance = ?2 AND repository = ?3 AND check_name = ?4",
                    params![provider, instance, repository, declaration.check_name],
                )
                .map_err(|err| SaveDeclarationError::Store(err.into()))?;
            return Err(SaveDeclarationError::Contradiction(contradiction));
        }
        if declaration.check_name.trim().is_empty() {
            return Err(SaveDeclarationError::Store(invalid("check_name is empty")));
        }
        let history: Vec<_> = history.iter().map(result_json).collect();
        self.conn
            .execute(
                "INSERT INTO check_input_declarations
                    (provider, instance, repository, check_name, declaration, history)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT (provider, instance, repository, check_name) DO UPDATE SET
                    declaration = excluded.declaration, history = excluded.history, reuse_enabled = 0
                 WHERE declaration != excluded.declaration OR history != excluded.history",
                params![
                    provider,
                    instance,
                    repository,
                    declaration.check_name,
                    declaration_json(declaration).to_string(),
                    json!(history).to_string()
                ],
            )
            .map_err(|err| SaveDeclarationError::Store(err.into()))?;
        Ok(())
    }

    pub fn check_input_declaration(
        &self,
        scope: CiScope<'_>,
        check_name: &str,
    ) -> Result<Option<CheckInputDeclaration>, StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        if self.schema_version()? < SCOPED_RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT declaration FROM check_input_declarations
                 WHERE provider = ?1 AND instance = ?2 AND repository = ?3 AND check_name = ?4",
                params![provider, instance, repository, check_name],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|declaration| parse_declaration(&parse_json(&declaration)?))
            .transpose()
    }

    pub fn result_reuse_policy(
        &self,
        scope: CiScope<'_>,
        check_name: &str,
    ) -> Result<ReusePolicy, StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        if self.schema_version()? < SCOPED_RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(ReusePolicy::default());
        }
        let enabled = self
            .conn
            .query_row(
                "SELECT reuse_enabled FROM check_input_declarations
                 WHERE provider = ?1 AND instance = ?2 AND repository = ?3 AND check_name = ?4",
                params![provider, instance, repository, check_name],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false);
        Ok(ReusePolicy { enabled })
    }

    pub fn set_result_reuse_policy(
        &self,
        scope: CiScope<'_>,
        check_name: &str,
        policy: ReusePolicy,
    ) -> Result<(), StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        if policy.enabled {
            let Some(stored) = self.stored_declaration(scope, check_name)? else {
                return Err(invalid("no input declaration for this check"));
            };
            if stored.declaration.class != CheckClass::Composable {
                return Err(invalid(
                    "cross-tree reuse requires a composable check declaration",
                ));
            }
            if stored.declaration.inputs().next().is_none() {
                return Err(invalid(
                    "cross-tree reuse requires at least one declared input",
                ));
            }
            let proof = verify_declaration_against_history(&stored.declaration, &stored.history)
                .map_err(|err| invalid(&err.to_string()))?;
            if !proof.has_verified_workflows() {
                return Err(invalid(
                    "cross-tree reuse requires passing historical evidence across at least two distinct trees for a workflow",
                ));
            }
        }
        let changed = self.conn.execute(
            "UPDATE check_input_declarations SET reuse_enabled = ?5
             WHERE provider = ?1 AND instance = ?2 AND repository = ?3 AND check_name = ?4",
            params![provider, instance, repository, check_name, policy.enabled],
        )?;
        if changed == 0 {
            return Err(invalid("no input declaration for this check"));
        }
        Ok(())
    }

    /// Evaluate result applicability without mutating the store or appending audit rows.
    pub fn explain_result(
        &self,
        scope: CiScope<'_>,
        result: &ResultBinding,
        candidate: &CandidateSpec,
    ) -> Result<Applicability, StoreError> {
        self.evaluate_result(scope, result, candidate, |_| Ok(()))
    }

    /// Evaluate result applicability and durably record any cross-tree reuse audit entry.
    pub fn record_result_reuse(
        &self,
        scope: CiScope<'_>,
        result: &ResultBinding,
        candidate: &CandidateSpec,
    ) -> Result<Applicability, StoreError> {
        self.evaluate_result(scope, result, candidate, |entry| {
            self.append_result_reuse(scope, entry)
        })
    }

    fn evaluate_result(
        &self,
        scope: CiScope<'_>,
        result: &ResultBinding,
        candidate: &CandidateSpec,
        append_log: impl FnOnce(&ReuseLogEntry) -> Result<(), StoreError>,
    ) -> Result<Applicability, StoreError> {
        scope.fields()?;
        let stored = match result.scope.check_name.as_deref() {
            Some(check) if Some(check) == candidate.check_name.as_deref() => {
                self.stored_declaration(scope, check)?
            }
            _ => None,
        };
        let Some(stored) = stored else {
            return compare_result(result, candidate, None, ReusePolicy::default(), |_| Ok(()));
        };
        let proof = verify_declaration_against_history(&stored.declaration, &stored.history)
            .map_err(|err| invalid(&err.to_string()))?;
        compare_result(result, candidate, Some(&proof), stored.policy, append_log)
    }

    fn stored_declaration(
        &self,
        scope: CiScope<'_>,
        check_name: &str,
    ) -> Result<Option<StoredDeclaration>, StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        if self.schema_version()? < SCOPED_RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(None);
        }
        let Some((declaration, history, enabled)) = self
            .conn
            .query_row(
                "SELECT declaration, history, reuse_enabled FROM check_input_declarations
                    WHERE provider = ?1 AND instance = ?2 AND repository = ?3 AND check_name = ?4",
                params![provider, instance, repository, check_name],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get(2)?,
                    ))
                },
            )
            .optional()?
        else {
            return Ok(None);
        };
        Ok(Some(StoredDeclaration {
            declaration: parse_declaration(&parse_json(&declaration)?)?,
            history: parse_history(&parse_json(&history)?)?,
            policy: ReusePolicy { enabled },
        }))
    }

    fn append_result_reuse(
        &self,
        scope: CiScope<'_>,
        entry: &ReuseLogEntry,
    ) -> Result<(), StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        let recorded_at_ms = entry.recorded_at_ms.unwrap_or_else(now_ms);
        self.conn.execute(
            "INSERT INTO result_reuse_log
                (provider, instance, repository, check_name, source_result_id, verdict,
                 source_tree, target_tree, base_commit, workflow_digest, environment, reporter,
                 matched_inputs, recorded_at_ms)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                provider,
                instance,
                repository,
                entry.check_name,
                entry.source_result_id,
                verdict_name(entry.verdict),
                entry.source_tree,
                entry.target_tree,
                entry.base_commit,
                entry.workflow_digest,
                entry.environment,
                entry.reporter,
                fingerprints_json(&entry.matched_inputs).to_string(),
                recorded_at_ms,
            ],
        )?;
        Ok(())
    }

    pub fn result_reuse_log(
        &self,
        scope: CiScope<'_>,
        check_name: Option<&str>,
    ) -> Result<Vec<ReuseLogEntry>, StoreError> {
        let [provider, instance, repository] = scope.fields()?;
        if self.schema_version()? < SCOPED_RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut statement = self.conn.prepare(
            "SELECT check_name, source_result_id, verdict, source_tree, target_tree,
                    base_commit, workflow_digest, environment, reporter, matched_inputs,
                    recorded_at_ms
                FROM result_reuse_log
                WHERE provider = ?1 AND instance = ?2 AND repository = ?3
                  AND (?4 IS NULL OR check_name = ?4)
                ORDER BY seq",
        )?;
        let mut rows = statement.query(params![provider, instance, repository, check_name])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(ReuseLogEntry {
                check_name: row.get(0)?,
                source_result_id: row.get(1)?,
                verdict: parse_verdict(&row.get::<_, String>(2)?)?,
                source_tree: row.get(3)?,
                target_tree: row.get(4)?,
                base_commit: row.get(5)?,
                workflow_digest: row.get(6)?,
                environment: row.get(7)?,
                reporter: row.get(8)?,
                matched_inputs: parse_fingerprints(&parse_json(&row.get::<_, String>(9)?)?)?,
                recorded_at_ms: Some(row.get(10)?),
            });
        }
        Ok(entries)
    }
}

#[allow(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for durable cross-tree reuse audit timestamps"
)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

fn parse_verdict(value: &str) -> Result<CheckVerdict, StoreError> {
    match value {
        "pass" => Ok(CheckVerdict::Pass),
        "fail" => Ok(CheckVerdict::Fail),
        "not-evaluated" => Ok(CheckVerdict::NotEvaluated),
        _ => Err(invalid("expected verdict: pass, fail, or not-evaluated")),
    }
}

pub fn parse_declaration(value: &Value) -> Result<CheckInputDeclaration, StoreError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("expected a declaration object"))?;
    let names = |field: &str| -> Result<Vec<String>, StoreError> {
        match object.get(field) {
            None => Ok(Vec::new()),
            Some(value) => value
                .as_array()
                .ok_or_else(|| invalid(&format!("{field} must be an array")))?
                .iter()
                .map(|name| required_string(name, field))
                .collect(),
        }
    };
    Ok(CheckInputDeclaration {
        check_name: required_string(&value["check_name"], "check_name")?,
        class: value["class"]
            .as_str()
            .and_then(CheckClass::parse)
            .ok_or_else(|| invalid("expected class: local, composable, whole-tree, or external"))?,
        paths: names("paths")?,
        lockfiles: names("lockfiles")?,
        tool_versions: names("tool_versions")?,
    })
}

pub fn declaration_json(declaration: &CheckInputDeclaration) -> Value {
    json!({
        "check_name": declaration.check_name,
        "class": declaration.class.as_str(),
        "paths": declaration.paths,
        "lockfiles": declaration.lockfiles,
        "tool_versions": declaration.tool_versions,
    })
}

pub fn parse_candidate(value: &Value) -> Result<CandidateSpec, StoreError> {
    let object = value
        .as_object()
        .ok_or_else(|| invalid("expected a binding object"))?;
    let field = |name: &str| -> Result<Option<String>, StoreError> {
        match object.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(value) => required_string(value, name).map(Some),
        }
    };
    Ok(CandidateSpec {
        tree: field("tree")?,
        base_commit: field("base_commit")?,
        check_name: field("check_name")?,
        workflow_digest: field("workflow_digest")?,
        environment: field("environment")?,
        reporter: field("reporter")?,
        reporter_trusted: match object.get("reporter_trusted") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(trusted)) => *trusted,
            _ => return Err(invalid("reporter_trusted must be a boolean")),
        },
        inputs: match object.get("inputs") {
            None | Some(Value::Null) => InputFingerprints::new(),
            Some(value) => parse_fingerprints(value)?,
        },
    })
}

pub fn parse_result(value: &Value) -> Result<ResultBinding, StoreError> {
    Ok(ResultBinding {
        scope: parse_candidate(value)?,
        id: match &value["id"] {
            Value::Null => String::new(),
            value => required_string(value, "id")?,
        },
        verdict: match value["verdict"].as_str() {
            Some("pass") => CheckVerdict::Pass,
            Some("fail") => CheckVerdict::Fail,
            Some("not-evaluated") => CheckVerdict::NotEvaluated,
            _ if value["verdict"].is_null() => CheckVerdict::NotEvaluated,
            _ => return Err(invalid("expected verdict: pass, fail, or not-evaluated")),
        },
    })
}

pub fn parse_history(value: &Value) -> Result<Vec<HistoricalRun>, StoreError> {
    value
        .as_array()
        .ok_or_else(|| invalid("history must be an array"))?
        .iter()
        .map(parse_result)
        .collect()
}

fn result_json(result: &ResultBinding) -> Value {
    json!({
        "id": (!result.id.is_empty()).then_some(&result.id),
        "verdict": verdict_name(result.verdict),
        "tree": result.scope.tree,
        "base_commit": result.scope.base_commit,
        "check_name": result.scope.check_name,
        "workflow_digest": result.scope.workflow_digest,
        "environment": result.scope.environment,
        "reporter": result.scope.reporter,
        "reporter_trusted": result.scope.reporter_trusted,
        "inputs": fingerprints_json(&result.scope.inputs),
    })
}

pub const fn verdict_name(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not-evaluated",
    }
}

fn parse_fingerprints(value: &Value) -> Result<InputFingerprints, StoreError> {
    let mut inputs = InputFingerprints::new();
    for entry in value
        .as_array()
        .ok_or_else(|| invalid("inputs must be an array"))?
    {
        let kind = match entry["kind"].as_str() {
            Some("path") => InputKind::Path,
            Some("lockfile") => InputKind::Lockfile,
            Some("tool-version") => InputKind::ToolVersion,
            _ => {
                return Err(invalid(
                    "expected input kind: path, lockfile, or tool-version",
                ));
            }
        };
        let key = InputKey {
            kind,
            name: required_string(&entry["name"], "input name")?,
        };
        let fingerprint = required_string(&entry["fingerprint"], "fingerprint")?;
        if inputs.insert(key, fingerprint).is_some() {
            return Err(invalid("duplicate fingerprint for a declared input"));
        }
    }
    Ok(inputs)
}

pub fn fingerprints_json(inputs: &InputFingerprints) -> Value {
    Value::Array(inputs.iter().map(|(key, fingerprint)| {
        json!({"kind": key.kind.as_str(), "name": key.name, "fingerprint": fingerprint})
    }).collect())
}

pub fn reuse_entry_json(entry: &ReuseLogEntry) -> Value {
    json!({
        "check_name": entry.check_name,
        "source_result_id": entry.source_result_id,
        "verdict": verdict_name(entry.verdict),
        "source_tree": entry.source_tree,
        "target_tree": entry.target_tree,
        "base_commit": entry.base_commit,
        "workflow_digest": entry.workflow_digest,
        "environment": entry.environment,
        "reporter": entry.reporter,
        "matched_inputs": fingerprints_json(&entry.matched_inputs),
        "recorded_at_ms": entry.recorded_at_ms,
    })
}

fn parse_json(value: &str) -> Result<Value, StoreError> {
    serde_json::from_str(value).map_err(|err| invalid(&err.to_string()))
}

fn required_string(value: &Value, name: &str) -> Result<String, StoreError> {
    value
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| invalid(&format!("{name} must be a non-empty string")))
}

fn invalid(message: &str) -> StoreError {
    StoreError::InvalidInput(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: CiScope<'static> = CiScope {
        provider: "github",
        instance: "github.com",
        repository: "owner/repo",
    };

    const OTHER_SCOPE: CiScope<'static> = CiScope {
        provider: "github",
        instance: "github.com",
        repository: "owner/other",
    };

    fn pass(tree: &str) -> ResultBinding {
        parse_result(&json!({
            "id": format!("run-{tree}"), "verdict": "pass", "tree": tree,
            "base_commit": "base", "check_name": "lint", "workflow_digest": "workflow",
            "environment": "linux", "reporter": "runner", "reporter_trusted": true,
            "inputs": [{"kind": "path", "name": "src/lib.rs", "fingerprint": "original"}],
        }))
        .unwrap()
    }

    #[test]
    fn policy_and_every_reuse_are_durable_and_a_failed_audit_blocks_reuse() {
        let db = crate::tests::temp_db("result-reuse");
        let store = SqliteStore::open(&db).unwrap();
        let declaration = parse_declaration(&json!({
            "check_name": "lint", "class": "composable", "paths": ["src/lib.rs"],
        }))
        .unwrap();
        let result = pass("a");
        let second_pass = pass("a2");
        let candidate = pass("b").scope;
        let history = [result.clone(), second_pass];
        assert!(
            store
                .check_input_declaration(SCOPE, "lint")
                .unwrap()
                .is_none()
        );
        assert!(!store.result_reuse_policy(SCOPE, "lint").unwrap().enabled);
        assert!(store.result_reuse_log(SCOPE, None).unwrap().is_empty());
        assert!(
            store
                .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
                .is_err()
        );
        store
            .save_check_input_declaration(SCOPE, &declaration, &history)
            .unwrap();
        assert_eq!(
            store.check_input_declaration(SCOPE, "lint").unwrap(),
            Some(declaration.clone())
        );
        assert!(
            store
                .check_input_declaration(OTHER_SCOPE, "lint")
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.explain_result(SCOPE, &result, &candidate).unwrap(),
            Applicability::Stale { .. }
        ));
        store
            .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
            .unwrap();
        store
            .save_check_input_declaration(SCOPE, &declaration, &history)
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                store
                    .record_result_reuse(SCOPE, &result, &candidate)
                    .unwrap(),
                Applicability::Applies {
                    verdict: CheckVerdict::Pass,
                    reused_across_trees: true,
                }
            );
        }
        drop(store);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert!(reader.result_reuse_policy(SCOPE, "lint").unwrap().enabled);
        assert!(
            !reader
                .result_reuse_policy(OTHER_SCOPE, "lint")
                .unwrap()
                .enabled
        );
        let entries = reader.result_reuse_log(SCOPE, Some("lint")).unwrap();
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            assert_eq!(entry.check_name, "lint");
            assert_eq!(entry.source_result_id, "run-a");
            assert_eq!(entry.verdict, CheckVerdict::Pass);
            assert_eq!(entry.source_tree, "a");
            assert_eq!(entry.target_tree, "b");
            assert_eq!(entry.base_commit, "base");
            assert_eq!(entry.workflow_digest, "workflow");
            assert_eq!(entry.environment, "linux");
            assert_eq!(entry.reporter, "runner");
            assert_eq!(entry.matched_inputs, result.scope.inputs);
            assert!(entry.recorded_at_ms.is_some_and(|ms| ms > 0));
        }
        assert!(
            reader
                .result_reuse_log(SCOPE, Some("another"))
                .unwrap()
                .is_empty()
        );
        assert!(
            reader
                .result_reuse_log(OTHER_SCOPE, None)
                .unwrap()
                .is_empty()
        );
        // Read-only explain succeeds without writing duplicate audit entries.
        assert_eq!(
            reader.explain_result(SCOPE, &result, &candidate).unwrap(),
            Applicability::Applies {
                verdict: CheckVerdict::Pass,
                reused_across_trees: true,
            }
        );
        // Recording reuse on a read-only handle fails and leaves the log unchanged.
        assert!(
            reader
                .record_result_reuse(SCOPE, &result, &candidate)
                .is_err()
        );
        assert_eq!(reader.result_reuse_log(SCOPE, None).unwrap(), entries);
        drop(reader);

        let store = SqliteStore::open(&db).unwrap();
        let new_history = [result.clone(), pass("c"), pass("c2")];
        store
            .save_check_input_declaration(SCOPE, &declaration, &new_history)
            .unwrap();
        assert!(!store.result_reuse_policy(SCOPE, "lint").unwrap().enabled);
        store
            .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
            .unwrap();
        let contradictory_run = ResultBinding {
            verdict: CheckVerdict::Fail,
            ..pass("d")
        };
        let Err(SaveDeclarationError::Contradiction(example)) = store.save_check_input_declaration(
            SCOPE,
            &declaration,
            &[result.clone(), contradictory_run],
        ) else {
            panic!("contradiction was not rejected")
        };
        assert_eq!(example.first.id, "run-a");
        assert_eq!(example.second.id, "run-d");
        assert!(!store.result_reuse_policy(SCOPE, "lint").unwrap().enabled);
        assert!(matches!(
            store.explain_result(SCOPE, &result, &candidate).unwrap(),
            Applicability::Stale { .. }
        ));
        assert_eq!(store.result_reuse_log(SCOPE, None).unwrap(), entries);
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn set_result_reuse_policy_rejects_ineligible_declarations_and_isolates_repos() {
        let db = crate::tests::temp_db("result-reuse-eligibility");
        let store = SqliteStore::open(&db).unwrap();
        let two_passes = [pass("a"), pass("b")];

        // Non-composable declaration cannot enable reuse.
        let non_composable = parse_declaration(&json!({
            "check_name": "lint", "class": "whole-tree", "paths": ["src/lib.rs"],
        }))
        .unwrap();
        store
            .save_check_input_declaration(SCOPE, &non_composable, &two_passes)
            .unwrap();
        assert!(
            store
                .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
                .is_err()
        );

        // Empty inputs cannot enable reuse.
        let empty_inputs = parse_declaration(&json!({
            "check_name": "lint", "class": "composable",
        }))
        .unwrap();
        store
            .save_check_input_declaration(SCOPE, &empty_inputs, &two_passes)
            .unwrap();
        assert!(
            store
                .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
                .is_err()
        );

        // Single-tree history cannot enable reuse.
        let valid = parse_declaration(&json!({
            "check_name": "lint", "class": "composable", "paths": ["src/lib.rs"],
        }))
        .unwrap();
        store
            .save_check_input_declaration(SCOPE, &valid, &[pass("a")])
            .unwrap();
        assert!(
            store
                .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
                .is_err()
        );

        // Two distinct passing trees allows enabling in SCOPE without leaking to OTHER_SCOPE.
        store
            .save_check_input_declaration(SCOPE, &valid, &two_passes)
            .unwrap();
        store
            .set_result_reuse_policy(SCOPE, "lint", ReusePolicy { enabled: true })
            .unwrap();
        assert!(store.result_reuse_policy(SCOPE, "lint").unwrap().enabled);
        assert!(
            !store
                .result_reuse_policy(OTHER_SCOPE, "lint")
                .unwrap()
                .enabled
        );
        assert!(matches!(
            store
                .explain_result(OTHER_SCOPE, &pass("a"), &pass("c").scope)
                .unwrap(),
            Applicability::Stale { .. }
        ));

        drop(store);
        crate::tests::cleanup(&db);
    }
}
