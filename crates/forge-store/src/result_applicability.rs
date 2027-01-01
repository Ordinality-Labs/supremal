//! Local declarations and append-only audit records for cross-tree CI reuse.

use forge_core::check_class::CheckClass;
use forge_core::result_applicability::{
    Applicability, CandidateSpec, CheckInputDeclaration, DeclarationContradiction, HistoricalRun,
    InputFingerprints, InputKey, InputKind, ResultBinding, ReuseLogEntry, ReusePolicy,
    compare_result, verify_declaration_against_history,
};
use forge_core::trunk::CheckVerdict;
use rusqlite::{OptionalExtension, params};
use serde_json::{Value, json};

use crate::untrusted::{extract_untrusted_str, untrusted_value};
use crate::{SqliteStore, StoreError, migrations::RESULT_APPLICABILITY_SCHEMA_VERSION};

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
        declaration: &CheckInputDeclaration,
        history: &[HistoricalRun],
    ) -> Result<(), SaveDeclarationError> {
        if let Err(contradiction) = verify_declaration_against_history(declaration, history) {
            self.conn
                .execute(
                    "UPDATE check_input_declarations SET reuse_enabled = 0 WHERE check_name = ?1",
                    [&declaration.check_name],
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
                "INSERT INTO check_input_declarations (check_name, declaration, history)
                    VALUES (?1, ?2, ?3)
                 ON CONFLICT (check_name) DO UPDATE SET
                    declaration = excluded.declaration, history = excluded.history, reuse_enabled = 0
                 WHERE declaration != excluded.declaration OR history != excluded.history",
                params![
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
        check_name: &str,
    ) -> Result<Option<CheckInputDeclaration>, StoreError> {
        if self.schema_version()? < RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(None);
        }
        self.conn
            .query_row(
                "SELECT declaration FROM check_input_declarations WHERE check_name = ?1",
                [check_name],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|declaration| parse_declaration(&parse_json(&declaration)?))
            .transpose()
    }

    pub fn result_reuse_policy(&self, check_name: &str) -> Result<ReusePolicy, StoreError> {
        if self.schema_version()? < RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(ReusePolicy::default());
        }
        let enabled = self
            .conn
            .query_row(
                "SELECT reuse_enabled FROM check_input_declarations WHERE check_name = ?1",
                [check_name],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false);
        Ok(ReusePolicy { enabled })
    }

    pub fn set_result_reuse_policy(
        &self,
        check_name: &str,
        policy: ReusePolicy,
    ) -> Result<(), StoreError> {
        let changed = self.conn.execute(
            "UPDATE check_input_declarations SET reuse_enabled = ?2 WHERE check_name = ?1",
            params![check_name, policy.enabled],
        )?;
        if changed == 0 {
            return Err(invalid("no input declaration for this check"));
        }
        Ok(())
    }

    pub fn explain_result(
        &self,
        result: &ResultBinding,
        candidate: &CandidateSpec,
    ) -> Result<Applicability, StoreError> {
        let stored = match result.scope.check_name.as_deref() {
            Some(check) if Some(check) == candidate.check_name.as_deref() => {
                self.stored_declaration(check)?
            }
            _ => None,
        };
        let Some(stored) = stored else {
            return compare_result(result, candidate, None, ReusePolicy::default(), |_| Ok(()));
        };
        let proof = verify_declaration_against_history(&stored.declaration, &stored.history)
            .map_err(|err| invalid(&err.to_string()))?;
        compare_result(result, candidate, Some(&proof), stored.policy, |entry| {
            self.append_result_reuse(entry)
        })
    }

    fn stored_declaration(
        &self,
        check_name: &str,
    ) -> Result<Option<StoredDeclaration>, StoreError> {
        if self.schema_version()? < RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(None);
        }
        let Some((declaration, history, enabled)) = self
            .conn
            .query_row(
                "SELECT declaration, history, reuse_enabled FROM check_input_declarations
                    WHERE check_name = ?1",
                [check_name],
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

    fn append_result_reuse(&self, entry: &ReuseLogEntry) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO result_reuse_log
                (check_name, source_result_id, source_tree, target_tree, matched_inputs)
                VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                entry.check_name,
                entry.source_result_id,
                entry.source_tree,
                entry.target_tree,
                fingerprints_json(&entry.matched_inputs).to_string()
            ],
        )?;
        Ok(())
    }

    pub fn result_reuse_log(
        &self,
        check_name: Option<&str>,
    ) -> Result<Vec<ReuseLogEntry>, StoreError> {
        if self.schema_version()? < RESULT_APPLICABILITY_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut statement = self.conn.prepare(
            "SELECT check_name, source_result_id, source_tree, target_tree, matched_inputs
                FROM result_reuse_log WHERE ?1 IS NULL OR check_name = ?1 ORDER BY seq",
        )?;
        let mut rows = statement.query([check_name])?;
        let mut entries = Vec::new();
        while let Some(row) = rows.next()? {
            entries.push(ReuseLogEntry {
                check_name: row.get(0)?,
                source_result_id: row.get(1)?,
                source_tree: row.get(2)?,
                target_tree: row.get(3)?,
                matched_inputs: parse_fingerprints(&parse_json(&row.get::<_, String>(4)?)?)?,
            });
        }
        Ok(entries)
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
    let wrap_list = |source: &str, items: &[String]| -> Vec<Value> {
        items
            .iter()
            .map(|item| untrusted_value(source, item))
            .collect()
    };
    json!({
        "check_name": untrusted_value("check_name", &declaration.check_name),
        "class": declaration.class.as_str(),
        "paths": wrap_list("input_path", &declaration.paths),
        "lockfiles": wrap_list("lockfile", &declaration.lockfiles),
        "tool_versions": wrap_list("tool_version", &declaration.tool_versions),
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
    Value::Array(
        inputs
            .iter()
            .map(|(key, fingerprint)| {
                json!({
                    "kind": key.kind.as_str(),
                    "name": untrusted_value("input_name", &key.name),
                    "fingerprint": untrusted_value("input_fingerprint", fingerprint),
                })
            })
            .collect(),
    )
}

pub fn reuse_entry_json(entry: &ReuseLogEntry) -> Value {
    json!({
        "check_name": untrusted_value("check_name", &entry.check_name),
        "source_result_id": untrusted_value("result_id", &entry.source_result_id),
        "source_tree": untrusted_value("tree_oid", &entry.source_tree),
        "target_tree": untrusted_value("tree_oid", &entry.target_tree),
        "matched_inputs": fingerprints_json(&entry.matched_inputs),
    })
}

fn parse_json(value: &str) -> Result<Value, StoreError> {
    serde_json::from_str(value).map_err(|err| invalid(&err.to_string()))
}

fn required_string(value: &Value, name: &str) -> Result<String, StoreError> {
    extract_untrusted_str(value)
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
        let candidate = pass("b").scope;
        let history = std::slice::from_ref(&result);
        assert!(store.check_input_declaration("lint").unwrap().is_none());
        assert!(!store.result_reuse_policy("lint").unwrap().enabled);
        assert!(store.result_reuse_log(None).unwrap().is_empty());
        assert!(
            store
                .set_result_reuse_policy("lint", ReusePolicy { enabled: true })
                .is_err()
        );
        store
            .save_check_input_declaration(&declaration, history)
            .unwrap();
        assert_eq!(
            store.check_input_declaration("lint").unwrap(),
            Some(declaration.clone())
        );
        assert!(matches!(
            store.explain_result(&result, &candidate).unwrap(),
            Applicability::Stale { .. }
        ));
        store
            .set_result_reuse_policy("lint", ReusePolicy { enabled: true })
            .unwrap();
        store
            .save_check_input_declaration(&declaration, history)
            .unwrap();
        for _ in 0..2 {
            assert_eq!(
                store.explain_result(&result, &candidate).unwrap(),
                Applicability::Applies {
                    reused_across_trees: true
                }
            );
        }
        drop(store);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        assert!(reader.result_reuse_policy("lint").unwrap().enabled);
        let entries = reader.result_reuse_log(Some("lint")).unwrap();
        assert_eq!(
            entries,
            vec![
                ReuseLogEntry {
                    check_name: "lint".into(),
                    source_result_id: "run-a".into(),
                    source_tree: "a".into(),
                    target_tree: "b".into(),
                    matched_inputs: result.scope.inputs.clone(),
                };
                2
            ]
        );
        assert!(reader.result_reuse_log(Some("another")).unwrap().is_empty());
        assert!(reader.explain_result(&result, &candidate).is_err());
        assert_eq!(reader.result_reuse_log(None).unwrap(), entries);
        drop(reader);

        let store = SqliteStore::open(&db).unwrap();
        let new_history = [result.clone(), pass("c")];
        store
            .save_check_input_declaration(&declaration, &new_history)
            .unwrap();
        assert!(!store.result_reuse_policy("lint").unwrap().enabled);
        store
            .set_result_reuse_policy("lint", ReusePolicy { enabled: true })
            .unwrap();
        let contradictory_run = ResultBinding {
            verdict: CheckVerdict::Fail,
            ..pass("d")
        };
        let Err(SaveDeclarationError::Contradiction(example)) =
            store.save_check_input_declaration(&declaration, &[result.clone(), contradictory_run])
        else {
            panic!("contradiction was not rejected")
        };
        assert_eq!(example.first.id, "run-a");
        assert_eq!(example.second.id, "run-d");
        assert!(!store.result_reuse_policy("lint").unwrap().enabled);
        assert!(matches!(
            store.explain_result(&result, &candidate).unwrap(),
            Applicability::Stale { .. }
        ));
        assert_eq!(store.result_reuse_log(None).unwrap(), entries);
        drop(store);
        crate::tests::cleanup(&db);
    }
}
