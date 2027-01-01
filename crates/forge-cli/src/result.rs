use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::result_applicability::{
    Applicability, EvidenceField, ReusePolicy, RunEvidence, UnknownReason, compare_result,
};
use forge_store::result_applicability::{
    SaveDeclarationError, declaration_json, parse_candidate, parse_declaration, parse_history,
    parse_result, reuse_entry_json, verdict_name,
};
use forge_store::{SqliteStore, StoreError};
use serde_json::{Value, json};

use crate::cli::{GlobalContext, ResultArgs, ResultCommand};
use crate::{
    EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets,
};

const USAGE: &str = "Usage: sup result explain --input FILE [--store PATH] [--json]\n\
                            sup result declare-inputs --input FILE [--store PATH] [--json]\n\
                            sup result reuse-policy --check NAME [--enable | --disable] [--store PATH] [--json]\n\
                            sup result reuse-log [--check NAME] [--store PATH] [--json]";

enum Command {
    Explain(PathBuf),
    DeclareInputs(PathBuf),
    ReusePolicy { check: String, enable: Option<bool> },
    ReuseLog { check: Option<String> },
}

type Outcome = (u8, Value, String);

impl Command {
    fn name(&self) -> &'static str {
        match self {
            Self::Explain(_) => "result explain",
            Self::DeclareInputs(_) => "result declare-inputs",
            Self::ReusePolicy { .. } => "result reuse-policy",
            Self::ReuseLog { .. } => "result reuse-log",
        }
    }

    fn execute(&self, path: &Path) -> Result<Outcome, StoreError> {
        match self {
            Self::Explain(input) => {
                let value = read_input(input)?;
                let result = parse_result(&value["result"])?;
                let candidate = parse_candidate(&value["candidate"])?;
                let applicability = if let Some(store) = open_readonly(path)? {
                    let reuse_enabled = match result.scope.check_name.as_deref() {
                        Some(check)
                            if candidate.check_name.as_deref() == Some(check)
                                && result.scope.tree != candidate.tree =>
                        {
                            store.result_reuse_policy(check)?.enabled
                        }
                        _ => false,
                    };
                    if reuse_enabled {
                        drop(store);
                        SqliteStore::open(path)?.explain_result(&result, &candidate)?
                    } else {
                        store.explain_result(&result, &candidate)?
                    }
                } else {
                    compare_result(&result, &candidate, None, ReusePolicy::default(), |_| {
                        Ok::<(), StoreError>(())
                    })?
                };
                Ok(explain(applicability, verdict_name(result.verdict)))
            }
            Self::DeclareInputs(input) => {
                let value = read_input(input)?;
                let declaration = parse_declaration(&value["declaration"])?;
                let history = parse_history(&value["history"])?;
                let store = SqliteStore::open(path)?;
                match store.save_check_input_declaration(&declaration, &history) {
                    Ok(()) => {}
                    Err(SaveDeclarationError::Store(error)) => return Err(error),
                    Err(SaveDeclarationError::Contradiction(example)) => {
                        let message = example.to_string();
                        return Ok((
                            EXIT_FAILED,
                            json!({
                                "error": message,
                                "contradiction": {
                                    "first": run_json(&example.first),
                                    "second": run_json(&example.second),
                                },
                            }),
                            message,
                        ));
                    }
                }
                Ok((
                    EXIT_OK,
                    declaration_json(&declaration),
                    format!("Saved input declaration for {}", declaration.check_name),
                ))
            }
            Self::ReusePolicy { check, enable } => {
                let policy = if let Some(enabled) = enable {
                    let policy = ReusePolicy { enabled: *enabled };
                    SqliteStore::open(path)?.set_result_reuse_policy(check, policy)?;
                    policy
                } else {
                    open_readonly(path)?
                        .map(|store| store.result_reuse_policy(check))
                        .transpose()?
                        .unwrap_or_default()
                };
                let status = if policy.enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                Ok((
                    EXIT_OK,
                    json!({"check_name": check, "enabled": policy.enabled}),
                    format!("Cross-tree reuse for {check}: {status}"),
                ))
            }
            Self::ReuseLog { check } => {
                let entries = open_readonly(path)?
                    .map(|store| store.result_reuse_log(check.as_deref()))
                    .transpose()?
                    .unwrap_or_default();
                let items: Vec<_> = entries.iter().map(reuse_entry_json).collect();
                let message = if items.is_empty() {
                    "No cross-tree reuse recorded".into()
                } else {
                    items
                        .iter()
                        .map(|item| format!("{item:#}"))
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                Ok((EXIT_OK, json!({"entries": items}), message))
            }
        }
    }
}

fn open_readonly(path: &Path) -> Result<Option<SqliteStore>, StoreError> {
    if path.try_exists()? {
        SqliteStore::open_readonly(path).map(Some)
    } else {
        Ok(None)
    }
}

fn read_input(path: &Path) -> Result<Value, StoreError> {
    serde_json::from_slice(&std::fs::read(path)?)
        .map_err(|err| StoreError::InvalidInput(format!("cannot parse input JSON: {err}")))
}

fn run_json(run: &RunEvidence) -> Value {
    json!({"id": run.id, "tree": run.tree, "verdict": verdict_name(run.verdict)})
}

fn field_json(field: &EvidenceField) -> Value {
    match field {
        EvidenceField::Binding(field) => json!({"binding": field.as_str()}),
        EvidenceField::Input(key) => {
            json!({"input": {"kind": key.kind.as_str(), "name": key.name}})
        }
    }
}

fn explain(applicability: Applicability, verdict: &str) -> Outcome {
    let (exit, status, reused, reasons) = match &applicability {
        Applicability::Applies { reused_across_trees } => {
            (EXIT_OK, "applies", *reused_across_trees, Vec::new())
        }
        Applicability::Stale { reasons } => (
            EXIT_FAILED, "stale", false,
            reasons.iter().map(|reason| json!({
                "reason": "changed", "field": field_json(&reason.field), "recorded": reason.recorded,
                "candidate": reason.candidate,
            })).collect(),
        ),
        Applicability::CannotTell { reasons } => (
            EXIT_INCOMPLETE, "cannot-tell", false,
            reasons.iter().map(|reason| match reason {
                UnknownReason::Missing { field, recorded, candidate } => json!({
                    "reason": "missing", "field": field_json(field), "recorded_missing": recorded,
                    "candidate_missing": candidate,
                }),
                UnknownReason::UntrustedReporter => json!({"reason": "untrusted-reporter"}),
                UnknownReason::NoVerdict => json!({"reason": "no-verdict"}),
                UnknownReason::MissingResultId => json!({"reason": "missing-result-id"}),
            }).collect(),
        ),
    };
    let message = applicability.explain();
    (
        exit,
        json!({
            "status": status, "verdict": verdict, "reused_across_trees": reused,
            "reasons": reasons, "explanation": message,
        }),
        message,
    )
}

pub(crate) fn run(args: &ResultArgs, global: &GlobalContext) -> ExitCode {
    let command = match &args.command {
        ResultCommand::Explain { input } => {
            if input.as_os_str().to_string_lossy().trim().is_empty() {
                None
            } else {
                Some(Command::Explain(input.clone()))
            }
        }
        ResultCommand::DeclareInputs { input } => {
            if input.as_os_str().to_string_lossy().trim().is_empty() {
                None
            } else {
                Some(Command::DeclareInputs(input.clone()))
            }
        }
        ResultCommand::ReusePolicy {
            check,
            enable,
            disable,
        } => {
            if check.trim().is_empty() {
                None
            } else {
                let enable = if *enable {
                    Some(true)
                } else if *disable {
                    Some(false)
                } else {
                    None
                };
                Some(Command::ReusePolicy {
                    check: check.clone(),
                    enable,
                })
            }
        }
        ResultCommand::ReuseLog { check } => {
            if check.as_deref().is_some_and(|c| c.trim().is_empty()) {
                None
            } else {
                Some(Command::ReuseLog {
                    check: check.clone(),
                })
            }
        }
    };
    let (name, (exit, data, message)) = if let Some(command) = command {
        let store = global.store_path();
        let outcome = command.execute(&store).unwrap_or_else(|error| {
            let message = redact_secrets(&error.to_string());
            (EXIT_UNREADABLE, json!({"error": message}), message)
        });
        (command.name(), outcome)
    } else {
        (
            "result",
            (EXIT_USAGE, json!({"error": USAGE}), USAGE.to_owned()),
        )
    };
    if global.json {
        emit_json(name, exit == EXIT_OK, &data.to_string());
    } else if matches!(exit, EXIT_USAGE | EXIT_UNREADABLE) {
        eprintln!("{message}");
    } else {
        println!("{message}");
    }
    ExitCode::from(exit)
}
