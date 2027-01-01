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

use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE,
    emit_json, redact_secrets,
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

struct Options {
    command: Command,
    store: PathBuf,
    json: bool,
}

type Outcome = (u8, Value, String);

fn parse(args: &[String]) -> Option<Options> {
    let (command, rest) = args.split_first()?;
    let (mut input, mut store, mut check, mut enable) = (None, None, None, None);
    let mut json = false;
    let mut args = rest.iter();
    while let Some(flag) = args.next() {
        let value = |value: Option<&String>| {
            value
                .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))
                .cloned()
        };
        match flag.as_str() {
            "--input" if input.is_none() => input = Some(PathBuf::from(value(args.next())?)),
            "--store" if store.is_none() => store = Some(PathBuf::from(value(args.next())?)),
            "--check" if check.is_none() => check = Some(value(args.next())?),
            "--enable" if enable.is_none() => enable = Some(true),
            "--disable" if enable.is_none() => enable = Some(false),
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    let command = match command.as_str() {
        "explain" if check.is_none() && enable.is_none() => Command::Explain(input?),
        "declare-inputs" if check.is_none() && enable.is_none() => Command::DeclareInputs(input?),
        "reuse-policy" if input.is_none() => Command::ReusePolicy {
            check: check?,
            enable,
        },
        "reuse-log" if input.is_none() && enable.is_none() => Command::ReuseLog { check },
        _ => return None,
    };
    Some(Options {
        command,
        store: store.unwrap_or_else(|| DEFAULT_STORE_PATH.into()),
        json,
    })
}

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
                        if let Some(client) = crate::client::ServeClient::connect(path) {
                            let resp = client
                                .post(
                                    "/api/v1/results",
                                    &json!({
                                        "command": "explain",
                                        "result": value["result"],
                                        "candidate": value["candidate"],
                                    }),
                                )
                                .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
                            if resp.is_ok() {
                                let data = resp.data();
                                let exit = u8::try_from(
                                    data["exit_code"].as_u64().unwrap_or(u64::from(EXIT_OK)),
                                )
                                .unwrap_or(EXIT_FAILED);
                                let message =
                                    data["message"].as_str().unwrap_or_default().to_owned();
                                return Ok((exit, data["result"].clone(), message));
                            }
                            return if resp.status == 400 {
                                Err(StoreError::InvalidInput(resp.error_message()))
                            } else {
                                Err(StoreError::Io(std::io::Error::other(resp.error_message())))
                            };
                        }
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
                if let Some(client) = crate::client::ServeClient::connect(path) {
                    let resp = client
                        .post(
                            "/api/v1/results",
                            &json!({
                                "command": "declare-inputs",
                                "declaration": value["declaration"],
                                "history": value["history"],
                            }),
                        )
                        .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
                    if resp.is_ok() {
                        return Ok((
                            EXIT_OK,
                            resp.data().clone(),
                            format!("Saved input declaration for {}", declaration.check_name),
                        ));
                    }
                    if resp.status == 409
                        && let Some(details) = resp.error_details()
                    {
                        let message = details["error"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| resp.error_message());
                        return Ok((EXIT_FAILED, details.clone(), message));
                    }
                    return if resp.status == 400 {
                        Err(StoreError::InvalidInput(resp.error_message()))
                    } else {
                        Err(StoreError::Io(std::io::Error::other(resp.error_message())))
                    };
                }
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
                    if let Some(client) = crate::client::ServeClient::connect(path) {
                        let resp = client
                            .post(
                                "/api/v1/results",
                                &json!({
                                    "command": "reuse-policy",
                                    "check": check,
                                    "enabled": enabled,
                                }),
                            )
                            .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
                        if !resp.is_ok() {
                            return if resp.status == 400 {
                                Err(StoreError::InvalidInput(resp.error_message()))
                            } else {
                                Err(StoreError::Io(std::io::Error::other(resp.error_message())))
                            };
                        }
                    } else {
                        SqliteStore::open(path)?.set_result_reuse_policy(check, policy)?;
                    }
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

pub(crate) fn run(args: &[String]) -> ExitCode {
    let (name, json, (exit, data, message)) = if let Some(options) = parse(args) {
        let outcome = options
            .command
            .execute(&options.store)
            .unwrap_or_else(|error| {
                let message = redact_secrets(&error.to_string());
                (EXIT_UNREADABLE, json!({"error": message}), message)
            });
        (options.command.name(), options.json, outcome)
    } else {
        (
            "result",
            args.iter().any(|arg| arg == "--json"),
            (EXIT_USAGE, json!({"error": USAGE}), USAGE.to_owned()),
        )
    };
    if json {
        emit_json(name, exit == EXIT_OK, &data.to_string());
    } else if matches!(exit, EXIT_USAGE | EXIT_UNREADABLE) {
        eprintln!("{message}");
    } else {
        println!("{message}");
    }
    ExitCode::from(exit)
}
