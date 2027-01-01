use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::result_applicability::{
    Applicability, EvidenceField, ReusePolicy, RunEvidence, UnknownReason, compare_result,
};
use forge_store::ci_evidence::CiScope;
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

const USAGE: &str = "Usage: sup result explain --input FILE [--provider PROVIDER --instance HOST --repository REPO] [--record] [--store PATH] [--json]\n\
                            sup result declare-inputs --input FILE [--provider PROVIDER --instance HOST --repository REPO] [--store PATH] [--json]\n\
                            sup result reuse-policy --provider PROVIDER --instance HOST --repository REPO --check NAME [--enable | --disable] [--store PATH] [--json]\n\
                            sup result reuse-log --provider PROVIDER --instance HOST --repository REPO [--check NAME] [--store PATH] [--json]";

struct ScopeArgs {
    provider: Option<String>,
    instance: Option<String>,
    repository: Option<String>,
}

struct OwnedScope {
    provider: String,
    instance: String,
    repository: String,
}

impl OwnedScope {
    fn as_ci_scope(&self) -> CiScope<'_> {
        CiScope {
            provider: &self.provider,
            instance: &self.instance,
            repository: &self.repository,
        }
    }
}

enum Command {
    Explain {
        input: PathBuf,
        scope: ScopeArgs,
        record: bool,
    },
    DeclareInputs {
        input: PathBuf,
        scope: ScopeArgs,
    },
    ReusePolicy {
        scope: OwnedScope,
        check: String,
        enable: Option<bool>,
    },
    ReuseLog {
        scope: OwnedScope,
        check: Option<String>,
    },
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
    let (mut provider, mut instance, mut repository) = (None, None, None);
    let mut record = false;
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
            "--provider" if provider.is_none() => provider = Some(value(args.next())?),
            "--instance" if instance.is_none() => instance = Some(value(args.next())?),
            "--repository" if repository.is_none() => repository = Some(value(args.next())?),
            "--check" if check.is_none() => check = Some(value(args.next())?),
            "--enable" if enable.is_none() => enable = Some(true),
            "--disable" if enable.is_none() => enable = Some(false),
            "--record" if !record => record = true,
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    let command = match command.as_str() {
        "explain" if check.is_none() && enable.is_none() => Command::Explain {
            input: input?,
            scope: ScopeArgs {
                provider,
                instance,
                repository,
            },
            record,
        },
        "declare-inputs" if check.is_none() && enable.is_none() && !record => {
            Command::DeclareInputs {
                input: input?,
                scope: ScopeArgs {
                    provider,
                    instance,
                    repository,
                },
            }
        }
        "reuse-policy" if input.is_none() && !record => Command::ReusePolicy {
            scope: OwnedScope {
                provider: provider?,
                instance: instance?,
                repository: repository?,
            },
            check: check?,
            enable,
        },
        "reuse-log" if input.is_none() && enable.is_none() && !record => Command::ReuseLog {
            scope: OwnedScope {
                provider: provider?,
                instance: instance?,
                repository: repository?,
            },
            check,
        },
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
            Self::Explain { .. } => "result explain",
            Self::DeclareInputs { .. } => "result declare-inputs",
            Self::ReusePolicy { .. } => "result reuse-policy",
            Self::ReuseLog { .. } => "result reuse-log",
        }
    }

    fn execute(&self, path: &Path) -> Result<Outcome, StoreError> {
        match self {
            Self::Explain {
                input,
                scope,
                record,
            } => {
                let value = read_input(input)?;
                let scope = resolve_scope(scope, &value)?;
                let result = parse_result(&value["result"])?;
                let candidate = parse_candidate(&value["candidate"])?;
                let applicability = if *record {
                    SqliteStore::open(path)?.record_result_reuse(
                        scope.as_ci_scope(),
                        &result,
                        &candidate,
                    )?
                } else if let Some(store) = open_readonly(path)? {
                    store.explain_result(scope.as_ci_scope(), &result, &candidate)?
                } else {
                    compare_result(&result, &candidate, None, ReusePolicy::default(), |_| {
                        Ok::<(), StoreError>(())
                    })?
                };
                Ok(explain(applicability, verdict_name(result.verdict)))
            }
            Self::DeclareInputs { input, scope } => {
                let value = read_input(input)?;
                let scope = resolve_scope(scope, &value)?;
                let declaration = parse_declaration(&value["declaration"])?;
                let history = parse_history(&value["history"])?;
                let store = SqliteStore::open(path)?;
                match store.save_check_input_declaration(
                    scope.as_ci_scope(),
                    &declaration,
                    &history,
                ) {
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
            Self::ReusePolicy {
                scope,
                check,
                enable,
            } => {
                let policy = if let Some(enabled) = enable {
                    let policy = ReusePolicy { enabled: *enabled };
                    SqliteStore::open(path)?.set_result_reuse_policy(
                        scope.as_ci_scope(),
                        check,
                        policy,
                    )?;
                    policy
                } else {
                    open_readonly(path)?
                        .map(|store| store.result_reuse_policy(scope.as_ci_scope(), check))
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
                    json!({
                        "provider": scope.provider,
                        "instance": scope.instance,
                        "repository": scope.repository,
                        "check_name": check,
                        "enabled": policy.enabled,
                    }),
                    format!("Cross-tree reuse for {check}: {status}"),
                ))
            }
            Self::ReuseLog { scope, check } => {
                let entries = open_readonly(path)?
                    .map(|store| store.result_reuse_log(scope.as_ci_scope(), check.as_deref()))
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

fn resolve_scope(args: &ScopeArgs, value: &Value) -> Result<OwnedScope, StoreError> {
    let field = |cli: &Option<String>, name: &str| -> Result<String, StoreError> {
        let candidate = cli
            .as_deref()
            .or_else(|| {
                value
                    .get("scope")
                    .and_then(|s| s.get(name))
                    .and_then(Value::as_str)
            })
            .or_else(|| value.get(name).and_then(Value::as_str));
        candidate
            .filter(|s| !s.trim().is_empty())
            .map(str::to_owned)
            .ok_or_else(|| StoreError::InvalidInput("incomplete CI repository scope".into()))
    };
    Ok(OwnedScope {
        provider: field(&args.provider, "provider")?,
        instance: field(&args.instance, "instance")?,
        repository: field(&args.repository, "repository")?,
    })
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
    let satisfies_rule = applicability.satisfies_rule();
    let (exit, status, reused, reasons) = match &applicability {
        Applicability::Applies {
            reused_across_trees,
            ..
        } => (
            if satisfies_rule { EXIT_OK } else { EXIT_FAILED },
            "applies",
            *reused_across_trees,
            Vec::new(),
        ),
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
            "status": status,
            "verdict": verdict,
            "satisfies_rule": satisfies_rule,
            "reused_across_trees": reused,
            "reasons": reasons,
            "explanation": message,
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
