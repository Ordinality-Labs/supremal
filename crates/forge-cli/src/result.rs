use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::ci_evidence::ReporterTrust;
use forge_core::result_applicability::{
    Applicability, CandidateSpec, EvidenceField, InputFingerprints, ResultBinding, ReusePolicy,
    RunEvidence, UnknownReason, compare_result,
};
use forge_core::trunk::CheckVerdict;
use forge_store::result_applicability::{
    SaveDeclarationError, declaration_json, parse_candidate, parse_declaration, parse_history,
    parse_result, reuse_entry_json, verdict_name,
};
use forge_store::{SqliteStore, StoreError, StoredCiResult};
use serde_json::{Value, json};

use crate::context::RepoContext;
use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE,
    emit_json, redact_secrets,
};

const USAGE: &str = "Usage: sup result explain [--input FILE] [--check NAME] [--repo PATH] [--store PATH] [--json]\n\
                            sup result declare-inputs [--input FILE] [--check NAME] [--repo PATH] [--store PATH] [--json]\n\
                            sup result reuse-policy --check NAME [--enable | --disable] [--repo PATH] [--store PATH] [--json]\n\
                            sup result reuse-log [--check NAME] [--repo PATH] [--store PATH] [--json]";

enum Command {
    Explain {
        input: Option<PathBuf>,
        check: Option<String>,
    },
    DeclareInputs {
        input: Option<PathBuf>,
        check: Option<String>,
    },
    ReusePolicy {
        check: String,
        enable: Option<bool>,
    },
    ReuseLog {
        check: Option<String>,
    },
}

struct Options {
    command: Command,
    repo: Option<PathBuf>,
    store: Option<PathBuf>,
    json: bool,
}

type Outcome = (u8, Value, String);

fn parse(args: &[String]) -> Option<Options> {
    let (command, rest) = args.split_first()?;
    let (mut input, mut repo, mut store, mut check, mut enable) = (None, None, None, None, None);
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
            "--repo" if repo.is_none() => repo = Some(PathBuf::from(value(args.next())?)),
            "--store" if store.is_none() => store = Some(PathBuf::from(value(args.next())?)),
            "--check" if check.is_none() => check = Some(value(args.next())?),
            "--enable" if enable.is_none() => enable = Some(true),
            "--disable" if enable.is_none() => enable = Some(false),
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    let command = match command.as_str() {
        "explain" if enable.is_none() => Command::Explain { input, check },
        "declare-inputs" if enable.is_none() => Command::DeclareInputs { input, check },
        "reuse-policy" if input.is_none() => Command::ReusePolicy {
            check: check?,
            enable,
        },
        "reuse-log" if input.is_none() && enable.is_none() => Command::ReuseLog { check },
        _ => return None,
    };
    Some(Options {
        command,
        repo,
        store,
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

    fn execute(&self, path: &Path, ctx: Option<&RepoContext>) -> Result<Outcome, StoreError> {
        match self {
            Self::Explain {
                input: Some(input), ..
            } => {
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
            Self::Explain { input: None, check } => explain_from_store(path, check.as_deref(), ctx),
            Self::DeclareInputs {
                input: Some(input), ..
            } => {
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
            Self::DeclareInputs { input: None, check } => {
                declare_inputs_from_store(path, check.as_deref())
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

fn explain_from_store(
    path: &Path,
    check_filter: Option<&str>,
    ctx: Option<&RepoContext>,
) -> Result<Outcome, StoreError> {
    let source = redact_secrets(&path.to_string_lossy());
    let next_step =
        "Record CI results in the local store or run `sup result explain --input FILE`.";
    let Some(store) = open_readonly(path)? else {
        let message =
            format!("Cannot tell: no CI results recorded in {source}.\nNext: {next_step}");
        return Ok((
            EXIT_INCOMPLETE,
            json!({
                "status": "cannot-tell",
                "reason": "no_observations",
                "source": source,
                "next_step": next_step,
                "verdict": "none",
                "reused_across_trees": false,
                "reasons": [],
                "explanation": format!("Cannot tell: no CI results recorded in {source}."),
            }),
            message,
        ));
    };
    let results = store.list_all_ci_results()?;
    let matched = results.into_iter().rev().find(|row| match check_filter {
        Some(name) => row.result.binding.check.as_deref() == Some(name),
        None => true,
    });
    let Some(stored) = matched else {
        let detail = match check_filter {
            Some(name) => format!(
                "no CI results recorded for check \"{}\" in {source}",
                redact_secrets(name)
            ),
            None => format!("no CI results recorded in {source}"),
        };
        let message = format!("Cannot tell: {detail}.\nNext: {next_step}");
        return Ok((
            EXIT_INCOMPLETE,
            json!({
                "status": "cannot-tell",
                "reason": "no_observations",
                "source": source,
                "next_step": next_step,
                "verdict": "none",
                "reused_across_trees": false,
                "reasons": [],
                "explanation": format!("Cannot tell: {detail}."),
            }),
            message,
        ));
    };

    let result = stored_ci_to_binding(&stored);
    let candidate_tree = ctx.and_then(RepoContext::head_tree_oid);
    let candidate_base = ctx
        .and_then(|c| {
            c.default_trunk
                .as_deref()
                .and_then(|trunk| c.resolve_rev(trunk))
        })
        .or_else(|| ctx.and_then(|c| c.default_trunk.clone()));
    let candidate = CandidateSpec {
        tree: candidate_tree.or_else(|| result.scope.tree.clone()),
        base_commit: candidate_base.or_else(|| result.scope.base_commit.clone()),
        check_name: check_filter
            .map(str::to_owned)
            .or_else(|| result.scope.check_name.clone()),
        workflow_digest: result.scope.workflow_digest.clone(),
        environment: result.scope.environment.clone(),
        reporter: result.scope.reporter.clone(),
        reporter_trusted: result.scope.reporter_trusted,
        inputs: InputFingerprints::default(),
    };

    let reuse_enabled = match result.scope.check_name.as_deref() {
        Some(check)
            if candidate.check_name.as_deref() == Some(check)
                && result.scope.tree != candidate.tree =>
        {
            store.result_reuse_policy(check)?.enabled
        }
        _ => false,
    };
    let applicability = if reuse_enabled {
        drop(store);
        SqliteStore::open(path)?.explain_result(&result, &candidate)?
    } else {
        store.explain_result(&result, &candidate)?
    };
    Ok(explain(applicability, verdict_name(result.verdict)))
}

fn declare_inputs_from_store(
    path: &Path,
    check_filter: Option<&str>,
) -> Result<Outcome, StoreError> {
    let source = redact_secrets(&path.to_string_lossy());
    let next_step = "Pass `--input FILE` with a check input declaration and history.";
    let Some(store) = open_readonly(path)? else {
        let message = format!(
            "Cannot declare inputs: no local store or CI history found at {source}.\nNext: {next_step}"
        );
        return Ok((
            EXIT_INCOMPLETE,
            json!({
                "status": "unknown",
                "reason": "no_observations",
                "source": source,
                "next_step": next_step,
            }),
            message,
        ));
    };
    if let Some(check) = check_filter
        && let Some(existing) = store.check_input_declaration(check)?
    {
        return Ok((
            EXIT_OK,
            declaration_json(&existing),
            format!("Existing input declaration for {}", existing.check_name),
        ));
    }
    let count = store
        .list_all_ci_results()?
        .into_iter()
        .filter(|row| match check_filter {
            Some(name) => row.result.binding.check.as_deref() == Some(name),
            None => true,
        })
        .count();
    let message = format!(
        "Cannot declare inputs from local store alone ({count} recorded CI results in {source}).\nNext: {next_step}"
    );
    Ok((
        EXIT_INCOMPLETE,
        json!({
            "status": "unknown",
            "reason": if count == 0 { "no_observations" } else { "declaration_required" },
            "source": source,
            "recorded_ci_results": count,
            "next_step": next_step,
        }),
        message,
    ))
}

fn stored_ci_to_binding(stored: &StoredCiResult) -> ResultBinding {
    let verdict = match stored
        .result
        .conclusion
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("success" | "passed" | "pass") => CheckVerdict::Pass,
        Some("failure" | "failed" | "fail") => CheckVerdict::Fail,
        _ => CheckVerdict::NotEvaluated,
    };
    ResultBinding {
        id: format!(
            "ci-{}-attempt-{}",
            stored.seq,
            stored.result.attempt.unwrap_or(1)
        ),
        verdict,
        scope: CandidateSpec {
            tree: stored.result.binding.tree.clone(),
            base_commit: stored.result.binding.base.clone(),
            check_name: stored.result.binding.check.clone(),
            workflow_digest: stored.result.binding.workflow_digest.clone(),
            environment: stored.result.binding.environment.clone(),
            reporter: stored.result.binding.reporter.clone(),
            reporter_trusted: stored.result.reporter_trust == ReporterTrust::Trusted,
            inputs: InputFingerprints::default(),
        },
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
        let resolved = RepoContext::resolve(options.repo.as_deref(), options.store.as_deref()).ok();
        let store_path = options
            .store
            .clone()
            .or_else(|| resolved.as_ref().map(|ctx| ctx.store_path.clone()))
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
        let outcome = options
            .command
            .execute(&store_path, resolved.as_ref())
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
