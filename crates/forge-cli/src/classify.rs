use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::path::Path;
use std::process::ExitCode;

use forge_core::ci_evidence::ReporterTrust;
use forge_core::failure_class::{Attempt, ExitReason, Report, Scope, classify};
use forge_store::StoredCiResult;
use serde_json::{Value, json};

use crate::context::RepoContext;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut path = None;
    let mut repo = None;
    let mut store = None;
    let mut json = false;
    let mut args = args.iter().map(String::as_str);
    loop {
        match args.next() {
            Some("--input") if path.is_none() => {
                path = args
                    .next()
                    .filter(|arg| *arg == "-" || !arg.starts_with('-'));
                if path.is_none() {
                    return usage();
                }
            }
            Some("--repo") if repo.is_none() => {
                repo = args
                    .next()
                    .filter(|arg| !arg.is_empty() && !arg.starts_with('-'));
                if repo.is_none() {
                    return usage();
                }
            }
            Some("--store") if store.is_none() => {
                store = args
                    .next()
                    .filter(|arg| !arg.is_empty() && !arg.starts_with('-'));
                if store.is_none() {
                    return usage();
                }
            }
            Some("--json") if !json => json = true,
            None => break,
            _ => return usage(),
        }
    }
    if let Some(path) = path {
        if path == "-" {
            return read_and_report(io::stdin().lock(), json);
        }
        return match File::open(path) {
            Ok(file) => read_and_report(BufReader::new(file), json),
            Err(_) => error(json, "cannot read check attempts", EXIT_UNREADABLE),
        };
    }
    run_from_store(json, repo, store)
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup classify [--input FILE] [--repo PATH] [--store PATH] [--json]");
    ExitCode::from(EXIT_USAGE)
}

fn run_from_store(json: bool, repo: Option<&str>, store: Option<&str>) -> ExitCode {
    let resolved = match RepoContext::resolve(repo.map(Path::new), store.map(Path::new)) {
        Ok(ctx) => ctx,
        Err(message) => return error(json, &redact_secrets(&message), EXIT_FAILED),
    };
    let rows = match resolved.open_store_readonly() {
        Ok(Some(db)) => match db.list_all_ci_results() {
            Ok(rows) => rows,
            Err(err) => {
                return error(
                    json,
                    &redact_secrets(&format!("cannot read CI results from store: {err}")),
                    EXIT_UNREADABLE,
                );
            }
        },
        Ok(None) => Vec::new(),
        Err(err) => {
            return error(
                json,
                &redact_secrets(&format!("cannot open local store: {err}")),
                EXIT_UNREADABLE,
            );
        }
    };
    if rows.is_empty() {
        let source = redact_secrets(&resolved.store_path.to_string_lossy());
        let next_step = "Record CI results in the local store or run `sup classify --input FILE`.";
        if json {
            emit_json(
                "classify",
                true,
                &json!({
                    "status": "unknown",
                    "reason": "no_observations",
                    "source": source,
                    "next_step": next_step,
                    "failures": [],
                    "flaky_tests": [],
                })
                .to_string(),
            );
        } else {
            println!("Classification: unknown (no CI check attempts recorded in {source}).");
            println!("Next: {next_step}");
        }
        return ExitCode::from(EXIT_OK);
    }

    struct OwnedAttempt {
        id: String,
        check: String,
        scope: Option<(String, String, String, String, String)>,
        exit_reason: ExitReason,
        diagnostics: Vec<String>,
    }

    let owned: Vec<OwnedAttempt> = rows
        .into_iter()
        .map(|row: StoredCiResult| {
            let id = format!("{}-attempt-{}", row.seq, row.result.attempt.unwrap_or(1));
            let check = row
                .result
                .binding
                .check
                .clone()
                .filter(|c| !c.trim().is_empty())
                .unwrap_or_else(|| "unknown".to_owned());
            let scope = if row.result.reporter_trust == ReporterTrust::Trusted {
                match (
                    row.result.binding.tree.clone(),
                    row.result.binding.base.clone(),
                    row.result.binding.workflow_digest.clone(),
                    row.result.binding.environment.clone(),
                    row.result.binding.reporter.clone(),
                ) {
                    (Some(tree), Some(base), Some(workflow), Some(environment), Some(reporter)) => {
                        Some((tree, base, workflow, environment, reporter))
                    }
                    _ => None,
                }
            } else {
                None
            };
            let exit_reason = match row
                .result
                .conclusion
                .as_deref()
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("success" | "passed" | "pass") => ExitReason::Passed,
                Some("failure" | "failed" | "fail") => ExitReason::Failed,
                Some("infrastructure" | "infra" | "cancelled" | "timed_out") => {
                    ExitReason::Infrastructure
                }
                Some("quota") => ExitReason::Quota,
                _ => ExitReason::Unknown,
            };
            let diagnostics = row
                .result
                .conclusion
                .clone()
                .filter(|_| matches!(exit_reason, ExitReason::Failed | ExitReason::Infrastructure))
                .map(|c| vec![format!("recorded conclusion: {c}")])
                .unwrap_or_default();
            OwnedAttempt {
                id,
                check,
                scope,
                exit_reason,
                diagnostics,
            }
        })
        .collect();

    let diag_refs: Vec<Vec<&str>> = owned
        .iter()
        .map(|item| item.diagnostics.iter().map(String::as_str).collect())
        .collect();
    let attempts: Vec<Attempt<'_>> = owned
        .iter()
        .zip(&diag_refs)
        .map(|(item, diagnostics)| Attempt {
            id: &item.id,
            check: &item.check,
            scope: item
                .scope
                .as_ref()
                .map(|(tree, base, workflow, environment, reporter)| Scope {
                    tree,
                    base,
                    workflow,
                    environment,
                    reporter,
                }),
            exit_reason: item.exit_reason,
            diagnostics,
            passed_tests: &[],
            delayed_landings: &[],
        })
        .collect();

    output(&classify(&attempts), json);
    ExitCode::from(EXIT_OK)
}

fn read_and_report(input: impl Read, json: bool) -> ExitCode {
    let value: Value = match serde_json::from_reader(input) {
        Ok(value) => value,
        Err(err) if err.is_io() => {
            return error(json, "cannot read check attempts", EXIT_UNREADABLE);
        }
        Err(err) => {
            return error(
                json,
                &format!(
                    "invalid JSON at line {}, column {}",
                    err.line(),
                    err.column()
                ),
                EXIT_FAILED,
            );
        }
    };
    let Some(rows) = value["attempts"].as_array() else {
        return error(json, "expected an attempts array", EXIT_FAILED);
    };
    let mut attempts = Vec::with_capacity(rows.len());
    let mut data = Vec::with_capacity(rows.len());
    let mut seen = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        match AttemptData::parse(row) {
            Ok(fields) => data.push(fields),
            Err(reason) => {
                return error(
                    json,
                    &format!("attempt {}: {reason}", index + 1),
                    EXIT_FAILED,
                );
            }
        }
    }
    for fields in &data {
        let attempt = fields.as_attempt();
        if !seen.insert((attempt.check, attempt.id)) {
            return error(json, "duplicate attempt ID for a check", EXIT_FAILED);
        }
        attempts.push(attempt);
    }
    output(&classify(&attempts), json);
    ExitCode::from(EXIT_OK)
}

struct AttemptData<'a> {
    id: &'a str,
    check: &'a str,
    scope: Option<Scope<'a>>,
    exit_reason: ExitReason,
    diagnostics: Vec<&'a str>,
    passed_tests: Vec<&'a str>,
    delayed_landings: Vec<&'a str>,
}

impl<'a> AttemptData<'a> {
    fn parse(row: &'a Value) -> Result<Self, &'static str> {
        let scope = &row["scope"];
        let scope = if scope.is_null() {
            None
        } else {
            Some(Scope {
                tree: string(&scope["tree"]).ok_or("scope must name a tree")?,
                base: string(&scope["base"]).ok_or("scope must name a base")?,
                workflow: string(&scope["workflow"]).ok_or("scope must name a workflow digest")?,
                environment: string(&scope["environment"])
                    .ok_or("scope must name an environment")?,
                reporter: string(&scope["reporter"]).ok_or("scope must name a trusted reporter")?,
            })
        };
        Ok(Self {
            id: string(&row["id"]).ok_or("expected a nonempty id")?,
            check: string(&row["check"]).ok_or("expected a nonempty check")?,
            scope,
            exit_reason: match row["exit_reason"].as_str() {
                Some("passed") => ExitReason::Passed,
                Some("failed") => ExitReason::Failed,
                Some("infrastructure") => ExitReason::Infrastructure,
                Some("quota") => ExitReason::Quota,
                Some("unknown") => ExitReason::Unknown,
                _ => return Err("expected a supported exit_reason"),
            },
            diagnostics: strings(&row["diagnostics"]).ok_or("expected string diagnostics")?,
            passed_tests: strings(&row["passed_tests"]).ok_or("expected string passed_tests")?,
            delayed_landings: strings(&row["delayed_landings"])
                .ok_or("expected string delayed_landings")?,
        })
    }

    fn as_attempt(&self) -> Attempt<'_> {
        Attempt {
            id: self.id,
            check: self.check,
            scope: self.scope,
            exit_reason: self.exit_reason,
            diagnostics: &self.diagnostics,
            passed_tests: &self.passed_tests,
            delayed_landings: &self.delayed_landings,
        }
    }
}

fn string(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| !value.trim().is_empty())
}

fn strings(value: &Value) -> Option<Vec<&str>> {
    if value.is_null() {
        return Some(Vec::new());
    }
    value.as_array()?.iter().map(string).collect()
}

fn output(report: &Report<'_>, machine: bool) {
    if machine {
        let failures: Vec<_> = report
            .failures
            .iter()
            .map(|failure| {
                let signature = failure.signature.as_ref().map(|signature| {
                    json!({
                        "check": redact_secrets(signature.check),
                        "kind": signature.kind,
                        "subject": redact_secrets(&signature.subject),
                    })
                });
                json!({
                    "attempt": redact_secrets(failure.attempt),
                    "check": redact_secrets(failure.check),
                    "class": failure.class.as_str(),
                    "signature": signature,
                    "diagnostic": failure.diagnostic.map(redact_secrets),
                    "matching_passes": failure.matching_passes,
                    "matching_failures": failure.matching_failures,
                    "suggest_rerun": failure.suggest_rerun(),
                })
            })
            .collect();
        let flaky_tests: Vec<_> = report
            .flaky_tests
            .iter()
            .map(|test| {
                json!({
                    "check": redact_secrets(test.check),
                    "test": redact_secrets(&test.test),
                    "failed_attempts": test.failed_attempts,
                    "passed_attempts": test.passed_attempts,
                    "delayed_landings": test.delayed_landings,
                })
            })
            .collect();
        emit_json(
            "classify",
            true,
            &json!({ "failures": failures, "flaky_tests": flaky_tests }).to_string(),
        );
    } else {
        if report.failures.is_empty() {
            println!("No failures recorded.");
        }
        for failure in &report.failures {
            println!(
                "{} / {}: {}{}",
                redact_secrets(failure.attempt),
                redact_secrets(failure.check),
                failure.class.as_str(),
                if failure.suggest_rerun() {
                    " (suggest rerun)"
                } else {
                    ""
                },
            );
            if let Some(diagnostic) = failure.diagnostic {
                println!("  {}", redact_secrets(diagnostic));
            }
        }
        for test in &report.flaky_tests {
            println!(
                "Flaky: {} / {} ({} failed, {} passed, {} landings delayed)",
                redact_secrets(test.check),
                redact_secrets(&test.test),
                test.failed_attempts,
                test.passed_attempts,
                test.delayed_landings,
            );
        }
    }
}

fn error(json: bool, message: &str, code: u8) -> ExitCode {
    if json {
        emit_json(
            "classify",
            false,
            &serde_json::json!({ "error": message }).to_string(),
        );
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(code)
}
