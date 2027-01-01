use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::process::ExitCode;

use forge_core::ci_evidence::ReporterTrust;
use forge_core::failure_class::{Attempt, ExitReason, Report, Scope, classify};
use serde_json::{Value, json};

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, emit_json, redact_secrets};

pub(super) fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let mut path = None;
    let mut json = false;
    let mut iter = args.iter().map(String::as_str);
    loop {
        match iter.next() {
            Some("--input") if path.is_none() => {
                path = iter
                    .next()
                    .filter(|arg| *arg == "-" || !arg.starts_with('-'));
                if path.is_none() {
                    return usage(json_requested);
                }
            }
            Some("--json") if !json => json = true,
            None => break,
            _ => return usage(json_requested),
        }
    }
    let Some(path) = path else {
        return usage(json_requested);
    };
    if path == "-" {
        return read_and_report(io::stdin().lock(), "stdin", json);
    }
    match File::open(path) {
        Ok(file) => read_and_report(BufReader::new(file), path, json),
        Err(_) => error(json, "cannot read check attempts", path, EXIT_UNREADABLE),
    }
}

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "classify",
        "invalid arguments for sup classify",
        "Usage: sup classify --input FILE [--json]",
    )
    .emit(json)
}

fn read_and_report(input: impl Read, source: &str, json: bool) -> ExitCode {
    let value: Value = match serde_json::from_reader(input) {
        Ok(value) => value,
        Err(err) if err.is_io() => {
            return error(json, "cannot read check attempts", source, EXIT_UNREADABLE);
        }
        Err(err) => {
            return error(
                json,
                &format!(
                    "invalid JSON at line {}, column {}",
                    err.line(),
                    err.column()
                ),
                source,
                EXIT_FAILED,
            );
        }
    };
    let Some(rows) = value["attempts"].as_array() else {
        return error(json, "expected an attempts array", source, EXIT_FAILED);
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
                    source,
                    EXIT_FAILED,
                );
            }
        }
    }
    for fields in &data {
        let attempt = fields.as_attempt();
        if !seen.insert((attempt.check, attempt.id)) {
            return error(
                json,
                "duplicate attempt ID for a check",
                source,
                EXIT_FAILED,
            );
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
            let reporter_trust = match scope.get("reporter_trust") {
                None | Some(Value::Null) => ReporterTrust::Unknown,
                Some(value) => match value.as_str() {
                    Some("trusted") => ReporterTrust::Trusted,
                    Some("untrusted") => ReporterTrust::Untrusted,
                    Some("unknown") => ReporterTrust::Unknown,
                    _ => return Err("scope reporter_trust must be trusted, untrusted, or unknown"),
                },
            };
            Some(Scope {
                tree: string(&scope["tree"]).ok_or("scope must name a tree")?,
                commit: string(&scope["commit"]).ok_or("scope must name a commit")?,
                base: string(&scope["base"]).ok_or("scope must name a base")?,
                workflow: string(&scope["workflow"]).ok_or("scope must name a workflow digest")?,
                environment: string(&scope["environment"])
                    .ok_or("scope must name an environment")?,
                reporter: string(&scope["reporter"]).ok_or("scope must name a reporter")?,
                reporter_trust,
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

fn error(json: bool, message: &str, source: &str, code: u8) -> ExitCode {
    let next_step = if code == EXIT_UNREADABLE {
        "check that the --input file exists and is readable JSON"
    } else {
        "fix the check attempts JSON input and retry sup classify"
    };
    CliRefusal::new("classify", code, message, source, next_step).emit(json)
}
