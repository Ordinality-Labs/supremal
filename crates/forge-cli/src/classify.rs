use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::process::ExitCode;

use forge_core::ci_evidence::ReporterTrust;
use forge_core::failure_class::{Attempt, ExitReason, Report, Scope, classify};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut path = None;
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
            Some("--json") if !json => json = true,
            None => break,
            _ => return usage(),
        }
    }
    let Some(path) = path else {
        return usage();
    };
    if path == "-" {
        return read_and_report(io::stdin().lock(), json);
    }
    match File::open(path) {
        Ok(file) => read_and_report(BufReader::new(file), json),
        Err(_) => error(json, "cannot read check attempts", EXIT_UNREADABLE),
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup classify --input FILE [--json]");
    ExitCode::from(EXIT_USAGE)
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
    let mut warnings = Vec::new();
    for fields in &data {
        let attempt = fields.as_attempt();
        if !seen.insert((attempt.check, attempt.id)) {
            return error(json, "duplicate attempt ID for a check", EXIT_FAILED);
        }
        if let Some(scope) = attempt.scope
            && !scope.is_known()
        {
            let trust_label = match scope.reporter_trust {
                ReporterTrust::Trusted => "trusted",
                ReporterTrust::Untrusted => "untrusted",
                ReporterTrust::Unknown => "unknown",
            };
            warnings.push(format!(
                "attempt {} / {}: scope excluded from flake detection because reporter_trust is {} (set reporter_trust: \"trusted\" or reporter_trusted: true for trusted CI evidence)",
                attempt.id, attempt.check, trust_label
            ));
        }
        attempts.push(attempt);
    }
    output(&classify(&attempts), &warnings, json);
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
            if !scope.is_object() {
                return Err("scope must be an object");
            }
            let trust_from_str = match scope.get("reporter_trust") {
                None | Some(Value::Null) => None,
                Some(value) => match value.as_str() {
                    Some("trusted") => Some(ReporterTrust::Trusted),
                    Some("untrusted") => Some(ReporterTrust::Untrusted),
                    Some("unknown") => Some(ReporterTrust::Unknown),
                    _ => return Err("scope reporter_trust must be trusted, untrusted, or unknown"),
                },
            };
            let trust_from_bool = match scope.get("reporter_trusted") {
                None | Some(Value::Null) => None,
                Some(Value::Bool(true)) => Some(ReporterTrust::Trusted),
                Some(Value::Bool(false)) => Some(ReporterTrust::Untrusted),
                Some(_) => return Err("scope reporter_trusted must be a boolean"),
            };
            let reporter_trust = match (trust_from_str, trust_from_bool) {
                (Some(a), Some(b)) if a != b => {
                    return Err("scope reporter_trust and reporter_trusted conflict");
                }
                (Some(trust), _) | (None, Some(trust)) => trust,
                (None, None) => ReporterTrust::Unknown,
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

fn output(report: &Report<'_>, warnings: &[String], machine: bool) {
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
        let mut data = json!({ "failures": failures, "flaky_tests": flaky_tests });
        if !warnings.is_empty() {
            let redacted: Vec<_> = warnings
                .iter()
                .map(|warning| redact_secrets(warning))
                .collect();
            data["warnings"] = json!(redacted);
        }
        emit_json("classify", true, &data.to_string());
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
        for warning in warnings {
            eprintln!("WARNING: {}", redact_secrets(warning));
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
