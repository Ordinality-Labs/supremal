use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufReader, Read};
use std::process::ExitCode;

use forge_core::ci_evidence::{BoundCiResult, CheckBinding, IdentityClaims, ReporterTrust};
use forge_core::failure_class::{ExitReason, Report, classify};
use forge_core::trunk::CheckVerdict;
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
    let rows = value["attempts"]
        .as_array()
        .or_else(|| value["results"].as_array())
        .or_else(|| value.as_array());
    let Some(rows) = rows else {
        return error(json, "expected an attempts array", EXIT_FAILED);
    };
    let mut results = Vec::with_capacity(rows.len());
    let mut seen = BTreeSet::new();
    for (index, row) in rows.iter().enumerate() {
        match parse_bound_result(row) {
            Ok(result) => {
                let check = result.binding.check.clone().unwrap_or_default();
                let id = result.id.clone();
                if !seen.insert((check, id)) {
                    return error(json, "duplicate attempt ID for a check", EXIT_FAILED);
                }
                results.push(result);
            }
            Err(reason) => {
                return error(
                    json,
                    &format!("attempt {}: {reason}", index + 1),
                    EXIT_FAILED,
                );
            }
        }
    }
    output(&classify(&results), json);
    ExitCode::from(EXIT_OK)
}

fn parse_bound_result(row: &Value) -> Result<BoundCiResult, &'static str> {
    let is_canonical = row.get("binding").is_some();
    let (binding, reporter_trust) = if is_canonical {
        let b = &row["binding"];
        if !b.is_object() {
            return Err("binding must be an object");
        }
        let check = string(&b["check"])
            .or_else(|| string(&row["check"]))
            .ok_or("expected a nonempty check")?;
        let binding = CheckBinding {
            tree: string(&b["tree"]).map(str::to_owned),
            commit: string(&b["commit"]).map(str::to_owned),
            base: string(&b["base"]).map(str::to_owned),
            check: Some(check.to_owned()),
            workflow_digest: string(&b["workflow_digest"]).map(str::to_owned),
            environment: string(&b["environment"]).map(str::to_owned),
            reporter: string(&b["reporter"]).map(str::to_owned),
        };
        let trust = match row["reporter_trust"].as_str() {
            Some("trusted") => ReporterTrust::Trusted,
            Some("untrusted") => ReporterTrust::Untrusted,
            None => {
                if binding.reporter.is_some() {
                    ReporterTrust::Trusted
                } else {
                    ReporterTrust::Untrusted
                }
            }
            _ => return Err("expected a supported reporter_trust"),
        };
        (binding, trust)
    } else {
        let check = string(&row["check"]).ok_or("expected a nonempty check")?;
        let scope = &row["scope"];
        if scope.is_null() {
            (
                CheckBinding {
                    check: Some(check.to_owned()),
                    ..CheckBinding::default()
                },
                ReporterTrust::Untrusted,
            )
        } else {
            let binding = CheckBinding {
                tree: Some(
                    string(&scope["tree"])
                        .ok_or("scope must name a tree")?
                        .to_owned(),
                ),
                commit: None,
                base: Some(
                    string(&scope["base"])
                        .ok_or("scope must name a base")?
                        .to_owned(),
                ),
                check: Some(check.to_owned()),
                workflow_digest: Some(
                    string(&scope["workflow"])
                        .ok_or("scope must name a workflow digest")?
                        .to_owned(),
                ),
                environment: Some(
                    string(&scope["environment"])
                        .ok_or("scope must name an environment")?
                        .to_owned(),
                ),
                reporter: Some(
                    string(&scope["reporter"])
                        .ok_or("scope must name a trusted reporter")?
                        .to_owned(),
                ),
            };
            (binding, ReporterTrust::Trusted)
        }
    };

    let id = string(&row["id"])
        .or_else(|| string(&row["result_id"]))
        .ok_or("expected a nonempty id")?
        .to_owned();
    let exit_reason = match row["exit_reason"].as_str() {
        Some("passed") => ExitReason::Passed,
        Some("failed") => ExitReason::Failed,
        Some("infrastructure") => ExitReason::Infrastructure,
        Some("quota") => ExitReason::Quota,
        Some("unknown") => ExitReason::Unknown,
        None if is_canonical => match row["verdict"].as_str() {
            Some("pass") => ExitReason::Passed,
            Some("fail") => ExitReason::Failed,
            _ => ExitReason::Unknown,
        },
        _ => return Err("expected a supported exit_reason"),
    };
    let verdict = match row["verdict"].as_str() {
        Some("pass") => CheckVerdict::Pass,
        Some("fail") => CheckVerdict::Fail,
        Some("not_evaluated") => CheckVerdict::NotEvaluated,
        None => match exit_reason {
            ExitReason::Passed => CheckVerdict::Pass,
            ExitReason::Failed | ExitReason::Infrastructure | ExitReason::Quota => {
                CheckVerdict::Fail
            }
            ExitReason::Unknown => CheckVerdict::NotEvaluated,
        },
        _ => return Err("expected a supported verdict"),
    };
    let diagnostics = strings(&row["diagnostics"])
        .ok_or("expected string diagnostics")?
        .into_iter()
        .map(str::to_owned)
        .collect();
    let passed_tests = strings(&row["passed_tests"])
        .ok_or("expected string passed_tests")?
        .into_iter()
        .map(str::to_owned)
        .collect();
    let delayed_landings = strings(&row["delayed_landings"])
        .ok_or("expected string delayed_landings")?
        .into_iter()
        .map(str::to_owned)
        .collect();

    Ok(BoundCiResult {
        id,
        binding,
        reporter_trust,
        verdict,
        exit_reason,
        diagnostics,
        passed_tests,
        delayed_landings,
        identity_claims: IdentityClaims::default(),
        ..BoundCiResult::default()
    })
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
