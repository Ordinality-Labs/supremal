use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::stop::{StopReport, stop_all_automation};
use forge_core::action::ActorRole;
use forge_store::SqliteStore;
use serde_json::json;

use super::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, SCHEMA, redact_secrets};

fn automation_store_path() -> PathBuf {
    SqliteStore::configured_path().unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let mut json = false;
    let mut reason = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--reason" if reason.is_none() => {
                reason = args
                    .next()
                    .filter(|reason| !reason.trim().is_empty() && !reason.starts_with("--"));
                if reason.is_none() {
                    return usage();
                }
            }
            _ => return usage(),
        }
    }
    let path = automation_store_path();
    let reason = reason.map_or_else(
        || "stopped by local operator".to_owned(),
        |value| redact_secrets(value),
    );
    match stop_all_automation(&path, now_ms(), &reason) {
        Ok(report) => {
            print_report(&report, json);
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let error = redact_secrets(&error.to_string());
            if json {
                println!(
                    "{}",
                    json!({"schema": SCHEMA, "command": "stop", "data": {"stopped": null, "error": error}})
                );
            } else {
                eprintln!("Could not verify automation stopped: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup stop [--json] [--reason <text>]");
    ExitCode::from(EXIT_USAGE)
}

fn print_report(report: &StopReport, as_json: bool) {
    if as_json {
        let actions: Vec<_> = report
            .actions
            .iter()
            .map(|action| {
                json!({
                    "id": redact_secrets(&action.id), "outcome": action.outcome.as_str(),
                })
            })
            .collect();
        let queues: Vec<_> = report.paused_queues.iter().map(|pause| json!({
            "repository": redact_secrets(&pause.repository),
            "offer_resume": pause.host_paused_at.is_some(),
            "status": if pause.host_paused_at.is_some() { "pause_recorded" } else { "unknown" },
        })).collect();
        println!(
            "{}",
            json!({
                "schema": SCHEMA, "command": "stop",
                "data": {
                    "stopped": true,
                    "revoked_grants": report.revocations.as_ref().map(|summary| summary.revoked_grants),
                    "revoked_claims": report.revocations.as_ref().map(|summary| summary.revoked_claims),
                    "stopped_runner_leases": report.revocations.as_ref().map(|summary| summary.stopped_runner_leases),
                    "stopped_runner_deliveries": report.revocations.as_ref().map(|summary| summary.stopped_runner_deliveries),
                    "actions": actions, "paused_queues": queues,
                    "warnings": report.warnings.iter().map(|warning| redact_secrets(warning)).collect::<Vec<_>>(),
                },
            })
        );
        return;
    }
    println!("Automation stopped. Run sup resume to turn it back on.");
    if let Some(summary) = &report.revocations {
        println!(
            "Revoked {} grants and {} claims; stopped {} runner leases and {} pending runner deliveries.",
            summary.revoked_grants,
            summary.revoked_claims,
            summary.stopped_runner_leases,
            summary.stopped_runner_deliveries
        );
    }
    if report.actions.is_empty() {
        println!("No sent actions recorded.");
    }
    for action in &report.actions {
        println!(
            "Action {}: {}",
            redact_secrets(&action.id).escape_default(),
            action.outcome.as_str()
        );
    }
    for pause in &report.paused_queues {
        let repository = redact_secrets(&pause.repository);
        if pause.host_paused_at.is_some() {
            println!(
                "Queue {}: Supremal recorded a pause. Resume it on the host if the pause still belongs to Supremal.",
                repository.escape_default()
            );
        } else {
            println!(
                "Queue {}: Supremal's pause attempt is unconfirmed; check its ownership on the host.",
                repository.escape_default()
            );
        }
    }
    for warning in &report.warnings {
        eprintln!("WARNING: {}", redact_secrets(warning).escape_default());
    }
}

pub(crate) fn resume(args: &[String]) -> ExitCode {
    if !args.is_empty() || !io::stdin().is_terminal() {
        eprintln!("Usage: sup resume (requires interactive confirmation)");
        return ExitCode::from(EXIT_USAGE);
    }
    let path = automation_store_path();
    print!("Turn automation back on? Type 'resume' to confirm: ");
    let mut answer = String::new();
    if io::stdout().flush().is_err()
        || io::stdin().read_line(&mut answer).is_err()
        || answer.trim() != "resume"
    {
        eprintln!("Automation was not resumed.");
        return ExitCode::from(EXIT_FAILED);
    }
    match SqliteStore::resume_at_path(&path, ActorRole::Human) {
        Ok(()) => {
            println!("Automation enabled. Revoked grants and claims were not restored.");
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            eprintln!(
                "Could not resume automation: {}",
                redact_secrets(&error.to_string())
            );
            ExitCode::from(EXIT_FAILED)
        }
    }
}

#[allow(clippy::disallowed_methods)]
fn now_ms() -> i64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}
