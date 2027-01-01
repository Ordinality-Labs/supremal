use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::stop::{StopReport, stop_all_automation};
use forge_core::action::ActorRole;
use forge_store::SqliteStore;
use serde_json::json;

use super::bootstrap::resolve_store_path;
use super::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, SCHEMA, redact_secrets, write_stdout_line};

pub(crate) fn run(args: &[String]) -> ExitCode {
    let mut json = false;
    let mut reason = None;
    let mut store: Option<&str> = None;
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
            "--store" | "--db" if store.is_none() => {
                store = args
                    .next()
                    .filter(|path| !path.trim().is_empty() && !path.starts_with("--"))
                    .map(String::as_str);
                if store.is_none() {
                    return usage();
                }
            }
            _ => return usage(),
        }
    }
    let path = resolve_store_path(store.map(Path::new));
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
                write_stdout_line(
                    &json!({"schema": SCHEMA, "command": "stop", "data": {"stopped": null, "error": error}})
                        .to_string(),
                );
            } else {
                eprintln!("Could not verify automation stopped: {error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup stop [--json] [--reason <text>] [--store <path>]");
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
        write_stdout_line(
            &json!({
                "schema": SCHEMA, "command": "stop",
                "data": {
                    "stopped": true,
                    "revoked_grants": report.revocations.as_ref().map(|summary| summary.revoked_grants),
                    "revoked_claims": report.revocations.as_ref().map(|summary| summary.revoked_claims),
                    "actions": actions, "paused_queues": queues,
                    "warnings": report.warnings.iter().map(|warning| redact_secrets(warning)).collect::<Vec<_>>(),
                },
            })
            .to_string(),
        );
        return;
    }
    write_stdout_line("Automation stopped. Run sup resume to turn it back on.");
    if let Some(summary) = &report.revocations {
        write_stdout_line(&format!(
            "Revoked {} grants and {} claims.",
            summary.revoked_grants, summary.revoked_claims
        ));
    }
    if report.actions.is_empty() {
        write_stdout_line("No sent actions recorded.");
    }
    for action in &report.actions {
        write_stdout_line(&format!(
            "Action {}: {}",
            redact_secrets(&action.id).escape_default(),
            action.outcome.as_str()
        ));
    }
    for pause in &report.paused_queues {
        let repository = redact_secrets(&pause.repository);
        if pause.host_paused_at.is_some() {
            write_stdout_line(&format!(
                "Queue {}: Supremal recorded a pause. Resume it on the host if the pause still belongs to Supremal.",
                repository.escape_default()
            ));
        } else {
            write_stdout_line(&format!(
                "Queue {}: Supremal's pause attempt is unconfirmed; check its ownership on the host.",
                repository.escape_default()
            ));
        }
    }
    for warning in &report.warnings {
        eprintln!("WARNING: {}", redact_secrets(warning).escape_default());
    }
}

pub(crate) fn resume(args: &[String]) -> ExitCode {
    let mut store: Option<&str> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--store" | "--db" if store.is_none() => {
                store = iter
                    .next()
                    .filter(|path| !path.trim().is_empty() && !path.starts_with("--"))
                    .map(String::as_str);
                if store.is_none() {
                    eprintln!(
                        "Usage: sup resume [--store <path>] (requires interactive confirmation)"
                    );
                    return ExitCode::from(EXIT_USAGE);
                }
            }
            _ => {
                eprintln!("Usage: sup resume [--store <path>] (requires interactive confirmation)");
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }
    if !io::stdin().is_terminal() {
        eprintln!("Usage: sup resume [--store <path>] (requires interactive confirmation)");
        return ExitCode::from(EXIT_USAGE);
    }
    let path = resolve_store_path(store.map(Path::new));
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
