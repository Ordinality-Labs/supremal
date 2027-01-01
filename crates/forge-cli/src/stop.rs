use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::stop::{StopReport, stop_all_automation};
use forge_core::action::ActorRole;
use forge_server::views::envelope;
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::refusal::{CliRefusal, has_json_flag, now_ms};

use super::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, redact_secrets};

fn automation_store_path() -> PathBuf {
    SqliteStore::configured_path().unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let mut json = false;
    let mut reason = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--reason" if reason.is_none() => {
                reason = iter
                    .next()
                    .filter(|reason| !reason.trim().is_empty() && !reason.starts_with("--"));
                if reason.is_none() {
                    return usage(json_requested);
                }
            }
            _ => return usage(json_requested),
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
        Err(error) => CliRefusal::new(
            "stop",
            EXIT_FAILED,
            format!("could not verify automation stopped: {error}"),
            path.display().to_string(),
            "check store access and run sup stop again or inspect state with sup doctor",
        )
        .with_extra("stopped", Value::Null)
        .with_extra("error", json!(error.to_string()))
        .emit(json),
    }
}

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "stop",
        "invalid arguments for sup stop",
        "Usage: sup stop [--json] [--reason <text>]",
    )
    .emit(json)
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
            envelope(
                "stop",
                true,
                json!({
                    "stopped": true,
                    "revoked_grants": report.revocations.as_ref().map(|summary| summary.revoked_grants),
                    "revoked_claims": report.revocations.as_ref().map(|summary| summary.revoked_claims),
                    "actions": actions,
                    "paused_queues": queues,
                    "warnings": report.warnings.iter().map(|warning| redact_secrets(warning)).collect::<Vec<_>>(),
                }),
            )
        );
        return;
    }
    println!("Automation stopped. Run sup resume to turn it back on.");
    if let Some(summary) = &report.revocations {
        println!(
            "Revoked {} grants and {} claims.",
            summary.revoked_grants, summary.revoked_claims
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
    let json_requested = has_json_flag(args);
    let mut json = false;
    for arg in args {
        match arg.as_str() {
            "--json" if !json => json = true,
            _ => {
                return CliRefusal::usage(
                    "resume",
                    format!("unexpected argument: {}", redact_secrets(arg)),
                    "Usage: sup resume [--json] (requires interactive confirmation)",
                )
                .emit(json_requested);
            }
        }
    }
    if !io::stdin().is_terminal() {
        return CliRefusal::usage(
            "resume",
            "sup resume requires interactive terminal confirmation",
            "run sup resume in an interactive terminal and type 'resume' to confirm",
        )
        .with_extra("resumed", json!(false))
        .with_extra("interactive_required", json!(true))
        .emit(json);
    }
    let path = automation_store_path();
    print!("Turn automation back on? Type 'resume' to confirm: ");
    let mut answer = String::new();
    if io::stdout().flush().is_err()
        || io::stdin().read_line(&mut answer).is_err()
        || answer.trim() != "resume"
    {
        return CliRefusal::new(
            "resume",
            EXIT_FAILED,
            "automation was not resumed because confirmation was not entered",
            "interactive stdin",
            "run sup resume and type 'resume' when prompted to enable automation",
        )
        .with_extra("resumed", json!(false))
        .emit(json);
    }
    match SqliteStore::resume_at_path(&path, ActorRole::Human) {
        Ok(()) => {
            if json {
                println!(
                    "{}",
                    envelope(
                        "resume",
                        true,
                        json!({
                            "resumed": true,
                            "grants_restored": false,
                            "claims_restored": false,
                        }),
                    )
                );
            } else {
                println!("Automation enabled. Revoked grants and claims were not restored.");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => CliRefusal::from_store_error("resume", path.display().to_string(), &error)
            .with_exit_code(EXIT_FAILED)
            .with_extra("resumed", json!(false))
            .emit(json),
    }
}
