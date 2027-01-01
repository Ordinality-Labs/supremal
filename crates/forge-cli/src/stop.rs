use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::stop::{StopReport, stop_all_automation};
use forge_core::action::ActorRole;
use forge_store::profile::Profile;
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

use super::profile_scope;
use super::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_USAGE, SCHEMA, redact_secrets};

fn automation_store_path() -> PathBuf {
    SqliteStore::configured_path().unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let mut json = false;
    let mut reason = None;
    let mut profile: Option<String> = None;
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
            "--profile" if profile.is_none() => {
                profile = args
                    .next()
                    .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))
                    .cloned();
                if profile.is_none() {
                    return usage();
                }
            }
            _ => return usage(),
        }
    }
    let reason = reason.map_or_else(
        || "stopped by local operator".to_owned(),
        |value| redact_secrets(value),
    );

    if let Some(profile_name) = profile {
        let root = profile_scope::data_root(None);
        let profile = match Profile::new(&root, &profile_name) {
            Ok(profile) => profile,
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
                return ExitCode::from(EXIT_USAGE);
            }
        };
        return match stop_all_automation(&profile.database(), now_ms(), &reason) {
            Ok(report) => {
                print_report(&report, Some(profile.name()), json);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => emit_stop_error(&error.to_string(), json),
        };
    }

    let targets = discover_stop_targets();
    if targets.is_empty() {
        let path = automation_store_path();
        return match stop_all_automation(&path, now_ms(), &reason) {
            Ok(report) => {
                print_report(&report, None, json);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => emit_stop_error(&error.to_string(), json),
        };
    }
    if targets.len() == 1 && targets[0].0.is_none() {
        return match stop_all_automation(&targets[0].1, now_ms(), &reason) {
            Ok(report) => {
                print_report(&report, None, json);
                ExitCode::from(EXIT_OK)
            }
            Err(error) => emit_stop_error(&error.to_string(), json),
        };
    }

    let now = now_ms();
    let mut results: Vec<(String, Result<StopReport, String>)> = Vec::with_capacity(targets.len());
    for (profile_name, path) in targets {
        let label = profile_name.unwrap_or_else(|| "default".to_owned());
        match stop_all_automation(&path, now, &reason) {
            Ok(report) => results.push((label, Ok(report))),
            Err(error) => results.push((label, Err(redact_secrets(&error.to_string())))),
        }
    }
    print_multi_report(&results, json)
}

fn discover_stop_targets() -> Vec<(Option<String>, PathBuf)> {
    let configured = SqliteStore::configured_path();
    let root = StorageConfig::data_root(configured.as_deref());
    let mut targets: Vec<(Option<String>, PathBuf)> = Vec::new();
    if let Ok(profiles) = Profile::list(&root) {
        for profile in profiles {
            let db = profile.database();
            if db.exists() {
                targets.push((Some(profile.name().to_owned()), db));
            }
        }
    }
    let default_path = automation_store_path();
    if default_path.exists()
        && !targets
            .iter()
            .any(|(_, existing)| existing == &default_path)
    {
        let profile_name = Profile::from_database(&default_path).map(|p| p.name().to_owned());
        targets.push((profile_name, default_path));
    }
    targets
}

fn emit_stop_error(error: &str, json: bool) -> ExitCode {
    let error = redact_secrets(error);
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

fn usage() -> ExitCode {
    eprintln!("Usage: sup stop [--profile <name>] [--json] [--reason <text>]");
    ExitCode::from(EXIT_USAGE)
}

fn report_actions_json(report: &StopReport) -> Vec<serde_json::Value> {
    report
        .actions
        .iter()
        .map(|action| {
            json!({
                "id": redact_secrets(&action.id),
                "outcome": action.outcome.as_str(),
            })
        })
        .collect()
}

fn report_queues_json(report: &StopReport) -> Vec<serde_json::Value> {
    report
        .paused_queues
        .iter()
        .map(|pause| {
            json!({
                "repository": redact_secrets(&pause.repository),
                "offer_resume": pause.host_paused_at.is_some(),
                "status": if pause.host_paused_at.is_some() { "pause_recorded" } else { "unknown" },
            })
        })
        .collect()
}

fn print_report(report: &StopReport, profile: Option<&str>, as_json: bool) {
    if as_json {
        let mut data = json!({
            "stopped": true,
            "revoked_grants": report.revocations.as_ref().map(|summary| summary.revoked_grants),
            "revoked_claims": report.revocations.as_ref().map(|summary| summary.revoked_claims),
            "actions": report_actions_json(report),
            "paused_queues": report_queues_json(report),
            "warnings": report.warnings.iter().map(|warning| redact_secrets(warning)).collect::<Vec<_>>(),
        });
        if let Some(name) = profile {
            data["profile"] = json!(name);
        }
        println!(
            "{}",
            json!({
                "schema": SCHEMA,
                "command": "stop",
                "data": data,
            })
        );
        return;
    }
    if let Some(name) = profile {
        println!(
            "Automation stopped for profile '{name}'. Run sup resume --profile {name} to turn it back on."
        );
    } else {
        println!("Automation stopped. Run sup resume to turn it back on.");
    }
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

fn print_multi_report(results: &[(String, Result<StopReport, String>)], as_json: bool) -> ExitCode {
    let mut total_grants: usize = 0;
    let mut total_claims: usize = 0;
    let mut all_actions = Vec::new();
    let mut all_queues = Vec::new();
    let mut all_warnings = Vec::new();
    let mut profile_entries = Vec::with_capacity(results.len());
    let mut errors = Vec::new();

    for (label, result) in results {
        match result {
            Ok(report) => {
                let grants = report
                    .revocations
                    .as_ref()
                    .map(|summary| summary.revoked_grants);
                let claims = report
                    .revocations
                    .as_ref()
                    .map(|summary| summary.revoked_claims);
                if let Some(g) = grants {
                    total_grants = total_grants.saturating_add(g);
                }
                if let Some(c) = claims {
                    total_claims = total_claims.saturating_add(c);
                }
                let actions = report_actions_json(report);
                let queues = report_queues_json(report);
                let warnings: Vec<String> = report
                    .warnings
                    .iter()
                    .map(|warning| redact_secrets(warning))
                    .collect();
                all_actions.extend(actions.iter().cloned());
                all_queues.extend(queues.iter().cloned());
                all_warnings.extend(warnings.iter().cloned());
                profile_entries.push(json!({
                    "profile": label,
                    "stopped": true,
                    "revoked_grants": grants,
                    "revoked_claims": claims,
                    "actions": actions,
                    "paused_queues": queues,
                    "warnings": warnings,
                }));
            }
            Err(error) => {
                errors.push(format!("{label}: {error}"));
                profile_entries.push(json!({
                    "profile": label,
                    "stopped": false,
                    "error": error,
                }));
            }
        }
    }

    let all_ok = errors.is_empty();
    if as_json {
        println!(
            "{}",
            json!({
                "schema": SCHEMA,
                "command": "stop",
                "data": {
                    "stopped": all_ok,
                    "revoked_grants": total_grants,
                    "revoked_claims": total_claims,
                    "actions": all_actions,
                    "paused_queues": all_queues,
                    "warnings": all_warnings,
                    "profiles": profile_entries,
                    "errors": errors,
                },
            })
        );
    } else {
        if all_ok {
            println!(
                "Automation stopped across {} profile(s). Run sup resume --profile <name> to turn a profile back on.",
                results.len()
            );
        } else {
            eprintln!(
                "Automation stop completed with errors across {} profile(s).",
                results.len()
            );
        }
        println!("Revoked {total_grants} grants and {total_claims} claims total.");
        for (label, result) in results {
            match result {
                Ok(report) => {
                    if let Some(summary) = &report.revocations {
                        println!(
                            "Profile {}: revoked {} grants and {} claims.",
                            label, summary.revoked_grants, summary.revoked_claims
                        );
                    } else {
                        println!("Profile {}: stopped.", label);
                    }
                    for action in &report.actions {
                        println!(
                            "  Action {}: {}",
                            redact_secrets(&action.id).escape_default(),
                            action.outcome.as_str()
                        );
                    }
                    for pause in &report.paused_queues {
                        let repository = redact_secrets(&pause.repository);
                        if pause.host_paused_at.is_some() {
                            println!(
                                "  Queue {}: Supremal recorded a pause. Resume it on the host if the pause still belongs to Supremal.",
                                repository.escape_default()
                            );
                        } else {
                            println!(
                                "  Queue {}: Supremal's pause attempt is unconfirmed; check its ownership on the host.",
                                repository.escape_default()
                            );
                        }
                    }
                    for warning in &report.warnings {
                        eprintln!(
                            "WARNING ({}): {}",
                            label,
                            redact_secrets(warning).escape_default()
                        );
                    }
                }
                Err(error) => {
                    eprintln!("Profile {}: ERROR: {}", label, error.escape_default());
                }
            }
        }
    }

    ExitCode::from(if all_ok { EXIT_OK } else { EXIT_FAILED })
}

pub(crate) fn resume(args: &[String]) -> ExitCode {
    let mut profile: Option<String> = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--profile" if profile.is_none() => {
                profile = iter
                    .next()
                    .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))
                    .cloned();
                if profile.is_none() {
                    eprintln!(
                        "Usage: sup resume [--profile <name>] (requires interactive confirmation)"
                    );
                    return ExitCode::from(EXIT_USAGE);
                }
            }
            _ => {
                eprintln!(
                    "Usage: sup resume [--profile <name>] (requires interactive confirmation)"
                );
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }
    if !io::stdin().is_terminal() {
        eprintln!("Usage: sup resume [--profile <name>] (requires interactive confirmation)");
        return ExitCode::from(EXIT_USAGE);
    }
    let resolved = match profile_scope::resolve_store(profile.as_deref(), None, None, true) {
        Ok(resolved) => resolved,
        Err(error) => {
            eprintln!("Could not resume automation: {error}");
            return ExitCode::from(EXIT_USAGE);
        }
    };
    if let Some(prof) = &resolved.profile {
        print!(
            "Turn automation back on for profile '{}'? Type 'resume' to confirm: ",
            prof.name()
        );
    } else {
        print!("Turn automation back on? Type 'resume' to confirm: ");
    }
    let mut answer = String::new();
    if io::stdout().flush().is_err()
        || io::stdin().read_line(&mut answer).is_err()
        || answer.trim() != "resume"
    {
        eprintln!("Automation was not resumed.");
        return ExitCode::from(EXIT_FAILED);
    }
    match SqliteStore::resume_at_path(&resolved.path, ActorRole::Human) {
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
