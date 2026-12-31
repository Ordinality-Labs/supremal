use std::env;
use std::process::ExitCode;

use forge_core::envelope::{Envelope, SCHEMA};
use forge_core::freshness::Freshness;
use forge_core::next_step::{ChangeState, NextStepDecision, decide_next_step};
use forge_server::views::{self, redact_secrets};
use forge_store::{SqliteStore, StorageConfig};

mod auth;
mod budget;
mod claim;
mod classify;
mod diff;
mod export;
mod fixture;
mod packet;
mod profile;
mod refresh;
mod rehearsal;
mod rehearse;
mod result;
mod review;
mod routing;
mod runner;
mod runner_report;
mod serve;
mod stop;
mod suggest;
mod web;
mod why;

const DEFAULT_STORE_PATH: &str = ".supremal/supremal.db";
const EXIT_OK: u8 = 0;
const EXIT_FAILED: u8 = 1;
const EXIT_INCOMPLETE: u8 = 2;
const EXIT_USAGE: u8 = 64;
const EXIT_UNREADABLE: u8 = 74;

fn main() -> ExitCode {
    const NAME: &str = env!("CARGO_BIN_NAME");
    const VERSION: &str = env!("CARGO_PKG_VERSION");

    let Ok(args) = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("Invalid argument: arguments must be valid UTF-8");
        return ExitCode::from(EXIT_USAGE);
    };
    if args.is_empty() {
        println!("Usage: {NAME} --version [--json]");
        return ExitCode::from(EXIT_OK);
    }

    match args[0].as_str() {
        "auth" => return auth::run(&args[1..]),
        "budget" => return budget::run(&args[1..]),
        "classify" => return classify::run(&args[1..]),
        "fixture" => return fixture::run(&args[1..]),
        "profile" => return profile::run(&args[1..]),
        "stop" => return stop::run(&args[1..]),
        "resume" => return stop::resume(&args[1..]),
        "result" => return result::run(&args[1..]),
        "reviews" => return review::run(&args[1..]),
        "route-sim" => return routing::run(&args[1..]),
        "runner" => return runner::run(&args[1..]),
        _ => {}
    }

    // Preserve exact legacy --version [--json] behavior.
    if args.iter().any(|a| a == "--version") {
        let mut version = false;
        let mut json = false;
        for arg in &args {
            match arg.as_str() {
                "--version" if !version => version = true,
                "--json" if !json => json = true,
                _ => {
                    eprintln!("Usage: {NAME} --version [--json]");
                    return ExitCode::from(EXIT_FAILED);
                }
            }
        }
        match (version, json) {
            (true, true) => println!(r#"{{"name":"{NAME}","version":"{VERSION}"}}"#),
            (true, false) => println!("{NAME} {VERSION}"),
            _ => {
                eprintln!("Usage: {NAME} --version [--json]");
                return ExitCode::from(EXIT_FAILED);
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    let command = args[0].as_str();
    if command == "--json" {
        eprintln!("Usage: {NAME} --version [--json]");
        return ExitCode::from(EXIT_FAILED);
    }
    let rest = &args[1..];
    if command == "serve" {
        return serve::run(rest);
    }
    if matches!(
        command,
        "claim" | "claims" | "delegate" | "heartbeat" | "release" | "takeover" | "mcp"
    ) {
        return claim::run(command, rest);
    }
    if command == "packet" {
        return packet::run(rest);
    }
    if command == "diff" {
        return diff::run(rest);
    }
    if matches!(command, "export" | "restore" | "backup") {
        return export::run(command, rest);
    }
    if command == "refresh" {
        return refresh::run(rest);
    }
    if command == "ui" {
        return web::run(rest);
    }
    if (command == "rehearse" && rest.iter().any(|arg| is_git_rehearsal_arg(arg)))
        || (command == "next" && rest.iter().any(|arg| arg == "--head"))
    {
        return rehearsal::run(command, rest);
    }

    let mut json = false;
    let mut fail_on_broken = false;
    let mut limit: Option<usize> = None;
    let mut input = None;
    let mut events = None;
    let mut html = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            flag @ ("--events" | "--html") if command == "why" => {
                let target = if flag == "--events" {
                    &mut events
                } else {
                    &mut html
                };
                let Some(path) = rest.get(i + 1).filter(|path| {
                    !path.is_empty()
                        && (!path.starts_with('-') || (flag == "--html" && *path == "-"))
                }) else {
                    return why::usage();
                };
                if target.replace(path.as_str()).is_some() {
                    return why::usage();
                }
                i += 1;
            }
            "--input" if matches!(command, "suggest" | "rehearse") && input.is_none() => {
                let Some(path) = rest.get(i + 1).filter(|path| !path.starts_with('-')) else {
                    return if command == "rehearse" {
                        rehearse::usage()
                    } else {
                        suggest::usage()
                    };
                };
                input = Some(path.as_str());
                i += 1;
            }
            "--input" if command == "suggest" => return suggest::usage(),
            "--input" if command == "rehearse" => return rehearse::usage(),
            "--fail-on" => {
                if command != "trunk" {
                    eprintln!("--fail-on is only supported by trunk");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --fail-on");
                    return ExitCode::from(EXIT_USAGE);
                };
                if val == "broken" {
                    fail_on_broken = true;
                } else {
                    eprintln!("Unsupported --fail-on value: {}", redact_secrets(val));
                    return ExitCode::from(EXIT_USAGE);
                }
                i += 1;
            }
            "--limit" => {
                if command != "next" {
                    eprintln!("--limit is only supported by next");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --limit");
                    return ExitCode::from(EXIT_USAGE);
                };
                match val.parse::<usize>() {
                    Ok(n) if n > 0 => limit = Some(n),
                    _ => {
                        eprintln!("Invalid --limit value: {}", redact_secrets(val));
                        return ExitCode::from(EXIT_USAGE);
                    }
                }
                i += 1;
            }
            other if other.starts_with('-') && command == "suggest" => return suggest::usage(),
            other if other.starts_with('-') && command == "rehearse" => return rehearse::usage(),
            other if other.starts_with('-') => {
                eprintln!("Usage: {NAME} --version [--json]");
                return ExitCode::from(EXIT_FAILED);
            }
            other => positional.push(other),
        }
        i += 1;
    }

    if matches!(command, "init" | "trunk" | "next" | "incident")
        || (command == "why" && !positional.is_empty())
        || (command == "suggest" && positional == ["order"])
        || (command == "report" && positional == ["landing"])
    {
        warn_on_startup_pause();
    }

    match command {
        "init" => cmd_init(json),
        "trunk" => cmd_trunk(json, fail_on_broken),
        "next" => cmd_next(json, limit),
        "why" if events.is_some() || html.is_some() => why::run(json, &positional, events, html),
        "why" => cmd_why(json, &positional),
        "incident" => cmd_incident(json),
        "doctor" => cmd_doctor(json),
        "rehearse" if positional.is_empty() => rehearse::run(json, input),
        "rehearse" => rehearse::usage(),
        "suggest" if positional == ["order"] => suggest::run(json, input),
        "suggest" => suggest::usage(),
        "report" if positional == ["landing"] => cmd_report_landing(json),
        "report" => {
            eprintln!("Usage: {NAME} report landing [--json]");
            ExitCode::from(EXIT_USAGE)
        }
        _ => {
            eprintln!("Unknown command: {}", redact_secrets(command));
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn is_git_rehearsal_arg(arg: &str) -> bool {
    matches!(
        arg,
        "--repo"
            | "--trunk"
            | "--head"
            | "--db"
            | "--max-heads"
            | "--timeout-secs"
            | "--landing-order"
    )
}

fn warn_on_startup_pause() {
    match forge_store::queue_pause_warnings() {
        Ok(warnings) => {
            for warning in warnings {
                eprintln!("WARNING: {}. Run sup doctor.", redact_secrets(&warning));
            }
        }
        Err(_) => eprintln!("WARNING: could not read queue pause state. Run sup doctor."),
    }
}

fn emit_json(command: &str, ok: bool, freshness: Freshness, data_json: &str) {
    println!("{}", Envelope::new(command, ok, freshness, data_json));
}

fn default_freshness() -> Freshness {
    Freshness::no_observations(true)
}

fn default_missing_decision(freshness: Freshness) -> NextStepDecision {
    decide_next_step(&ChangeState {
        data_missing_or_stale: true,
        own_check_failed_while_trunk_passes: false,
        conflicts_with_trunk: false,
        incident_open: false,
        repairs_open_incident: false,
        needs_decision: false,
        conflicts_with_change_ahead: false,
        queued: false,
        evidence_age_ms: freshness.age_ms.unwrap_or(0),
    })
}

#[cfg(test)]
fn format_next_item_json(change: &str, decision: &NextStepDecision) -> String {
    format!(
        r#"{{"change":"{}","step":"{}","reason_code":"{}","do_not_push":{},"evidence_age_ms":{}}}"#,
        json_escape(&redact_secrets(change)),
        decision.step.as_str(),
        decision.reason_code,
        decision.do_not_push,
        decision.evidence_age_ms,
    )
}

#[cfg(test)]
fn format_next_envelope(
    items: &[(&str, NextStepDecision)],
    limit: Option<usize>,
    freshness: Freshness,
) -> (String, u8) {
    let total_items = items.len();
    let partial = limit.is_some_and(|n| total_items > n);
    let shown = limit.map_or(total_items, |n| n.min(total_items));
    let exit = if partial { EXIT_INCOMPLETE } else { EXIT_OK };

    let encoded_items: Vec<String> = items
        .iter()
        .take(shown)
        .map(|(change, decision)| format_next_item_json(change, decision))
        .collect();
    let data = format!(
        r#"{{"items":[{}],"total":{total_items},"shown":{shown},"partial":{partial}}}"#,
        encoded_items.join(","),
    );
    let envelope = Envelope::new("next", !partial, freshness, &data).to_string();
    (envelope, exit)
}

#[cfg(test)]
fn format_why_envelope(
    safe_change: &str,
    decision: &NextStepDecision,
    freshness: Freshness,
) -> String {
    let data = format!(
        r#"{{"change":"{safe_change}","step":"{}","reason_code":"{}","do_not_push":{},"evidence_age_ms":{}}}"#,
        decision.step.as_str(),
        decision.reason_code,
        decision.do_not_push,
        decision.evidence_age_ms,
    );
    Envelope::new("why", true, freshness, &data).to_string()
}

fn cmd_init(json: bool) -> ExitCode {
    let freshness = default_freshness();
    if json {
        emit_json(
            "init",
            true,
            freshness,
            r#"{"status":"ready","store":"sqlite","telemetry":false}"#,
        );
    } else {
        println!(
            "Supremal initialized (local SQLite store, telemetry disabled). {}",
            freshness.human_label()
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_trunk(json: bool, fail_on_broken: bool) -> ExitCode {
    let freshness = default_freshness();
    let response = views::trunk();
    let health = response["data"]["health"].as_str().expect("trunk health");
    let host_gate = response["data"]["host_gate"].as_str().expect("host gate");
    if json {
        println!("{response}");
    } else {
        println!(
            "Trunk: {health} (host gate: {host_gate}, reason: no observations yet) {}",
            freshness.human_label()
        );
    }
    ExitCode::from(if fail_on_broken && health == "broken" {
        EXIT_FAILED
    } else {
        EXIT_OK
    })
}

fn cmd_next(json: bool, limit: Option<usize>) -> ExitCode {
    let freshness = default_freshness();
    let response = views::next(limit);
    let data = &response["data"];
    if json {
        println!("{response}");
    } else {
        println!(
            "Next steps: {} of {} open changes (partial: {}). {}",
            data["shown"],
            data["total"],
            data["partial"],
            freshness.human_label()
        );
    }
    ExitCode::from(if response["ok"] == true {
        EXIT_OK
    } else {
        EXIT_INCOMPLETE
    })
}

fn cmd_why(json: bool, changes: &[&str]) -> ExitCode {
    let freshness = default_freshness();
    let [raw_change] = changes else {
        if json {
            let data = if changes.is_empty() {
                r#"{"error":"missing change identifier"}"#
            } else {
                r#"{"error":"expected exactly one change identifier"}"#
            };
            emit_json("why", false, freshness, data);
        } else {
            eprintln!("Usage: sup why <change> [--json]");
        }
        return ExitCode::from(EXIT_USAGE);
    };

    if raw_change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }

    let decision = default_missing_decision(freshness);
    if json {
        println!("{}", views::why(raw_change));
    } else {
        println!(
            "Change {}: {} ({} — no observations recorded yet). {}",
            redact_secrets(raw_change),
            decision.step.as_str(),
            decision.reason_code,
            freshness.human_label()
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_incident(json: bool) -> ExitCode {
    let freshness = default_freshness();
    if json {
        println!("{}", views::incidents());
    } else {
        println!("Open incidents: none. {}", freshness.human_label());
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_doctor(json: bool) -> ExitCode {
    let freshness = default_freshness();
    let data_root = StorageConfig::data_root(SqliteStore::configured_path().as_deref());
    let config = StorageConfig::load(&data_root);
    let backup = forge_store::backup::BackupState::load_optional(&data_root);
    let response = views::doctor(forge_store::queue_pause_warnings(), config.as_ref(), backup);
    if json {
        println!("{response}");
    } else {
        println!(
            "Doctor (telemetry: off, endpoints contacted: none) {}",
            freshness.human_label()
        );
        for finding in response["data"]["findings"]
            .as_array()
            .expect("doctor findings")
        {
            let field = |key: &str| finding[key].as_str().expect("doctor finding field");
            if field("status") == "warning" {
                println!(
                    "  WARNING: {} -> next: {}",
                    field("value"),
                    field("next_step")
                );
            } else {
                println!(
                    "  {}: {} ({}) -> next: {}",
                    field("check"),
                    field("status"),
                    field("value"),
                    field("next_step")
                );
            }
        }
    }
    ExitCode::from(if response["ok"] == true {
        EXIT_OK
    } else {
        EXIT_FAILED
    })
}

fn cmd_report_landing(json: bool) -> ExitCode {
    let freshness = default_freshness();
    if json {
        emit_json(
            "report landing",
            true,
            freshness,
            views::LANDING_REPORT_DATA,
        );
    } else {
        println!(
            "Landing report: no observations recorded yet. {}",
            freshness.human_label()
        );
        println!("  largest_cause: none");
        println!(
            "  caveat: Concurrent waiting overlaps across changes and must not be read as working hours or proven savings."
        );
        println!(
            "  limits: agent start time unknown; commit times stand in for push times; review timing unmeasured when absent."
        );
    }
    ExitCode::from(EXIT_OK)
}
#[cfg(test)]
fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::freshness::{DEFAULT_FRESHNESS_THRESHOLD_MS, SyncOutcome};
    use serde_json::Value;

    #[test]
    fn next_and_why_envelopes_surface_evidence_age_ms_and_freshness() {
        let freshness = Freshness::evaluate(
            Some(2_000_000),
            2_030_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            true,
            SyncOutcome::Complete,
        );
        let decision = decide_next_step(&ChangeState {
            data_missing_or_stale: false,
            own_check_failed_while_trunk_passes: true,
            conflicts_with_trunk: false,
            incident_open: false,
            repairs_open_incident: false,
            needs_decision: false,
            conflicts_with_change_ahead: false,
            queued: false,
            evidence_age_ms: 30_000,
        });

        let (next_raw, exit) = format_next_envelope(&[("pr-99", decision)], None, freshness);
        assert_eq!(exit, EXIT_OK);
        let next: Value = serde_json::from_str(&next_raw).unwrap();
        assert_eq!(next["freshness"]["observed_at_ms"], 2_000_000);
        assert_eq!(next["freshness"]["age_ms"], 30_000);
        assert_eq!(next["freshness"]["stale"], true);
        assert_eq!(next["freshness"]["staleness_reason"], "offline");
        assert_eq!(next["freshness"]["offline"], true);
        assert_eq!(next["data"]["items"][0]["change"], "pr-99");
        assert_eq!(next["data"]["items"][0]["step"], "repair");
        assert_eq!(next["data"]["items"][0]["evidence_age_ms"], 30_000);

        let why_raw = format_why_envelope("pr-99", &decision, freshness);
        let why: Value = serde_json::from_str(&why_raw).unwrap();
        assert_eq!(why["freshness"]["staleness_reason"], "offline");
        assert_eq!(why["data"]["step"], "repair");
        assert_eq!(why["data"]["evidence_age_ms"], 30_000);
    }

    #[test]
    fn human_labels_render_age_and_staleness_concisely() {
        let missing = Freshness::no_observations(true);
        assert_eq!(
            missing.human_label().to_string(),
            "[age: unknown, stale: no_observations, offline]"
        );

        let offline_cached = Freshness::evaluate(
            Some(1_000_000),
            1_125_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            true,
            SyncOutcome::Complete,
        );
        assert_eq!(
            offline_cached.human_label().to_string(),
            "[age: 2m 5s, stale: offline]"
        );

        let rate_limited = Freshness::evaluate(
            Some(1_000_000),
            1_045_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            false,
            SyncOutcome::RateLimited,
        );
        assert_eq!(
            rate_limited.human_label().to_string(),
            "[age: 45s, stale: rate_limited]"
        );

        let fresh = Freshness::evaluate(
            Some(1_000_000),
            1_010_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            false,
            SyncOutcome::Complete,
        );
        assert_eq!(fresh.human_label().to_string(), "[age: 10s]");
    }
}
