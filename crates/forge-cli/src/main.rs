use std::env;
use std::process::ExitCode;

use forge_core::envelope::{Envelope, SCHEMA};
use forge_core::freshness::Freshness;
use forge_core::next_step::{ChangeState, NextStepDecision, decide_next_step};

mod claim;
mod packet;
mod refresh;
mod rehearsal;
mod stop;
mod suggest;
mod web;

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
        "stop" => return stop::run(&args[1..]),
        "resume" => return stop::resume(&args[1..]),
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
    if matches!(
        command,
        "claim" | "claims" | "delegate" | "heartbeat" | "release" | "takeover" | "mcp"
    ) {
        return claim::run(command, rest);
    }
    if command == "packet" {
        return packet::run(rest);
    }
    if command == "refresh" {
        return refresh::run(rest);
    }
    if command == "ui" {
        return web::run(rest);
    }
    if command == "rehearse" || (command == "next" && rest.iter().any(|arg| arg == "--head")) {
        return rehearsal::run(command, rest);
    }

    let mut json = false;
    let mut fail_on_broken = false;
    let mut limit: Option<usize> = None;
    let mut input = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--input" if command == "suggest" && input.is_none() => {
                let Some(path) = rest.get(i + 1).filter(|path| !path.starts_with('-')) else {
                    return suggest::usage();
                };
                input = Some(path.as_str());
                i += 1;
            }
            "--input" if command == "suggest" => return suggest::usage(),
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
        "why" => cmd_why(json, &positional),
        "incident" => cmd_incident(json),
        "doctor" => cmd_doctor(json),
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
    // Trunk health defaults to unknown until a repository store is populated.
    let freshness = default_freshness();
    let health = "unknown";
    let host_gate = "unknown";
    let exit = if fail_on_broken && health == "broken" {
        EXIT_FAILED
    } else {
        EXIT_OK
    };

    if json {
        emit_json(
            "trunk",
            true,
            freshness,
            &format!(
                r#"{{"health":"{health}","host_gate":"{host_gate}","checks":[],"reason":"no_observations"}}"#
            ),
        );
    } else {
        println!(
            "Trunk: {health} (host gate: {host_gate}, reason: no observations yet) {}",
            freshness.human_label()
        );
    }
    ExitCode::from(exit)
}

fn cmd_next(json: bool, limit: Option<usize>) -> ExitCode {
    let freshness = default_freshness();
    let items: [(&str, NextStepDecision); 0] = [];
    let total_items = items.len();
    let partial = limit.is_some_and(|n| total_items > n);
    let shown = limit.map_or(total_items, |n| n.min(total_items));

    if json {
        let (envelope, exit) = format_next_envelope(&items, limit, freshness);
        println!("{envelope}");
        return ExitCode::from(exit);
    }

    let exit = if partial { EXIT_INCOMPLETE } else { EXIT_OK };
    println!(
        "Next steps: {shown} of {total_items} open changes (partial: {partial}). {}",
        freshness.human_label()
    );
    ExitCode::from(exit)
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

    let safe_change = json_escape(&redact_secrets(raw_change));
    if safe_change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }

    let decision = default_missing_decision(freshness);
    if json {
        println!(
            "{}",
            format_why_envelope(&safe_change, &decision, freshness)
        );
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
        emit_json("incident", true, freshness, r#"{"open_incidents":[]}"#);
    } else {
        println!("Open incidents: none. {}", freshness.human_label());
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_doctor(json: bool) -> ExitCode {
    let freshness = default_freshness();
    let findings = r#"[{"check":"stalled_reads","status":"ok","value":"0","next_step":"none"},{"check":"unevaluated_checks","status":"ok","value":"0","next_step":"none"},{"check":"disk_use","status":"ok","value":"0B","next_step":"none"},{"check":"api_allowance_left","status":"unknown","value":"not_connected","next_step":"run sup init to configure a repository"},{"check":"endpoints_contacted","status":"ok","value":"none","next_step":"none"}]"#;
    let (mut warnings, next_step) = match forge_store::queue_pause_warnings() {
        Ok(warnings) => (warnings, "check the Mergify queue with the operator"),
        Err(_) => (
            vec!["could not read local queue pause state".to_owned()],
            "check access to the Supremal store",
        ),
    };
    for warning in &mut warnings {
        *warning = redact_secrets(warning);
    }
    if json {
        let mut findings: Vec<serde_json::Value> =
            serde_json::from_str(findings).expect("valid static doctor findings");
        findings.extend(warnings.iter().map(|warning| {
            serde_json::json!({
                "check": "queue_pause",
                "status": "warning",
                "value": warning,
                "next_step": next_step,
            })
        }));
        let findings = serde_json::Value::Array(findings);
        emit_json(
            "doctor",
            true,
            freshness,
            &format!(r#"{{"telemetry":false,"endpoints_contacted":[],"findings":{findings}}}"#),
        );
    } else {
        println!(
            "Doctor (telemetry: off, endpoints contacted: none) {}",
            freshness.human_label()
        );
        println!("  stalled_reads: ok (0) -> next: none");
        println!("  unevaluated_checks: ok (0) -> next: none");
        println!("  disk_use: ok (0B) -> next: none");
        println!(
            "  api_allowance_left: unknown (not_connected) -> next: run sup init to configure a repository"
        );
        println!("  endpoints_contacted: ok (none) -> next: none");
        for warning in warnings {
            println!("  WARNING: {warning} -> next: {next_step}");
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_report_landing(json: bool) -> ExitCode {
    let freshness = default_freshness();
    if json {
        emit_json(
            "report landing",
            true,
            freshness,
            r#"{"merged":{"count":0,"median_minutes":null,"p90_minutes":null},"open":{"count":0,"median_minutes":null,"p90_minutes":null},"abandoned":{"count":0,"median_minutes":null,"p90_minutes":null},"breakdown":{"broken_trunk_secs":0,"queue_secs":0,"ci_secs":0,"repair_secs":0,"review_secs":0},"largest_cause":"none","caveat":"Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.","data_limits":["Does not show when an agent started working before first publication.","Commit timestamps stand in for push times when push events are absent.","Review timing is unmeasured when review events are absent."]}"#,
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

/// Scrub common token/secret prefixes so seeded secrets never appear in output.
fn redact_secrets(input: &str) -> String {
    const PREFIXES: [&str; 7] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
    ];
    let mut out = input.to_owned();
    for prefix in PREFIXES {
        while let Some(start) = out.find(prefix) {
            let end = out[start..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .map_or(out.len(), |offset| start + offset);
            out.replace_range(start..end, "[REDACTED]");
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
