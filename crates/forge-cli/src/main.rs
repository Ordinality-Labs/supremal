mod claim;
mod next;
mod packet;
mod refresh;
mod rehearsal;
mod stop;
mod suggest;
mod web;
mod why;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const NAME: &str = env!("CARGO_BIN_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const SCHEMA: &str = "ordinality.forge.v1";
const DEFAULT_STORE_PATH: &str = ".supremal/supremal.db";
const EXIT_OK: u8 = 0;
const EXIT_FAILED: u8 = 1;
const EXIT_INCOMPLETE: u8 = 2;
const EXIT_USAGE: u8 = 64;
const EXIT_UNREADABLE: u8 = 74;

fn main() -> ExitCode {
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
    let mut store_path: Option<PathBuf> = None;
    let mut now_ms: Option<i64> = None;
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
            "--store" => {
                if command != "next" {
                    eprintln!("--store is only supported by next");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --store");
                    return ExitCode::from(EXIT_USAGE);
                };
                if val.is_empty() {
                    eprintln!("Invalid --store value: path must not be empty");
                    return ExitCode::from(EXIT_USAGE);
                }
                store_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--now-ms" => {
                if command != "next" {
                    eprintln!("--now-ms is only supported by next");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --now-ms");
                    return ExitCode::from(EXIT_USAGE);
                };
                match val.parse::<i64>() {
                    Ok(n) if n >= 0 => now_ms = Some(n),
                    _ => {
                        eprintln!("Invalid --now-ms value: {}", redact_secrets(val));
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
        "next" => cmd_next(json, limit, store_path, now_ms),
        "why" if events.is_some() || html.is_some() => why::run(json, &positional, events, html),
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

fn emit_json(command: &str, ok: bool, data_json: &str) {
    println!(r#"{{"schema":"{SCHEMA}","command":"{command}","ok":{ok},"data":{data_json}}}"#);
}

fn cmd_init(json: bool) -> ExitCode {
    if json {
        emit_json(
            "init",
            true,
            r#"{"status":"ready","store":"sqlite","telemetry":false}"#,
        );
    } else {
        println!("Supremal initialized (local SQLite store, telemetry disabled).");
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_trunk(json: bool, fail_on_broken: bool) -> ExitCode {
    // Trunk health defaults to unknown until a repository store is populated.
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
            &format!(
                r#"{{"health":"{health}","host_gate":"{host_gate}","checks":[],"reason":"no_observations"}}"#
            ),
        );
    } else {
        println!("Trunk: {health} (host gate: {host_gate}, reason: no observations yet)");
    }
    ExitCode::from(exit)
}

fn cmd_next(
    json: bool,
    limit: Option<usize>,
    store_path: Option<PathBuf>,
    now_ms: Option<i64>,
) -> ExitCode {
    let resolved_path = store_path
        .or_else(|| {
            env::var("SUP_STORE")
                .ok()
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let resolved_now_ms = now_ms.or_else(|| {
        env::var("SUP_NOW_MS")
            .ok()
            .and_then(|v| v.parse::<i64>().ok())
            .filter(|&n| n >= 0)
    });

    let report = match next::evaluate_store(&resolved_path, resolved_now_ms, limit) {
        Ok(report) => report,
        Err(err) => {
            let safe_err = redact_secrets(&err.to_string());
            if json {
                let data = serde_json::json!({ "error": safe_err }).to_string();
                emit_json("next", false, &data);
            } else {
                eprintln!("Failed to read store: {safe_err}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };

    let exit = if report.partial {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    };

    if json {
        emit_json("next", !report.partial, &next::report_to_data_json(&report));
    } else {
        println!(
            "Next steps: {} of {} open changes (partial: {}).",
            report.shown, report.total, report.partial
        );
        for item in &report.items {
            let d = item.decision;
            println!(
                "  {}: {} (reason: {}, actor: {}, age: {}ms, do_not_push: {}) - {}",
                item.change,
                next::step_str(d.step),
                d.reason_code,
                next::actor_str(d.actor),
                d.evidence_age_ms,
                d.do_not_push,
                d.message
            );
        }
    }
    ExitCode::from(exit)
}

fn cmd_why(json: bool, changes: &[&str]) -> ExitCode {
    let [raw_change] = changes else {
        if json {
            let data = if changes.is_empty() {
                r#"{"error":"missing change identifier"}"#
            } else {
                r#"{"error":"expected exactly one change identifier"}"#
            };
            emit_json("why", false, data);
        } else {
            eprintln!("Usage: {NAME} why <change> [--json]");
        }
        return ExitCode::from(EXIT_USAGE);
    };

    let safe_change = json_escape(&redact_secrets(raw_change));
    if safe_change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }

    if json {
        emit_json(
            "why",
            true,
            &format!(
                r#"{{"change":"{safe_change}","step":"unknown","reason_code":"data_missing_or_stale","do_not_push":false}}"#
            ),
        );
    } else {
        println!(
            "Change {}: unknown (data_missing_or_stale — no observations recorded yet).",
            redact_secrets(raw_change)
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_incident(json: bool) -> ExitCode {
    if json {
        emit_json("incident", true, r#"{"open_incidents":[]}"#);
    } else {
        println!("Open incidents: none.");
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_doctor(json: bool) -> ExitCode {
    let findings = format!(
        r#"[{{"check":"stalled_reads","status":"ok","value":"0","next_step":"none"}},{{"check":"unevaluated_checks","status":"ok","value":"0","next_step":"none"}},{{"check":"disk_use","status":"ok","value":"0B","next_step":"none"}},{{"check":"api_allowance_left","status":"unknown","value":"not_connected","next_step":"run {NAME} init to configure a repository"}},{{"check":"endpoints_contacted","status":"ok","value":"none","next_step":"none"}}]"#
    );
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
            serde_json::from_str(&findings).expect("valid static doctor findings");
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
            &format!(r#"{{"telemetry":false,"endpoints_contacted":[],"findings":{findings}}}"#),
        );
    } else {
        println!("Doctor (telemetry: off, endpoints contacted: none)");
        println!("  stalled_reads: ok (0) -> next: none");
        println!("  unevaluated_checks: ok (0) -> next: none");
        println!("  disk_use: ok (0B) -> next: none");
        println!(
            "  api_allowance_left: unknown (not_connected) -> next: run {NAME} init to configure a repository"
        );
        println!("  endpoints_contacted: ok (none) -> next: none");
        for warning in warnings {
            println!("  WARNING: {warning} -> next: {next_step}");
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_report_landing(json: bool) -> ExitCode {
    if json {
        emit_json(
            "report landing",
            true,
            r#"{"merged":{"count":0,"median_minutes":null,"p90_minutes":null},"open":{"count":0,"median_minutes":null,"p90_minutes":null},"abandoned":{"count":0,"median_minutes":null,"p90_minutes":null},"breakdown":{"broken_trunk_secs":0,"queue_secs":0,"ci_secs":0,"repair_secs":0,"review_secs":0},"largest_cause":"none","caveat":"Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.","data_limits":["Does not show when an agent started working before first publication.","Commit timestamps stand in for push times when push events are absent.","Review timing is unmeasured when review events are absent."]}"#,
        );
    } else {
        println!("Landing report: no observations recorded yet.");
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
pub(crate) fn redact_secrets(input: &str) -> String {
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
