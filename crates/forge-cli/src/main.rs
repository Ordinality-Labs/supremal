use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_server::views::{self, redact_secrets};
use forge_store::{SqliteStore, StorageConfig};

mod auth;
mod budget;
mod claim;
mod classify;
mod diff;
mod export;
mod fixture;
mod mirror;
mod packet;
mod profile;
mod refresh;
mod rehearsal;
mod rehearse;
mod reproduce;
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

use forge_core::incident::Incident;
use forge_core::next_step::decide_next_step;
use serde_json::{Value, json};

const SCHEMA: &str = "ordinality.forge.v1";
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
        "mirror" => return mirror::run(&args[1..]),
        "profile" => return profile::run(&args[1..]),
        "stop" => return stop::run(&args[1..]),
        "resume" => return stop::resume(&args[1..]),
        "result" => return result::run(&args[1..]),
        "reproduce" => return reproduce::run(&args[1..]),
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
    let mut store_path: Option<&str> = None;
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
            "--store" => {
                if !matches!(command, "incident" | "next") {
                    eprintln!("--store is only supported by incident and next");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --store");
                    return ExitCode::from(EXIT_USAGE);
                };
                store_path = Some(val.as_str());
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
        "next" => cmd_next(json, limit, store_path),
        "why" if events.is_some() || html.is_some() => why::run(json, &positional, events, html),
        "why" => cmd_why(json, &positional),
        "incident" => cmd_incident(json, store_path),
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
    let response = views::trunk();
    let health = response["data"]["health"].as_str().expect("trunk health");
    let host_gate = response["data"]["host_gate"].as_str().expect("host gate");
    if json {
        println!("{response}");
    } else {
        println!("Trunk: {health} (host gate: {host_gate}, reason: no observations yet)");
    }
    ExitCode::from(if fail_on_broken && health == "broken" {
        EXIT_FAILED
    } else {
        EXIT_OK
    })
}

fn resolve_store_path(cli_store: Option<&str>) -> Option<(PathBuf, bool)> {
    if let Some(path) = cli_store {
        return Some((PathBuf::from(path), true));
    }
    if let Ok(env_path) = env::var("SUPREMAL_STORE")
        && !env_path.is_empty()
    {
        return Some((PathBuf::from(env_path), true));
    }
    let default_path = Path::new(".supremal/supremal.db");
    default_path
        .exists()
        .then(|| (default_path.to_path_buf(), false))
}

fn open_store_readonly(
    command: &str,
    json: bool,
    cli_store: Option<&str>,
) -> Result<Option<SqliteStore>, ExitCode> {
    let Some((path, explicit)) = resolve_store_path(cli_store) else {
        return Ok(None);
    };
    match SqliteStore::open_readonly(&path) {
        Ok(store) => Ok(Some(store)),
        Err(err) if explicit => {
            let msg = redact_secrets(&format!("cannot open store: {err}"));
            if json {
                emit_json(command, false, &json!({ "error": msg }).to_string());
            } else {
                eprintln!("{msg}");
            }
            Err(ExitCode::from(EXIT_UNREADABLE))
        }
        Err(_) => Ok(None),
    }
}

fn incident_to_json(inc: &Incident) -> Value {
    let first_bad_landing = inc.first_bad_landing.as_ref().map(|landing| {
        json!({
            "commit_sha": redact_secrets(&landing.commit_sha),
            "pr_number": landing.pr_number,
            "batch_number": landing.batch_number,
            "check_ran_in_batch": landing.check_ran_in_batch,
            "skipped_check_jobs": landing.skipped_check_jobs,
        })
    });
    let repair = inc.repair.as_ref().map(|r| {
        json!({
            "pr_number": r.pr_number,
            "pr_head_sha": redact_secrets(&r.pr_head_sha),
            "trunk_tip_sha": redact_secrets(&r.trunk_tip_sha),
            "verified_at_ms": r.verified_at_ms,
        })
    });
    json!({
        "id": redact_secrets(&inc.id),
        "status": inc.status.as_str(),
        "cause": {
            "check": redact_secrets(&inc.signature.check),
            "kind": redact_secrets(&inc.signature.kind),
            "subject": redact_secrets(&inc.signature.subject),
        },
        "opened_at_ms": inc.opened_at_ms,
        "first_bad_landing": first_bad_landing,
        "repair": repair,
    })
}

fn cmd_next(json: bool, limit: Option<usize>, store_path: Option<&str>) -> ExitCode {
    let store = match open_store_readonly("next", json, store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };

    let (open_incidents, open_changes, trunk_tip) = if let Some(store) = store {
        let Ok(incidents) = store.list_open_incidents() else {
            return store_read_error("next", json, "failed to read incidents view");
        };
        let Ok(changes) = store.list_open_changes() else {
            return store_read_error("next", json, "failed to read changes view");
        };
        let Ok(trunk_tip) = store.current_trunk_tip_sha() else {
            return store_read_error("next", json, "failed to read trunk view");
        };
        (incidents, changes, trunk_tip.unwrap_or_default())
    } else {
        (Vec::new(), Vec::new(), String::new())
    };

    let total_items = open_changes.len();
    let partial = limit.is_some_and(|n| total_items > n);
    let shown = limit.map_or(total_items, |n| n.min(total_items));
    let hit_limit = partial;
    let exit = if hit_limit { EXIT_INCOMPLETE } else { EXIT_OK };

    let mut items_json = Vec::with_capacity(shown);
    let mut text_lines = Vec::with_capacity(shown);
    for change in open_changes.iter().take(shown) {
        let state = change.to_change_state(&open_incidents, &trunk_tip);
        let decision = decide_next_step(&state);
        let safe_change = redact_secrets(&change.id);
        let safe_head = redact_secrets(&change.head_sha);
        items_json.push(json!({
            "change": safe_change,
            "pr_number": change.pr_number,
            "head_sha": safe_head,
            "rule_order": decision.rule_order,
            "step": decision.step.as_str(),
            "reason_code": decision.reason_code,
            "message": decision.message,
            "actor": decision.actor.as_str(),
            "do_not_push": decision.do_not_push,
            "repairs_open_incident": state.repairs_open_incident,
            "incident_open": state.incident_open,
            "evidence_age_ms": decision.evidence_age_ms,
            "evidence": rehearsal::evidence_json(decision.evidence),
        }));
        text_lines.push(format!(
            "  {} (PR #{} @ {}): {} [{}] actor={} do_not_push={} — {}",
            safe_change,
            change.pr_number,
            safe_head,
            decision.step.as_str(),
            decision.reason_code,
            decision.actor.as_str(),
            decision.do_not_push,
            decision.message,
        ));
    }

    if json {
        let data = json!({
            "items": items_json,
            "total": total_items,
            "shown": shown,
            "partial": hit_limit,
            "next_cursor": Value::Null,
            "has_more": hit_limit,
        });
        emit_json("next", !hit_limit, &data.to_string());
    } else {
        println!("Next steps: {shown} of {total_items} open changes (partial: {hit_limit}).");
        for line in text_lines {
            println!("{line}");
        }
    }
    ExitCode::from(exit)
}

fn store_read_error(command: &str, json: bool, message: &str) -> ExitCode {
    if json {
        emit_json(command, false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(EXIT_UNREADABLE)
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
            eprintln!("Usage: sup why <change> [--json]");
        }
        return ExitCode::from(EXIT_USAGE);
    };

    if raw_change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }

    if json {
        println!("{}", views::why(raw_change));
    } else {
        println!(
            "Change {}: unknown (data_missing_or_stale — no observations recorded yet).",
            redact_secrets(raw_change)
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_incident(json: bool, store_path: Option<&str>) -> ExitCode {
    let store = match open_store_readonly("incident", json, store_path) {
        Ok(store) => store,
        Err(code) => return code,
    };

    let open_incidents = if let Some(store) = store {
        let Ok(incidents) = store.list_open_incidents() else {
            return store_read_error("incident", json, "failed to read incidents view");
        };
        incidents
    } else {
        Vec::new()
    };

    if json {
        let open_incidents_json: Vec<Value> = open_incidents.iter().map(incident_to_json).collect();
        let payload = json!({
            "open_incidents": open_incidents_json,
            "items": open_incidents_json,
            "next_cursor": Value::Null,
            "has_more": false,
        });
        emit_json("incident", true, &payload.to_string());
    } else if open_incidents.is_empty() {
        println!("Open incidents: none.");
    } else {
        println!("Open incidents ({}):", open_incidents.len());
        for inc in &open_incidents {
            let repair_summary = match &inc.repair {
                Some(r) => format!(
                    "repair: PR #{} (head {}, trunk {})",
                    r.pr_number,
                    redact_secrets(&r.pr_head_sha),
                    redact_secrets(&r.trunk_tip_sha)
                ),
                None => "repair: none".to_owned(),
            };
            println!(
                "  {} [{} / {} / {}] {}",
                redact_secrets(&inc.id),
                redact_secrets(&inc.signature.check),
                redact_secrets(&inc.signature.kind),
                redact_secrets(&inc.signature.subject),
                repair_summary,
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_doctor(json: bool) -> ExitCode {
    let data_root = StorageConfig::data_root(SqliteStore::configured_path().as_deref());
    let config = StorageConfig::load(&data_root);
    let backup = forge_store::backup::BackupState::load_optional(&data_root);
    let response = views::doctor(forge_store::queue_pause_warnings(), config.as_ref(), backup);
    if json {
        println!("{response}");
    } else {
        println!("Doctor (telemetry: off, endpoints contacted: none)");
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
    if json {
        emit_json("report landing", true, views::LANDING_REPORT_DATA);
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
