use std::env;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use forge_server::views::{self, redact_secrets};
use forge_server::{
    ForgeServer, HttpStopRequest, ServerConfig, ServerError, generate_session_token,
    read_descriptor, remove_descriptor, send_emergency_stop,
};
use forge_store::{EmergencyStopRequest, SqliteStore, StorageConfig, StoreError};

mod auth;
mod browse;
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
mod repo;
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

const SCHEMA: &str = "ordinality.forge.v1";
const DEFAULT_STORE_PATH: &str = ".supremal/supremal.db";
const EXIT_OK: u8 = 0;
const EXIT_FAILED: u8 = 1;
const EXIT_INCOMPLETE: u8 = 2;
const EXIT_USAGE: u8 = 64;
const EXIT_UNREADABLE: u8 = 74;

pub fn run(name: &str) -> ExitCode {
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
        println!("Usage: {name} --version [--json]");
        return ExitCode::from(EXIT_OK);
    }

    match args[0].as_str() {
        "auth" => return auth::run(&args[1..]),
        "browse" => return browse::run(&args[1..]),
        "budget" => return budget::run(&args[1..]),
        "classify" => return classify::run(&args[1..]),
        "fixture" => return fixture::run(&args[1..]),
        "mirror" => return mirror::run(&args[1..]),
        "profile" => return profile::run(&args[1..]),
        "stop" if !uses_server_stop_mode(&args[1..]) => return stop::run(&args[1..]),
        "resume" => return stop::resume(&args[1..]),
        "result" => return result::run(&args[1..]),
        "repo" => return repo::run(&args[1..]),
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
                    eprintln!("Usage: {name} --version [--json]");
                    return ExitCode::from(EXIT_FAILED);
                }
            }
        }
        match (version, json) {
            (true, true) => println!(r#"{{"name":"{name}","version":"{VERSION}"}}"#),
            (true, false) => println!("{name} {VERSION}"),
            _ => {
                eprintln!("Usage: {name} --version [--json]");
                return ExitCode::from(EXIT_FAILED);
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    let command = args[0].as_str();
    if command == "--json" {
        eprintln!("Usage: {name} --version [--json]");
        return ExitCode::from(EXIT_FAILED);
    }
    let rest = &args[1..];
    if command == "serve" && !uses_supervisor_serve_mode(rest) {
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
    let mut reason: Option<String> = None;
    let mut idempotency_key: Option<String> = None;
    let mut store_path: Option<PathBuf> = None;
    let mut port: u16 = 0;
    let mut grace_ms: u64 = 2_000;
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
            "--reason" => {
                if command != "stop" {
                    eprintln!("--reason is only supported by stop");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --reason");
                    return ExitCode::from(EXIT_USAGE);
                };
                reason = Some(val.clone());
                i += 1;
            }
            "--idempotency-key" => {
                if command != "stop" {
                    eprintln!("--idempotency-key is only supported by stop");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --idempotency-key");
                    return ExitCode::from(EXIT_USAGE);
                };
                if val.trim().is_empty() {
                    eprintln!("--idempotency-key must not be empty");
                    return ExitCode::from(EXIT_USAGE);
                }
                idempotency_key = Some(val.clone());
                i += 1;
            }
            "--store" | "--db" => {
                if !matches!(command, "stop" | "serve") {
                    eprintln!("{} is only supported by stop and serve", rest[i]);
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for {}", rest[i]);
                    return ExitCode::from(EXIT_USAGE);
                };
                store_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--port" => {
                if command != "serve" {
                    eprintln!("--port is only supported by serve");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --port");
                    return ExitCode::from(EXIT_USAGE);
                };
                match val.parse::<u16>() {
                    Ok(p) => port = p,
                    Err(_) => {
                        eprintln!("Invalid --port value: {}", redact_secrets(val));
                        return ExitCode::from(EXIT_USAGE);
                    }
                }
                i += 1;
            }
            "--grace-ms" => {
                if command != "serve" {
                    eprintln!("--grace-ms is only supported by serve");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --grace-ms");
                    return ExitCode::from(EXIT_USAGE);
                };
                match val.parse::<u64>() {
                    Ok(ms) => grace_ms = ms,
                    Err(_) => {
                        eprintln!("Invalid --grace-ms value: {}", redact_secrets(val));
                        return ExitCode::from(EXIT_USAGE);
                    }
                }
                i += 1;
            }
            other if other.starts_with('-') && command == "suggest" => return suggest::usage(),
            other if other.starts_with('-') && command == "rehearse" => return rehearse::usage(),
            other if other.starts_with('-') => {
                eprintln!("Usage: {name} --version [--json]");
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
            eprintln!("Usage: {name} report landing [--json]");
            ExitCode::from(EXIT_USAGE)
        }
        "stop" => {
            if !positional.is_empty() {
                eprintln!(
                    "Usage: {name} stop [--reason <text>] [--idempotency-key <key>] [--store <path>] [--json]"
                );
                return ExitCode::from(EXIT_USAGE);
            }
            cmd_stop(json, reason, idempotency_key, store_path)
        }
        "serve" => {
            if !positional.is_empty() {
                eprintln!(
                    "Usage: {name} serve [--port <port>] [--store <path>] [--grace-ms <ms>] [--json]"
                );
                return ExitCode::from(EXIT_USAGE);
            }
            cmd_serve(json, store_path, port, Duration::from_millis(grace_ms))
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

fn uses_supervisor_serve_mode(args: &[String]) -> bool {
    args.iter()
        .any(|arg| matches!(arg.as_str(), "--store" | "--port" | "--grace-ms"))
}

fn uses_server_stop_mode(args: &[String]) -> bool {
    if args
        .iter()
        .any(|arg| matches!(arg.as_str(), "--store" | "--db" | "--idempotency-key"))
    {
        return true;
    }
    if env::var("SUPREMAL_STORE_PATH").is_ok_and(|v| !v.is_empty())
        || env::var("SUPREMAL_DB_PATH").is_ok_and(|v| !v.is_empty())
    {
        return true;
    }
    let configured =
        SqliteStore::configured_path().unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    matches!(read_descriptor(&configured), Ok(Some(_)))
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

fn cmd_next(json: bool, limit: Option<usize>) -> ExitCode {
    let response = views::next(limit);
    let data = &response["data"];
    if json {
        println!("{response}");
    } else {
        println!(
            "Next steps: {} of {} open changes (partial: {}).",
            data["shown"], data["total"], data["partial"]
        );
    }
    ExitCode::from(if response["ok"] == true {
        EXIT_OK
    } else {
        EXIT_INCOMPLETE
    })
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

fn cmd_incident(json: bool) -> ExitCode {
    if json {
        println!("{}", views::incidents());
    } else {
        println!("Open incidents: none.");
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

fn resolve_store_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(path) = explicit {
        return path;
    }
    if let Ok(path) = env::var("SUPREMAL_STORE_PATH")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(path) = env::var("SUPREMAL_DB_PATH")
        && !path.is_empty()
    {
        return PathBuf::from(path);
    }
    if let Ok(dir) = env::var("SUPREMAL_DATA_DIR")
        && !dir.is_empty()
    {
        return PathBuf::from(dir).join("forge.db");
    }
    if let Ok(xdg) = env::var("XDG_DATA_HOME")
        && !xdg.is_empty()
    {
        return PathBuf::from(xdg).join("supremal").join("forge.db");
    }
    if let Ok(local_app_data) = env::var("LOCALAPPDATA")
        && !local_app_data.is_empty()
    {
        return PathBuf::from(local_app_data)
            .join("supremal")
            .join("forge.db");
    }
    if let Ok(home) = env::var("HOME")
        && !home.is_empty()
    {
        return PathBuf::from(home)
            .join(".local")
            .join("share")
            .join("supremal")
            .join("forge.db");
    }
    PathBuf::from(".supremal").join("forge.db")
}

fn http_timeouts() -> (Duration, Duration) {
    let connect_ms = env::var("SUPREMAL_HTTP_CONNECT_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1_000);
    let read_ms = env::var("SUPREMAL_HTTP_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(10_000);
    (
        Duration::from_millis(connect_ms),
        Duration::from_millis(read_ms),
    )
}

fn cmd_stop(
    json: bool,
    reason: Option<String>,
    idempotency_key: Option<String>,
    store_path: Option<PathBuf>,
) -> ExitCode {
    let db_path = resolve_store_path(store_path);
    let safe_reason = redact_secrets(reason.as_deref().unwrap_or("operator emergency stop"));
    let idem_key =
        idempotency_key.unwrap_or_else(|| format!("cli-stop-{}", &generate_session_token()[..16]));
    let actor = env::var("USER")
        .or_else(|_| env::var("USERNAME"))
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "operator".to_owned());

    let (connect_timeout, read_timeout) = http_timeouts();
    let mut server_diag: Option<String> = None;

    match read_descriptor(&db_path) {
        Ok(Some(descriptor)) => {
            let req = HttpStopRequest {
                reason: safe_reason.clone(),
                actor: actor.clone(),
                idempotency_key: Some(idem_key.clone()),
            };
            match send_emergency_stop(&descriptor, &req, connect_timeout, read_timeout) {
                Ok(resp) => {
                    emit_stop_receipt(
                        json,
                        &StopReceipt {
                            id: resp.id,
                            idempotency_key: resp.idempotency_key,
                            reason: redact_secrets(&resp.reason),
                            mode: resp.mode,
                            idempotent_replay: resp.idempotent_replay,
                            revoked_grants: resp.revoked_grants,
                            released_claims: resp.released_claims,
                            halted_workers: resp.halted_workers,
                            forced_kills: resp.forced_kills,
                            created_at_ms: resp.created_at_ms,
                        },
                    );
                    return ExitCode::from(EXIT_OK);
                }
                Err(err) if err.is_unreachable() => {
                    server_diag = Some(err.to_string());
                }
                Err(err) => {
                    let msg = redact_secrets(&err.to_string());
                    emit_stop_error(json, "server_rejected_stop", &msg);
                    return ExitCode::from(EXIT_FAILED);
                }
            }
        }
        Ok(None) => {}
        Err(err) => {
            server_diag = Some(err);
        }
    }

    standalone_stop(json, &db_path, &safe_reason, &idem_key, &actor, server_diag)
}

fn standalone_stop(
    json: bool,
    db_path: &Path,
    reason: &str,
    idempotency_key: &str,
    actor: &str,
    server_diag: Option<String>,
) -> ExitCode {
    let mut store = match SqliteStore::open(db_path) {
        Ok(store) => {
            // WriterLock succeeded, so any existing discovery descriptor was stale.
            remove_descriptor(db_path);
            store
        }
        Err(StoreError::WriterLocked { path }) => {
            let detail = match server_diag {
                Some(diag) => format!(
                    "local service is unreachable ({diag}) while another process holds writer lock ({}); stop is incomplete",
                    path.display()
                ),
                None => format!(
                    "another process holds writer lock ({}) without a reachable local service; stop is incomplete",
                    path.display()
                ),
            };
            emit_stop_error(json, "writer_locked_server_unreachable", &detail);
            return ExitCode::from(EXIT_INCOMPLETE);
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            emit_stop_error(json, "store_open_failed", &msg);
            return ExitCode::from(EXIT_FAILED);
        }
    };

    let req = EmergencyStopRequest {
        idempotency_key: idempotency_key.to_owned(),
        reason: reason.to_owned(),
        actor: actor.to_owned(),
        mode: "standalone".to_owned(),
        halted_workers: 0,
        forced_kills: 0,
        timestamp_ms: None,
    };

    match store.commit_emergency_stop(&req) {
        Ok(outcome) => {
            let rec = outcome.record;
            emit_stop_receipt(
                json,
                &StopReceipt {
                    id: rec.id,
                    idempotency_key: rec.idempotency_key,
                    reason: redact_secrets(&rec.reason),
                    mode: rec.mode,
                    idempotent_replay: outcome.idempotent_replay,
                    revoked_grants: rec.revoked_grants,
                    released_claims: rec.released_claims,
                    halted_workers: rec.halted_workers,
                    forced_kills: rec.forced_kills,
                    created_at_ms: rec.created_at_ms,
                },
            );
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            emit_stop_error(json, "stop_commit_failed", &msg);
            ExitCode::from(EXIT_FAILED)
        }
    }
}

struct StopReceipt {
    id: String,
    idempotency_key: String,
    reason: String,
    mode: String,
    idempotent_replay: bool,
    revoked_grants: usize,
    released_claims: usize,
    halted_workers: usize,
    forced_kills: usize,
    created_at_ms: i64,
}

fn emit_stop_receipt(json: bool, receipt: &StopReceipt) {
    if json {
        let data = serde_json::json!({
            "id": receipt.id,
            "idempotency_key": receipt.idempotency_key,
            "reason": receipt.reason,
            "mode": receipt.mode,
            "stopped": true,
            "idempotent_replay": receipt.idempotent_replay,
            "revoked_grants": receipt.revoked_grants,
            "released_claims": receipt.released_claims,
            "halted_workers": receipt.halted_workers,
            "forced_kills": receipt.forced_kills,
            "created_at_ms": receipt.created_at_ms,
        })
        .to_string();
        emit_json("stop", true, &data);
    } else {
        println!(
            "Emergency stop committed ({}, mode: {}): {} worker(s) halted ({} forced), {} grant(s) revoked, {} claim(s) released.",
            receipt.id,
            receipt.mode,
            receipt.halted_workers,
            receipt.forced_kills,
            receipt.revoked_grants,
            receipt.released_claims,
        );
    }
}

fn emit_stop_error(json: bool, code: &str, message: &str) {
    if json {
        let data = serde_json::json!({
            "stopped": false,
            "error_code": code,
            "error": message,
        })
        .to_string();
        emit_json("stop", false, &data);
    } else {
        eprintln!("Emergency stop failed ({code}): {message}");
    }
}

fn cmd_serve(
    json: bool,
    store_path: Option<PathBuf>,
    port: u16,
    grace_timeout: Duration,
) -> ExitCode {
    let db_path = resolve_store_path(store_path);
    let config = ServerConfig {
        db_path,
        port,
        grace_timeout,
    };

    let server = match ForgeServer::start(config) {
        Ok(server) => server,
        Err(ServerError::Store(StoreError::WriterLocked { path })) => {
            let msg = format!(
                "cannot start server: another writer already holds {}",
                path.display()
            );
            if json {
                let data = serde_json::json!({
                    "error_code": "writer_locked",
                    "error": msg,
                })
                .to_string();
                emit_json("serve", false, &data);
            } else {
                eprintln!("{msg}");
            }
            return ExitCode::from(EXIT_INCOMPLETE);
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            if json {
                let data = serde_json::json!({
                    "error_code": "server_start_failed",
                    "error": msg,
                })
                .to_string();
                emit_json("serve", false, &data);
            } else {
                eprintln!("Failed to start local server: {msg}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
    };

    // Never print the session token; only emit loopback address and paths.
    if json {
        let data = serde_json::json!({
            "status": "listening",
            "addr": server.addr().to_string(),
            "db_path": server.db_path().display().to_string(),
            "descriptor_path": server.descriptor_path().display().to_string(),
        })
        .to_string();
        emit_json("serve", true, &data);
    } else {
        println!(
            "Supremal server listening on http://{} (db: {})",
            server.addr(),
            server.db_path().display()
        );
    }
    let _ = std::io::stdout().flush();

    loop {
        std::thread::park();
    }
}
