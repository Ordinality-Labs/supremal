use std::env;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use forge_query::clock::{Clock, FixedClock};
use forge_query::model::{DoctorFindingView, DoctorStorageRoleView, Envelope};
use forge_query::sanitize::redact_secrets;
use forge_query::{OfflineQueryEngine, QueryConfig};
use forge_server::http::LoopbackServer;
use forge_server::mcp;
use forge_server::views;
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

mod auth;
mod claim;
mod classify;
mod diff;
mod fixture;
mod packet;
mod profile;
mod refresh;
mod rehearsal;
mod result;
mod review;
mod routing;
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

struct WallClock;

impl Clock for WallClock {
    #[allow(clippy::disallowed_methods)]
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    }
}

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
        "classify" => return classify::run(&args[1..]),
        "fixture" => return fixture::run(&args[1..]),
        "profile" => return profile::run(&args[1..]),
        "stop" => return stop::run(&args[1..]),
        "resume" => return stop::resume(&args[1..]),
        "result" => return result::run(&args[1..]),
        "reviews" => return review::run(&args[1..]),
        "route-sim" => return routing::run(&args[1..]),
        _ => {}
    }

    // Preserve exact --version [--json] behavior.
    if args.iter().any(|a| a == "--version") {
        let mut version = false;
        let mut json_flag = false;
        for arg in &args {
            match arg.as_str() {
                "--version" if !version => version = true,
                "--json" if !json_flag => json_flag = true,
                _ => {
                    eprintln!("Usage: {NAME} --version [--json]");
                    return ExitCode::from(EXIT_FAILED);
                }
            }
        }
        match (version, json_flag) {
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
    let uses_offline_serve = rest.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--store" | "--now-ms" | "--token" | "--mirror-dir"
        )
    });
    if command == "serve" && !uses_offline_serve {
        return serve::run(rest);
    }
    if matches!(
        command,
        "claim" | "claims" | "delegate" | "heartbeat" | "release" | "takeover"
    ) || (command == "mcp" && rest.iter().any(|arg| arg == "--actor" || arg == "--human"))
    {
        return claim::run(command, rest);
    }
    if command == "packet" {
        return packet::run(rest);
    }
    if command == "diff" {
        return diff::run(rest);
    }
    if command == "refresh" {
        return refresh::run(rest);
    }
    if command == "ui" {
        return web::run(rest);
    }
    let uses_offline_rehearse = rest.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--base" | "--mirror-dir" | "--now-ms" | "--store"
        )
    });
    if (command == "rehearse" && !uses_offline_rehearse)
        || (command == "next" && rest.iter().any(|arg| arg == "--head"))
    {
        return rehearsal::run(command, rest);
    }

    let mut json_flag = false;
    let mut fail_on_broken = false;
    let mut limit: Option<usize> = None;
    let mut input: Option<&str> = None;
    let mut events: Option<&str> = None;
    let mut html: Option<&str> = None;
    let mut store_path: Option<PathBuf> = None;
    let mut repo_path: Option<PathBuf> = None;
    let mut mirror_dir: Option<PathBuf> = None;
    let mut now_ms_override: Option<u64> = None;
    let mut base_rev: Option<String> = None;
    let mut bind_addr: Option<String> = None;
    let mut token_override: Option<String> = None;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json_flag = true,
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
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --store");
                    return ExitCode::from(EXIT_USAGE);
                };
                store_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--repo" => {
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --repo");
                    return ExitCode::from(EXIT_USAGE);
                };
                repo_path = Some(PathBuf::from(val));
                i += 1;
            }
            "--mirror-dir" => {
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --mirror-dir");
                    return ExitCode::from(EXIT_USAGE);
                };
                mirror_dir = Some(PathBuf::from(val));
                i += 1;
            }
            "--now-ms" => {
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --now-ms");
                    return ExitCode::from(EXIT_USAGE);
                };
                match val.parse::<u64>() {
                    Ok(ms) => now_ms_override = Some(ms),
                    Err(_) => {
                        eprintln!("Invalid --now-ms value: {}", redact_secrets(val));
                        return ExitCode::from(EXIT_USAGE);
                    }
                }
                i += 1;
            }
            "--base" => {
                if command != "rehearse" {
                    eprintln!("--base is only supported by rehearse");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --base");
                    return ExitCode::from(EXIT_USAGE);
                };
                base_rev = Some(val.clone());
                i += 1;
            }
            "--bind" => {
                if command != "serve" {
                    eprintln!("--bind is only supported by serve");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --bind");
                    return ExitCode::from(EXIT_USAGE);
                };
                bind_addr = Some(val.clone());
                i += 1;
            }
            "--token" => {
                if command != "serve" {
                    eprintln!("--token is only supported by serve");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --token");
                    return ExitCode::from(EXIT_USAGE);
                };
                token_override = Some(val.clone());
                i += 1;
            }
            other if other.starts_with('-') && command == "suggest" => return suggest::usage(),
            other if other.starts_with('-') => {
                eprintln!("Usage: {NAME} --version [--json]");
                return ExitCode::from(EXIT_FAILED);
            }
            other => positional.push(other.to_owned()),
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

    let resolved_store = resolve_store_path(store_path.clone());
    let clock = resolve_clock(now_ms_override);
    let engine = OfflineQueryEngine::new(
        QueryConfig {
            store_path: resolved_store,
            mirror_data_dir: mirror_dir,
            repo_path,
            ..QueryConfig::default()
        },
        clock,
    );

    match command {
        "init" => cmd_init(json_flag, store_path),
        "trunk" => cmd_trunk(&engine, json_flag, fail_on_broken),
        "next" => cmd_next(&engine, json_flag, limit),
        "why" if events.is_some() || html.is_some() => {
            let refs: Vec<&str> = positional.iter().map(String::as_str).collect();
            why::run(json_flag, &refs, events, html)
        }
        "why" => cmd_why(&engine, json_flag, &positional),
        "incident" => cmd_incident(&engine, json_flag),
        "rehearse" => cmd_rehearse(&engine, json_flag, base_rev.as_deref(), &positional),
        "doctor" => cmd_doctor(&engine, json_flag),
        "suggest" if positional == ["order"] => suggest::run(json_flag, input),
        "suggest" => suggest::usage(),
        "report" if positional == ["landing"] => cmd_report_landing(json_flag),
        "report" => {
            eprintln!("Usage: {NAME} report landing [--json]");
            ExitCode::from(EXIT_USAGE)
        }
        "mcp" => cmd_mcp(&engine),
        "serve" => cmd_serve(engine, bind_addr.as_deref(), token_override),
        "enqueue" | "push" | "land" | "grant" | "merge" | "apply" => {
            cmd_refuse_write(&engine, command, json_flag)
        }
        _ => {
            eprintln!("Unknown command: {}", redact_secrets(command));
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn resolve_store_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    if explicit.is_some() {
        return explicit;
    }
    if let Ok(env_path) = env::var("SUP_STORE")
        && !env_path.is_empty()
    {
        return Some(PathBuf::from(env_path));
    }
    if let Some(configured) = SqliteStore::configured_path() {
        return Some(configured);
    }
    let default_path = PathBuf::from(".supremal").join("forge.db");
    default_path.exists().then_some(default_path)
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

fn resolve_clock(explicit_ms: Option<u64>) -> Arc<dyn Clock> {
    if let Some(ms) = explicit_ms {
        return Arc::new(FixedClock::new(ms));
    }
    if let Ok(val) = env::var("SUP_NOW_MS")
        && let Ok(ms) = val.parse::<u64>()
    {
        return Arc::new(FixedClock::new(ms));
    }
    Arc::new(WallClock)
}

fn emit_envelope<T: serde::Serialize>(env: &Envelope<T>) {
    println!(
        "{}",
        serde_json::to_string(env).unwrap_or_else(|_| "{}".to_owned())
    );
}

fn cmd_init(json_flag: bool, explicit_store: Option<PathBuf>) -> ExitCode {
    if let Some(path) = explicit_store.or_else(|| env::var("SUP_STORE").ok().map(PathBuf::from))
        && let Err(err) = SqliteStore::open(&path)
    {
        if json_flag {
            emit_envelope(&Envelope::err(
                "init",
                json!({"error": redact_secrets(&err.to_string())}),
            ));
        } else {
            eprintln!(
                "Failed to initialize store: {}",
                redact_secrets(&err.to_string())
            );
        }
        return ExitCode::from(EXIT_FAILED);
    }

    if json_flag {
        emit_envelope(&Envelope::ok(
            "init",
            json!({"status": "ready", "store": "sqlite", "telemetry": false}),
        ));
    } else {
        println!("Supremal initialized (local SQLite store, telemetry disabled).");
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_trunk(engine: &OfflineQueryEngine, json_flag: bool, fail_on_broken: bool) -> ExitCode {
    let data = engine.query_trunk();
    let exit = if fail_on_broken && data.health == "broken" {
        EXIT_FAILED
    } else {
        EXIT_OK
    };

    if json_flag {
        emit_envelope(&Envelope::ok("trunk", data));
    } else {
        println!(
            "Trunk: {} (host gate: {}, reason: {}, data age: {})",
            data.health, data.host_gate, data.reason, data.data_age.age_label
        );
        for check in &data.checks {
            println!(
                "  {}: {} [{}] ({})",
                check.name, check.verdict, check.basis, check.age_label
            );
        }
    }
    ExitCode::from(exit)
}

fn cmd_next(engine: &OfflineQueryEngine, json_flag: bool, limit: Option<usize>) -> ExitCode {
    let data = engine.query_next(limit);
    let hit_limit = data.partial;
    let exit = if hit_limit { EXIT_INCOMPLETE } else { EXIT_OK };

    if json_flag {
        let env = if hit_limit {
            Envelope::err("next", data)
        } else {
            Envelope::ok("next", data)
        };
        emit_envelope(&env);
    } else {
        println!(
            "Next steps: {} of {} open changes (partial: {}, data age: {}).",
            data.shown, data.total, data.partial, data.data_age.age_label
        );
        for item in &data.items {
            println!(
                "  {} -> {} ({}) [age: {}]",
                item.change_id, item.step, item.reason_code, item.age_label
            );
        }
    }
    ExitCode::from(exit)
}

pub(crate) fn why_arg_error(json_flag: bool, count: usize) -> ExitCode {
    if json_flag {
        let msg = if count == 0 {
            "missing change identifier"
        } else {
            "expected exactly one change identifier"
        };
        emit_envelope(&Envelope::err("why", json!({"error": msg})));
    } else {
        eprintln!("Usage: sup why <change> [--json]");
    }
    ExitCode::from(EXIT_USAGE)
}

fn cmd_why(engine: &OfflineQueryEngine, json_flag: bool, changes: &[String]) -> ExitCode {
    let [raw_change] = changes else {
        return why_arg_error(json_flag, changes.len());
    };

    let safe_change = redact_secrets(raw_change);
    if safe_change.is_empty() {
        return ExitCode::from(EXIT_UNREADABLE);
    }

    let data = engine.query_why(raw_change);
    if json_flag {
        emit_envelope(&Envelope::ok("why", data));
    } else {
        println!(
            "Change {}: {} ({} — {}, age: {}).",
            data.change, data.step, data.reason_code, data.message, data.age_label
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_incident(engine: &OfflineQueryEngine, json_flag: bool) -> ExitCode {
    let data = engine.query_incidents();
    if json_flag {
        emit_envelope(&Envelope::ok("incident", data));
    } else if data.open_incidents.is_empty() {
        println!(
            "Open incidents: none (data age: {}).",
            data.data_age.age_label
        );
    } else {
        println!(
            "Open incidents: {} (data age: {})",
            data.open_incidents.len(),
            data.data_age.age_label
        );
        for inc in &data.open_incidents {
            println!(
                "  {} [{}] {}:{} ({}) age: {}",
                inc.id,
                inc.attribution,
                inc.signature.check,
                inc.signature.kind,
                inc.signature.subject,
                inc.age_label
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_rehearse(
    engine: &OfflineQueryEngine,
    json_flag: bool,
    base: Option<&str>,
    heads: &[String],
) -> ExitCode {
    match engine.query_rehearse(base, heads) {
        Ok(data) => {
            let exit = if data.limit_hit {
                EXIT_INCOMPLETE
            } else {
                EXIT_OK
            };
            if json_flag {
                emit_envelope(&Envelope::ok("rehearse", data));
            } else {
                println!(
                    "Rehearsal (base {}): clean={}, covered={}, limit_hit={}, data age: {}",
                    data.base, data.clean, data.covered, data.limit_hit, data.data_age.age_label
                );
                for entry in &data.results {
                    println!(
                        "  {} -> {}",
                        entry.head,
                        if entry.clean { "clean" } else { "conflict" }
                    );
                }
            }
            ExitCode::from(exit)
        }
        Err(err) => {
            if json_flag {
                emit_envelope(&Envelope::err(
                    "rehearse",
                    json!({"error": redact_secrets(&err)}),
                ));
            } else {
                eprintln!("Rehearsal failed: {}", redact_secrets(&err));
            }
            ExitCode::from(EXIT_UNREADABLE)
        }
    }
}

fn cmd_doctor(engine: &OfflineQueryEngine, json_flag: bool) -> ExitCode {
    let mut data = engine.query_doctor();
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
    for warning in &warnings {
        data.findings.push(DoctorFindingView {
            check: "queue_pause".to_owned(),
            status: "warning".to_owned(),
            value: warning.clone(),
            next_step: next_step.to_owned(),
        });
    }
    let config = StorageConfig::load(&StorageConfig::data_root(
        SqliteStore::configured_path().as_deref(),
    ));
    let ok = config.is_ok();
    match &config {
        Ok(config) => {
            for status in config.role_statuses() {
                let authority = if status.authoritative {
                    "authoritative"
                } else {
                    "rebuildable"
                };
                data.findings.push(DoctorFindingView {
                    check: format!("storage_{}", status.role),
                    status: "ok".to_owned(),
                    value: format!("{} ({authority})", status.backend),
                    next_step: "none".to_owned(),
                });
                data.storage.push(DoctorStorageRoleView {
                    role: status.role.as_str().to_owned(),
                    backend: status.backend,
                    authoritative: status.authoritative,
                    guarantees: status.guarantees.iter().map(ToString::to_string).collect(),
                });
            }
        }
        Err(err) => {
            data.findings.push(DoctorFindingView {
                check: "storage_config".to_owned(),
                status: "error".to_owned(),
                value: redact_secrets(&err.to_string()),
                next_step: "check the Supremal storage configuration".to_owned(),
            });
        }
    }
    if json_flag {
        let env = if ok {
            Envelope::ok("doctor", data)
        } else {
            Envelope::err("doctor", data)
        };
        emit_envelope(&env);
    } else {
        println!(
            "Doctor (telemetry: off, endpoints contacted: none, data age: {})",
            data.data_age.age_label
        );
        for f in &data.findings {
            if f.check == "queue_pause" {
                println!("  WARNING: {} -> next: {}", f.value, f.next_step);
            } else {
                println!(
                    "  {}: {} ({}) -> next: {}",
                    f.check, f.status, f.value, f.next_step
                );
            }
        }
    }
    ExitCode::from(if ok { EXIT_OK } else { EXIT_FAILED })
}

fn cmd_report_landing(json_flag: bool) -> ExitCode {
    if json_flag {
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

fn cmd_mcp(engine: &OfflineQueryEngine) -> ExitCode {
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = mcp::serve_stdio(engine, stdin.lock(), stdout.lock()) {
        eprintln!("MCP server error: {err}");
        return ExitCode::from(EXIT_FAILED);
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_serve(engine: OfflineQueryEngine, bind: Option<&str>, token: Option<String>) -> ExitCode {
    let addr_str = bind.unwrap_or("127.0.0.1:8787");
    let Ok(addr) = addr_str.parse::<SocketAddr>() else {
        eprintln!("Invalid --bind address: {}", redact_secrets(addr_str));
        return ExitCode::from(EXIT_USAGE);
    };
    let server = match LoopbackServer::bind(addr, Arc::new(engine), token) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Failed to start loopback server: {err}");
            return ExitCode::from(EXIT_FAILED);
        }
    };
    println!(
        "Supremal offline server listening on http://{} (read-only loopback)",
        server.local_addr()
    );
    let _ = io::stdout().flush();
    server.serve_forever();
    ExitCode::from(EXIT_OK)
}

fn cmd_refuse_write(engine: &OfflineQueryEngine, operation: &str, json_flag: bool) -> ExitCode {
    let refusal = engine.refuse_offline_write(operation);
    if json_flag {
        emit_envelope(&Envelope::err("write", refusal));
    } else {
        eprintln!(
            "Refused ({}): {} (queued: false, data age: {})",
            refusal.code, refusal.reason, refusal.data_age.age_label
        );
    }
    ExitCode::from(EXIT_FAILED)
}
