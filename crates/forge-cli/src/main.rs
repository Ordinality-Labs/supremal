use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_server::views::{self, DoctorSetup, redact_secrets};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

mod auth;
mod bootstrap;
mod browse;
mod budget;
mod claim;
mod classify;
mod commands;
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

pub(crate) use bootstrap::{DEFAULT_STORE_PATH, emit_json, write_stdout_line};

const SCHEMA: &str = "ordinality.forge.v1";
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
    if args.is_empty()
        || matches!(args.as_slice(), [flag] if matches!(flag.as_str(), "--help" | "-h" | "help"))
    {
        commands::print_top_level_help(NAME);
        return ExitCode::from(EXIT_OK);
    }
    if let [cmd, target] = args.as_slice() {
        if cmd == "help" {
            return match commands::find(target) {
                Some(spec) => {
                    commands::print_command_help(spec);
                    ExitCode::from(EXIT_OK)
                }
                None => {
                    eprintln!("Unknown command: {}", redact_secrets(target));
                    ExitCode::from(EXIT_USAGE)
                }
            };
        }
        if matches!(target.as_str(), "--help" | "-h")
            && let Some(spec) = commands::find(cmd)
        {
            commands::print_command_help(spec);
            return ExitCode::from(EXIT_OK);
        }
    }

    match args[0].as_str() {
        "auth" => return auth::run(&args[1..]),
        "browse" => return browse::run(&args[1..]),
        "budget" => return budget::run(&args[1..]),
        "classify" => return classify::run(&args[1..]),
        "fixture" => return fixture::run(&args[1..]),
        "mirror" => return mirror::run(&args[1..]),
        "profile" => return profile::run(&args[1..]),
        "stop" => return stop::run(&args[1..]),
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
                    eprintln!("Usage: {NAME} --version [--json]");
                    return ExitCode::from(EXIT_FAILED);
                }
            }
        }
        match (version, json) {
            (true, true) => {
                write_stdout_line(&format!(r#"{{"name":"{NAME}","version":"{VERSION}"}}"#))
            }
            (true, false) => write_stdout_line(&format!("{NAME} {VERSION}")),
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
    let mut store: Option<&str> = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            flag @ ("--store" | "--db") if matches!(command, "init" | "doctor") => {
                let Some(path) = rest
                    .get(i + 1)
                    .filter(|path| !path.is_empty() && !path.starts_with('-'))
                else {
                    eprintln!("Missing value for {flag}");
                    return ExitCode::from(EXIT_USAGE);
                };
                if store.replace(path.as_str()).is_some() {
                    eprintln!("Duplicate store option: {flag}");
                    return ExitCode::from(EXIT_USAGE);
                }
                i += 1;
            }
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
        "init" => cmd_init(json, store.map(Path::new)),
        "trunk" => cmd_trunk(json, fail_on_broken),
        "next" => cmd_next(json, limit),
        "why" if events.is_some() || html.is_some() => why::run(json, &positional, events, html),
        "why" => cmd_why(json, &positional),
        "incident" => cmd_incident(json),
        "doctor" => cmd_doctor(json, store.map(Path::new)),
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
            | "--store"
            | "--max-heads"
            | "--timeout-secs"
            | "--landing-order"
            | "--include-remotes"
            | "--remote"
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

fn git_repo_root() -> Option<PathBuf> {
    let output = forge_git::safe_git_command(None, &["rev-parse", "--show-toplevel"], None, false)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

const STARTER_REPO_CONFIG: &str = "{\n  \"derived_files\": [],\n  \"trunk_checks\": []\n}\n";

fn cmd_init(json: bool, explicit_store: Option<&Path>) -> ExitCode {
    let store_path = bootstrap::resolve_store_path(explicit_store);
    let store_existed = store_path.exists();
    if let Err(err) = SqliteStore::open(&store_path) {
        let error = redact_secrets(&err.to_string());
        if json {
            emit_json("init", false, &json!({ "error": error }).to_string());
        } else {
            eprintln!("Could not initialize Supremal store: {error}");
        }
        return ExitCode::from(EXIT_FAILED);
    }

    let mut config_path: Option<PathBuf> = None;
    let mut config_created = false;
    if let Some(repo_root) = git_repo_root() {
        let target = repo_root.join(".supremal.json");
        if target.exists() {
            config_path = Some(target);
        } else {
            match fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&target)
                .and_then(|mut file| {
                    std::io::Write::write_all(&mut file, STARTER_REPO_CONFIG.as_bytes())
                }) {
                Ok(()) => {
                    config_path = Some(target);
                    config_created = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    config_path = Some(target);
                }
                Err(err) => {
                    let error = redact_secrets(&err.to_string());
                    if json {
                        emit_json("init", false, &json!({ "error": error }).to_string());
                    } else {
                        eprintln!("Could not write starter .supremal.json: {error}");
                    }
                    return ExitCode::from(EXIT_FAILED);
                }
            }
        }
    }

    if json {
        let data = json!({
            "status": "ready",
            "store": "sqlite",
            "store_path": store_path.display().to_string(),
            "store_created": !store_existed,
            "config_path": config_path.as_ref().map(|p| p.display().to_string()),
            "config_created": config_created,
            "telemetry": false,
        });
        emit_json("init", true, &data.to_string());
    } else {
        write_stdout_line(&format!(
            "Supremal initialized (SQLite store: {}, telemetry disabled).",
            store_path.display()
        ));
        if let Some(path) = config_path {
            if config_created {
                write_stdout_line(&format!("Created starter config at {}.", path.display()));
            } else {
                write_stdout_line(&format!("Kept existing config at {}.", path.display()));
            }
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_trunk(json: bool, fail_on_broken: bool) -> ExitCode {
    let response = views::trunk();
    let health = response["data"]["health"].as_str().expect("trunk health");
    let host_gate = response["data"]["host_gate"].as_str().expect("host gate");
    if json {
        write_stdout_line(&response.to_string());
    } else {
        write_stdout_line(&format!(
            "Trunk: {health} (host gate: {host_gate}, reason: no observations yet)"
        ));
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
        write_stdout_line(&response.to_string());
    } else {
        write_stdout_line(&format!(
            "Next steps: {} of {} open changes (partial: {}).",
            data["shown"], data["total"], data["partial"]
        ));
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
        write_stdout_line(&views::why(raw_change).to_string());
    } else {
        write_stdout_line(&format!(
            "Change {}: unknown (data_missing_or_stale — no observations recorded yet).",
            redact_secrets(raw_change)
        ));
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_incident(json: bool) -> ExitCode {
    if json {
        write_stdout_line(&views::incidents().to_string());
    } else {
        write_stdout_line("Open incidents: none.");
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_doctor(json: bool, explicit_store: Option<&Path>) -> ExitCode {
    let store_path = bootstrap::resolve_store_path(explicit_store);
    let configured_or_explicit = explicit_store
        .map(Path::to_path_buf)
        .or_else(SqliteStore::configured_path);
    let data_root = StorageConfig::data_root(configured_or_explicit.as_deref());
    let config = StorageConfig::load(&data_root);
    let backup = forge_store::backup::BackupState::load_optional(&data_root);
    let warnings = if let Some(explicit) = explicit_store {
        if explicit.exists() {
            SqliteStore::open_readonly(explicit).and_then(|s| s.queue_pause_warnings())
        } else {
            Ok(Vec::new())
        }
    } else {
        forge_store::queue_pause_warnings()
    };
    let setup = DoctorSetup::inspect(&store_path);
    let response = views::doctor(warnings, config.as_ref(), backup, &setup);
    if json {
        write_stdout_line(&response.to_string());
    } else {
        write_stdout_line("Doctor (telemetry: off, endpoints contacted: none)");
        for finding in response["data"]["findings"]
            .as_array()
            .expect("doctor findings")
        {
            let field = |key: &str| finding[key].as_str().expect("doctor finding field");
            if field("status") == "warning" {
                write_stdout_line(&format!(
                    "  WARNING: {} -> next: {}",
                    field("value"),
                    field("next_step")
                ));
            } else {
                write_stdout_line(&format!(
                    "  {}: {} ({}) -> next: {}",
                    field("check"),
                    field("status"),
                    field("value"),
                    field("next_step")
                ));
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
        write_stdout_line("Landing report: no observations recorded yet.");
        write_stdout_line("  largest_cause: none");
        write_stdout_line(
            "  caveat: Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.",
        );
        write_stdout_line(
            "  limits: agent start time unknown; commit times stand in for push times; review timing unmeasured when absent.",
        );
    }
    ExitCode::from(EXIT_OK)
}
