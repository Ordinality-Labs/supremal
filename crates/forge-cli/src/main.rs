use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use forge_server::views::{self, redact_secrets};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

mod auth;
mod browse;
mod budget;
mod claim;
mod classify;
mod context;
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
    let mut repo = None;
    let mut store = None;
    let mut trunk = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            flag @ ("--repo" | "--store" | "--trunk")
                if (flag != "--trunk" && matches!(command, "init" | "suggest" | "why"))
                    || (flag == "--trunk" && command == "init") =>
            {
                let target = match flag {
                    "--repo" => &mut repo,
                    "--store" => &mut store,
                    _ => &mut trunk,
                };
                let Some(val) = rest
                    .get(i + 1)
                    .filter(|val| !val.is_empty() && !val.starts_with('-'))
                else {
                    return match command {
                        "suggest" => suggest::usage(),
                        "why" => why::usage(),
                        _ => {
                            eprintln!(
                                "Usage: sup init [--repo PATH] [--store PATH] [--trunk REV] [--json]"
                            );
                            ExitCode::from(EXIT_USAGE)
                        }
                    };
                };
                if target.replace(val.as_str()).is_some() {
                    return match command {
                        "suggest" => suggest::usage(),
                        "why" => why::usage(),
                        _ => {
                            eprintln!(
                                "Usage: sup init [--repo PATH] [--store PATH] [--trunk REV] [--json]"
                            );
                            ExitCode::from(EXIT_USAGE)
                        }
                    };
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
        "init" if positional.is_empty() => cmd_init(json, repo, store, trunk),
        "init" => {
            eprintln!("Usage: sup init [--repo PATH] [--store PATH] [--trunk REV] [--json]");
            ExitCode::from(EXIT_USAGE)
        }
        "trunk" => cmd_trunk(json, fail_on_broken),
        "next" => cmd_next(json, limit),
        "why" => why::run(json, &positional, events, html, repo, store),
        "incident" => cmd_incident(json),
        "doctor" => cmd_doctor(json),
        "rehearse" if positional.is_empty() => rehearse::run(json, input),
        "rehearse" => rehearse::usage(),
        "suggest" if positional == ["order"] => suggest::run(json, input, repo, store),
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

fn cmd_init(
    json_output: bool,
    repo: Option<&str>,
    store: Option<&str>,
    trunk_override: Option<&str>,
) -> ExitCode {
    let resolved = match context::RepoContext::resolve(repo.map(Path::new), store.map(Path::new)) {
        Ok(ctx) => ctx,
        Err(error) => {
            let error = redact_secrets(&error);
            if json_output {
                emit_json("init", false, &json!({ "error": error }).to_string());
            } else {
                eprintln!("sup init: {error}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
    };

    let already_initialized = resolved.store_path.exists()
        || resolved.storage_config_path.exists()
        || resolved.repo_config_path.exists();

    if let Err(error) = fs::create_dir_all(&resolved.data_dir) {
        let message = redact_secrets(&format!("cannot create data directory: {error}"));
        if json_output {
            emit_json("init", false, &json!({ "error": message }).to_string());
        } else {
            eprintln!("sup init: {message}");
        }
        return ExitCode::from(EXIT_FAILED);
    }

    if let Err(error) = SqliteStore::open(&resolved.store_path) {
        let message = redact_secrets(&format!("cannot initialize SQLite store: {error}"));
        if json_output {
            emit_json("init", false, &json!({ "error": message }).to_string());
        } else {
            eprintln!("sup init: {message}");
        }
        return ExitCode::from(EXIT_FAILED);
    }

    let storage_config_created = if env::var_os("SUPREMAL_STORAGE_CONFIG")
        .filter(|v| !v.is_empty())
        .is_some()
        || resolved.storage_config_path.exists()
    {
        if let Err(error) = StorageConfig::load(&resolved.data_dir) {
            let message = redact_secrets(&format!("invalid storage configuration: {error}"));
            if json_output {
                emit_json("init", false, &json!({ "error": message }).to_string());
            } else {
                eprintln!("sup init: {message}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
        false
    } else {
        let config = StorageConfig::local_defaults();
        if let Err(error) = config.validate() {
            let message = redact_secrets(&format!("invalid default storage config: {error}"));
            if json_output {
                emit_json("init", false, &json!({ "error": message }).to_string());
            } else {
                eprintln!("sup init: {message}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
        let rendered = match serde_json::to_string_pretty(&config.to_json_value()) {
            Ok(rendered) => rendered,
            Err(error) => {
                let message = redact_secrets(&format!("cannot serialize storage config: {error}"));
                if json_output {
                    emit_json("init", false, &json!({ "error": message }).to_string());
                } else {
                    eprintln!("sup init: {message}");
                }
                return ExitCode::from(EXIT_FAILED);
            }
        };
        if let Err(error) = fs::write(&resolved.storage_config_path, format!("{rendered}\n")) {
            let message = redact_secrets(&format!("cannot write storage config: {error}"));
            if json_output {
                emit_json("init", false, &json!({ "error": message }).to_string());
            } else {
                eprintln!("sup init: {message}");
            }
            return ExitCode::from(EXIT_FAILED);
        }
        true
    };

    if let Err(error) = resolved.write_repo_defaults_if_absent(trunk_override) {
        let message = redact_secrets(&error);
        if json_output {
            emit_json("init", false, &json!({ "error": message }).to_string());
        } else {
            eprintln!("sup init: {message}");
        }
        return ExitCode::from(EXIT_FAILED);
    }

    let effective_trunk = trunk_override
        .map(str::to_owned)
        .or_else(|| resolved.default_trunk.clone());

    if json_output {
        let data = json!({
            "status": "ready",
            "already_initialized": already_initialized,
            "store": "sqlite",
            "telemetry": false,
            "vcs": resolved.vcs.as_str(),
            "repo_root": resolved.repo_root.as_ref().map(|p| redact_secrets(&p.to_string_lossy())),
            "default_trunk": effective_trunk.as_deref().map(redact_secrets),
            "head_commit": resolved.head_commit,
            "data_dir": redact_secrets(&resolved.data_dir.to_string_lossy()),
            "store_path": redact_secrets(&resolved.store_path.to_string_lossy()),
            "storage_config": redact_secrets(&resolved.storage_config_path.to_string_lossy()),
            "storage_config_created": storage_config_created,
            "repo_config": redact_secrets(&resolved.repo_config_path.to_string_lossy()),
        });
        emit_json("init", true, &data.to_string());
    } else {
        let heading = if already_initialized {
            "Supremal already initialized (local SQLite store, telemetry disabled)."
        } else {
            "Supremal initialized (local SQLite store, telemetry disabled)."
        };
        println!("{heading}");
        if let Some(root) = &resolved.repo_root {
            println!(
                "  repository: {} ({})",
                redact_secrets(&root.to_string_lossy()),
                resolved.vcs.as_str()
            );
        }
        if let Some(trunk) = &effective_trunk {
            println!("  trunk: {}", redact_secrets(trunk));
        }
        println!(
            "  store: {}",
            redact_secrets(&resolved.store_path.to_string_lossy())
        );
        println!(
            "  storage config: {}",
            redact_secrets(&resolved.storage_config_path.to_string_lossy())
        );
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
