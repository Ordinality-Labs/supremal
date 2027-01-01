use std::env;
use std::process::ExitCode;

use forge_cli::TopLevelCommand;
use forge_server::views::{self, redact_secrets};
use forge_store::{SqliteStore, StorageConfig};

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

    let parsed = TopLevelCommand::parse(args[0].as_str());
    if let Some(cmd) = parsed {
        match cmd {
            TopLevelCommand::Auth => return auth::run(&args[1..]),
            TopLevelCommand::Browse => return browse::run(&args[1..]),
            TopLevelCommand::Budget => return budget::run(&args[1..]),
            TopLevelCommand::Classify => return classify::run(&args[1..]),
            TopLevelCommand::Fixture => return fixture::run(&args[1..]),
            TopLevelCommand::Mirror => return mirror::run(&args[1..]),
            TopLevelCommand::Profile => return profile::run(&args[1..]),
            TopLevelCommand::Stop => return stop::run(&args[1..]),
            TopLevelCommand::Resume => return stop::resume(&args[1..]),
            TopLevelCommand::Result => return result::run(&args[1..]),
            TopLevelCommand::Repo => return repo::run(&args[1..]),
            TopLevelCommand::Reproduce => return reproduce::run(&args[1..]),
            TopLevelCommand::Reviews => return review::run(&args[1..]),
            TopLevelCommand::RouteSim => return routing::run(&args[1..]),
            TopLevelCommand::Runner => return runner::run(&args[1..]),
            _ => {}
        }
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
    if let Some(cmd) = parsed {
        match cmd {
            TopLevelCommand::Serve => return serve::run(rest),
            TopLevelCommand::Claim
            | TopLevelCommand::Claims
            | TopLevelCommand::Delegate
            | TopLevelCommand::Heartbeat
            | TopLevelCommand::Release
            | TopLevelCommand::Takeover
            | TopLevelCommand::Mcp => return claim::run(cmd.as_str(), rest),
            TopLevelCommand::Packet => return packet::run(rest),
            TopLevelCommand::Diff => return diff::run(rest),
            TopLevelCommand::Export | TopLevelCommand::Restore | TopLevelCommand::Backup => {
                return export::run(cmd.as_str(), rest);
            }
            TopLevelCommand::Refresh => return refresh::run(rest),
            TopLevelCommand::Ui => return web::run(rest),
            TopLevelCommand::Rehearse if rest.iter().any(|arg| is_git_rehearsal_arg(arg)) => {
                return rehearsal::run(cmd.as_str(), rest);
            }
            TopLevelCommand::Next if rest.iter().any(|arg| arg == "--head") => {
                return rehearsal::run(cmd.as_str(), rest);
            }
            _ => {}
        }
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

    if matches!(
        parsed,
        Some(
            TopLevelCommand::Init
                | TopLevelCommand::Trunk
                | TopLevelCommand::Next
                | TopLevelCommand::Incident
        )
    ) || (parsed == Some(TopLevelCommand::Why) && !positional.is_empty())
        || (parsed == Some(TopLevelCommand::Suggest) && positional == ["order"])
        || (parsed == Some(TopLevelCommand::Report) && positional == ["landing"])
    {
        warn_on_startup_pause();
    }

    match parsed {
        Some(TopLevelCommand::Init) => cmd_init(json),
        Some(TopLevelCommand::Trunk) => cmd_trunk(json, fail_on_broken),
        Some(TopLevelCommand::Next) => cmd_next(json, limit),
        Some(TopLevelCommand::Why) if events.is_some() || html.is_some() => {
            why::run(json, &positional, events, html)
        }
        Some(TopLevelCommand::Why) => cmd_why(json, &positional),
        Some(TopLevelCommand::Incident) => cmd_incident(json),
        Some(TopLevelCommand::Doctor) => cmd_doctor(json),
        Some(TopLevelCommand::Rehearse) if positional.is_empty() => rehearse::run(json, input),
        Some(TopLevelCommand::Rehearse) => rehearse::usage(),
        Some(TopLevelCommand::Suggest) if positional == ["order"] => suggest::run(json, input),
        Some(TopLevelCommand::Suggest) => suggest::usage(),
        Some(TopLevelCommand::Report) if positional == ["landing"] => cmd_report_landing(json),
        Some(TopLevelCommand::Report) => {
            eprintln!("Usage: {NAME} report landing [--json]");
            ExitCode::from(EXIT_USAGE)
        }
        Some(
            TopLevelCommand::Auth
            | TopLevelCommand::Backup
            | TopLevelCommand::Browse
            | TopLevelCommand::Budget
            | TopLevelCommand::Claim
            | TopLevelCommand::Claims
            | TopLevelCommand::Classify
            | TopLevelCommand::Delegate
            | TopLevelCommand::Diff
            | TopLevelCommand::Export
            | TopLevelCommand::Fixture
            | TopLevelCommand::Heartbeat
            | TopLevelCommand::Mcp
            | TopLevelCommand::Mirror
            | TopLevelCommand::Packet
            | TopLevelCommand::Profile
            | TopLevelCommand::Refresh
            | TopLevelCommand::Release
            | TopLevelCommand::Repo
            | TopLevelCommand::Reproduce
            | TopLevelCommand::Restore
            | TopLevelCommand::Result
            | TopLevelCommand::Resume
            | TopLevelCommand::Reviews
            | TopLevelCommand::RouteSim
            | TopLevelCommand::Runner
            | TopLevelCommand::Serve
            | TopLevelCommand::Stop
            | TopLevelCommand::Takeover
            | TopLevelCommand::Ui,
        ) => unreachable!("top-level command was dispatched earlier"),
        None => {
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
