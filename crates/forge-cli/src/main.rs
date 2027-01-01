use std::env;
use std::process::ExitCode;

use forge_server::views::{self, redact_secrets};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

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

const NAME: &str = env!("CARGO_BIN_NAME");
const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_STORE_PATH: &str = ".supremal/supremal.db";
const EXIT_OK: u8 = 0;
const EXIT_FAILED: u8 = 1;
const EXIT_INCOMPLETE: u8 = 2;
const EXIT_USAGE: u8 = 64;
const EXIT_UNREADABLE: u8 = 74;

type CommandHandler = fn(&str, &[String]) -> ExitCode;

const COMMANDS: &[(&str, CommandHandler)] = &[
    ("auth", |_, rest| auth::run(rest)),
    ("backup", export::run),
    ("browse", |_, rest| browse::run(rest)),
    ("budget", |_, rest| budget::run(rest)),
    ("claim", claim::run),
    ("claims", claim::run),
    ("classify", |_, rest| classify::run(rest)),
    ("delegate", claim::run),
    ("diff", |_, rest| diff::run(rest)),
    ("doctor", |_, rest| run_doctor(rest)),
    ("export", export::run),
    ("fixture", |_, rest| fixture::run(rest)),
    ("heartbeat", claim::run),
    ("incident", |_, rest| run_incident(rest)),
    ("init", |_, rest| run_init(rest)),
    ("mcp", claim::run),
    ("mirror", |_, rest| mirror::run(rest)),
    ("next", |_, rest| run_next(rest)),
    ("packet", |_, rest| packet::run(rest)),
    ("profile", |_, rest| profile::run(rest)),
    ("refresh", |_, rest| refresh::run(rest)),
    ("rehearse", |_, rest| run_rehearse(rest)),
    ("release", claim::run),
    ("repo", |_, rest| repo::run(rest)),
    ("report", |_, rest| run_report(rest)),
    ("reproduce", |_, rest| reproduce::run(rest)),
    ("restore", export::run),
    ("result", |_, rest| result::run(rest)),
    ("resume", |_, rest| stop::resume(rest)),
    ("reviews", |_, rest| review::run(rest)),
    ("route-sim", |_, rest| routing::run(rest)),
    ("runner", |_, rest| runner::run(rest)),
    ("serve", |_, rest| serve::run(rest)),
    ("stop", |_, rest| stop::run(rest)),
    ("suggest", |_, rest| run_suggest(rest)),
    ("takeover", claim::run),
    ("trunk", |_, rest| run_trunk(rest)),
    ("ui", |_, rest| web::run(rest)),
    ("why", |_, rest| run_why(rest)),
];

fn main() -> ExitCode {
    let Ok(args) = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("Invalid argument: arguments must be valid UTF-8");
        return ExitCode::from(EXIT_USAGE);
    };
    let Some((command, rest)) = args.split_first() else {
        println!("Usage: {NAME} --version [--json]");
        return ExitCode::from(EXIT_OK);
    };
    if matches!(command.as_str(), "--version" | "--json") {
        return cmd_version(&args);
    }
    if let Some((_, handler)) = COMMANDS.iter().find(|(name, _)| *name == command.as_str()) {
        return handler(command, rest);
    }
    if args.iter().any(|arg| arg == "--version") {
        return cmd_version(&args);
    }
    eprintln!("Unknown command: {}", redact_secrets(command));
    ExitCode::from(EXIT_USAGE)
}

fn cmd_version(args: &[String]) -> ExitCode {
    let mut version = false;
    let mut json = false;
    for arg in args {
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
    ExitCode::from(EXIT_OK)
}

fn reject_common_flag(flag: &str) -> ExitCode {
    match flag {
        "--fail-on" => {
            eprintln!("--fail-on is only supported by trunk");
            ExitCode::from(EXIT_USAGE)
        }
        "--limit" => {
            eprintln!("--limit is only supported by next");
            ExitCode::from(EXIT_USAGE)
        }
        _ => {
            eprintln!("Usage: {NAME} --version [--json]");
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn parse_json_and_positionals(rest: &[String]) -> Result<(bool, Vec<&str>), ExitCode> {
    let mut json = false;
    let mut positional = Vec::new();
    for arg in rest {
        match arg.as_str() {
            "--json" => json = true,
            other if other.starts_with('-') => return Err(reject_common_flag(other)),
            other => positional.push(other),
        }
    }
    Ok((json, positional))
}

fn run_init(rest: &[String]) -> ExitCode {
    let Ok((json, _)) = parse_json_and_positionals(rest) else {
        return parse_json_and_positionals(rest).unwrap_err();
    };
    warn_on_startup_pause();
    cmd_init(json)
}

fn run_trunk(rest: &[String]) -> ExitCode {
    let mut json = false;
    let mut fail_on_broken = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--fail-on" => {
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
            other if other.starts_with('-') => return reject_common_flag(other),
            _ => {}
        }
        i += 1;
    }
    warn_on_startup_pause();
    cmd_trunk(json, fail_on_broken)
}

fn run_next(rest: &[String]) -> ExitCode {
    if rest.iter().any(|arg| arg == "--head") {
        return rehearsal::run("next", rest);
    }
    let mut json = false;
    let mut limit = None;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--limit" => {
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
            other if other.starts_with('-') => return reject_common_flag(other),
            _ => {}
        }
        i += 1;
    }
    warn_on_startup_pause();
    cmd_next(json, limit)
}

fn run_why(rest: &[String]) -> ExitCode {
    let mut json = false;
    let mut events = None;
    let mut html = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            flag @ ("--events" | "--html") => {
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
            other if other.starts_with('-') => return reject_common_flag(other),
            other => positional.push(other),
        }
        i += 1;
    }
    if !positional.is_empty() {
        warn_on_startup_pause();
    }
    if events.is_some() || html.is_some() {
        why::run(json, &positional, events, html)
    } else {
        cmd_why(json, &positional)
    }
}

fn run_incident(rest: &[String]) -> ExitCode {
    let (json, _) = match parse_json_and_positionals(rest) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    warn_on_startup_pause();
    cmd_incident(json)
}

fn run_doctor(rest: &[String]) -> ExitCode {
    let (json, _) = match parse_json_and_positionals(rest) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    cmd_doctor(json)
}

fn parse_input_command(
    rest: &[String],
    usage: fn() -> ExitCode,
) -> Result<(bool, Option<&str>, Vec<&str>), ExitCode> {
    let mut json = false;
    let mut input = None;
    let mut positional = Vec::new();
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--input" if input.is_none() => {
                let Some(path) = rest.get(i + 1).filter(|path| !path.starts_with('-')) else {
                    return Err(usage());
                };
                input = Some(path.as_str());
                i += 1;
            }
            "--input" => return Err(usage()),
            "--fail-on" | "--limit" => return Err(reject_common_flag(rest[i].as_str())),
            other if other.starts_with('-') => return Err(usage()),
            other => positional.push(other),
        }
        i += 1;
    }
    Ok((json, input, positional))
}

fn run_rehearse(rest: &[String]) -> ExitCode {
    if rest.iter().any(|arg| is_git_rehearsal_arg(arg)) {
        return rehearsal::run("rehearse", rest);
    }
    let (json, input, positional) = match parse_input_command(rest, rehearse::usage) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    if positional.is_empty() {
        rehearse::run(json, input)
    } else {
        rehearse::usage()
    }
}

fn run_suggest(rest: &[String]) -> ExitCode {
    let (json, input, positional) = match parse_input_command(rest, suggest::usage) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    if positional == ["order"] {
        warn_on_startup_pause();
        suggest::run(json, input)
    } else {
        suggest::usage()
    }
}

fn run_report(rest: &[String]) -> ExitCode {
    let (json, positional) = match parse_json_and_positionals(rest) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };
    if positional == ["landing"] {
        warn_on_startup_pause();
        cmd_report_landing(json)
    } else {
        eprintln!("Usage: {NAME} report landing [--json]");
        ExitCode::from(EXIT_USAGE)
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

fn cmd_init(json: bool) -> ExitCode {
    if json {
        println!(
            "{}",
            views::envelope(
                "init",
                true,
                json!({"status": "ready", "store": "sqlite", "telemetry": false}),
            )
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
            let error = if changes.is_empty() {
                "missing change identifier"
            } else {
                "expected exactly one change identifier"
            };
            println!("{}", views::envelope("why", false, json!({"error": error})));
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
        println!("{}", views::landing_report());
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
