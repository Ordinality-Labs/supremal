use std::env;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_connect::SystemCredentialStore;
use forge_server::views::{self, redact_secrets};
use forge_server::{AccountJobRegistry, DEFAULT_SHUTDOWN_TIMEOUT, disconnect_account};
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
    let mut store_path: Option<PathBuf> = None;
    let mut input = None;
    let mut events = None;
    let mut html = None;
    let mut positional: Vec<&str> = Vec::new();

    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--json" => json = true,
            "--store" => {
                if command != "account" {
                    eprintln!("--store is only supported by account");
                    return ExitCode::from(EXIT_USAGE);
                }
                let Some(val) = rest.get(i + 1) else {
                    eprintln!("Missing value for --store");
                    return ExitCode::from(EXIT_USAGE);
                };
                store_path = Some(PathBuf::from(val));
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
        "account" => cmd_account(NAME, json, store_path.as_deref(), &positional),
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

fn cmd_account(
    bin_name: &str,
    json: bool,
    store_override: Option<&Path>,
    positional: &[&str],
) -> ExitCode {
    let [subcommand, account_selector] = positional else {
        if json {
            emit_json(
                "account disconnect",
                false,
                r#"{"error":"usage: sup account disconnect <account> [--store <path>] [--json]"}"#,
            );
        } else {
            eprintln!("Usage: {bin_name} account disconnect <account> [--store <path>] [--json]");
        }
        return ExitCode::from(EXIT_USAGE);
    };
    if *subcommand != "disconnect" {
        if json {
            emit_json(
                "account disconnect",
                false,
                r#"{"error":"unsupported account subcommand; expected disconnect"}"#,
            );
        } else {
            eprintln!("Usage: {bin_name} account disconnect <account> [--store <path>] [--json]");
        }
        return ExitCode::from(EXIT_USAGE);
    }

    let db_path = store_override
        .map(Path::to_path_buf)
        .or_else(|| env::var_os("SUPREMAL_STORE").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(".supremal/forge.db"));

    let mut store = match SqliteStore::open(&db_path) {
        Ok(store) => store,
        Err(err) => {
            let safe_err = redact_secrets(&err.to_string());
            if json {
                emit_json(
                    "account disconnect",
                    false,
                    &format!(r#"{{"error":"{}"}}"#, json_escape(&safe_err)),
                );
            } else {
                eprintln!("Error opening store: {safe_err}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };

    let now_ms = store
        .list_observations()
        .ok()
        .and_then(|obs| obs.last().map(|o| o.observed_at_ms.saturating_add(1)))
        .unwrap_or(1);

    let mut jobs = AccountJobRegistry::new();
    let credentials = SystemCredentialStore::default();
    match disconnect_account(
        &mut store,
        &mut jobs,
        &credentials,
        account_selector,
        now_ms,
        DEFAULT_SHUTDOWN_TIMEOUT,
    ) {
        Ok(summary) => {
            let canonical = json_escape(&redact_secrets(&summary.account.canonical_id()));
            let provider = json_escape(&redact_secrets(&summary.account.provider));
            let instance = json_escape(&redact_secrets(&summary.account.instance));
            let user_id = json_escape(&redact_secrets(&summary.account.user_id));
            let state = summary.state.as_str();
            if json {
                emit_json(
                    "account disconnect",
                    true,
                    &format!(
                        r#"{{"account":"{canonical}","provider":"{provider}","instance":"{instance}","user_id":"{user_id}","state":"{state}","disconnected_at_ms":{},"stopped_jobs":{},"timed_out_jobs":{},"revoked_grants":{},"removed_credentials":{},"cli_login_detached":{},"hidden_private_cache_records":{}}}"#,
                        summary.disconnected_at_ms,
                        summary.stopped_jobs,
                        summary.timed_out_jobs,
                        summary.revoked_grants,
                        summary.removed_credentials,
                        summary.cli_login_detached,
                        summary.hidden_private_cache_records,
                    ),
                );
            } else {
                println!(
                    "Disconnected account {} (state: {state})",
                    redact_secrets(&summary.account.canonical_id())
                );
                println!("  stopped_jobs: {}", summary.stopped_jobs);
                println!("  revoked_grants: {}", summary.revoked_grants);
                println!("  removed_credentials: {}", summary.removed_credentials);
                println!("  cli_login_detached: {}", summary.cli_login_detached);
                println!(
                    "  hidden_private_cache_records: {}",
                    summary.hidden_private_cache_records
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let safe_err = redact_secrets(&err.to_string());
            if json {
                emit_json(
                    "account disconnect",
                    false,
                    &format!(r#"{{"error":"{}"}}"#, json_escape(&safe_err)),
                );
            } else {
                eprintln!("Error: {safe_err}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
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
