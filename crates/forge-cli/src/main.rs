use std::env;
use std::process::ExitCode;

use forge_server::views::{self, redact_secrets};
use forge_store::StorageConfig;

mod auth;
mod browse;
mod budget;
mod claim;
mod classify;
mod cli;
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

use cli::{Commands, GlobalContext, NextArgs, ReportCommand, SuggestCommand, TrunkArgs, WhyArgs};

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

    let Ok(raw_args) = env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("Invalid argument: arguments must be valid UTF-8");
        return ExitCode::from(EXIT_USAGE);
    };

    let (parsed, global) = match cli::parse(&raw_args) {
        Ok(parsed) => parsed,
        Err(code) => return code,
    };

    if parsed.version {
        if parsed.command.is_some()
            || global.explicit_store().is_some()
            || global.explicit_data_dir().is_some()
        {
            eprintln!("Usage: {NAME} --version [--json]");
            return ExitCode::from(EXIT_USAGE);
        }
        if global.json {
            println!(r#"{{"name":"{NAME}","version":"{VERSION}"}}"#);
        } else {
            println!("{NAME} {VERSION}");
        }
        return ExitCode::from(EXIT_OK);
    }

    let Some(command) = parsed.command else {
        eprintln!("Usage: {NAME} [OPTIONS] <COMMAND>");
        return ExitCode::from(EXIT_USAGE);
    };

    match command {
        Commands::Auth(args) => auth::run(&args, &global),
        Commands::Browse(args) => browse::run(&args, &global),
        Commands::Budget(args) => budget::run(&args, &global),
        Commands::Classify(args) => classify::run(&args, &global),
        Commands::Fixture(args) => fixture::run(&args, &global),
        Commands::Mirror(args) => mirror::run(&args, &global),
        Commands::Profile(args) => profile::run(&args, &global),
        Commands::Stop(args) => stop::run(&args, &global),
        Commands::Resume => stop::resume(&global),
        Commands::Result(args) => result::run(&args, &global),
        Commands::Repo(args) => repo::run(&args, &global),
        Commands::Reproduce(args) => reproduce::run(&args, &global),
        Commands::Reviews(args) => review::run(&args, &global),
        Commands::RouteSim(args) => routing::run(&args, &global),
        Commands::Runner(args) => runner::run(&args, &global),
        Commands::Serve(args) => serve::run(&args, &global),
        Commands::Claim(args) => claim::run_claim(&args, &global),
        Commands::Claims => claim::run_claims(&global),
        Commands::Delegate(args) => claim::run_delegate(&args, &global),
        Commands::Heartbeat(args) => claim::run_heartbeat(&args, &global),
        Commands::Release(args) => claim::run_release(&args, &global),
        Commands::Takeover(args) => claim::run_takeover(&args, &global),
        Commands::Mcp(args) => claim::run_mcp(&args, &global),
        Commands::Packet(args) => packet::run(&args, &global),
        Commands::Diff(args) => diff::run(&args, &global),
        Commands::Export(args) => export::run_export(&args, &global),
        Commands::Restore(args) => export::run_restore(&args, &global),
        Commands::Backup(args) => export::run_backup(&args, &global),
        Commands::Refresh(args) => refresh::run(&args),
        Commands::Ui(args) => web::run(&args, &global),
        Commands::Init => {
            warn_on_startup_pause();
            cmd_init(global.json)
        }
        Commands::Trunk(args) => run_trunk(&args, &global),
        Commands::Next(args) => run_next(&args, &global),
        Commands::Why(args) => run_why(&args, &global),
        Commands::Incident => {
            warn_on_startup_pause();
            cmd_incident(global.json)
        }
        Commands::Doctor => cmd_doctor(&global),
        Commands::Rehearse(args) => {
            if args.repo.is_some()
                || args.trunk.is_some()
                || !args.heads.is_empty()
                || global.explicit_store().is_some()
                || args.max_heads.is_some()
                || args.timeout_secs.is_some()
                || args.landing_order
            {
                rehearsal::run_rehearse(&args, &global)
            } else {
                rehearse::run(global.json, args.input.as_deref())
            }
        }
        Commands::Suggest(args) => match args.command {
            SuggestCommand::Order { input } => {
                warn_on_startup_pause();
                suggest::run(global.json, input.as_deref())
            }
        },
        Commands::Report(args) => match args.command {
            ReportCommand::Landing => {
                warn_on_startup_pause();
                cmd_report_landing(global.json)
            }
        },
        Commands::Completions(args) => cli::run_completions(&args),
    }
}

fn run_trunk(args: &TrunkArgs, global: &GlobalContext) -> ExitCode {
    if args.limit.is_some() {
        eprintln!("--limit is only supported by next");
        return ExitCode::from(EXIT_USAGE);
    }
    let fail_on_broken = match args.fail_on.as_deref() {
        None => false,
        Some("broken") => true,
        Some(other) => {
            eprintln!("Unsupported --fail-on value: {}", redact_secrets(other));
            return ExitCode::from(EXIT_USAGE);
        }
    };
    warn_on_startup_pause();
    cmd_trunk(global.json, fail_on_broken)
}

fn run_next(args: &NextArgs, global: &GlobalContext) -> ExitCode {
    if args.fail_on.is_some() {
        eprintln!("--fail-on is only supported by trunk");
        return ExitCode::from(EXIT_USAGE);
    }
    if !args.heads.is_empty() {
        return rehearsal::run_next(args, global);
    }
    if args.repo.is_some()
        || args.trunk.is_some()
        || args.max_heads.is_some()
        || args.timeout_secs.is_some()
    {
        eprintln!("Usage: sup next [--limit N] [--head <REV>...] [--json]");
        return ExitCode::from(EXIT_USAGE);
    }
    let limit = match args.limit.as_deref() {
        None => None,
        Some(val) => match val.parse::<usize>() {
            Ok(n) if n > 0 => Some(n),
            _ => {
                eprintln!("Invalid --limit value: {}", redact_secrets(val));
                return ExitCode::from(EXIT_USAGE);
            }
        },
    };
    warn_on_startup_pause();
    cmd_next(global.json, limit)
}

fn run_why(args: &WhyArgs, global: &GlobalContext) -> ExitCode {
    if let Some(html) = args.html.as_deref()
        && (html.is_empty() || (html.starts_with('-') && html != "-"))
    {
        return why::usage();
    }
    if let Some(events) = args.events.as_deref()
        && (events.is_empty() || events.starts_with('-'))
    {
        return why::usage();
    }
    let changes: Vec<&str> = args.changes.iter().map(String::as_str).collect();
    if !changes.is_empty() {
        warn_on_startup_pause();
    }
    if args.events.is_some() || args.html.is_some() {
        why::run(
            global.json,
            &changes,
            args.events.as_deref(),
            args.html.as_deref(),
        )
    } else {
        cmd_why(global.json, &changes)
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

fn cmd_doctor(global: &GlobalContext) -> ExitCode {
    let data_root = global.data_dir();
    let config = StorageConfig::load(&data_root);
    let backup = forge_store::backup::BackupState::load_optional(&data_root);
    let response = views::doctor(forge_store::queue_pause_warnings(), config.as_ref(), backup);
    if global.json {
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
