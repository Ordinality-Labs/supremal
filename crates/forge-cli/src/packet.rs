use std::fs;
use std::path::Path;
use std::process::ExitCode;

use forge_server::packet::{input_supplies_all_required_fields, packet_json_with_sources};
use forge_server::why::WhyReplay;
use forge_store::SqliteStore;

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut args = args.iter().map(String::as_str);
    let mut target = None;
    let mut input = None;
    let mut store_path = None;
    let mut events_path = None;
    let mut max = None;
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg {
            "--json" => json = true,
            "--input" if input.is_none() => {
                input = args
                    .next()
                    .filter(|path| !path.is_empty() && !path.starts_with('-'));
                if input.is_none() {
                    return usage();
                }
            }
            "--store" if store_path.is_none() => {
                store_path = args
                    .next()
                    .filter(|path| !path.is_empty() && !path.starts_with('-'));
                if store_path.is_none() {
                    return usage();
                }
            }
            "--events" if events_path.is_none() => {
                events_path = args
                    .next()
                    .filter(|path| !path.is_empty() && !path.starts_with('-'));
                if events_path.is_none() {
                    return usage();
                }
            }
            "--max-log-bytes" if max.is_none() => {
                max = args.next().and_then(|value| value.parse().ok());
                if max.is_none() {
                    return usage();
                }
            }
            id if !id.is_empty() && !id.starts_with('-') && target.is_none() => target = Some(id),
            _ => return usage(),
        }
    }
    let Some(target) = target else {
        return usage();
    };
    let input = match input.map(fs::read_to_string).transpose() {
        Ok(input) => input,
        Err(_) => {
            print_error(json, r#"{"reason_code":"unreadable_packet_input"}"#);
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    let store = match store_path {
        Some(path) => match SqliteStore::open_readonly(Path::new(path)) {
            Ok(store) => Some(store),
            Err(_) => {
                print_error(json, r#"{"reason_code":"unreadable_packet_input"}"#);
                return ExitCode::from(EXIT_UNREADABLE);
            }
        },
        None => {
            let default_path = Path::new(DEFAULT_STORE_PATH);
            let input_complete = input
                .as_deref()
                .is_some_and(input_supplies_all_required_fields);
            if !input_complete && default_path.is_file() {
                SqliteStore::open_readonly(default_path).ok()
            } else {
                None
            }
        }
    };
    let replay = match events_path {
        Some(path) => match WhyReplay::load(Path::new(path)) {
            Ok(replay) => Some(replay),
            Err(_) => {
                print_error(json, r#"{"reason_code":"unreadable_packet_input"}"#);
                return ExitCode::from(EXIT_UNREADABLE);
            }
        },
        None => None,
    };
    match packet_json_with_sources(
        input.as_deref().unwrap_or("{}"),
        Some(target),
        max,
        store.as_ref(),
        replay.as_ref(),
    ) {
        Ok(data) => {
            if json {
                emit_json("packet", true, &data);
            } else {
                println!("{data}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            print_error(json, &error.data_json());
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn print_error(json: bool, data: &str) {
    if json {
        emit_json("packet", false, data);
    } else {
        eprintln!("{data}");
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup packet <change or incident> [--input FILE] [--store PATH] [--events PATH] [--max-log-bytes N] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
