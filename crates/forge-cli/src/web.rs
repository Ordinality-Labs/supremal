use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::web::{Views, WebServer};
use forge_store::SqliteStore;
use serde_json::Value;

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let json_flag = has_json_flag(args);
    let mut args = args.iter();
    let (mut port, mut input, mut store, mut json) = (None, None, None, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" if port.is_none() => {
                port = args.next().and_then(|value| value.parse::<u16>().ok());
                if port.is_none() {
                    return usage(json_flag);
                }
            }
            "--input" if input.is_none() => {
                input = args.next().filter(|value| !value.starts_with('-'));
                if input.is_none() {
                    return usage(json_flag);
                }
            }
            "--store" if store.is_none() => {
                store = args
                    .next()
                    .filter(|value| !value.starts_with('-'))
                    .map(PathBuf::from);
                if store.is_none() {
                    return usage(json_flag);
                }
            }
            "--json" if !json => json = true,
            _ => return usage(json_flag),
        }
    }
    let views = if let Some(path) = input {
        let Ok(file) = File::open(path) else {
            return input_error(json, "cannot read view snapshot", EXIT_UNREADABLE);
        };
        match serde_json::from_reader::<_, Value>(BufReader::new(file)) {
            Ok(value) => match Views::from_json(&value) {
                Ok(views) => views,
                Err(message) => return input_error(json, message, EXIT_FAILED),
            },
            Err(err) if err.is_io() => {
                return input_error(json, "cannot read view snapshot", EXIT_UNREADABLE);
            }
            Err(_) => return input_error(json, "invalid snapshot JSON", EXIT_FAILED),
        }
    } else {
        Views::default()
    };
    if json {
        emit_json("ui", true, &views.to_json().to_string());
        return ExitCode::from(EXIT_OK);
    }
    let store = store
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    match WebServer::bind_with_repositories(port.unwrap_or(0), &views, &store) {
        Ok(server) => {
            println!("Supremal is listening at {}", server.url());
            if let Err(error) = server.serve() {
                return CliRefusal::new(
                    "ui",
                    EXIT_FAILED,
                    format!("Could not serve Supremal UI: {error}"),
                    "sup ui server",
                    "Check local listener state and retry `sup ui`.",
                )
                .emit(false);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => CliRefusal::new(
            "ui",
            EXIT_FAILED,
            format!("Could not start Supremal UI: {error}"),
            "sup ui server",
            "Check the port availability and store path, then retry.",
        )
        .emit(false),
    }
}

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "ui",
        "invalid arguments for ui",
        "Usage: sup ui [--port PORT] [--input FILE] [--store PATH] [--json]",
    )
    .emit(json)
}

fn input_error(json_output: bool, message: &str, code: u8) -> ExitCode {
    CliRefusal::new(
        "ui",
        code,
        message,
        "view snapshot input",
        "Provide a readable, valid view snapshot JSON file via --input FILE.",
    )
    .emit(json_output)
}
