use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::web::{Views, WebServer};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::output::{OutputMode, emit_error, emit_ok, emit_usage_error};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE};

const USAGE: &str =
    "Usage: sup ui [--port PORT] [--input FILE] [--store PATH] [--snapshot] [--json]";

pub(super) fn run(args: &[String]) -> ExitCode {
    let mode = OutputMode::from_args(args);
    let mut iter = args.iter();
    let (mut port, mut input, mut store, mut json, mut snapshot) = (None, None, None, false, false);
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--port" if port.is_none() => {
                port = iter.next().and_then(|value| value.parse::<u16>().ok());
                if port.is_none() {
                    return emit_usage_error("ui", mode, USAGE);
                }
            }
            "--input" if input.is_none() => {
                input = iter.next().filter(|value| !value.starts_with('-'));
                if input.is_none() {
                    return emit_usage_error("ui", mode, USAGE);
                }
            }
            "--store" if store.is_none() => {
                store = iter
                    .next()
                    .filter(|value| !value.starts_with('-'))
                    .map(PathBuf::from);
                if store.is_none() {
                    return emit_usage_error("ui", mode, USAGE);
                }
            }
            "--snapshot" if !snapshot => snapshot = true,
            "--json" if !json => json = true,
            _ => return emit_usage_error("ui", mode, USAGE),
        }
    }
    let views = if let Some(path) = input {
        let Ok(file) = File::open(path) else {
            return input_error(mode, "cannot read view snapshot", EXIT_UNREADABLE);
        };
        match serde_json::from_reader::<_, Value>(BufReader::new(file)) {
            Ok(value) => match Views::from_json(&value) {
                Ok(views) => views,
                Err(message) => return input_error(mode, message, EXIT_FAILED),
            },
            Err(err) if err.is_io() => {
                return input_error(mode, "cannot read view snapshot", EXIT_UNREADABLE);
            }
            Err(_) => return input_error(mode, "invalid snapshot JSON", EXIT_FAILED),
        }
    } else {
        Views::default()
    };
    if snapshot {
        let data = views.to_json();
        emit_ok("ui", mode, &data, || format_snapshot_human(&data));
        return ExitCode::from(EXIT_OK);
    }
    let store = store
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    match WebServer::bind_with_repositories(port.unwrap_or(0), &views, &store) {
        Ok(server) => {
            let url = server.url();
            let startup = json!({
                "url": url,
                "session_token": server.session_token(),
            });
            emit_ok("ui", mode, &startup, || {
                println!("Supremal is listening at {url}");
            });
            if let Err(error) = io::stdout().flush().and_then(|()| server.serve()) {
                return emit_error(
                    "ui",
                    mode,
                    &format!("Could not serve Supremal UI: {error}"),
                    EXIT_FAILED,
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => emit_error(
            "ui",
            mode,
            &format!("Could not start Supremal UI: {error}"),
            EXIT_FAILED,
        ),
    }
}

fn format_snapshot_human(data: &Value) {
    let landing = data["landing"]["data_status"].as_str().unwrap_or("empty");
    let trunk = data["trunk"]["data_status"].as_str().unwrap_or("empty");
    println!("Supremal UI snapshot: landing={landing}, trunk={trunk}");
}

fn input_error(mode: OutputMode, message: &str, code: u8) -> ExitCode {
    if mode.is_json() {
        emit_error("ui", mode, message, code)
    } else {
        eprintln!("Supremal UI: {message}");
        ExitCode::from(code)
    }
}
