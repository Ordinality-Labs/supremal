use std::fs::File;
use std::io::{self, BufReader, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::api::Server;
use forge_server::web::{Views, WebServer};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut args = args.iter();
    let (mut port, mut input, mut store, mut json) = (None, None, None, false);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" if port.is_none() => {
                port = args.next().and_then(|value| value.parse::<u16>().ok());
                if port.is_none() {
                    return usage();
                }
            }
            "--input" if input.is_none() => {
                input = args.next().filter(|value| !value.starts_with('-'));
                if input.is_none() {
                    return usage();
                }
            }
            "--db" | "--store" if store.is_none() => {
                store = args
                    .next()
                    .filter(|value| !value.starts_with('-'))
                    .map(PathBuf::from);
                if store.is_none() {
                    return usage();
                }
            }
            "--json" if !json => json = true,
            _ => return usage(),
        }
    }
    let store_path = store
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));

    if let Some(path) = input {
        let Ok(file) = File::open(path) else {
            return input_error(json, "cannot read view snapshot", EXIT_UNREADABLE);
        };
        let views = match serde_json::from_reader::<_, Value>(BufReader::new(file)) {
            Ok(value) => match Views::from_json(&value) {
                Ok(views) => views,
                Err(message) => return input_error(json, message, EXIT_FAILED),
            },
            Err(err) if err.is_io() => {
                return input_error(json, "cannot read view snapshot", EXIT_UNREADABLE);
            }
            Err(_) => return input_error(json, "invalid snapshot JSON", EXIT_FAILED),
        };
        if json {
            emit_json("ui", true, &views.to_json().to_string());
            return ExitCode::from(EXIT_OK);
        }
        return match WebServer::bind_with_repositories(port.unwrap_or(0), &views, &store_path) {
            Ok(server) => {
                println!("Supremal is listening at {}", server.url());
                let _ = io::stdout().flush();
                if let Err(error) = server.serve() {
                    eprintln!("Could not serve Supremal UI: {error}");
                    return ExitCode::from(EXIT_FAILED);
                }
                ExitCode::from(EXIT_OK)
            }
            Err(error) => {
                eprintln!("Could not start Supremal UI: {error}");
                ExitCode::from(EXIT_FAILED)
            }
        };
    }

    if json {
        let views = if store_path.exists() {
            match SqliteStore::open_readonly(&store_path).and_then(|s| Views::from_store(&s)) {
                Ok(views) => views,
                Err(_) => return input_error(true, "cannot read local store", EXIT_UNREADABLE),
            }
        } else {
            Views::default()
        };
        emit_json("ui", true, &views.to_json().to_string());
        return ExitCode::from(EXIT_OK);
    }

    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port.unwrap_or(0)));
    match Server::bind(addr, &store_path) {
        Ok(server) => {
            println!("Supremal is listening at {}", server.url());
            if let Err(error) = io::stdout().flush().and_then(|()| server.wait()) {
                eprintln!("Could not serve Supremal UI: {error}");
                return ExitCode::from(EXIT_FAILED);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            eprintln!("Could not start Supremal UI: {error}");
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup ui [--port PORT] [--input FILE] [--db PATH | --store PATH] [--json]");
    ExitCode::from(EXIT_USAGE)
}

fn input_error(json_output: bool, message: &str, code: u8) -> ExitCode {
    if json_output {
        emit_json("ui", false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("Supremal UI: {message}");
    }
    ExitCode::from(code)
}
