use std::fs::File;
use std::io::BufReader;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::web::{Views, WebServer};
use serde_json::{Value, json};

use crate::profile_scope;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut args = args.iter();
    let (mut port, mut input, mut store, mut profile, mut json) = (None, None, None, None, false);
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
            "--store" if store.is_none() => {
                store = args
                    .next()
                    .filter(|value| !value.starts_with('-'))
                    .map(PathBuf::from);
                if store.is_none() {
                    return usage();
                }
            }
            "--profile" if profile.is_none() => {
                profile = args
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with('-'))
                    .map(String::as_str);
                if profile.is_none() {
                    return usage();
                }
            }
            "--json" if !json => json = true,
            _ => return usage(),
        }
    }
    let resolved = match profile_scope::resolve_store(profile, store.as_deref(), None, true) {
        Ok(resolved) => resolved,
        Err(error) => {
            if json {
                emit_json(
                    "ui",
                    false,
                    &json!({ "error": error.to_string() }).to_string(),
                );
            } else {
                eprintln!("Supremal UI: {error}");
            }
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let mut views = if let Some(path) = input {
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
    if let Some(active_profile) = &resolved.profile {
        views.profile = Some(active_profile.name().to_owned());
    }
    if json {
        emit_json("ui", true, &views.to_json().to_string());
        return ExitCode::from(EXIT_OK);
    }
    match WebServer::bind_with_repositories(port.unwrap_or(0), &views, &resolved.path) {
        Ok(server) => {
            println!("Supremal is listening at {}", server.url());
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
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup ui [--port PORT] [--input FILE] [--store PATH | --profile NAME] [--json]"
    );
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
