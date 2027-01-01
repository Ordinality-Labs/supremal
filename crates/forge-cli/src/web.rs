use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;

use forge_server::web::{Views, WebServer};
use serde_json::{Value, json};

use crate::cli::{GlobalContext, UiArgs};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, emit_json};

pub(super) fn run(args: &UiArgs, global: &GlobalContext) -> ExitCode {
    let json = global.json;
    let views = if let Some(path) = args.input.as_deref() {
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
    let store = global.store_path();
    match WebServer::bind_with_repositories(args.port.unwrap_or(0), &views, &store) {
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

fn input_error(json_output: bool, message: &str, code: u8) -> ExitCode {
    if json_output {
        emit_json("ui", false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("Supremal UI: {message}");
    }
    ExitCode::from(code)
}
