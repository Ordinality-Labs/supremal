use std::fs::File;
use std::io::{self, BufReader};
use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::views::redact_secrets;
use forge_server::web::{Views, WebServer};
use forge_store::SqliteStore;
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut args = args.iter();
    let (mut port, mut input, mut repo, mut branch, mut store, mut json) =
        (None, None, None, None, None, false);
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
            "--repo" if repo.is_none() => {
                repo = args
                    .next()
                    .filter(|value| !value.starts_with('-'))
                    .map(PathBuf::from);
                if repo.is_none() {
                    return usage();
                }
            }
            "--branch" if branch.is_none() => {
                let Some(value) = args.next() else {
                    return usage();
                };
                if !forge_core::config::is_safe_branch_name(value) {
                    eprintln!("Invalid --branch value: {}", redact_secrets(value));
                    return ExitCode::from(EXIT_USAGE);
                }
                branch = Some(value.as_str());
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
            "--json" if !json => json = true,
            _ => return usage(),
        }
    }
    if branch.is_some() && repo.is_none() {
        return usage();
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
    } else if let Some(repo_root) = repo {
        match forge_server::exposure::analyze_repo_offline_with_branch(&repo_root, branch) {
            Ok(trunk) => Views {
                trunk,
                ..Views::default()
            },
            Err(err) if err.kind() == io::ErrorKind::InvalidData => {
                return input_error(json, &redact_secrets(&err.to_string()), EXIT_FAILED);
            }
            Err(_) => {
                return input_error(json, "cannot analyze repository workflows", EXIT_UNREADABLE);
            }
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
        "Usage: sup ui [--port PORT] [--input FILE] [--repo PATH [--branch NAME]] [--store PATH] [--json]"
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
