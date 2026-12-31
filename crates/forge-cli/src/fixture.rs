use std::io::{self, Write};
use std::process::ExitCode;

use forge_connect::fixture::{
    clean_fixture_json, record_github_fixture, record_mergify_fixture_with_key,
};
use forge_connect::{ConnectorScope, GhCliTransport, ListChangedRequest};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE};

fn usage() -> ExitCode {
    eprintln!("Usage: sup fixture clean <input> [--output <path>]");
    eprintln!("       sup fixture record <github|mergify> <owner/repo> [--output <path>]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(args: &[String]) -> ExitCode {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (command, output) = match args.as_slice() {
        [command @ .., "--output", path] if !path.is_empty() && !path.starts_with('-') => {
            (command, Some(*path))
        }
        command => (command, None),
    };
    let value = match command {
        ["clean", input] if !input.is_empty() && !input.starts_with('-') => {
            let Ok(raw) = std::fs::read_to_string(input) else {
                eprintln!("Could not read fixture input as UTF-8 JSON.");
                return ExitCode::from(EXIT_UNREADABLE);
            };
            clean_fixture_json(&raw)
        }
        ["record", provider @ ("github" | "mergify"), repository] => {
            let scope = ConnectorScope {
                host: if *provider == "github" {
                    "github.com"
                } else {
                    "api.mergify.com"
                }
                .to_owned(),
                account: None,
                repository: Some((*repository).to_owned()),
            };
            if *provider == "github" {
                record_github_fixture(&mut GhCliTransport, &scope, &ListChangedRequest::default())
            } else {
                let Ok(key) = std::env::var("SUP_MERGIFY_READ_KEY") else {
                    eprintln!(
                        "Mergify recording requires SUP_MERGIFY_READ_KEY (merge_queue: read)."
                    );
                    return ExitCode::from(EXIT_FAILED);
                };
                record_mergify_fixture_with_key(&key, &scope)
            }
        }
        _ => return usage(),
    };
    let value = match value {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::from(EXIT_FAILED);
        }
    };
    let mut rendered = serde_json::to_vec_pretty(&value).expect("JSON value serializes");
    rendered.push(b'\n');
    let result = match output {
        Some(path) => std::fs::write(path, rendered),
        None => io::stdout().lock().write_all(&rendered),
    };
    if result.is_err() {
        eprintln!("Could not write the cleaned fixture.");
        return ExitCode::from(EXIT_UNREADABLE);
    }
    ExitCode::from(EXIT_OK)
}
