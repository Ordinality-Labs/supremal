use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::fixture::{
    clean_fixture_json, record_github_fixture, record_mergify_fixture_with_key,
};
use forge_connect::{ConnectorScope, GhCliTransport, ListChangedRequest};
use forge_core::account::AccountId;
use forge_server::views::envelope;
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::{Value, json};

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE};

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "fixture",
        "invalid arguments for sup fixture",
        "Usage: sup fixture clean <input> [--output <path>] [--json] | sup fixture record github <owner/repo> --profile <name> [--output <path>] [--json] | sup fixture record mergify <owner/repo> [--output <path>] [--json]",
    )
    .emit(json)
}

pub fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let mut json_flag_count = 0usize;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--json" {
            json_flag_count += 1;
            if json_flag_count > 1 {
                return usage(json_requested);
            }
        } else {
            filtered.push(arg.as_str());
        }
    }
    let json = json_flag_count == 1;
    let (command, output) = match filtered.as_slice() {
        [command @ .., "--output", path] if !path.is_empty() && !path.starts_with('-') => {
            (command, Some(*path))
        }
        command => (command, None),
    };
    let (label, source, value) = match command {
        ["clean", input] if !input.is_empty() && !input.starts_with('-') => {
            let Ok(raw) = std::fs::read_to_string(input) else {
                return CliRefusal::new(
                    "fixture clean",
                    EXIT_UNREADABLE,
                    "could not read fixture input as UTF-8 JSON",
                    *input,
                    "check that the input file exists and is valid UTF-8 JSON",
                )
                .emit(json);
            };
            (
                "fixture clean",
                (*input).to_owned(),
                clean_fixture_json(&raw).map_err(Into::into),
            )
        }
        ["record", "github", repository, "--profile", profile] => (
            "fixture record github",
            format!("profile:{profile}"),
            record_github(profile, repository),
        ),
        ["record", "mergify", repository] => {
            let scope = ConnectorScope {
                host: "api.mergify.com".to_owned(),
                account: None,
                repository: Some((*repository).to_owned()),
            };
            let Ok(key) = std::env::var("SUP_MERGIFY_READ_KEY") else {
                return CliRefusal::new(
                    "fixture record mergify",
                    EXIT_FAILED,
                    "Mergify recording requires SUP_MERGIFY_READ_KEY (merge_queue: read)",
                    "environment:SUP_MERGIFY_READ_KEY",
                    "set SUP_MERGIFY_READ_KEY with a read-only Mergify key and retry",
                )
                .emit(json);
            };
            (
                "fixture record mergify",
                "api.mergify.com".to_owned(),
                record_mergify_fixture_with_key(&key, &scope).map_err(Into::into),
            )
        }
        _ => return usage(json_requested),
    };
    let value = match value {
        Ok(value) => value,
        Err(error) => {
            return CliRefusal::new(
                label,
                EXIT_FAILED,
                error.to_string(),
                source,
                "verify the fixture input or connector configuration and retry",
            )
            .emit(json);
        }
    };
    let mut rendered = serde_json::to_vec_pretty(&value).expect("JSON value serializes");
    rendered.push(b'\n');
    let result = match output {
        Some(path) => {
            let write = std::fs::write(path, rendered);
            if write.is_ok() && json {
                println!(
                    "{}",
                    envelope(label, true, json!({ "output": path, "fixture": value }))
                );
            }
            write
        }
        None if json => {
            println!("{}", envelope(label, true, value));
            Ok(())
        }
        None => io::stdout().lock().write_all(&rendered),
    };
    if result.is_err() {
        return CliRefusal::new(
            label,
            EXIT_UNREADABLE,
            "could not write the cleaned fixture",
            output.unwrap_or("stdout"),
            "ensure the output destination is writable and retry",
        )
        .emit(json);
    }
    ExitCode::from(EXIT_OK)
}

fn record_github(profile: &str, repository: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let root =
        std::env::var_os("SUP_DATA_DIR").map_or_else(|| PathBuf::from(".supremal"), PathBuf::from);
    let profile = Profile::new(&root, profile)?;
    let host = AccountId::new("github", "github.com", "0").expect("valid GitHub host");
    let account = SqliteStore::open_readonly(profile.database())?
        .resolve_repository_account(&host, repository)?;
    let scope = ConnectorScope {
        host: account.instance().to_owned(),
        account: Some(account.user_id().to_owned()),
        repository: Some(repository.to_owned()),
    };
    let mut transport = GhCliTransport::new(profile, account)?;
    Ok(record_github_fixture(
        &mut transport,
        &scope,
        &ListChangedRequest::default(),
    )?)
}
