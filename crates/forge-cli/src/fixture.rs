use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use forge_connect::fixture::{
    clean_fixture_json, record_github_fixture, record_mergify_fixture_with_key,
};
use forge_connect::{ConnectorScope, GhCliTransport, ListChangedRequest};
use forge_core::account::AccountId;
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::Value;

use crate::cli::{FixtureArgs, FixtureCommand, FixtureRecordCommand, GlobalContext};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE};

fn usage() -> ExitCode {
    eprintln!("Usage: sup fixture clean <input> [--output <path>]");
    eprintln!("       sup fixture record github <owner/repo> --profile <name> [--output <path>]");
    eprintln!("       sup fixture record mergify <owner/repo> [--output <path>]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(args: &FixtureArgs, global: &GlobalContext) -> ExitCode {
    let (value, output) = match &args.command {
        FixtureCommand::Clean { input, output } => {
            if input.is_empty() || output.as_deref().is_some_and(str::is_empty) {
                return usage();
            }
            let Ok(raw) = std::fs::read_to_string(input) else {
                eprintln!("Could not read fixture input as UTF-8 JSON.");
                return ExitCode::from(EXIT_UNREADABLE);
            };
            (
                clean_fixture_json(&raw).map_err(Into::into),
                output.as_deref(),
            )
        }
        FixtureCommand::Record(record) => match &record.command {
            FixtureRecordCommand::Github {
                repository,
                profile,
                output,
            } => {
                if output.as_deref().is_some_and(str::is_empty) {
                    return usage();
                }
                let root = global.data_dir();
                (record_github(&root, profile, repository), output.as_deref())
            }
            FixtureRecordCommand::Mergify { repository, output } => {
                if output.as_deref().is_some_and(str::is_empty) {
                    return usage();
                }
                let scope = ConnectorScope {
                    host: "api.mergify.com".to_owned(),
                    account: None,
                    repository: Some(repository.clone()),
                };
                let Ok(key) = std::env::var("SUP_MERGIFY_READ_KEY") else {
                    eprintln!(
                        "Mergify recording requires SUP_MERGIFY_READ_KEY (merge_queue: read)."
                    );
                    return ExitCode::from(EXIT_FAILED);
                };
                (
                    record_mergify_fixture_with_key(&key, &scope).map_err(Into::into),
                    output.as_deref(),
                )
            }
        },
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

fn record_github(
    root: &Path,
    profile: &str,
    repository: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let profile = Profile::new(root, profile)?;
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
