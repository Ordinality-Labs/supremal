use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::auth::SecretString;
use forge_connect::azure_devops::{AzureCredential, CurlAzureTransport};
use forge_connect::fixture::{
    clean_fixture_json, record_azure_devops_fixture, record_forgejo_fixture, record_github_fixture,
    record_gitlab_fixture, record_mergify_fixture_with_key,
};
use forge_connect::{
    ConnectorScope, CurlForgejoTransport, CurlGitLabTransport, GhCliTransport, ListChangedRequest,
};
use forge_core::account::AccountId;
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::Value;

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE};

fn usage() -> ExitCode {
    eprintln!("Usage: sup fixture clean <input> [--output <path>]");
    eprintln!("       sup fixture record github <owner/repo> --profile <name> [--output <path>]");
    eprintln!("       sup fixture record mergify <owner/repo> [--output <path>]");
    eprintln!("       sup fixture record gitlab <project> [--host <host>] [--output <path>]");
    eprintln!("       sup fixture record azure-devops <org/project/repo> [--output <path>]");
    eprintln!("       sup fixture record forgejo <owner/repo> --host <host> [--output <path>]");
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
            clean_fixture_json(&raw).map_err(Into::into)
        }
        ["record", "github", repository, "--profile", profile] => {
            record_github(profile, repository)
        }
        ["record", "mergify", repository] => {
            let scope = ConnectorScope {
                host: "api.mergify.com".to_owned(),
                account: None,
                repository: Some((*repository).to_owned()),
            };
            let Ok(key) = std::env::var("SUP_MERGIFY_READ_KEY") else {
                eprintln!("Mergify recording requires SUP_MERGIFY_READ_KEY (merge_queue: read).");
                return ExitCode::from(EXIT_FAILED);
            };
            record_mergify_fixture_with_key(&key, &scope).map_err(Into::into)
        }
        ["record", "gitlab", project] if !project.is_empty() && !project.starts_with('-') => {
            record_gitlab("gitlab.com", project)
        }
        ["record", "gitlab", project, "--host", host]
            if !project.is_empty()
                && !project.starts_with('-')
                && !host.is_empty()
                && !host.starts_with('-') =>
        {
            record_gitlab(host, project)
        }
        ["record", "azure-devops", repository]
            if !repository.is_empty() && !repository.starts_with('-') =>
        {
            record_azure_devops(repository)
        }
        ["record", "forgejo", repository, "--host", host]
            if !repository.is_empty()
                && !repository.starts_with('-')
                && !host.is_empty()
                && !host.starts_with('-') =>
        {
            record_forgejo(host, repository)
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

fn optional_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn record_gitlab(host: &str, project: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let scope = ConnectorScope {
        host: host.to_owned(),
        account: None,
        repository: Some(project.to_owned()),
    };
    let mut transport = CurlGitLabTransport::new(optional_env("SUP_GITLAB_TOKEN"))?;
    Ok(record_gitlab_fixture(
        &mut transport,
        &scope,
        &ListChangedRequest::default(),
    )?)
}

fn record_azure_devops(repository: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let scope = ConnectorScope {
        host: "dev.azure.com".to_owned(),
        account: None,
        repository: Some(repository.to_owned()),
    };
    let request = ListChangedRequest::default();
    if let Some(pat) = optional_env("SUP_AZURE_DEVOPS_PAT") {
        let mut transport = CurlAzureTransport::new(AzureCredential::Pat(SecretString::new(pat)));
        Ok(record_azure_devops_fixture(
            &mut transport,
            &scope,
            &request,
        )?)
    } else {
        let mut transport = CurlAzureTransport::default();
        Ok(record_azure_devops_fixture(
            &mut transport,
            &scope,
            &request,
        )?)
    }
}

fn record_forgejo(host: &str, repository: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let scope = ConnectorScope {
        host: host.to_owned(),
        account: None,
        repository: Some(repository.to_owned()),
    };
    let mut transport = CurlForgejoTransport::new(optional_env("SUP_FORGEJO_TOKEN"))?;
    Ok(record_forgejo_fixture(
        &mut transport,
        &scope,
        &ListChangedRequest::default(),
    )?)
}
