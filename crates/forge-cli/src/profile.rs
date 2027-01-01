use std::path::Path;
use std::process::ExitCode;

use forge_connect::GhCliTransport;
use forge_core::account::AccountId;
use forge_store::profile::{CachedRepository, Profile};
use forge_store::{CURRENT_SCHEMA_VERSION, SqliteStore};
use serde_json::{Value, json};

use crate::cli::{GlobalContext, ProfileAction, ProfileArgs};
use crate::{EXIT_FAILED, EXIT_OK, emit_json, redact_secrets};

pub fn run(args: &ProfileArgs, global: &GlobalContext) -> ExitCode {
    let action_name = match &args.action {
        ProfileAction::GhConfig { .. } => "gh-config",
        ProfileAction::Connect { .. } => "connect",
        ProfileAction::Disconnect { .. } => "disconnect",
        ProfileAction::Bind { .. } => "bind",
        ProfileAction::Fetch { .. } => "fetch",
        ProfileAction::Open { .. } => "open",
        ProfileAction::Search { .. } => "search",
        ProfileAction::Suggest { .. } => "suggest",
    };
    let command = format!("profile {action_name}");
    let root = global.data_dir();
    match execute(&root, &args.name, &args.action) {
        Ok(value) => {
            if global.json {
                emit_json(&command, true, &value.to_string());
            } else if action_name == "gh-config" {
                println!("{}", value["path"].as_str().unwrap_or_default());
            } else {
                println!("{value}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let error = redact_secrets(&err.to_string());
            if global.json {
                emit_json(&command, false, &json!({ "error": error }).to_string());
            } else {
                eprintln!("{error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn execute(
    root: &Path,
    name: &str,
    action: &ProfileAction,
) -> Result<Value, Box<dyn std::error::Error>> {
    let profile = Profile::new(root, name)?;
    let database = profile.database();
    match action {
        ProfileAction::Connect { account, gh_user } => {
            let account = parse_account(account)?;
            let transport = GhCliTransport::new(profile, account.clone())?;
            let mut store = SqliteStore::open(database)?;
            transport.connect_account(&mut store, gh_user.as_deref())?;
            Ok(json!({ "account": account.to_string(), "active": true }))
        }
        ProfileAction::GhConfig { account } => {
            let account = parse_account(account)?;
            let _transport = GhCliTransport::new(profile.clone(), account.clone())?;
            Ok(json!({ "account": account.to_string(), "path": profile.gh_config(&account) }))
        }
        ProfileAction::Disconnect { account } => {
            let account = parse_account(account)?;
            let transport = GhCliTransport::new(profile, account.clone())?;
            let mut store = SqliteStore::open(database)?;
            transport.disconnect_account(&mut store)?;
            Ok(json!({ "account": account.to_string(), "active": false }))
        }
        ProfileAction::Bind {
            repository,
            account,
        } => {
            let account = parse_account(account)?;
            SqliteStore::open(database)?.bind_repository(repository, &account)?;
            Ok(json!({ "account": account.to_string(), "repository": repository }))
        }
        ProfileAction::Open { host, repository } => {
            let host = AccountId::new("github", host, "0").ok_or("invalid GitHub host")?;
            let store = SqliteStore::open_readonly(&database)?;
            repository_json(
                store
                    .cached_repository(&host, repository)?
                    .ok_or("repository is not cached in this profile")?,
            )
        }
        ProfileAction::Fetch { host, repository } => {
            let host = AccountId::new("github", host, "0").ok_or("invalid GitHub host")?;
            let store = SqliteStore::open_readonly(&database)?;
            let account = {
                let store = if store.schema_version()? < CURRENT_SCHEMA_VERSION {
                    drop(store);
                    SqliteStore::open(&database)?
                } else {
                    store
                };
                store.resolve_repository_account(&host, repository)?
            };
            let payload = GhCliTransport::new(profile, account.clone())?
                .read_repository(repository)?
                .to_string();
            let row = CachedRepository {
                account,
                repository: repository.to_ascii_lowercase(),
                payload,
            };
            SqliteStore::open(database)?.cache_repository(&row)?;
            repository_json(row)
        }
        ProfileAction::Search { text } => {
            let rows = SqliteStore::open_readonly(database)?.search_cached_repositories(text)?;
            let count = rows.len();
            let rows = rows
                .into_iter()
                .map(repository_json)
                .collect::<Result<Vec<_>, _>>()?;
            Ok(json!({ "count": count, "rows": rows }))
        }
        ProfileAction::Suggest { text } => {
            let rows = SqliteStore::open_readonly(database)?.search_cached_repositories(text)?;
            let count = rows.len();
            let rows: Vec<_> = rows
                .into_iter()
                .map(|row| {
                    json!({
                        "account": row.account.to_string(),
                        "repository": row.repository,
                    })
                })
                .collect();
            Ok(json!({ "count": count, "rows": rows }))
        }
    }
}

fn parse_account(value: &str) -> Result<AccountId, &'static str> {
    AccountId::parse(value).ok_or("expected an account in provider:instance:permanent-user-id form")
}

fn repository_json(row: CachedRepository) -> Result<Value, Box<dyn std::error::Error>> {
    Ok(json!({
        "account": row.account.to_string(),
        "repository": row.repository,
        "payload": serde_json::from_str::<Value>(&row.payload)?,
    }))
}
