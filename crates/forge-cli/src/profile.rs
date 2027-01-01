use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::GhCliTransport;
use forge_core::account::AccountId;
use forge_store::profile::{CachedRepository, Profile};
use forge_store::{CURRENT_SCHEMA_VERSION, SqliteStore};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup profile <name> <gh-config|disconnect> <account> [--json]\n       sup profile <name> connect <account> [--gh-user <login>] [--json]\n       sup profile <name> bind <repository> <account> [--json]\n       sup profile <name> <fetch|open> <host> <repository> [--json]\n       sup profile <name> <search|suggest> <text> [--json]";

pub fn run(args: &[String]) -> ExitCode {
    let json = args.last().is_some_and(|arg| arg == "--json");
    let args = &args[..args.len() - usize::from(json)];
    let [name, action, params @ ..] = args else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let expected = match action.as_str() {
        "gh-config" | "connect" | "disconnect" | "search" | "suggest" => 1,
        "bind" | "fetch" | "open" => 2,
        _ => 0,
    };
    let connect_login = action == "connect"
        && matches!(params, [_, flag, login] if flag == "--gh-user" && !login.is_empty() && !login.starts_with('-'));
    if expected == 0 || (params.len() != expected && !connect_login) {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    }
    let command = format!("profile {action}");
    match execute(name, action, params) {
        Ok(value) => {
            if json {
                emit_json(&command, true, &value.to_string());
            } else if action == "gh-config" {
                println!("{}", value["path"].as_str().unwrap_or_default());
            } else {
                println!("{value}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            let error = redact_secrets(&err.to_string());
            if json {
                emit_json(&command, false, &json!({ "error": error }).to_string());
            } else {
                eprintln!("{error}");
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn execute(
    name: &str,
    action: &str,
    params: &[String],
) -> Result<Value, Box<dyn std::error::Error>> {
    let root =
        std::env::var_os("SUP_DATA_DIR").map_or_else(|| PathBuf::from(".supremal"), PathBuf::from);
    let profile = Profile::new(&root, name)?;
    let database = profile.database();
    match (action, params) {
        ("connect", [value, ..]) => {
            let account = parse_account(value)?;
            if let Some(client) = crate::client::ServeClient::connect(&database) {
                let resp = client.post(
                    "/api/v1/profile",
                    &json!({
                        "command": "connect",
                        "account": account.to_string(),
                        "gh_user": params.get(2).map(String::as_str),
                    }),
                )?;
                if resp.is_ok() {
                    return Ok(resp.data().clone());
                }
                return Err(resp.error_message().into());
            }
            let transport = GhCliTransport::new(profile, account.clone())?;
            let mut store = SqliteStore::open(database)?;
            transport.connect_account(&mut store, params.get(2).map(String::as_str))?;
            Ok(json!({ "account": account.to_string(), "active": true }))
        }
        ("gh-config" | "disconnect", [value]) => {
            let account = parse_account(value)?;
            if action == "gh-config" {
                let _transport = GhCliTransport::new(profile.clone(), account.clone())?;
                Ok(json!({ "account": account.to_string(), "path": profile.gh_config(&account) }))
            } else if let Some(client) = crate::client::ServeClient::connect(&database) {
                let resp = client.post(
                    "/api/v1/profile",
                    &json!({
                        "command": "disconnect",
                        "account": account.to_string(),
                    }),
                )?;
                if resp.is_ok() {
                    Ok(resp.data().clone())
                } else {
                    Err(resp.error_message().into())
                }
            } else {
                let transport = GhCliTransport::new(profile.clone(), account.clone())?;
                let mut store = SqliteStore::open(database)?;
                transport.disconnect_account(&mut store)?;
                Ok(json!({ "account": account.to_string(), "active": false }))
            }
        }
        ("bind", [repository, account]) => {
            let account = parse_account(account)?;
            if let Some(client) = crate::client::ServeClient::connect(&database) {
                let resp = client.post(
                    "/api/v1/profile",
                    &json!({
                        "command": "bind",
                        "repository": repository,
                        "account": account.to_string(),
                    }),
                )?;
                if resp.is_ok() {
                    return Ok(resp.data().clone());
                }
                return Err(resp.error_message().into());
            }
            SqliteStore::open(database)?.bind_repository(repository, &account)?;
            Ok(json!({ "account": account.to_string(), "repository": repository }))
        }
        ("open" | "fetch", [host, repository]) => {
            let host = AccountId::new("github", host, "0").ok_or("invalid GitHub host")?;
            let store = SqliteStore::open_readonly(&database)?;
            if action == "open" {
                return repository_json(
                    store
                        .cached_repository(&host, repository)?
                        .ok_or("repository is not cached in this profile")?,
                );
            }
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
            if let Some(client) = crate::client::ServeClient::connect(&database) {
                let resp = client.post(
                    "/api/v1/profile",
                    &json!({
                        "command": "cache",
                        "account": row.account.to_string(),
                        "repository": row.repository,
                        "payload": row.payload,
                    }),
                )?;
                if resp.is_ok() {
                    return Ok(resp.data().clone());
                }
                return Err(resp.error_message().into());
            }
            SqliteStore::open(database)?.cache_repository(&row)?;
            repository_json(row)
        }
        ("search" | "suggest", [text]) => {
            let rows = SqliteStore::open_readonly(database)?.search_cached_repositories(text)?;
            let count = rows.len();
            let rows = if action == "search" {
                rows.into_iter()
                    .map(repository_json)
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                rows.into_iter()
                    .map(|row| {
                        json!({
                            "account": row.account.to_string(),
                            "repository": row.repository,
                        })
                    })
                    .collect()
            };
            Ok(json!({ "count": count, "rows": rows }))
        }
        _ => Err("invalid profile command".into()),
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
