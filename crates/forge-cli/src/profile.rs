use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::GhCliTransport;
use forge_core::account::AccountId;
use forge_store::profile::{CachedRepository, Profile};
use forge_store::{CURRENT_SCHEMA_VERSION, SqliteStore};
use serde_json::{Value, json};

use crate::output::{OutputMode, emit_error, emit_ok, emit_usage_error};
use crate::{EXIT_FAILED, EXIT_OK};

const USAGE: &str = "Usage: sup profile <name> <gh-config|disconnect> <account> [--json]\n       sup profile <name> connect <account> [--gh-user <login>] [--json]\n       sup profile <name> bind <repository> <account> [--json]\n       sup profile <name> <fetch|open> <host> <repository> [--json]\n       sup profile <name> <search|suggest> <text> [--json]";

pub fn run(args: &[String]) -> ExitCode {
    let mode = OutputMode::from_args(args);
    let mut json_count = 0usize;
    let mut filtered = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--json" {
            json_count += 1;
        } else {
            filtered.push(arg.clone());
        }
    }
    if json_count > 1 {
        return emit_usage_error("profile", mode, USAGE);
    }
    let [name, action, params @ ..] = filtered.as_slice() else {
        return emit_usage_error("profile", mode, USAGE);
    };
    let expected = match action.as_str() {
        "gh-config" | "connect" | "disconnect" | "search" | "suggest" => 1,
        "bind" | "fetch" | "open" => 2,
        _ => 0,
    };
    let connect_login = action == "connect"
        && matches!(params, [_, flag, login] if flag == "--gh-user" && !login.is_empty() && !login.starts_with('-'));
    if expected == 0 || (params.len() != expected && !connect_login) {
        return emit_usage_error("profile", mode, USAGE);
    }
    let command = format!("profile {action}");
    match execute(name, action, params) {
        Ok(value) => {
            emit_ok(&command, mode, &value, || format_human(action, &value));
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error(&command, mode, &err.to_string(), EXIT_FAILED),
    }
}

fn format_human(action: &str, value: &Value) {
    match action {
        "gh-config" => println!("{}", value["path"].as_str().unwrap_or_default()),
        "connect" => println!(
            "Connected account {} (active).",
            value["account"].as_str().unwrap_or_default()
        ),
        "disconnect" => println!(
            "Disconnected account {}.",
            value["account"].as_str().unwrap_or_default()
        ),
        "bind" => println!(
            "Bound repository {} to {}.",
            value["repository"].as_str().unwrap_or_default(),
            value["account"].as_str().unwrap_or_default()
        ),
        "open" | "fetch" => {
            println!(
                "Repository: {} (account: {})",
                value["repository"].as_str().unwrap_or_default(),
                value["account"].as_str().unwrap_or_default()
            );
            if let Some(obj) = value["payload"].as_object() {
                for (k, v) in obj {
                    let rendered = match v {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    println!("  {k}: {rendered}");
                }
            }
        }
        "search" | "suggest" => {
            let count = value["count"].as_u64().unwrap_or(0);
            if count == 0 {
                println!("No cached repositories found.");
                return;
            }
            if let Some(rows) = value["rows"].as_array() {
                for row in rows {
                    println!(
                        "{} ({})",
                        row["repository"].as_str().unwrap_or_default(),
                        row["account"].as_str().unwrap_or_default()
                    );
                }
            }
        }
        _ => println!("{value}"),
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
            let transport = GhCliTransport::new(profile, account.clone())?;
            let mut store = SqliteStore::open(database)?;
            transport.connect_account(&mut store, params.get(2).map(String::as_str))?;
            Ok(json!({ "account": account.to_string(), "active": true }))
        }
        ("gh-config" | "disconnect", [value]) => {
            let account = parse_account(value)?;
            let transport = GhCliTransport::new(profile.clone(), account.clone())?;
            if action == "gh-config" {
                Ok(json!({ "account": account.to_string(), "path": profile.gh_config(&account) }))
            } else {
                let mut store = SqliteStore::open(database)?;
                transport.disconnect_account(&mut store)?;
                Ok(json!({ "account": account.to_string(), "active": false }))
            }
        }
        ("bind", [repository, account]) => {
            let account = parse_account(account)?;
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
