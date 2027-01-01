use std::path::PathBuf;
use std::process::ExitCode;

use forge_connect::auth::OAuthClock;
use forge_connect::{
    CapabilityReport, ConnectorCapabilitySupport, ConnectorRegistry, ConnectorScope, FetchOutcome,
    GhCliTransport, ListChangedRequest, SystemOAuthClock, build_connector_registry,
};
use forge_core::account::AccountId;
use forge_store::SqliteStore;
use forge_store::profile::{CachedRepository, Profile};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup profile <name> <gh-config|disconnect> <account> [--json]\n       sup profile <name> connect <account> [--gh-user <login>] [--json]\n       sup profile <name> bind <repository> <account> [--json]\n       sup profile <name> <fetch|open> <host|provider:host> <repository> [--json]\n       sup profile <name> <search|suggest> <text> [--json]";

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
            let mut store = SqliteStore::open(database)?;
            if account.provider() == "github" {
                let transport = GhCliTransport::new(profile.clone(), account.clone())?;
                transport.connect_account(&mut store, params.get(2).map(String::as_str))?;
                let mut registry = build_connector_registry(&profile, &mut store, &account)?;
                let scope = ConnectorScope {
                    host: account.instance().to_owned(),
                    account: Some(account.to_string()),
                    repository: None,
                };
                let report = registry.capabilities("github", &scope)?;
                Ok(json!({
                    "account": account.to_string(),
                    "active": true,
                    "capabilities": capabilities_json(&report),
                }))
            } else {
                if params.len() > 1 {
                    return Err("--gh-user is only supported for github accounts".into());
                }
                let mut registry = build_connector_registry(&profile, &mut store, &account)?;
                let scope = ConnectorScope {
                    host: account.instance().to_owned(),
                    account: Some(account.to_string()),
                    repository: None,
                };
                let now_ms = SystemOAuthClock.now_ms();
                let identity = match registry.identify(account.provider(), &scope, now_ms)? {
                    FetchOutcome::Complete { value, .. }
                    | FetchOutcome::Partial { value, .. }
                    | FetchOutcome::Stale { value, .. } => value,
                    FetchOutcome::Denied { message, .. }
                    | FetchOutcome::RateLimited { message, .. }
                    | FetchOutcome::Deleted { message, .. } => return Err(message.into()),
                    FetchOutcome::Empty { .. } => {
                        return Err("provider did not return an account identity".into());
                    }
                };
                if account.provider() != "azure-devops" && identity.provider_id != account.user_id()
                {
                    return Err(
                        "authenticated account does not match the requested account ID".into(),
                    );
                }
                let report = registry.capabilities(account.provider(), &scope)?;
                store.activate_account(&account)?;
                Ok(json!({
                    "account": account.to_string(),
                    "active": true,
                    "capabilities": capabilities_json(&report),
                }))
            }
        }
        ("gh-config", [value]) => {
            let account = parse_account(value)?;
            let _transport = GhCliTransport::new(profile.clone(), account.clone())?;
            Ok(json!({ "account": account.to_string(), "path": profile.gh_config(&account) }))
        }
        ("disconnect", [value]) => {
            let account = parse_account(value)?;
            let mut store = SqliteStore::open(database)?;
            if account.provider() == "github" {
                let transport = GhCliTransport::new(profile, account.clone())?;
                transport.disconnect_account(&mut store)?;
            } else {
                store.disconnect_account(&account)?;
            }
            Ok(json!({ "account": account.to_string(), "active": false }))
        }
        ("bind", [repository, account]) => {
            let account = parse_account(account)?;
            SqliteStore::open(database)?.bind_repository(repository, &account)?;
            Ok(json!({ "account": account.to_string(), "repository": repository }))
        }
        ("open" | "fetch", [host, repository]) => {
            let host_filter = parse_host_filter(host)?;
            let store = SqliteStore::open_readonly(&database)?;
            if action == "open" {
                let cached = match &host_filter {
                    HostFilter::ProviderHost(host_id) => {
                        store.cached_repository(host_id, repository)?
                    }
                    HostFilter::Instance(instance) => {
                        store.cached_repository_for_instance(instance, repository)?
                    }
                };
                return repository_json(cached.ok_or("repository is not cached in this profile")?);
            }
            drop(store);
            let mut store = SqliteStore::open(&database)?;
            let account = match &host_filter {
                HostFilter::ProviderHost(host_id) => {
                    store.resolve_repository_account(host_id, repository)?
                }
                HostFilter::Instance(instance) => {
                    store.resolve_repository_account_for_instance(instance, repository)?
                }
            };
            let mut registry = build_connector_registry(&profile, &mut store, &account)?;
            let payload = fetch_repository_payload(&profile, &mut registry, &account, repository)?;
            let row = CachedRepository {
                account,
                repository: repository.to_ascii_lowercase(),
                payload,
            };
            store.cache_repository(&row)?;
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

enum HostFilter {
    ProviderHost(AccountId),
    Instance(String),
}

fn parse_host_filter(value: &str) -> Result<HostFilter, &'static str> {
    if let Some((provider, instance)) = value.split_once(':') {
        let host = AccountId::new(provider, instance, "0").ok_or("invalid provider:host")?;
        Ok(HostFilter::ProviderHost(host))
    } else {
        let host = AccountId::new("host", value, "0").ok_or("invalid forge host")?;
        Ok(HostFilter::Instance(host.instance().to_owned()))
    }
}

fn fetch_repository_payload(
    profile: &Profile,
    registry: &mut ConnectorRegistry,
    account: &AccountId,
    repository: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let scope = ConnectorScope {
        host: account.instance().to_owned(),
        account: Some(account.to_string()),
        repository: Some(repository.to_owned()),
    };
    let report = registry.capabilities(account.provider(), &scope)?;
    if account.provider() == "github" {
        return Ok(GhCliTransport::new(profile.clone(), account.clone())?
            .read_repository(repository)?
            .to_string());
    }
    let now_ms = SystemOAuthClock.now_ms();
    let outcome = registry.list_changed(
        account.provider(),
        &scope,
        &ListChangedRequest::default(),
        now_ms,
    )?;
    let (page, partial_reason) = match outcome {
        FetchOutcome::Complete { value, .. } => (value, None),
        FetchOutcome::Partial { value, reason, .. } | FetchOutcome::Stale { value, reason, .. } => {
            (value, Some(reason))
        }
        FetchOutcome::Denied { message, .. }
        | FetchOutcome::RateLimited { message, .. }
        | FetchOutcome::Deleted { message, .. } => return Err(message.into()),
        FetchOutcome::Empty { .. } => {
            return Err("provider returned an empty response".into());
        }
    };
    let changes: Vec<Value> = page
        .records
        .iter()
        .map(|record| record.to_export_json())
        .collect();
    Ok(json!({
        "provider": account.provider(),
        "host": account.instance(),
        "repository": repository,
        "complete": page.complete,
        "next_cursor": page.next_cursor,
        "partial_reason": partial_reason,
        "changes": changes,
        "capabilities": capabilities_json(&report),
    })
    .to_string())
}

fn capabilities_json(report: &CapabilityReport) -> Vec<Value> {
    report
        .entries
        .iter()
        .map(|entry| {
            let support = match entry.support {
                ConnectorCapabilitySupport::Native => "native",
                ConnectorCapabilitySupport::Delegated => "delegated",
                ConnectorCapabilitySupport::LinkOnly => "link_only",
                ConnectorCapabilitySupport::Unsupported => "unsupported",
            };
            json!({
                "capability": format!("{:?}", entry.capability),
                "support": support,
                "reason": redact_secrets(&entry.reason),
                "missing_permissions": entry.missing_permissions,
            })
        })
        .collect()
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
