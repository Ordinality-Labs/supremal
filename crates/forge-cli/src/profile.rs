use std::fs;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::auth::SecretString;
use forge_connect::azure_devops::{AzCliTokenProvider, AzureTokenProvider, CurlAzureTransport};
use forge_connect::{
    AzureDevOpsConnector, ConnectorScope, CurlGitLabTransport, FetchOutcome, ForgeFlavor,
    ForgejoConnector, GhCliTransport, GitLabConnector, GitLabHttpTransport,
    ProfileCredentialBroker,
};
use forge_core::account::AccountId;
use forge_core::auth::{CredentialStatus, Provider};
use forge_store::profile::{CachedRepository, Profile};
use forge_store::{CURRENT_SCHEMA_VERSION, SqliteStore};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup profile <name> <gh-config|az-config|disconnect> <account> [--json]\n       sup profile <name> connect <account> [--gh-user <login>] [--json]\n       sup profile <name> bind <repository> <account> [--json]\n       sup profile <name> <fetch|open> <host> <repository> [--json]\n       sup profile <name> <search|suggest> <text> [--json]";

pub fn run(args: &[String]) -> ExitCode {
    let json = args.last().is_some_and(|arg| arg == "--json");
    let args = &args[..args.len() - usize::from(json)];
    let [name, action, params @ ..] = args else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let expected = match action.as_str() {
        "gh-config" | "az-config" | "connect" | "disconnect" | "search" | "suggest" => 1,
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
            } else if matches!(action.as_str(), "gh-config" | "az-config") {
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
            let gh_user = params.get(2).map(String::as_str);
            connect_account(name, &profile, &account, gh_user)?;
            Ok(json!({ "account": account.to_string(), "active": true }))
        }
        ("gh-config", [value]) => {
            let account = parse_account(value)?;
            if account.provider() != "github" {
                return Err("gh-config is only supported for github accounts".into());
            }
            Ok(json!({ "account": account.to_string(), "path": profile.gh_config(&account) }))
        }
        ("az-config", [value]) => {
            let account = parse_account(value)?;
            if account.provider() != "azure-devops" {
                return Err("az-config is only supported for azure-devops accounts".into());
            }
            Ok(json!({ "account": account.to_string(), "path": profile.az_config(&account) }))
        }
        ("disconnect", [value]) => {
            let account = parse_account(value)?;
            let broker = ProfileCredentialBroker::new(profile)?;
            let mut store = SqliteStore::open(database)?;
            broker.disconnect_account(&mut store, &account)?;
            Ok(json!({ "account": account.to_string(), "active": false }))
        }
        ("bind", [repository, account]) => {
            let account = parse_account(account)?;
            SqliteStore::open(database)?.bind_repository(repository, &account)?;
            Ok(json!({ "account": account.to_string(), "repository": repository }))
        }
        ("open", [host, repository]) => {
            let store = SqliteStore::open_readonly(&database)?;
            let cached = match parse_host_filter(host)? {
                HostFilter::Qualified(host_id) => store.cached_repository(&host_id, repository)?,
                HostFilter::Instance(instance) => {
                    store.cached_repository_by_instance(instance, repository)?
                }
            };
            repository_json(cached.ok_or("repository is not cached in this profile")?)
        }
        ("fetch", [host, repository]) => {
            let host_filter = parse_host_filter(host)?;
            let store = SqliteStore::open_readonly(&database)?;
            let account = {
                let store = if store.schema_version()? < CURRENT_SCHEMA_VERSION {
                    drop(store);
                    SqliteStore::open(&database)?
                } else {
                    store
                };
                match host_filter {
                    HostFilter::Qualified(host_id) => {
                        store.resolve_repository_account(&host_id, repository)?
                    }
                    HostFilter::Instance(instance) => {
                        store.resolve_repository_account_by_instance(instance, repository)?
                    }
                }
            };
            let payload = fetch_repository(&profile, &account, repository)?;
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

enum HostFilter<'a> {
    Qualified(AccountId),
    Instance(&'a str),
}

fn parse_host_filter(host: &str) -> Result<HostFilter<'_>, &'static str> {
    if let Some((provider, instance)) = host.split_once(':') {
        let host_id =
            AccountId::new(provider, instance, "0").ok_or("invalid provider:instance host")?;
        Ok(HostFilter::Qualified(host_id))
    } else if !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        Ok(HostFilter::Instance(host))
    } else {
        Err("invalid host")
    }
}

fn connect_account(
    profile_name: &str,
    profile: &Profile,
    account: &AccountId,
    gh_user: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let provider =
        Provider::parse(account.provider()).ok_or("unsupported account provider for profile")?;
    if gh_user.is_some() && provider != Provider::GitHub {
        return Err("--gh-user is only supported for github accounts".into());
    }
    let mut store = SqliteStore::open(profile.database())?;
    match provider {
        Provider::GitHub => {
            let transport = GhCliTransport::new(profile.clone(), account.clone())?;
            transport.connect_account(&mut store, gh_user)?;
        }
        Provider::GitLab => {
            let broker = ProfileCredentialBroker::new(profile.clone())?;
            if let Some(existing) = store.credential_ref_for_account_id(account)?
                && existing.status == CredentialStatus::Active
            {
                let _ = broker.resolve_token(account)?;
                store.activate_account(account)?;
                return Ok(());
            }
            if let Some(token) = read_glab_token(account.instance())? {
                verify_gitlab_user(account, &token)?;
                broker.store_token(&mut store, account, &SecretString::new(token))?;
                return Ok(());
            }
            return Err(format!(
                "no GitLab credential found for {account}; run `sup auth login --profile {profile_name} --provider gitlab --instance https://{} --client-id <ID>` or sign in with `glab` first",
                account.instance()
            )
            .into());
        }
        Provider::Forgejo => {
            let broker = ProfileCredentialBroker::new(profile.clone())?;
            if let Some(existing) = store.credential_ref_for_account_id(account)?
                && existing.status == CredentialStatus::Active
            {
                let _ = broker.resolve_token(account)?;
                store.activate_account(account)?;
                return Ok(());
            }
            return Err(format!(
                "no Forgejo credential found for {account}; run `sup auth login --profile {profile_name} --provider forgejo --instance https://{} --client-id <ID>` first",
                account.instance()
            )
            .into());
        }
        Provider::AzureDevOps => {
            let az_dir = profile.az_config(account);
            fs::create_dir_all(&az_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&az_dir, fs::Permissions::from_mode(0o700))?;
            }
            let mut provider = AzCliTokenProvider::for_profile(profile, account)?;
            let _ = provider.token()?;
            store.activate_account(account)?;
        }
    }
    Ok(())
}

fn read_glab_token(instance: &str) -> Result<Option<String>, Box<dyn std::error::Error>> {
    let output = match Command::new("glab")
        .args(["config", "get", "token", "--host", instance])
        .output()
    {
        Ok(output) => output,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !output.status.success() {
        return Ok(None);
    }
    let token = String::from_utf8(output.stdout)?.trim().to_owned();
    if token.is_empty() || token == "null" {
        Ok(None)
    } else {
        Ok(Some(token))
    }
}

fn verify_gitlab_user(account: &AccountId, token: &str) -> Result<(), Box<dyn std::error::Error>> {
    let mut transport = CurlGitLabTransport::new(Some(token.to_owned()))?;
    let url = format!("https://{}/api/v4/user", account.instance());
    let response = transport.get(&url)?;
    if !(200..300).contains(&response.status) {
        return Err(format!("GitLab user verification failed (HTTP {})", response.status).into());
    }
    let body: Value = serde_json::from_str(&response.body)?;
    let Some(id) = body["id"].as_u64().map(|id| id.to_string()) else {
        return Err("GitLab user verification returned no numeric user id".into());
    };
    if id != account.user_id() {
        return Err(format!(
            "glab token belongs to GitLab user {id}, not {}",
            account.user_id()
        )
        .into());
    }
    Ok(())
}

fn fetch_repository(
    profile: &Profile,
    account: &AccountId,
    repository: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let provider =
        Provider::parse(account.provider()).ok_or("unsupported account provider for fetch")?;
    let now = now_ms();
    match provider {
        Provider::GitHub => Ok(GhCliTransport::new(profile.clone(), account.clone())?
            .read_repository(repository)?
            .to_string()),
        Provider::GitLab => {
            let broker = ProfileCredentialBroker::new(profile.clone())?;
            let transport = CurlGitLabTransport::for_account(broker, account.clone())?;
            let base_url = format!("https://{}", account.instance());
            let mut connector =
                GitLabConnector::new(transport, &base_url, Some(account.to_string()))?;
            let scope = ConnectorScope {
                host: account.instance().to_owned(),
                account: Some(account.to_string()),
                repository: Some(repository.to_owned()),
            };
            let value = into_complete(connector.read_project(&scope, now))?;
            Ok(value.to_string())
        }
        Provider::Forgejo => {
            let (owner, repo) = repository
                .split_once('/')
                .filter(|(owner, repo)| {
                    !owner.is_empty() && !repo.is_empty() && !repo.contains('/')
                })
                .ok_or("expected Forgejo repository in owner/repo form")?;
            let broker = ProfileCredentialBroker::new(profile.clone())?;
            let base_url = format!("https://{}", account.instance());
            let mut connector = ForgejoConnector::for_account(
                broker,
                account.clone(),
                &base_url,
                ForgeFlavor::Forgejo,
            )?;
            let value = into_complete(connector.get_repository(owner, repo, now))?;
            Ok(json!({
                "provider_id": value.provider_id,
                "full_name": value.full_name,
                "owner": value.owner,
                "name": value.name,
                "default_branch": value.default_branch,
                "html_url": value.html_url,
                "clone_url": value.clone_url,
                "private": value.private,
                "archived": value.archived,
            })
            .to_string())
        }
        Provider::AzureDevOps => {
            let token_provider = AzCliTokenProvider::for_profile(profile, account)?;
            let transport = CurlAzureTransport::new(token_provider);
            let mut connector = AzureDevOpsConnector::for_account(transport, account)?;
            let scope = ConnectorScope {
                host: account.instance().to_owned(),
                account: Some(account.to_string()),
                repository: Some(repository.to_owned()),
            };
            let value = into_complete(connector.read_repository(&scope, now))?;
            Ok(value.to_string())
        }
    }
}

fn into_complete<T>(outcome: FetchOutcome<T>) -> Result<T, String> {
    match outcome {
        FetchOutcome::Complete { value, .. } => Ok(value),
        FetchOutcome::Empty { .. } => Err("remote host returned no repository data".into()),
        FetchOutcome::Partial { reason, .. } | FetchOutcome::Stale { reason, .. } => Err(reason),
        FetchOutcome::Denied { message, .. }
        | FetchOutcome::Deleted { message, .. }
        | FetchOutcome::RateLimited { message, .. } => Err(message),
    }
}

#[allow(clippy::disallowed_methods)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            duration.as_millis().try_into().unwrap_or(i64::MAX)
        })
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
