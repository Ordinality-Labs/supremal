use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use forge_connect::{
    ConnectorRegistry, ConnectorScope, GhCliTransport, GitHubConnector, RateBudget,
};
use forge_core::account::AccountId;
use forge_core::git_http::GitTransferLimits;
use forge_server::api::{ActionIdentity, Server};
use forge_server::claims;
use forge_server::git_http::{
    GitHttpConfig, GitHttpServer, GitTokenStore, TlsConfig, jsonl_access_log, jsonl_access_writer,
};
use forge_server::sync::{PollKind, SyncRuntime, SyncTarget};
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::json;

use crate::{DEFAULT_STORE_PATH, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--git") {
        return run_git(args);
    }
    let mut bind = None;
    let mut db = None;
    let mut actor = None;
    let mut account = None;
    let mut repos: Vec<String> = Vec::new();
    let mut json = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" && !json {
            json = true;
            continue;
        }
        if arg == "--repo" {
            let Some(value) = args
                .next()
                .filter(|arg| !arg.trim().is_empty() && !arg.starts_with("--"))
            else {
                return usage();
            };
            repos.push(value.clone());
            continue;
        }
        let slot = match arg.as_str() {
            "--bind" => &mut bind,
            "--db" => &mut db,
            "--actor" => &mut actor,
            "--account" => &mut account,
            _ => return usage(),
        };
        if slot.is_some() {
            return usage();
        }
        let Some(value) = args
            .next()
            .filter(|arg| !arg.trim().is_empty() && !arg.starts_with("--"))
        else {
            return usage();
        };
        *slot = Some(value);
    }
    let Ok(addr) = bind
        .map_or("127.0.0.1:0", String::as_str)
        .parse::<SocketAddr>()
    else {
        return usage();
    };
    let db = db
        .map(PathBuf::from)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
    let server = match (actor, account) {
        (None, None) if repos.is_empty() => Server::bind(addr, db),
        (Some(actor), Some(account)) if repos.is_empty() => Server::bind_with_actions(
            addr,
            db,
            ActionIdentity {
                actor: actor.clone(),
                account: account.clone(),
            },
        ),
        (Some(actor), Some(account)) => {
            let Some(profile) = Profile::from_database(&db) else {
                return serve_error(json, "sync with --repo requires a profile database");
            };
            let Some(account_id) = AccountId::parse(account) else {
                return serve_error(
                    json,
                    "sync with --repo requires a permanent account ID (PROVIDER:HOST:USER-ID)",
                );
            };
            let host = account_id.instance().to_owned();
            let account_str = account_id.to_string();
            let targets: Vec<SyncTarget> = repos
                .into_iter()
                .map(|repo| {
                    SyncTarget::new(
                        "github",
                        ConnectorScope {
                            host: host.clone(),
                            account: Some(account_str.clone()),
                            repository: Some(repo),
                        },
                        PollKind::OpenChanges,
                    )
                })
                .collect();
            let identity = ActionIdentity {
                actor: actor.clone(),
                account: account_str,
            };
            Server::bind_with_sync(
                addr,
                db,
                Some(identity),
                Box::new(move || {
                    let mut registry = ConnectorRegistry::default();
                    if let Ok(transport) = GhCliTransport::new(profile, account_id) {
                        let connector = GitHubConnector::new(
                            transport,
                            RateBudget::default_at(claims::now_ms()),
                        );
                        let _ = registry.register(connector);
                    }
                    SyncRuntime::new(registry, targets)
                }),
            )
        }
        _ => return usage(),
    };
    let server = match server {
        Ok(server) => server,
        Err(error) => return serve_error(json, &error.to_string()),
    };
    let address = server.local_addr();
    let token = server.session_token();
    if json {
        emit_json(
            "serve",
            true,
            &json!({"address":address.to_string(), "session_token":token}).to_string(),
        );
    } else {
        println!("Supremal API: http://{address}/api/v1\nSession token: {token}");
    }
    if let Err(error) = io::stdout().flush().and_then(|()| server.wait()) {
        eprintln!("sup serve: {error}");
        return ExitCode::from(EXIT_UNREADABLE);
    }
    ExitCode::from(EXIT_OK)
}

fn run_git(args: &[String]) -> ExitCode {
    let Some(options) = git_options(args) else {
        eprintln!(
            "Usage: sup serve --git --repos-dir PATH [--bind ADDR] [--tls-cert PATH --tls-key PATH] [--access-log PATH] [--token-file PATH] [--max-concurrent-per-user N] [--transfer-timeout-secs N] [--max-memory-mb N] [--json]"
        );
        return ExitCode::from(EXIT_USAGE);
    };
    let json = options.json;
    let https = options.tls.is_some();
    let result = options.start().and_then(|server| {
        let address = server.local_addr();
        let scheme = if https { "https" } else { "http" };
        if json {
            emit_json(
                "serve",
                true,
                &json!({"address": address.to_string(), "url": format!("{scheme}://{address}")})
                    .to_string(),
            );
        } else {
            println!("Supremal Git: {scheme}://{address}");
        }
        io::stdout().flush()?;
        server.wait()
    });
    if let Err(error) = result {
        if json {
            emit_json(
                "serve",
                false,
                &json!({"error": error.to_string()}).to_string(),
            );
        } else {
            eprintln!("sup serve: {error}");
        }
        return ExitCode::from(EXIT_UNREADABLE);
    }
    ExitCode::from(EXIT_OK)
}

struct GitOptions<'a> {
    bind: SocketAddr,
    root: &'a str,
    tls: Option<(&'a str, &'a str)>,
    access_log: Option<&'a str>,
    tokens: Option<&'a str>,
    limits: GitTransferLimits,
    json: bool,
}

impl GitOptions<'_> {
    fn start(self) -> io::Result<GitHttpServer> {
        let tls = self
            .tls
            .map(|(cert, key)| TlsConfig::from_pem(cert, key))
            .transpose()?;
        let tokens = self
            .tokens
            .map(GitTokenStore::from_file)
            .transpose()?
            .unwrap_or_default();
        let access_log = self
            .access_log
            .map(jsonl_access_log)
            .transpose()?
            .unwrap_or_else(|| jsonl_access_writer(io::stderr()));
        GitHttpServer::bind(GitHttpConfig {
            bind: self.bind,
            repos_root: self.root.into(),
            tls,
            limits: self.limits,
            tokens: Arc::new(tokens),
            access_log: Some(access_log),
        })
    }
}

fn git_options(args: &[String]) -> Option<GitOptions<'_>> {
    let mut values = HashMap::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        let value = match arg {
            "--git" | "--json" => "",
            "--bind"
            | "--repos-dir"
            | "--tls-cert"
            | "--tls-key"
            | "--access-log"
            | "--token-file"
            | "--max-concurrent-per-user"
            | "--transfer-timeout-secs"
            | "--max-memory-mb" => args
                .next()
                .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))?,
            _ => return None,
        };
        if values.insert(arg, value).is_some() {
            return None;
        }
    }
    let value = |key| values.get(key).copied();
    let tls = match (value("--tls-cert"), value("--tls-key")) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        _ => return None,
    };
    let mut limits = GitTransferLimits::default();
    if let Some(value) = value("--max-concurrent-per-user") {
        limits.max_concurrent_per_user = value.parse().ok().filter(|&value| value > 0)?;
    }
    if let Some(value) = value("--transfer-timeout-secs") {
        limits.max_transfer_duration_ms = scaled(value, 1000)?;
    }
    if let Some(value) = value("--max-memory-mb") {
        limits.max_memory_bytes = scaled(value, 1024 * 1024)?;
    }
    Some(GitOptions {
        bind: value("--bind").unwrap_or("127.0.0.1:0").parse().ok()?,
        root: value("--repos-dir")?,
        tls,
        access_log: value("--access-log"),
        tokens: value("--token-file"),
        limits,
        json: value("--json").is_some(),
    })
}

fn scaled(value: &str, factor: u64) -> Option<u64> {
    value
        .parse::<u64>()
        .ok()
        .filter(|&value| value > 0)?
        .checked_mul(factor)
}

fn serve_error(json: bool, error: &str) -> ExitCode {
    if json {
        emit_json("serve", false, &json!({"error": error}).to_string());
    } else {
        eprintln!("sup serve: {error}");
    }
    ExitCode::from(EXIT_UNREADABLE)
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup serve [--bind 127.0.0.1:0] [--db PATH] [--actor NAME --account PROVIDER:HOST:USER-ID [--repo OWNER/REPO]] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
