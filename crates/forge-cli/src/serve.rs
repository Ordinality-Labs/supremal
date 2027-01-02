use std::collections::HashMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use forge_core::git_http::GitTransferLimits;
use forge_server::api::{ActionIdentity, Server};
use forge_server::git_http::{
    GitHttpConfig, GitHttpServer, GitTokenStore, TlsConfig, jsonl_access_log, jsonl_access_writer,
};
use forge_server::git_ssh::{GitSshConfig, GitSshServer};
use forge_store::SqliteStore;
use serde_json::{Map, Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--git") {
        return run_git(args);
    }
    let mut bind = None;
    let mut db = None;
    let mut actor = None;
    let mut account = None;
    let mut json = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "--json" && !json {
            json = true;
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
        (None, None) => Server::bind(addr, db),
        (Some(actor), Some(account)) => Server::bind_with_actions(
            addr,
            db,
            ActionIdentity {
                actor: actor.clone(),
                account: account.clone(),
            },
        ),
        _ => return usage(),
    };
    let server = match server {
        Ok(server) => server,
        Err(error) => {
            if json {
                emit_json(
                    "serve",
                    false,
                    &json!({"error":error.to_string()}).to_string(),
                );
            } else {
                eprintln!("sup serve: {error}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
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
            "Usage: sup serve --git --repos-dir PATH [--bind ADDR] [--ssh-bind ADDR] [--db PATH] [--ssh-host-key PATH]... [--tls-cert PATH --tls-key PATH] [--access-log PATH] [--token-file PATH] [--max-concurrent-per-user N] [--transfer-timeout-secs N] [--max-memory-mb N] [--json]"
        );
        return ExitCode::from(EXIT_USAGE);
    };
    let json = options.json;
    let https = options.tls.is_some();
    let result = options.start().and_then(|servers| {
        let mut payload = Map::new();
        if let Some(http) = &servers.http {
            let address = http.local_addr();
            let scheme = if https { "https" } else { "http" };
            payload.insert("address".into(), Value::String(address.to_string()));
            payload.insert("url".into(), Value::String(format!("{scheme}://{address}")));
            if !json {
                println!("Supremal Git: {scheme}://{address}");
            }
        }
        if let Some(ssh) = &servers.ssh {
            let address = ssh.local_addr();
            payload.insert("ssh_address".into(), Value::String(address.to_string()));
            payload.insert("ssh_url".into(), Value::String(format!("ssh://{address}")));
            if !json {
                println!("Supremal Git SSH: ssh://{address}");
            }
        }
        if json {
            emit_json("serve", true, &Value::Object(payload).to_string());
        }
        io::stdout().flush()?;
        servers.wait()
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

struct RunningGitServers {
    http: Option<GitHttpServer>,
    ssh: Option<GitSshServer>,
}

impl RunningGitServers {
    fn wait(self) -> io::Result<()> {
        match (self.http, self.ssh) {
            (Some(http), None) => http.wait(),
            (None, Some(ssh)) => ssh.wait(),
            (Some(http), Some(ssh)) => {
                let ssh_thread = std::thread::Builder::new()
                    .name("sup-git-ssh-wait".into())
                    .spawn(move || ssh.wait())?;
                let http_res = http.wait();
                let ssh_res = ssh_thread
                    .join()
                    .map_err(|_| io::Error::other("Git SSH waiter thread panicked"))?;
                http_res.and(ssh_res)
            }
            (None, None) => Ok(()),
        }
    }
}

struct GitOptions<'a> {
    bind: Option<SocketAddr>,
    ssh_bind: Option<SocketAddr>,
    db: Option<&'a str>,
    ssh_host_keys: Vec<&'a str>,
    root: &'a str,
    tls: Option<(&'a str, &'a str)>,
    access_log: Option<&'a str>,
    tokens: Option<&'a str>,
    limits: GitTransferLimits,
    json: bool,
}

impl GitOptions<'_> {
    fn start(self) -> io::Result<RunningGitServers> {
        let access_log = self
            .access_log
            .map(jsonl_access_log)
            .transpose()?
            .unwrap_or_else(|| jsonl_access_writer(io::stderr()));
        let http = if let Some(bind) = self.bind {
            let tls = self
                .tls
                .map(|(cert, key)| TlsConfig::from_pem(cert, key))
                .transpose()?;
            let tokens = self
                .tokens
                .map(GitTokenStore::from_file)
                .transpose()?
                .unwrap_or_default();
            Some(GitHttpServer::bind(GitHttpConfig {
                bind,
                repos_root: self.root.into(),
                tls,
                limits: self.limits,
                tokens: Arc::new(tokens),
                access_log: Some(Arc::clone(&access_log)),
            })?)
        } else {
            None
        };
        let ssh = if let Some(ssh_bind) = self.ssh_bind {
            let db_path = self
                .db
                .map(PathBuf::from)
                .or_else(SqliteStore::configured_path)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH));
            let host_key_paths = self.ssh_host_keys.into_iter().map(PathBuf::from).collect();
            Some(GitSshServer::bind(GitSshConfig {
                bind: ssh_bind,
                repos_root: self.root.into(),
                db_path,
                host_key_paths,
                limits: self.limits,
                access_log: Some(access_log),
                clock: None,
            })?)
        } else {
            None
        };
        Ok(RunningGitServers { http, ssh })
    }
}

fn git_options(args: &[String]) -> Option<GitOptions<'_>> {
    let mut values = HashMap::new();
    let mut ssh_host_keys = Vec::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if arg == "--ssh-host-key" {
            let value = args
                .next()
                .filter(|value| !value.trim().is_empty() && !value.starts_with("--"))?;
            ssh_host_keys.push(value);
            continue;
        }
        let value = match arg {
            "--git" | "--json" => "",
            "--bind"
            | "--ssh-bind"
            | "--db"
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
    let ssh_bind = value("--ssh-bind")
        .map(str::parse::<SocketAddr>)
        .transpose()
        .ok()?;
    let bind = match value("--bind") {
        Some(raw) => Some(raw.parse().ok()?),
        None if ssh_bind.is_some() => None,
        None => Some("127.0.0.1:0".parse().ok()?),
    };
    if bind.is_none() && (tls.is_some() || value("--token-file").is_some()) {
        return None;
    }
    if ssh_bind.is_none() && (value("--db").is_some() || !ssh_host_keys.is_empty()) {
        return None;
    }
    Some(GitOptions {
        bind,
        ssh_bind,
        db: value("--db"),
        ssh_host_keys,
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

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup serve [--bind 127.0.0.1:0] [--db PATH] [--actor NAME --account PROVIDER:HOST:USER-ID] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
