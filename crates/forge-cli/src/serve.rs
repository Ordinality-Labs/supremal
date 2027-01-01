use std::io::{self, Write};
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

use forge_core::git_http::GitTransferLimits;
use forge_server::api::{ActionIdentity, Server};
use forge_server::git_http::{
    GitHttpConfig, GitHttpServer, GitTokenStore, TlsConfig, jsonl_access_log, jsonl_access_writer,
};
use serde_json::json;

use crate::cli::{GlobalContext, ServeArgs};
use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run(args: &ServeArgs, global: &GlobalContext) -> ExitCode {
    if args.git {
        return run_git(args, global);
    }
    let Ok(addr) = args.bind.parse::<SocketAddr>() else {
        return usage();
    };
    let db = global.store_path();
    let json = global.json;
    let server = match (args.actor.as_ref(), args.account.as_ref()) {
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

fn run_git(args: &ServeArgs, global: &GlobalContext) -> ExitCode {
    let Some(options) = git_options(args, global) else {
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

fn git_options<'a>(args: &'a ServeArgs, global: &GlobalContext) -> Option<GitOptions<'a>> {
    if global.explicit_store().is_some() {
        return None;
    }
    let root = args
        .repos_dir
        .as_deref()
        .filter(|value| !value.trim().is_empty())?;
    let tls = match (args.tls_cert.as_deref(), args.tls_key.as_deref()) {
        (Some(cert), Some(key)) if !cert.trim().is_empty() && !key.trim().is_empty() => {
            Some((cert, key))
        }
        (None, None) => None,
        _ => return None,
    };
    let mut limits = GitTransferLimits::default();
    if let Some(value) = args.max_concurrent_per_user {
        if value == 0 {
            return None;
        }
        limits.max_concurrent_per_user = value;
    }
    if let Some(value) = args.transfer_timeout_secs {
        limits.max_transfer_duration_ms = scaled(value, 1000)?;
    }
    if let Some(value) = args.max_memory_mb {
        limits.max_memory_bytes = scaled(value, 1024 * 1024)?;
    }
    Some(GitOptions {
        bind: args.bind.parse().ok()?,
        root,
        tls,
        access_log: args.access_log.as_deref(),
        tokens: args.token_file.as_deref(),
        limits,
        json: global.json,
    })
}

fn scaled(value: u64, factor: u64) -> Option<u64> {
    if value == 0 {
        return None;
    }
    value.checked_mul(factor)
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup serve [--bind 127.0.0.1:0] [--store PATH] [--actor NAME --account PROVIDER:HOST:USER-ID] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
