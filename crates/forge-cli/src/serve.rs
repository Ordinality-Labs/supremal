use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use forge_server::api::{ActionIdentity, Server};
use forge_store::SqliteStore;
use serde_json::json;

use crate::{
    DEFAULT_STORE_PATH, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, default_freshness, emit_json,
};

pub fn run(args: &[String]) -> ExitCode {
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
                    default_freshness(),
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
            default_freshness(),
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

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup serve [--bind 127.0.0.1:0] [--db PATH] [--actor NAME --account PROVIDER:HOST:USER-ID] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
