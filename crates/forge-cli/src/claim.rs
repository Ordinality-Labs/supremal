use std::io;
use std::path::Path;
use std::process::ExitCode;

use forge_core::action::ActorRole;
use forge_core::claim::Actor;
use forge_server::why::WhyReplay;
use forge_server::{
    claims,
    mcp::{ClaimSession, serve_stdio_with_replay},
};
use forge_store::SqliteStore;
use serde_json::{Map, Value};

use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

const MCP_USAGE_HINT: &str = "Usage: sup mcp [--events <path>] | sup mcp (--actor <name> | --human <name>) [--store <path>] [--events <path>]";

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    let result = parse_and_run(command, args);
    let (exit, data) = match result {
        Ok(Some(data)) => (EXIT_OK, data),
        Ok(None) => return ExitCode::from(EXIT_OK),
        Err(error) => {
            let exit = match error {
                claims::RequestError::Usage | claims::RequestError::UsageDetail { .. } => {
                    EXIT_USAGE
                }
                claims::RequestError::Store | claims::RequestError::StoreDetail { .. } => {
                    EXIT_UNREADABLE
                }
                claims::RequestError::Claim(_) => EXIT_FAILED,
            };
            (exit, error.data())
        }
    };
    if json {
        emit_json(command, exit == EXIT_OK, &data.to_string());
    } else if exit == EXIT_OK {
        println!("{data:#}");
    } else {
        eprintln!("{command}: {data}");
    }
    ExitCode::from(exit)
}

fn parse_and_run(command: &str, args: &[String]) -> Result<Option<Value>, claims::RequestError> {
    use claims::RequestError::{Store, Usage};
    let mcp_usage =
        |message: String| claims::RequestError::usage_detail(message, Some(MCP_USAGE_HINT));
    let mut store = None;
    let mut events = None;
    let mut actor = None;
    let mut args = args.iter();
    let mut values = Map::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if command != "mcp" => {}
            "--events" if command == "mcp" && events.is_none() => {
                events = Some(
                    args.next()
                        .filter(|path| !path.is_empty() && !path.starts_with("--"))
                        .ok_or_else(|| mcp_usage("missing value for --events".to_owned()))?,
                );
            }
            "--store" if store.is_none() => {
                store = Some(
                    args.next()
                        .filter(|path| !path.is_empty() && !path.starts_with("--"))
                        .ok_or_else(|| {
                            if command == "mcp" {
                                mcp_usage("missing value for --store".to_owned())
                            } else {
                                Usage
                            }
                        })?
                        .as_str(),
                );
            }
            "--actor" | "--human" if actor.is_none() && command != "claims" => {
                let role = match (arg.as_str(), command) {
                    ("--human", "delegate" | "takeover" | "heartbeat" | "release" | "mcp") => {
                        ActorRole::Human
                    }
                    ("--actor", "claim" | "heartbeat" | "release" | "mcp") => ActorRole::Agent,
                    _ => return Err(Usage),
                };
                let name = args
                    .next()
                    .filter(|name| !name.starts_with("--"))
                    .ok_or_else(|| {
                        if command == "mcp" {
                            mcp_usage(format!("missing value for {arg}"))
                        } else {
                            Usage
                        }
                    })?;
                actor = Some(Actor { name, role });
            }
            flag => {
                if command == "mcp" {
                    return Err(mcp_usage(format!(
                        "unexpected or duplicate argument: {flag}"
                    )));
                }
                let key = flag.strip_prefix("--").ok_or(Usage)?.replace('-', "_");
                let (_, ty) = claims::arguments(command)
                    .iter()
                    .find(|(k, _)| *k == key)
                    .ok_or(Usage)?;
                let value = args.next().filter(|v| !v.starts_with("--")).ok_or(Usage)?;
                let value = if *ty == "integer" {
                    Value::from(value.parse::<i64>().map_err(|_| Usage)?)
                } else {
                    Value::from(value.as_str())
                };
                if values.insert(key, value).is_some() {
                    return Err(Usage);
                }
            }
        }
    }
    if command == "mcp" {
        if let Some(actor) = actor {
            let store_path = Path::new(store.unwrap_or(DEFAULT_STORE_PATH));
            let store = SqliteStore::open_claims(store_path).map_err(|err| {
                claims::RequestError::store_detail(
                    Some(store_path),
                    err,
                    Some("Verify that the --store path is readable, writable, and uses a compatible Supremal SQLite schema."),
                )
            })?;
            let session = ClaimSession::new(store, actor);
            let mut session = if let Some(path) = events {
                let events_path = Path::new(path);
                let replay = WhyReplay::load(events_path).map_err(|err| {
                    claims::RequestError::store_detail(
                        Some(events_path),
                        err,
                        Some("Verify that the --events file exists, is readable, and contains valid JSONL events."),
                    )
                })?;
                session.with_why_replay(replay)
            } else {
                session
            };
            session
                .serve_stdio(io::stdin().lock(), io::stdout().lock())
                .map_err(|err| {
                    claims::RequestError::store_detail(
                        None,
                        err,
                        Some("Ensure stdin and stdout remain open for JSON-RPC stdio framing."),
                    )
                })?;
            return Ok(None);
        }
        if store.is_some() {
            return Err(mcp_usage(
                "--store requires --actor <name> or --human <name>".to_owned(),
            ));
        }
        let replay = events
            .map(|path| {
                let events_path = Path::new(path);
                WhyReplay::load(events_path).map_err(|err| {
                    claims::RequestError::store_detail(
                        Some(events_path),
                        err,
                        Some("Verify that the --events file exists, is readable, and contains valid JSONL events."),
                    )
                })
            })
            .transpose()?;
        serve_stdio_with_replay(io::stdin().lock(), io::stdout().lock(), replay.as_ref()).map_err(
            |err| {
                claims::RequestError::store_detail(
                    None,
                    err,
                    Some("Ensure stdin and stdout remain open for JSON-RPC stdio framing."),
                )
            },
        )?;
        return Ok(None);
    }
    let actor = if command == "claims" {
        Actor {
            name: "",
            role: ActorRole::RepositoryText,
        }
    } else {
        actor.ok_or(Usage)?
    };
    if values.len() != claims::arguments(command).len() {
        return Err(Usage);
    }
    let store_path = Path::new(store.unwrap_or(DEFAULT_STORE_PATH));
    if command == "claims" {
        if !store_path.try_exists().map_err(|_| Store)? {
            return Ok(Some(serde_json::json!({"claims": []})));
        }
        let mut store = SqliteStore::open_claims_readonly(store_path).map_err(|_| Store)?;
        return claims::dispatch(
            &mut store,
            actor,
            command,
            &Value::Object(values),
            claims::now_ms,
        )
        .map(Some);
    }
    let mut store = SqliteStore::open_claims(store_path).map_err(|_| Store)?;
    claims::dispatch(
        &mut store,
        actor,
        command,
        &Value::Object(values),
        claims::now_ms,
    )
    .map(Some)
}
