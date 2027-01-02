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

use crate::output::{OutputMode, emit_ok};
use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json,
    redact_secrets,
};

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let mode = OutputMode::from_args(args);
    let result = parse_and_run(command, args);
    let (exit, data) = match result {
        Ok(Some(data)) => (EXIT_OK, data),
        Ok(None) => return ExitCode::from(EXIT_OK),
        Err(error) => {
            let exit = match error {
                claims::RequestError::Usage => EXIT_USAGE,
                claims::RequestError::Store => EXIT_UNREADABLE,
                claims::RequestError::Claim(_) => EXIT_FAILED,
            };
            (exit, error.data())
        }
    };
    if exit == EXIT_OK {
        emit_ok(command, mode, &data, || format_human(command, &data));
    } else if mode.is_json() {
        emit_json(command, false, &data.to_string());
    } else {
        format_human_error(command, &data);
    }
    ExitCode::from(exit)
}

fn format_human(command: &str, data: &Value) {
    match command {
        "claims" => {
            let claims = data["claims"].as_array();
            if claims.is_none_or(Vec::is_empty) {
                println!("No active claims.");
                return;
            }
            if let Some(claims) = claims {
                for claim in claims {
                    print_claim_line(claim);
                }
            }
        }
        "delegate" => {
            println!(
                "Delegation {} for {}: {} {} {} (attempts: {}/{}, expires_at_ms: {})",
                redact_secrets(data["delegation_id"].as_str().unwrap_or_default()),
                redact_secrets(data["agent"].as_str().unwrap_or_default()),
                data["scope"].as_str().unwrap_or_default(),
                redact_secrets(data["repository"].as_str().unwrap_or_default()),
                redact_secrets(data["target"].as_str().unwrap_or_default()),
                data["attempts_used"],
                data["max_attempts"],
                data["expires_at_ms"],
            );
        }
        "release" => {
            println!("Released claim #{}.", data["claim_id"]);
        }
        _ => print_claim_line(data),
    }
}

fn print_claim_line(claim: &Value) {
    println!(
        "Claim #{} [{}] {} {} owner={} ({}) delegation={} expires_at_ms={}",
        claim["claim_id"],
        claim["scope"].as_str().unwrap_or_default(),
        redact_secrets(claim["repository"].as_str().unwrap_or_default()),
        redact_secrets(claim["target"].as_str().unwrap_or_default()),
        redact_secrets(claim["owner"].as_str().unwrap_or_default()),
        claim["owner_role"].as_str().unwrap_or_default(),
        redact_secrets(claim["delegation_id"].as_str().unwrap_or_default()),
        claim["expires_at_ms"],
    );
}

fn format_human_error(command: &str, data: &Value) {
    let reason = data["reason_code"].as_str().unwrap_or("claim_error");
    let decision = if data["decision_required"].as_bool() == Some(true) {
        " (decision required)"
    } else {
        ""
    };
    let readable = match reason {
        "invalid_arguments" => "invalid arguments",
        "store_error" => "could not access claim store",
        other => other,
    };
    eprintln!("sup {command}: {}{decision}", redact_secrets(readable));
}

fn parse_and_run(command: &str, args: &[String]) -> Result<Option<Value>, claims::RequestError> {
    use claims::RequestError::{Store, Usage};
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
                        .ok_or(Usage)?,
                );
            }
            "--store" if store.is_none() => {
                store = Some(
                    args.next()
                        .filter(|path| !path.is_empty() && !path.starts_with("--"))
                        .ok_or(Usage)?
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
                    .ok_or(Usage)?;
                actor = Some(Actor { name, role });
            }
            flag => {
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
            let store =
                SqliteStore::open_claims(store.unwrap_or(DEFAULT_STORE_PATH)).map_err(|_| Store)?;
            let session = ClaimSession::new(store, actor);
            let mut session = if let Some(path) = events {
                session.with_why_replay(WhyReplay::load(Path::new(path)).map_err(|_| Store)?)
            } else {
                session
            };
            session
                .serve_stdio(io::stdin().lock(), io::stdout().lock())
                .map_err(|_| Store)?;
            return Ok(None);
        }
        if store.is_some() {
            return Err(Usage);
        }
        let replay = events
            .map(|path| WhyReplay::load(Path::new(path)).map_err(|_| Store))
            .transpose()?;
        serve_stdio_with_replay(io::stdin().lock(), io::stdout().lock(), replay.as_ref())
            .map_err(|_| Store)?;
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
