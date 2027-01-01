use std::io;
use std::path::Path;
use std::process::ExitCode;

use forge_core::action::ActorRole;
use forge_core::claim::{Actor, Refusal};
use forge_server::why::WhyReplay;
use forge_server::{
    claims,
    mcp::{ClaimSession, serve_stdio_with_replay},
};
use forge_store::claim::ClaimError;
use forge_store::{SqliteStore, StoreError};
use serde_json::{Map, Value, json};

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, emit_json};

pub fn run(command: &str, args: &[String]) -> ExitCode {
    let json = command != "mcp" && has_json_flag(args);
    let store_path = extract_store_path(args).unwrap_or(DEFAULT_STORE_PATH);
    let result = parse_and_run(command, args);
    match result {
        Ok(Some(data)) => {
            if json {
                emit_json(command, true, &data.to_string());
            } else {
                println!("{data:#}");
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(None) => ExitCode::from(EXIT_OK),
        Err(error) => refusal_for_error(command, store_path, error).emit(json),
    }
}

fn extract_store_path(args: &[String]) -> Option<&str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--store" {
            return iter
                .next()
                .filter(|path| !path.is_empty() && !path.starts_with("--"))
                .map(String::as_str);
        }
    }
    None
}

fn refusal_for_error(command: &str, store_path: &str, error: claims::RequestError) -> CliRefusal {
    match error {
        claims::RequestError::Usage => CliRefusal::usage(
            command,
            format!("invalid or missing arguments for sup {command}"),
            format!(
                "check required flags for sup {command} (e.g. --actor/--human and required fields)"
            ),
        )
        .with_extra("reason_code", json!("invalid_arguments")),
        claims::RequestError::Store(err) => {
            let mut refusal = CliRefusal::from_store_error(command, store_path, &err)
                .with_exit_code(EXIT_UNREADABLE);
            if !matches!(err, StoreError::SchemaTooNew { .. }) {
                refusal = refusal.with_extra("reason_code", json!("store_error"));
            }
            refusal
        }
        claims::RequestError::Claim(ClaimError::Store(err)) => {
            let mut refusal =
                CliRefusal::from_store_error(command, store_path, &err).with_exit_code(EXIT_FAILED);
            if !matches!(err, StoreError::SchemaTooNew { .. }) {
                refusal = refusal.with_extra("reason_code", json!("store_error"));
            }
            refusal
        }
        claims::RequestError::Claim(ClaimError::Refused(reason)) => {
            let (cause, next_step) = describe_claim_refusal(reason);
            CliRefusal::new(command, EXIT_FAILED, cause, store_path, next_step)
                .with_extra("reason_code", json!(reason.code()))
                .with_extra("decision_required", json!(reason.decision_required()))
        }
    }
}

fn describe_claim_refusal(reason: Refusal) -> (&'static str, &'static str) {
    match reason {
        Refusal::InvalidInput => (
            "claim request contains invalid actor or work input",
            "provide a valid actor, repository, target, and positive TTL",
        ),
        Refusal::HumanRequired => (
            "this operation requires a human actor",
            "re-run the command with --human <name>",
        ),
        Refusal::DelegationRequired => (
            "agent claim requires an active human delegation",
            "have a human issue a delegation with sup delegate before claiming",
        ),
        Refusal::DelegationMismatch => (
            "delegation does not match the requested agent or work scope",
            "check the delegation ID, agent, repository, and target, then retry",
        ),
        Refusal::DelegationExpired => (
            "delegation has expired",
            "have a human issue a new delegation with sup delegate",
        ),
        Refusal::DelegationExhausted => (
            "delegation has reached its maximum attempt count",
            "have a human review the attempts and issue a new delegation if needed",
        ),
        Refusal::DelegationExists => (
            "a delegation with this ID already exists",
            "choose a unique --delegation-id and retry",
        ),
        Refusal::Held => (
            "work is already claimed by another active owner",
            "wait for the active claim to expire or have a human run sup takeover",
        ),
        Refusal::Inactive => (
            "claim is not active or does not exist",
            "run sup claims to inspect active claims before retrying",
        ),
        Refusal::NotOwner => (
            "actor does not own this claim",
            "use the owning actor or have a human run sup takeover",
        ),
        Refusal::ConcurrentRepairLimit => (
            "concurrent repair claim limit has been reached",
            "release or finish an existing repair claim before claiming another",
        ),
        Refusal::IncidentAttemptLimit => (
            "incident attempt limit reached; human decision is required",
            "escalate to a human operator to review the incident and decide the next step",
        ),
    }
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
                SqliteStore::open_claims(store.unwrap_or(DEFAULT_STORE_PATH)).map_err(Store)?;
            let session = ClaimSession::new(store, actor);
            let mut session = if let Some(path) = events {
                session.with_why_replay(
                    WhyReplay::load(Path::new(path)).map_err(|err| Store(StoreError::from(err)))?,
                )
            } else {
                session
            };
            session
                .serve_stdio(io::stdin().lock(), io::stdout().lock())
                .map_err(|err| Store(StoreError::from(err)))?;
            return Ok(None);
        }
        if store.is_some() {
            return Err(Usage);
        }
        let replay = events
            .map(|path| {
                WhyReplay::load(Path::new(path)).map_err(|err| Store(StoreError::from(err)))
            })
            .transpose()?;
        serve_stdio_with_replay(io::stdin().lock(), io::stdout().lock(), replay.as_ref())
            .map_err(|err| Store(StoreError::from(err)))?;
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
    let mut store = SqliteStore::open_claims(store.unwrap_or(DEFAULT_STORE_PATH)).map_err(Store)?;
    claims::dispatch(
        &mut store,
        actor,
        command,
        &Value::Object(values),
        claims::now_ms,
    )
    .map(Some)
}
