use std::io;
use std::process::ExitCode;

use forge_core::action::ActorRole;
use forge_core::claim::Actor;
use forge_server::why::WhyReplay;
use forge_server::{
    claims,
    mcp::{ClaimSession, serve_stdio_with_replay},
};
use forge_store::SqliteStore;
use serde_json::{Map, Value, json};

use crate::cli::{
    ClaimCreateArgs, DelegateArgs, GlobalContext, HeartbeatArgs, McpArgs, ReleaseArgs, TakeoverArgs,
};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub fn run_claim(args: &ClaimCreateArgs, global: &GlobalContext) -> ExitCode {
    let values = json!({
        "scope": args.scope,
        "repository": args.repository,
        "target": args.target,
        "delegation_id": args.delegation_id,
        "ttl_ms": args.ttl_ms,
    });
    dispatch_command(
        "claim",
        Actor {
            name: &args.actor,
            role: ActorRole::Agent,
        },
        values,
        global,
    )
}

pub fn run_claims(global: &GlobalContext) -> ExitCode {
    dispatch_command(
        "claims",
        Actor {
            name: "",
            role: ActorRole::RepositoryText,
        },
        Value::Object(Map::new()),
        global,
    )
}

pub fn run_delegate(args: &DelegateArgs, global: &GlobalContext) -> ExitCode {
    let values = json!({
        "scope": args.scope,
        "repository": args.repository,
        "target": args.target,
        "delegation_id": args.delegation_id,
        "agent": args.agent,
        "ttl_ms": args.ttl_ms,
        "max_attempts": args.max_attempts,
    });
    dispatch_command(
        "delegate",
        Actor {
            name: &args.human,
            role: ActorRole::Human,
        },
        values,
        global,
    )
}

pub fn run_heartbeat(args: &HeartbeatArgs, global: &GlobalContext) -> ExitCode {
    let actor = actor_from_pair(args.actor.as_deref(), args.human.as_deref());
    let values = json!({
        "claim_id": args.claim_id,
        "ttl_ms": args.ttl_ms,
    });
    dispatch_command("heartbeat", actor, values, global)
}

pub fn run_release(args: &ReleaseArgs, global: &GlobalContext) -> ExitCode {
    let actor = actor_from_pair(args.actor.as_deref(), args.human.as_deref());
    let values = json!({
        "claim_id": args.claim_id,
    });
    dispatch_command("release", actor, values, global)
}

pub fn run_takeover(args: &TakeoverArgs, global: &GlobalContext) -> ExitCode {
    let values = json!({
        "claim_id": args.claim_id,
        "ttl_ms": args.ttl_ms,
    });
    dispatch_command(
        "takeover",
        Actor {
            name: &args.human,
            role: ActorRole::Human,
        },
        values,
        global,
    )
}

pub fn run_mcp(args: &McpArgs, global: &GlobalContext) -> ExitCode {
    let actor = match (args.actor.as_deref(), args.human.as_deref()) {
        (_, Some(name)) => Some(Actor {
            name,
            role: ActorRole::Human,
        }),
        (Some(name), None) => Some(Actor {
            name,
            role: ActorRole::Agent,
        }),
        (None, None) => None,
    };
    let result = (|| -> Result<(), claims::RequestError> {
        if let Some(actor) = actor {
            let path = global.store_path();
            let store = SqliteStore::open_claims(&path).map_err(|_| claims::RequestError::Store)?;
            let session = ClaimSession::new(store, actor);
            let mut session = if let Some(events) = args.events.as_deref() {
                session.with_why_replay(
                    WhyReplay::load(events).map_err(|_| claims::RequestError::Store)?,
                )
            } else {
                session
            };
            session
                .serve_stdio(io::stdin().lock(), io::stdout().lock())
                .map_err(|_| claims::RequestError::Store)?;
            return Ok(());
        }
        if global.explicit_store().is_some() {
            return Err(claims::RequestError::Usage);
        }
        let replay = args
            .events
            .as_deref()
            .map(|path| WhyReplay::load(path).map_err(|_| claims::RequestError::Store))
            .transpose()?;
        serve_stdio_with_replay(io::stdin().lock(), io::stdout().lock(), replay.as_ref())
            .map_err(|_| claims::RequestError::Store)?;
        Ok(())
    })();
    match result {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(error) => {
            let exit = match error {
                claims::RequestError::Usage => EXIT_USAGE,
                claims::RequestError::Store => EXIT_UNREADABLE,
                claims::RequestError::Claim(_) => EXIT_FAILED,
            };
            eprintln!("mcp: {}", error.data());
            ExitCode::from(exit)
        }
    }
}

fn actor_from_pair<'a>(actor: Option<&'a str>, human: Option<&'a str>) -> Actor<'a> {
    if let Some(name) = human {
        Actor {
            name,
            role: ActorRole::Human,
        }
    } else {
        Actor {
            name: actor.unwrap_or_default(),
            role: ActorRole::Agent,
        }
    }
}

fn dispatch_command(
    command: &str,
    actor: Actor<'_>,
    values: Value,
    global: &GlobalContext,
) -> ExitCode {
    let path = global.store_path();
    let result = SqliteStore::open_claims(&path)
        .map_err(|_| claims::RequestError::Store)
        .and_then(|mut store| {
            claims::dispatch(&mut store, actor, command, &values, claims::now_ms)
        });
    let (exit, data) = match result {
        Ok(data) => (EXIT_OK, data),
        Err(error) => {
            let exit = match error {
                claims::RequestError::Usage => EXIT_USAGE,
                claims::RequestError::Store => EXIT_UNREADABLE,
                claims::RequestError::Claim(_) => EXIT_FAILED,
            };
            (exit, error.data())
        }
    };
    if global.json {
        emit_json(command, exit == EXIT_OK, &data.to_string());
    } else if exit == EXIT_OK {
        println!("{data:#}");
    } else {
        eprintln!("{command}: {data}");
    }
    ExitCode::from(exit)
}
