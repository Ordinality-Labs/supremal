use std::path::Path;
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, resolve_commits};
use serde_json::json;

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{EXIT_FAILED, EXIT_OK, emit_json, redact_secrets};

pub(super) fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let positional: Vec<&String> = args.iter().filter(|arg| arg.as_str() != "--json").collect();
    let [repo, data_dir, trunk, head, proximity, incident] = positional.as_slice() else {
        return usage(json_requested);
    };
    let context = match (proximity.as_str(), incident.as_str()) {
        ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
            near_landing: proximity.as_str() == "near",
            incident_open: incident.as_str() == "incident-open",
        },
        _ => return usage(json_requested),
    };
    let preparation = (|| {
        let mirror = ManagedMirror::ensure_from_local(data_dir, "refresh", repo)?;
        if context.near_landing && !context.incident_open {
            let revisions = resolve_commits(Path::new(repo), &[trunk, head])?;
            mirror.prepare_refresh(&revisions[0], &revisions[1], context, &[])
        } else {
            mirror.prepare_refresh(trunk, head, context, &[])
        }
    })();
    match preparation {
        Ok(RefreshPreparation::Avoided(reason)) => {
            emit_json(
                "refresh",
                true,
                &json!({
                    "status": "avoided", "reason": reason.reason(),
                })
                .to_string(),
            );
            ExitCode::from(EXIT_OK)
        }
        Ok(RefreshPreparation::Agent(packet)) => {
            emit_json(
                "refresh",
                true,
                &json!({
                    "status": "agent_packet", "reason": "source_conflict",
                    "trunk": packet.trunk, "head": packet.head,
                    "do_not_push": packet.do_not_push, "paths_truncated": packet.paths_truncated,
                    "untrusted_conflict_paths": packet.untrusted_conflict_paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
                })
                .to_string(),
            );
            ExitCode::from(EXIT_OK)
        }
        Ok(RefreshPreparation::Ready(rehearsal)) => {
            emit_json(
                "refresh",
                true,
                &json!({
                    "status": "rehearsed", "reason": "derived_conflict",
                    "trunk": rehearsal.trunk(), "head": rehearsal.head(), "candidate": rehearsal.candidate(),
                    "checks": "text_merge_and_derived_rules",
                })
                .to_string(),
            );
            ExitCode::from(EXIT_OK)
        }
        Ok(RefreshPreparation::RehearsalDidNotPass) => CliRefusal::new(
            "refresh",
            EXIT_FAILED,
            "refresh blocked because rehearsal did not pass",
            (*repo).as_str(),
            "inspect the failing rehearsal check and resolve it before refreshing",
        )
        .with_extra("status", json!("blocked"))
        .with_extra("reason", json!("rehearsal_did_not_pass"))
        .emit(true),
        Err(error) => CliRefusal::new(
            "refresh",
            EXIT_FAILED,
            format!("refresh preparation failed: {error}"),
            (*repo).as_str(),
            "verify the repository path, data directory, and revisions, then retry",
        )
        .with_extra("status", json!("error"))
        .with_extra("reason", json!("preparation_failed"))
        .with_extra("detail", json!(error.to_string()))
        .emit(true),
    }
}

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "refresh",
        "invalid arguments for sup refresh",
        "Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open> [--json]",
    )
    .emit(json)
}
