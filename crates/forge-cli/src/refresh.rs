use std::path::Path;
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, resolve_commits};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open> [--json]";

pub(super) fn run(args: &[String]) -> ExitCode {
    let json = args.iter().any(|arg| arg == "--json");
    let mut positional = Vec::with_capacity(args.len());
    let mut seen_json = false;
    for arg in args {
        if arg == "--json" && !seen_json {
            seen_json = true;
        } else {
            positional.push(arg.as_str());
        }
    }
    let [repo, data_dir, trunk, head, proximity, incident] = positional.as_slice() else {
        return usage(json);
    };
    let context = match (*proximity, *incident) {
        ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
            near_landing: *proximity == "near",
            incident_open: *incident == "incident-open",
        },
        _ => return usage(json),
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
    let (ok, result): (bool, Value) = match preparation {
        Ok(RefreshPreparation::Avoided(reason)) => (
            true,
            json!({
                "status": "avoided", "reason": reason.reason(),
            }),
        ),
        Ok(RefreshPreparation::Agent(packet)) => (
            true,
            json!({
                "status": "agent_packet", "reason": "source_conflict",
                "trunk": packet.trunk, "head": packet.head,
                "do_not_push": packet.do_not_push, "paths_truncated": packet.paths_truncated,
                "untrusted_conflict_paths": packet.untrusted_conflict_paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
            }),
        ),
        Ok(RefreshPreparation::Ready(rehearsal)) => (
            true,
            json!({
                "status": "rehearsed", "reason": "derived_conflict",
                "trunk": rehearsal.trunk(), "head": rehearsal.head(), "candidate": rehearsal.candidate(),
                "checks": "text_merge_and_derived_rules",
            }),
        ),
        Ok(RefreshPreparation::RehearsalDidNotPass) => (
            false,
            json!({
                "status": "blocked", "reason": "rehearsal_did_not_pass",
            }),
        ),
        Err(error) => (
            false,
            json!({
            "status": "error", "reason": "preparation_failed", "detail": redact_secrets(&error.to_string()),
            }),
        ),
    };
    emit_json("refresh", ok, &result.to_string());
    ExitCode::from(if ok { EXIT_OK } else { EXIT_FAILED })
}

fn usage(json: bool) -> ExitCode {
    if json {
        emit_json(
            "refresh",
            false,
            &json!({"status": "error", "reason": "invalid_arguments", "detail": USAGE}).to_string(),
        );
    } else {
        eprintln!("{USAGE}");
    }
    ExitCode::from(EXIT_USAGE)
}
