use std::path::Path;
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::vcs::{default_adapters, discover_workspace};
use forge_git::{ManagedMirror, resolve_commits};
use forge_server::vcs::{DEFAULT_VCS_TIMEOUT, losses_json};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

pub(super) fn run(args: &[String]) -> ExitCode {
    let [repo, data_dir, trunk, head, proximity, incident] = args else {
        return usage();
    };
    let context = match (proximity.as_str(), incident.as_str()) {
        ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
            near_landing: proximity == "near",
            incident_open: incident == "incident-open",
        },
        _ => return usage(),
    };
    let (ord, jj) = default_adapters(Some(DEFAULT_VCS_TIMEOUT));
    let workspace = match discover_workspace(Path::new(repo), &ord, &jj) {
        Ok(workspace) => workspace,
        Err(error) => {
            let result = json!({
                "status": "error", "reason": "preparation_failed", "detail": redact_secrets(&error.to_string()),
            });
            emit_json("refresh", false, &result.to_string());
            return ExitCode::from(EXIT_FAILED);
        }
    };
    let git_repo = workspace.git_dir();
    let preparation = (|| {
        let mirror = ManagedMirror::ensure_from_local(data_dir, "refresh", git_repo)?;
        if context.near_landing && !context.incident_open {
            let revisions = resolve_commits(git_repo, &[trunk, head])?;
            mirror.prepare_refresh(&revisions[0], &revisions[1], context, &[])
        } else {
            mirror.prepare_refresh(trunk, head, context, &[])
        }
    })();
    let (ok, mut result): (bool, Value) = match preparation {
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
    if !workspace.losses.is_empty() {
        result["git_backend_losses"] = json!(losses_json(&workspace.losses));
    }
    emit_json("refresh", ok, &result.to_string());
    ExitCode::from(if ok { EXIT_OK } else { EXIT_FAILED })
}

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open>"
    );
    ExitCode::from(EXIT_USAGE)
}
