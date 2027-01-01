use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, resolve_commits};
use serde_json::{Value, json};

use crate::store_path;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut explicit_data_dir: Option<PathBuf> = None;
    let mut positional: Vec<&str> = Vec::with_capacity(args.len());
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        match arg {
            "--data-dir" if explicit_data_dir.is_none() => {
                let Some(path) = iter
                    .next()
                    .filter(|value| !value.trim().is_empty() && !value.starts_with('-'))
                else {
                    return usage();
                };
                explicit_data_dir = Some(PathBuf::from(path));
            }
            "--data-dir" => return usage(),
            other if other.starts_with('-') => return usage(),
            other => positional.push(other),
        }
    }
    let (repo, data_dir, trunk, head, proximity, incident) = match positional.as_slice() {
        [repo, data_dir, trunk, head, proximity, incident] if explicit_data_dir.is_none() => (
            *repo,
            PathBuf::from(data_dir),
            *trunk,
            *head,
            *proximity,
            *incident,
        ),
        [repo, trunk, head, proximity, incident] => (
            *repo,
            store_path::resolve_data_root(explicit_data_dir.as_deref(), None),
            *trunk,
            *head,
            *proximity,
            *incident,
        ),
        _ => return usage(),
    };
    let context = match (proximity, incident) {
        ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
            near_landing: proximity == "near",
            incident_open: incident == "incident-open",
        },
        _ => return usage(),
    };
    let preparation = (|| {
        let mirror = ManagedMirror::ensure_from_local(&data_dir, "refresh", repo)?;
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

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup refresh [--data-dir PATH] REPO TRUNK HEAD <near|waiting> <no-incident|incident-open>\n       sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open>"
    );
    ExitCode::from(EXIT_USAGE)
}
