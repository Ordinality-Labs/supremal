use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, resolve_commits};
use forge_store::{RecordKind, SqliteStore};
use serde_json::{Value, json};

use crate::context::RepoContext;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

struct RefreshInputs {
    repo: PathBuf,
    data_dir: PathBuf,
    trunk: String,
    head: String,
    context: RefreshContext,
}

fn parse_args(args: &[String]) -> Result<RefreshInputs, ExitCode> {
    if !args.is_empty() && !args.iter().any(|arg| arg.starts_with('-')) {
        let [repo, data_dir, trunk, head, proximity, incident] = args else {
            return Err(usage());
        };
        let context = match (proximity.as_str(), incident.as_str()) {
            ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
                near_landing: proximity == "near",
                incident_open: incident == "incident-open",
            },
            _ => return Err(usage()),
        };
        return Ok(RefreshInputs {
            repo: PathBuf::from(repo),
            data_dir: PathBuf::from(data_dir),
            trunk: trunk.clone(),
            head: head.clone(),
            context,
        });
    }

    let (mut repo, mut data_dir, mut store, mut trunk, mut head, mut proximity, mut incident) =
        (None, None, None, None, None, None, None);
    let mut json_flag = false;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        let slot = match arg {
            "--json" if !json_flag => {
                json_flag = true;
                continue;
            }
            "--repo" => &mut repo,
            "--data-dir" => &mut data_dir,
            "--store" => &mut store,
            "--trunk" => &mut trunk,
            "--head" => &mut head,
            "--proximity" => &mut proximity,
            "--incident" => &mut incident,
            _ => return Err(usage()),
        };
        let Some(value) = iter.next().filter(|v| !v.is_empty() && !v.starts_with('-')) else {
            return Err(usage());
        };
        if slot.replace(value).is_some() {
            return Err(usage());
        }
    }

    let explicit_near = match proximity {
        None => None,
        Some("near") => Some(true),
        Some("waiting") => Some(false),
        Some(_) => return Err(usage()),
    };
    let explicit_incident = match incident {
        None => None,
        Some("incident-open") => Some(true),
        Some("no-incident") => Some(false),
        Some(_) => return Err(usage()),
    };

    let resolved =
        RepoContext::resolve(repo.map(Path::new), store.map(Path::new)).map_err(|error| {
            emit_json(
                "refresh",
                false,
                &json!({
                    "status": "error",
                    "reason": "context_resolution_failed",
                    "detail": redact_secrets(&error),
                })
                .to_string(),
            );
            ExitCode::from(EXIT_FAILED)
        })?;

    let Some(repo_path) = repo
        .map(PathBuf::from)
        .or(resolved.git_dir.clone())
        .or(resolved.repo_root.clone())
    else {
        emit_json(
            "refresh",
            false,
            &json!({
                "status": "error",
                "reason": "no_repository",
                "detail": "not inside a Git or Jujutsu repository; pass --repo <PATH>",
            })
            .to_string(),
        );
        return Err(ExitCode::from(EXIT_FAILED));
    };

    let resolved_data_dir = data_dir
        .map(PathBuf::from)
        .unwrap_or_else(|| resolved.data_dir.clone());
    let resolved_trunk = trunk
        .map(str::to_owned)
        .or_else(|| resolved.default_trunk.clone())
        .unwrap_or_else(|| "HEAD".to_owned());
    let resolved_head = head.unwrap_or("HEAD").to_owned();

    let (store_near, store_incident) = infer_store_context(&resolved, &resolved_head);

    Ok(RefreshInputs {
        repo: repo_path,
        data_dir: resolved_data_dir,
        trunk: resolved_trunk,
        head: resolved_head,
        context: RefreshContext {
            near_landing: explicit_near.unwrap_or(store_near),
            incident_open: explicit_incident.unwrap_or(store_incident),
        },
    })
}

fn infer_store_context(resolved: &RepoContext, head: &str) -> (bool, bool) {
    let Ok(Some(store)) = resolved.open_store_readonly() else {
        return (true, false);
    };
    let incident_open = has_open_incident(&store);
    let head_commit = resolved.resolve_rev(head);
    let near_landing = infer_near_landing(&store, head, head_commit.as_deref());
    (near_landing, incident_open)
}

fn has_open_incident(store: &SqliteStore) -> bool {
    if let Ok(incidents) = store.list_view_records(RecordKind::Incident) {
        for record in incidents {
            if let Ok(value) = serde_json::from_str::<Value>(&record.payload) {
                let closed = value["status"]
                    .as_str()
                    .is_some_and(|s| matches!(s, "closed" | "resolved"))
                    || value["resolved"].as_bool() == Some(true)
                    || value["open"].as_bool() == Some(false);
                if !closed {
                    return true;
                }
            } else {
                return true;
            }
        }
    }
    store
        .queue_pause_warnings()
        .is_ok_and(|warnings| !warnings.is_empty())
}

fn infer_near_landing(store: &SqliteStore, head: &str, head_commit: Option<&str>) -> bool {
    let Ok(changes) = store.list_view_records(RecordKind::Change) else {
        return true;
    };
    for record in changes {
        let Ok(value) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let matches = record.id == head
            || value["head"].as_str() == Some(head)
            || value["commit"].as_str() == head_commit
            || value["branch"].as_str() == Some(head);
        if matches {
            if let Some(near) = value["near_landing"].as_bool() {
                return near;
            }
            if let Some(pos) = value["queue_position"].as_u64() {
                return pos <= 1;
            }
        }
    }
    true
}

pub(super) fn run(args: &[String]) -> ExitCode {
    let inputs = match parse_args(args) {
        Ok(inputs) => inputs,
        Err(code) => return code,
    };
    let preparation = (|| {
        let mirror = ManagedMirror::ensure_from_local(&inputs.data_dir, "refresh", &inputs.repo)?;
        if inputs.context.near_landing && !inputs.context.incident_open {
            let revisions = resolve_commits(&inputs.repo, &[&inputs.trunk, &inputs.head])?;
            mirror.prepare_refresh(&revisions[0], &revisions[1], inputs.context, &[])
        } else {
            mirror.prepare_refresh(&inputs.trunk, &inputs.head, inputs.context, &[])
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
        "Usage: sup refresh [--repo PATH] [--data-dir PATH] [--store PATH] [--trunk REV] [--head REV] [--proximity near|waiting] [--incident no-incident|incident-open] [--json]\n\
         Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open>"
    );
    ExitCode::from(EXIT_USAGE)
}
