use std::path::Path;
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, resolve_commits};
use serde_json::{Value, json};

use crate::output::{OutputMode, emit_usage_error};
use crate::{EXIT_FAILED, EXIT_OK, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open> [--json]";

pub(super) fn run(args: &[String]) -> ExitCode {
    let mode = OutputMode::from_args(args);
    let mut json_count = 0usize;
    let mut positional = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--json" {
            json_count += 1;
        } else {
            positional.push(arg.as_str());
        }
    }
    if json_count > 1 {
        return emit_usage_error("refresh", mode, USAGE);
    }
    let [repo, data_dir, trunk, head, proximity, incident] = positional.as_slice() else {
        return emit_usage_error("refresh", mode, USAGE);
    };
    let context = match (*proximity, *incident) {
        ("near" | "waiting", "incident-open" | "no-incident") => RefreshContext {
            near_landing: *proximity == "near",
            incident_open: *incident == "incident-open",
        },
        _ => return emit_usage_error("refresh", mode, USAGE),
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
    if mode.is_json() {
        emit_json("refresh", ok, &result.to_string());
    } else {
        format_human(&result);
    }
    ExitCode::from(if ok { EXIT_OK } else { EXIT_FAILED })
}

fn format_human(result: &Value) {
    let status = result["status"].as_str().unwrap_or("unknown");
    let reason = result["reason"].as_str().unwrap_or("unknown");
    match status {
        "avoided" => println!("Refresh avoided: {reason}."),
        "agent_packet" => {
            println!("Refresh requires conflict resolution ({reason}):");
            println!("  Trunk: {}", result["trunk"].as_str().unwrap_or_default());
            println!("  Head: {}", result["head"].as_str().unwrap_or_default());
            if result["do_not_push"].as_bool() == Some(true) {
                println!("  Do not push: true");
            }
            if let Some(paths) = result["untrusted_conflict_paths"].as_array() {
                println!("  Conflict paths:");
                for path in paths.iter().filter_map(Value::as_str) {
                    println!("    - {path}");
                }
            }
            if result["paths_truncated"].as_bool() == Some(true) {
                println!("  (conflict paths truncated)");
            }
        }
        "rehearsed" => {
            println!(
                "Refresh rehearsed ({reason}): trunk={} head={} candidate={} checks={}",
                result["trunk"].as_str().unwrap_or_default(),
                result["head"].as_str().unwrap_or_default(),
                result["candidate"].as_str().unwrap_or_default(),
                result["checks"].as_str().unwrap_or_default(),
            );
        }
        "blocked" => eprintln!("Refresh blocked: {reason}."),
        "error" => {
            let detail = result["detail"].as_str().unwrap_or("unknown error");
            eprintln!("Refresh failed ({reason}): {detail}");
        }
        _ => println!("Refresh: {status} ({reason})"),
    }
}
