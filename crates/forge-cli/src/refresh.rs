use std::path::Path;
use std::process::ExitCode;

use forge_core::refresh::RefreshContext;
use forge_git::refresh::RefreshPreparation;
use forge_git::{ManagedMirror, resolve_commits};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE, MirrorRefreshMetadata, emit_json, redact_secrets};

/// Prepare a branch refresh decision.
///
/// In `--offline` mode, opens the pre-synced bare mirror via `ManagedMirror::open_existing`
/// without acquiring `setup.lock` or running `git fetch`, and resolves commits directly against
/// `mirror.mirror_dir()`. Note that `trial_merge` still writes disposable scratch state under
/// `scratch_dir`, so `data_dir` must allow scratch writes even though `mirror_dir` is not fetched.
pub(super) fn run(args: &[String]) -> ExitCode {
    let mut offline = false;
    let mut positional = Vec::with_capacity(args.len());
    for arg in args {
        if arg == "--offline" {
            if offline {
                return usage();
            }
            offline = true;
        } else if arg.starts_with('-') {
            return usage();
        } else {
            positional.push(arg.as_str());
        }
    }
    let (repo, data_dir, trunk, head, proximity, incident) = match (offline, positional.as_slice())
    {
        (false, [repo, data_dir, trunk, head, proximity, incident]) => {
            (Some(*repo), *data_dir, *trunk, *head, *proximity, *incident)
        }
        (true, [_repo, data_dir, trunk, head, proximity, incident]) => {
            (None, *data_dir, *trunk, *head, *proximity, *incident)
        }
        (true, [data_dir, trunk, head, proximity, incident]) => {
            (None, *data_dir, *trunk, *head, *proximity, *incident)
        }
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
        let mirror = if offline {
            ManagedMirror::open_existing(data_dir, "refresh")?
        } else {
            ManagedMirror::ensure_from_local(data_dir, "refresh", repo.expect("online repo"))?
        };
        let meta = MirrorRefreshMetadata::from_mirror(&mirror);
        let outcome = if context.near_landing && !context.incident_open {
            let resolve_dir = if offline {
                mirror.mirror_dir()
            } else {
                Path::new(repo.expect("online repo"))
            };
            let revisions = resolve_commits(resolve_dir, &[trunk, head])?;
            mirror.prepare_refresh(&revisions[0], &revisions[1], context, &[])?
        } else {
            mirror.prepare_refresh(trunk, head, context, &[])?
        };
        Ok::<_, forge_git::derived::DerivedMergeError>((outcome, meta))
    })();
    let (ok, result): (bool, Value) = match preparation {
        Ok((outcome, meta)) => {
            let (ok, mut result) = match outcome {
                RefreshPreparation::Avoided(reason) => (
                    true,
                    json!({
                        "status": "avoided", "reason": reason.reason(),
                    }),
                ),
                RefreshPreparation::Agent(packet) => (
                    true,
                    json!({
                        "status": "agent_packet", "reason": "source_conflict",
                        "trunk": packet.trunk, "head": packet.head,
                        "do_not_push": packet.do_not_push, "paths_truncated": packet.paths_truncated,
                        "untrusted_conflict_paths": packet.untrusted_conflict_paths.iter().map(|path| redact_secrets(path)).collect::<Vec<_>>(),
                    }),
                ),
                RefreshPreparation::Ready(rehearsal) => (
                    true,
                    json!({
                        "status": "rehearsed", "reason": "derived_conflict",
                        "trunk": rehearsal.trunk(), "head": rehearsal.head(), "candidate": rehearsal.candidate(),
                        "checks": "text_merge_and_derived_rules",
                    }),
                ),
                RefreshPreparation::RehearsalDidNotPass => (
                    false,
                    json!({
                        "status": "blocked", "reason": "rehearsal_did_not_pass",
                    }),
                ),
            };
            result["mirror_last_refreshed_at_ms"] = json!(meta.last_refreshed_at_ms);
            result["mirror_refresh_age_ms"] = json!(meta.refresh_age_ms);
            (ok, result)
        }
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
        "Usage: sup refresh [--offline] [REPO] DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open>"
    );
    ExitCode::from(EXIT_USAGE)
}
