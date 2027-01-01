//! Read-only VCS queries shared across CLI, HTTP, MCP, and web views.

use std::path::Path;
use std::time::Duration;

use forge_core::packet::redact_secrets;
use forge_core::vcs::{
    AgentRunLink, ChangeLinkSuggestion, GitBackendLoss, RevisionRecord, UndoExplanation,
    UnsupportedOperation, VcsKind, suggest_change_links, track_changes,
};
use forge_git::jujutsu::JujutsuAdapter;
use forge_git::ordinality::OrdinalityAdapter;
use forge_git::vcs::{
    GitVcsAdapter, VcsAdapter, VcsError, default_adapters, discover_workspace, vcs_kind_name,
};
use serde_json::{Value, json};

use crate::mcp::{MAX_TEXT_BYTES, untrusted_json};

pub const DEFAULT_VCS_TIMEOUT: Duration = Duration::from_secs(15);

fn text_field(source: &str, raw: &str, untrusted: bool) -> Value {
    let redacted = redact_secrets(raw);
    if untrusted {
        serde_json::from_str(&untrusted_json(source, &redacted, MAX_TEXT_BYTES))
            .expect("untrusted_json always produces valid JSON")
    } else {
        Value::String(redacted)
    }
}

fn opt_text_field(source: &str, raw: Option<&str>, untrusted: bool) -> Value {
    match raw {
        Some(value) => text_field(source, value, untrusted),
        None => Value::Null,
    }
}

pub fn losses_json(losses: &[GitBackendLoss]) -> Vec<Value> {
    losses
        .iter()
        .map(|loss| {
            json!({
                "kind": loss.kind,
                "message": redact_secrets(&loss.message),
            })
        })
        .collect()
}

pub fn unsupported_json(items: &[UnsupportedOperation]) -> Vec<Value> {
    items
        .iter()
        .map(|item| {
            json!({
                "operation": item.operation,
                "reason": redact_secrets(&item.reason),
            })
        })
        .collect()
}

fn revision_json(record: &RevisionRecord, untrusted: bool) -> Value {
    json!({
        "revision": redact_secrets(&record.revision),
        "change_id": record.change_id.as_deref().map(redact_secrets),
        "predecessors": record.predecessors.iter().map(|s| redact_secrets(s)).collect::<Vec<_>>(),
        "parents": record.parents.iter().map(|s| redact_secrets(s)).collect::<Vec<_>>(),
        "agent_run_id": record.agent_run_id.as_deref().map(redact_secrets),
        "published_remotes": record.published_remotes.iter().map(|s| redact_secrets(s)).collect::<Vec<_>>(),
        "description": text_field("revision_description", &record.description, untrusted),
        "conflicted": record.conflicted,
        "divergent": record.divergent,
        "has_local_bookmark": record.has_local_bookmark,
    })
}

fn agent_run_json(run: &AgentRunLink, untrusted: bool) -> Value {
    json!({
        "run_id": redact_secrets(&run.run_id),
        "status": redact_secrets(&run.status),
        "workload": opt_text_field("agent_workload", run.workload.as_deref(), untrusted),
        "started_at": redact_secrets(&run.started_at),
        "ended_at": run.ended_at.as_deref().map(redact_secrets),
        "undone": run.undone,
        "changed_paths": run.changed_paths.iter().map(|p| text_field("file_path", p, untrusted)).collect::<Vec<_>>(),
        "revisions": run.revisions.iter().map(|r| redact_secrets(r)).collect::<Vec<_>>(),
    })
}

fn undo_explanation_json(undo: &UndoExplanation, untrusted: bool) -> Value {
    json!({
        "run_id": undo.run_id.as_deref().map(redact_secrets),
        "dry_run": undo.dry_run,
        "reversible_local": undo.reversible_local.iter().map(|item| json!({
            "path": text_field("file_path", &item.path, untrusted),
            "action": redact_secrets(&item.action),
        })).collect::<Vec<_>>(),
        "not_reversible_published": undo.not_reversible_published.iter().map(|effect| json!({
            "revision": redact_secrets(&effect.revision),
            "change_id": effect.change_id.as_deref().map(redact_secrets),
            "remotes": effect.remotes.iter().map(|r| redact_secrets(r)).collect::<Vec<_>>(),
            "reason": text_field("undo_reason", &effect.reason, untrusted),
        })).collect::<Vec<_>>(),
    })
}

fn link_suggestion_json(link: &ChangeLinkSuggestion, untrusted: bool) -> Value {
    json!({
        "jj_change_id": redact_secrets(&link.jj_change_id),
        "existing_change_id": link.existing_change_id.as_deref().map(redact_secrets),
        "existing_head": redact_secrets(&link.existing_head),
        "question": text_field("link_question", &link.question, untrusted),
        "reason": text_field("link_reason", &link.reason, untrusted),
    })
}

pub fn change_history_data(repo: &Path, rev: &str, untrusted: bool) -> Result<Value, VcsError> {
    let (ord, jj) = default_adapters(Some(DEFAULT_VCS_TIMEOUT));
    change_history_with_adapters(repo, rev, &ord, &jj, untrusted)
}

pub fn change_history_with_adapters(
    repo: &Path,
    rev: &str,
    ord: &OrdinalityAdapter,
    jj: &JujutsuAdapter,
    untrusted: bool,
) -> Result<Value, VcsError> {
    let workspace = discover_workspace(repo, ord, jj)?;
    let revisions = workspace.adapter.change_history(repo, rev)?;
    Ok(json!({
        "vcs": vcs_kind_name(workspace.kind()),
        "rev": redact_secrets(rev),
        "revisions": revisions.iter().map(|r| revision_json(r, untrusted)).collect::<Vec<_>>(),
        "git_backend_losses": losses_json(&workspace.losses),
        "unsupported_operations": unsupported_json(&workspace.unsupported),
    }))
}

pub fn agent_runs_data(repo: &Path, untrusted: bool) -> Result<Value, VcsError> {
    let (ord, jj) = default_adapters(Some(DEFAULT_VCS_TIMEOUT));
    agent_runs_with_adapters(repo, &ord, &jj, untrusted)
}

pub fn agent_runs_with_adapters(
    repo: &Path,
    ord: &OrdinalityAdapter,
    jj: &JujutsuAdapter,
    untrusted: bool,
) -> Result<Value, VcsError> {
    let workspace = discover_workspace(repo, ord, jj)?;
    let runs = workspace.adapter.agent_runs(repo)?;
    Ok(json!({
        "vcs": vcs_kind_name(workspace.kind()),
        "runs": runs.iter().map(|r| agent_run_json(r, untrusted)).collect::<Vec<_>>(),
        "git_backend_losses": losses_json(&workspace.losses),
        "unsupported_operations": unsupported_json(&workspace.unsupported),
    }))
}

pub fn explain_undo_data(
    repo: &Path,
    run_id: Option<&str>,
    untrusted: bool,
) -> Result<Value, VcsError> {
    let (ord, jj) = default_adapters(Some(DEFAULT_VCS_TIMEOUT));
    explain_undo_with_adapters(repo, run_id, &ord, &jj, untrusted)
}

pub fn explain_undo_with_adapters(
    repo: &Path,
    run_id: Option<&str>,
    ord: &OrdinalityAdapter,
    jj: &JujutsuAdapter,
    untrusted: bool,
) -> Result<Value, VcsError> {
    let workspace = discover_workspace(repo, ord, jj)?;
    let revisions = workspace.adapter.list_revisions(repo)?;
    let explanation = workspace.adapter.explain_undo(repo, run_id, &revisions)?;
    Ok(json!({
        "vcs": vcs_kind_name(workspace.kind()),
        "supported": explanation.is_some(),
        "explanation": explanation.as_ref().map(|e| undo_explanation_json(e, untrusted)),
        "git_backend_losses": losses_json(&workspace.losses),
        "unsupported_operations": unsupported_json(&workspace.unsupported),
    }))
}

pub fn change_links_data(repo: &Path, untrusted: bool) -> Result<Value, VcsError> {
    let (ord, jj) = default_adapters(Some(DEFAULT_VCS_TIMEOUT));
    change_links_with_adapters(repo, &ord, &jj, untrusted)
}

pub fn change_links_with_adapters(
    repo: &Path,
    ord: &OrdinalityAdapter,
    jj: &JujutsuAdapter,
    untrusted: bool,
) -> Result<Value, VcsError> {
    let workspace = discover_workspace(repo, ord, jj)?;
    let suggestions = compute_change_links(repo, &workspace)?;
    Ok(json!({
        "vcs": vcs_kind_name(workspace.kind()),
        "suggestions": suggestions.iter().map(|s| link_suggestion_json(s, untrusted)).collect::<Vec<_>>(),
        "git_backend_losses": losses_json(&workspace.losses),
        "unsupported_operations": unsupported_json(&workspace.unsupported),
    }))
}

fn compute_change_links(
    repo: &Path,
    workspace: &forge_git::vcs::Workspace,
) -> Result<Vec<ChangeLinkSuggestion>, VcsError> {
    let revisions = workspace.adapter.list_revisions(repo)?;
    let tracked = track_changes(&revisions);
    if workspace.kind() == VcsKind::Git {
        return Ok(Vec::new());
    }
    let existing_revisions = GitVcsAdapter
        .list_revisions(workspace.git_dir())
        .unwrap_or_default();
    let existing = track_changes(&existing_revisions);
    Ok(suggest_change_links(&tracked, &existing))
}

pub fn vcs_view_snapshot(repo: &Path) -> Result<Value, VcsError> {
    let (ord, jj) = default_adapters(Some(DEFAULT_VCS_TIMEOUT));
    let workspace = discover_workspace(repo, &ord, &jj)?;
    let revisions = workspace.adapter.list_revisions(repo)?;
    let runs = workspace.adapter.agent_runs(repo)?;
    let undo = workspace.adapter.explain_undo(repo, None, &revisions)?;
    let tracked = track_changes(&revisions);
    let suggestions = if workspace.kind() == VcsKind::Git {
        Vec::new()
    } else {
        let existing_revisions = GitVcsAdapter
            .list_revisions(workspace.git_dir())
            .unwrap_or_default();
        suggest_change_links(&tracked, &track_changes(&existing_revisions))
    };
    Ok(json!({
        "data_status": "ready",
        "vcs": vcs_kind_name(workspace.kind()),
        "agent_runs": runs.iter().map(|r| agent_run_json(r, false)).collect::<Vec<_>>(),
        "undo": undo.as_ref().map(|e| undo_explanation_json(e, false)),
        "change_links": suggestions.iter().map(|s| link_suggestion_json(s, false)).collect::<Vec<_>>(),
        "git_backend_losses": losses_json(&workspace.losses),
        "unsupported_operations": unsupported_json(&workspace.unsupported),
    }))
}

pub fn unconfigured_history(rev: &str) -> Value {
    json!({
        "vcs": "unconfigured",
        "configured": false,
        "rev": redact_secrets(rev),
        "revisions": [],
        "git_backend_losses": [],
        "unsupported_operations": [{
            "operation": "change_history",
            "reason": "No launch-time repository was configured for this server."
        }]
    })
}

pub fn unconfigured_agent_runs() -> Value {
    json!({
        "vcs": "unconfigured",
        "configured": false,
        "runs": [],
        "git_backend_losses": [],
        "unsupported_operations": [{
            "operation": "agent_runs",
            "reason": "No launch-time repository was configured for this server."
        }]
    })
}

pub fn unconfigured_undo_explain() -> Value {
    json!({
        "vcs": "unconfigured",
        "configured": false,
        "supported": false,
        "explanation": null,
        "git_backend_losses": [],
        "unsupported_operations": [{
            "operation": "explain_undo",
            "reason": "No launch-time repository was configured for this server."
        }]
    })
}

pub fn unconfigured_change_links() -> Value {
    json!({
        "vcs": "unconfigured",
        "configured": false,
        "suggestions": [],
        "git_backend_losses": [],
        "unsupported_operations": [{
            "operation": "change_links",
            "reason": "No launch-time repository was configured for this server."
        }]
    })
}
