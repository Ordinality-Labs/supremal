//! JSON representation shared by the local store and CLI.

use forge_core::routing::TrustClass;
use forge_core::runner::{
    ChangeRequest, HashedBlobRef, IgnoredOverride, JobBinding, JobBudget, JobCommand, JobLease,
    JobOutcome, JobResultSubmission, JobStatus, LogStream, ResolvedJobPolicy, RunnerConstraints,
    RunnerRecord, RunnerStatus, TrunkPolicy,
};
use serde_json::{Value, json};

use super::RunnerJob;

macro_rules! labels {
    ($encode:ident, $decode:ident, $kind:ident, {$($variant:ident => $text:literal),+ $(,)?}) => {
        pub fn $encode(value: $kind) -> &'static str {
            match value { $($kind::$variant => $text,)+ }
        }
        pub fn $decode(value: &str) -> Option<$kind> {
            match value { $($text => Some($kind::$variant),)+ _ => None }
        }
    };
}

labels!(runner_status, parse_runner_status, RunnerStatus, {
    Pending => "pending", Approved => "approved", Draining => "draining", Revoked => "revoked",
});
labels!(trust, parse_trust, TrustClass, {
    Untrusted => "untrusted", Trusted => "trusted", Protected => "protected",
});
labels!(job_status, parse_job_status, JobStatus, {
    Queued => "queued", Leased => "leased", Completed => "completed",
    Failed => "failed", Uncertain => "uncertain",
});
labels!(outcome, parse_outcome, JobOutcome, {
    Passed => "passed", Failed => "failed", Infrastructure => "infrastructure",
    Quota => "quota", Canceled => "canceled",
});
labels!(stream, parse_stream, LogStream, {Stdout => "stdout", Stderr => "stderr"});
labels!(ignored, parse_ignored, IgnoredOverride, {
    Checks => "checks", TrustClass => "trust_class", Runner => "runner",
    Budget => "budget", Secrets => "secrets",
});

pub fn constraints(value: &RunnerConstraints) -> Value {
    json!({"platform": value.platform, "arch": value.arch, "tools": value.tools})
}

pub fn parse_constraints(value: &Value) -> Option<RunnerConstraints> {
    Some(RunnerConstraints {
        platform: value.get("platform")?.as_str()?.into(),
        arch: value.get("arch")?.as_str()?.into(),
        tools: optional(value, "tools", strings)?.unwrap_or_default(),
    })
}

fn strings(value: &Value) -> Option<Vec<String>> {
    value
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(String::from))
        .collect()
}

fn parse_budget(value: &Value) -> Option<JobBudget> {
    Some(JobBudget {
        max_duration_secs: value.get("max_duration_secs")?.as_u64()?,
        max_cost_micro_usd: value.get("max_cost_micro_usd")?.as_u64()?,
    })
}

fn optional<T>(
    value: &Value,
    field: &str,
    parse: impl FnOnce(&Value) -> Option<T>,
) -> Option<Option<T>> {
    match value.get(field) {
        None => Some(None),
        Some(value) => Some(Some(parse(value)?)),
    }
}

fn policy(value: &TrunkPolicy) -> Value {
    json!({
        "checks": value.checks,
        "trust_class": trust(value.trust_class),
        "runner": constraints(&value.runner),
        "budget": {
            "max_duration_secs": value.budget.max_duration_secs,
            "max_cost_micro_usd": value.budget.max_cost_micro_usd
        },
        "secrets": value.secrets
    })
}

pub fn parse_policy(value: &Value) -> Option<TrunkPolicy> {
    Some(TrunkPolicy {
        checks: strings(value.get("checks")?)?,
        trust_class: parse_trust(value.get("trust_class")?.as_str()?)?,
        runner: parse_constraints(value.get("runner")?)?,
        budget: parse_budget(value.get("budget")?)?,
        secrets: optional(value, "secrets", strings)?.unwrap_or_default(),
    })
}

pub fn parse_change(value: &Value) -> Option<ChangeRequest> {
    value.as_object()?;
    Some(ChangeRequest {
        checks: optional(value, "checks", strings)?,
        trust_class: optional(value, "trust_class", |v| parse_trust(v.as_str()?))?,
        runner: optional(value, "runner", parse_constraints)?,
        budget: optional(value, "budget", parse_budget)?,
        secrets: optional(value, "secrets", strings)?,
    })
}

pub fn resolved_policy(value: &ResolvedJobPolicy) -> Value {
    let ignored = value
        .ignored_overrides
        .iter()
        .copied()
        .map(ignored)
        .collect::<Vec<_>>();
    json!({"effective": policy(&value.effective), "ignored_overrides": ignored})
}

pub(super) fn parse_resolved_policy(value: &Value) -> Option<ResolvedJobPolicy> {
    Some(ResolvedJobPolicy {
        effective: parse_policy(value.get("effective")?)?,
        ignored_overrides: value
            .get("ignored_overrides")?
            .as_array()?
            .iter()
            .map(|item| parse_ignored(item.as_str()?))
            .collect::<Option<Vec<_>>>()?,
    })
}

pub fn binding(value: &JobBinding) -> Value {
    json!({
        "provider": value.provider,
        "instance": value.instance,
        "commit": value.commit,
        "tree": value.tree,
        "base": value.base,
        "workflow_digest": value.workflow_digest,
        "environment": value.environment,
    })
}

pub fn parse_binding(value: &Value) -> Option<JobBinding> {
    let opt_str = |field: &str| match value.get(field) {
        None | Some(Value::Null) => Some(None),
        Some(v) => Some(Some(v.as_str()?.into())),
    };
    Some(JobBinding {
        provider: opt_str("provider")?,
        instance: opt_str("instance")?,
        commit: value.get("commit")?.as_str()?.into(),
        tree: value.get("tree")?.as_str()?.into(),
        base: value.get("base")?.as_str()?.into(),
        workflow_digest: value.get("workflow_digest")?.as_str()?.into(),
        environment: value.get("environment")?.as_str()?.into(),
    })
}

pub fn command(value: &JobCommand) -> Value {
    json!({
        "image": value.image,
        "program": value.program,
        "args": value.args,
    })
}

pub fn parse_command(value: &Value) -> Option<JobCommand> {
    Some(JobCommand {
        image: value.get("image")?.as_str()?.into(),
        program: value.get("program")?.as_str()?.into(),
        args: optional(value, "args", strings)?.unwrap_or_default(),
    })
}

pub fn result(value: &JobResultSubmission) -> Value {
    let artifacts = value.artifacts.iter().map(artifact).collect::<Vec<_>>();
    json!({
        "outcome": outcome(value.outcome),
        "artifacts": artifacts,
        "spent_cost_micro_usd": value.spent_cost_micro_usd,
    })
}

pub fn artifact(blob: &HashedBlobRef) -> Value {
    json!({"name": blob.name, "sha256": blob.sha256, "size_bytes": blob.size_bytes})
}

pub fn parse_result(value: &Value) -> Option<JobResultSubmission> {
    let artifacts = optional(value, "artifacts", |value| {
        value
            .as_array()?
            .iter()
            .map(|item| {
                Some(HashedBlobRef {
                    name: item.get("name")?.as_str()?.into(),
                    sha256: item.get("sha256")?.as_str()?.into(),
                    size_bytes: item.get("size_bytes")?.as_u64()?,
                })
            })
            .collect::<Option<Vec<_>>>()
    })?
    .unwrap_or_default();
    let spent_cost_micro_usd = optional(value, "spent_cost_micro_usd", Value::as_u64)?.unwrap_or(0);
    Some(JobResultSubmission {
        outcome: parse_outcome(value.get("outcome")?.as_str()?)?,
        artifacts,
        spent_cost_micro_usd,
    })
}

pub fn runner(value: &RunnerRecord) -> Value {
    json!({
        "id": value.id, "status": runner_status(value.status),
        "trust_class": trust(value.trust_class), "capabilities": constraints(&value.capabilities),
        "has_credential": value.credential_digest.is_some(),
    })
}

pub fn lease(value: &JobLease) -> Value {
    json!({
        "job_id": value.job_id, "runner_id": value.runner_id, "fence": value.fence,
        "leased_at_ms": value.leased_at_ms, "expires_at_ms": value.expires_at_ms
    })
}

pub fn job(value: &RunnerJob) -> Value {
    let isolation = value.spec.isolation();
    let kind = match isolation.kind {
        forge_core::runner::IsolationKind::FreshContainerOrVm => "fresh_container_or_vm",
        forge_core::runner::IsolationKind::FreshContainer => "fresh_container",
        forge_core::runner::IsolationKind::DedicatedContainerOrVm => "dedicated_container_or_vm",
    };
    json!({
        "id": value.spec.id, "repository": value.spec.repository, "status": job_status(value.status),
        "current_fence": value.current_fence, "lease": value.lease.as_ref().map(lease),
        "publishes": value.spec.publishes, "protected_approved": value.spec.protected_approved,
        "max_attempts": value.spec.max_attempts,
        "spent_cost_micro_usd": value.spent_cost_micro_usd,
        "ci_result_seq": value.ci_result_seq,
        "binding": binding(&value.spec.binding),
        "command": value.spec.command.as_ref().map(command),
        "policy": resolved_policy(&value.spec.policy), "result": value.result.as_ref().map(result),
        "isolation": {
            "kind": kind, "allow_secrets": isolation.allow_secrets,
            "requires_approval": isolation.requires_approval, "limited_network": isolation.limited_network
        }
    })
}
