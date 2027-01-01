//! JSON representation shared by the local store and CLI.

use forge_core::routing::{Network, TrustClass};
use forge_core::runner::{
    ChangeRequest, HashedBlobRef, IgnoredOverride, JobBudget, JobLease, JobOutcome,
    JobResultSubmission, JobStatus, LogStream, ResolvedJobPolicy, RunnerConstraints, RunnerRecord,
    RunnerStatus, TrunkPolicy,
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
labels!(network, parse_network, Network, {
    Offline => "offline", Limited => "limited", Internet => "internet",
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
    json!({
        "platform": value.platform,
        "arch": value.arch,
        "tools": value.tools,
        "network": network(value.network),
        "region": value.region,
        "licence": value.licence
    })
}

pub fn parse_constraints(value: &Value) -> Option<RunnerConstraints> {
    Some(RunnerConstraints {
        platform: value.get("platform")?.as_str()?.into(),
        arch: value.get("arch")?.as_str()?.into(),
        tools: optional(value, "tools", strings)?.unwrap_or_default(),
        network: optional(value, "network", |v| parse_network(v.as_str()?))?
            .unwrap_or(Network::Limited),
        region: optional_nullable(value, "region", |v| v.as_str().map(String::from))?,
        licence: optional_nullable(value, "licence", |v| v.as_str().map(String::from))?,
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

fn optional_nullable<T>(
    value: &Value,
    field: &str,
    parse: impl FnOnce(&Value) -> Option<T>,
) -> Option<Option<T>> {
    match value.get(field) {
        None | Some(Value::Null) => Some(None),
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

pub fn result(value: &JobResultSubmission) -> Value {
    let artifacts = value.artifacts.iter().map(artifact).collect::<Vec<_>>();
    json!({"outcome": outcome(value.outcome), "artifacts": artifacts})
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
    Some(JobResultSubmission {
        outcome: parse_outcome(value.get("outcome")?.as_str()?)?,
        artifacts,
    })
}

pub fn runner(value: &RunnerRecord) -> Value {
    json!({
        "id": value.id, "status": runner_status(value.status),
        "trust_class": trust(value.trust_class), "capabilities": constraints(&value.capabilities),
        "secrets_allowed": value.secrets_allowed,
        "price_per_min_micro_usd": value.price_per_min_micro_usd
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
        "publishes": value.spec.publishes,
        "protected_approved": value.spec.approval_action_id.is_some(),
        "approval_action_id": value.spec.approval_action_id,
        "policy": resolved_policy(&value.spec.policy), "result": value.result.as_ref().map(result),
        "isolation": {
            "kind": kind, "allow_secrets": isolation.allow_secrets,
            "requires_approval": isolation.requires_approval, "limited_network": isolation.limited_network
        }
    })
}
