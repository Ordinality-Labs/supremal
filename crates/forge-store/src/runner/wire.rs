//! JSON representation shared by the local store and CLI.

use std::collections::BTreeMap;

use forge_core::check_class::CheckClass;
use forge_core::routing::TrustClass;
use forge_core::runner::{
    CandidateBinding, ChangeRequest, HashedBlobRef, IgnoredOverride, JobBudget, JobLease,
    JobOutcome, JobResultSubmission, JobStatus, LogStream, ResolvedJobPolicy, RunnerConstraints,
    RunnerRecord, RunnerStatus, TrunkPolicy,
};
use serde_json::{Map, Value, json};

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
    Checks => "checks", CheckClasses => "check_classes", TrustClass => "trust_class",
    Runner => "runner", Budget => "budget", Secrets => "secrets",
    Candidate => "candidate", WorkflowDigest => "workflow_digest",
});

pub fn check_class(value: CheckClass) -> &'static str {
    value.as_str()
}

pub fn parse_check_class(value: &str) -> Option<CheckClass> {
    CheckClass::parse(value)
}

pub fn check_classes(value: &BTreeMap<String, CheckClass>) -> Value {
    let map = value
        .iter()
        .map(|(name, class)| (name.clone(), Value::String(check_class(*class).into())))
        .collect::<Map<String, Value>>();
    Value::Object(map)
}

pub fn parse_check_classes(value: &Value) -> Option<BTreeMap<String, CheckClass>> {
    value
        .as_object()?
        .iter()
        .map(|(name, raw)| Some((name.clone(), parse_check_class(raw.as_str()?)?)))
        .collect()
}

pub fn candidate(value: &CandidateBinding) -> Value {
    json!({
        "commit": value.commit,
        "tree": value.tree,
        "base": value.base,
        "workflow_digest": value.workflow_digest,
        "batch_id": value.batch_id,
        "included_changes": value.included_changes,
    })
}

pub fn parse_candidate(value: &Value) -> Option<CandidateBinding> {
    value.as_object()?;
    let batch_id = match value.get("batch_id") {
        None | Some(Value::Null) => None,
        Some(raw) => Some(raw.as_str()?.into()),
    };
    let included_changes = match value.get("included_changes") {
        None | Some(Value::Null) => Vec::new(),
        Some(raw) => strings(raw)?,
    };
    Some(CandidateBinding {
        commit: value.get("commit")?.as_str()?.into(),
        tree: value.get("tree")?.as_str()?.into(),
        base: value.get("base")?.as_str()?.into(),
        workflow_digest: value.get("workflow_digest")?.as_str()?.into(),
        batch_id,
        included_changes,
    })
}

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
        "check_classes": check_classes(&value.check_classes),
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
        check_classes: optional(value, "check_classes", parse_check_classes)?.unwrap_or_default(),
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
        check_classes: optional(value, "check_classes", parse_check_classes)?,
        trust_class: optional(value, "trust_class", |v| parse_trust(v.as_str()?))?,
        runner: optional(value, "runner", parse_constraints)?,
        budget: optional(value, "budget", parse_budget)?,
        secrets: optional(value, "secrets", strings)?,
        candidate: optional(value, "candidate", parse_candidate)?,
        workflow_digest: optional(value, "workflow_digest", |v| v.as_str().map(String::from))?,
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
        "trust_class": trust(value.trust_class), "capabilities": constraints(&value.capabilities)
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
        "candidate": value.spec.candidate.as_ref().map(candidate),
        "check_classes": check_classes(&value.spec.policy.effective.resolved_check_classes()),
        "policy": resolved_policy(&value.spec.policy), "result": value.result.as_ref().map(result),
        "isolation": {
            "kind": kind, "allow_secrets": isolation.allow_secrets,
            "requires_approval": isolation.requires_approval, "limited_network": isolation.limited_network
        }
    })
}
