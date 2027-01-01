//! Trunk authority, runner eligibility, and lease rules.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::routing::TrustClass;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerStatus {
    Pending,
    Approved,
    Draining,
    Revoked,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerConstraints {
    pub platform: String,
    pub arch: String,
    pub tools: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerRecord {
    pub id: String,
    pub status: RunnerStatus,
    pub trust_class: TrustClass,
    pub capabilities: RunnerConstraints,
    /// SHA-256 hex digest of the runner's issued bearer credential, cleared on revocation.
    pub credential_digest: Option<String>,
}

impl RunnerStatus {
    pub fn permits_transition(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Pending | Self::Draining, Self::Approved)
                | (Self::Approved, Self::Draining)
                | (
                    Self::Pending | Self::Approved | Self::Draining,
                    Self::Revoked
                )
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobBudget {
    pub max_duration_secs: u64,
    pub max_cost_micro_usd: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrunkPolicy {
    pub checks: Vec<String>,
    pub trust_class: TrustClass,
    pub runner: RunnerConstraints,
    pub budget: JobBudget,
    /// References to allowed secrets, not credential values.
    pub secrets: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangeRequest {
    pub checks: Option<Vec<String>>,
    pub trust_class: Option<TrustClass>,
    pub runner: Option<RunnerConstraints>,
    pub budget: Option<JobBudget>,
    pub secrets: Option<Vec<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoredOverride {
    Checks,
    TrustClass,
    Runner,
    Budget,
    Secrets,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedJobPolicy {
    pub effective: TrunkPolicy,
    pub ignored_overrides: Vec<IgnoredOverride>,
}

pub fn resolve_job_policy(
    trunk: &TrunkPolicy,
    change: &ChangeRequest,
    is_fork: bool,
) -> ResolvedJobPolicy {
    let mut effective = trunk.clone();
    if is_fork {
        effective.trust_class = TrustClass::Untrusted;
    }
    if effective.trust_class == TrustClass::Untrusted {
        effective.secrets.clear();
    }
    let ignored_overrides = [
        (change.checks.is_some(), IgnoredOverride::Checks),
        (change.trust_class.is_some(), IgnoredOverride::TrustClass),
        (change.runner.is_some(), IgnoredOverride::Runner),
        (change.budget.is_some(), IgnoredOverride::Budget),
        (change.secrets.is_some(), IgnoredOverride::Secrets),
    ]
    .into_iter()
    .filter_map(|(present, field)| present.then_some(field))
    .collect();
    ResolvedJobPolicy {
        effective,
        ignored_overrides,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationKind {
    FreshContainerOrVm,
    FreshContainer,
    DedicatedContainerOrVm,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobIsolationSpec {
    pub kind: IsolationKind,
    pub allow_secrets: bool,
    pub requires_approval: bool,
    pub limited_network: bool,
    pub workspace_namespace: String,
    pub cache_namespace: String,
    pub log_namespace: String,
}

impl JobIsolationSpec {
    pub fn for_trust_class(trust_class: TrustClass, repo: &str, job_id: &str) -> Self {
        let kind = match trust_class {
            TrustClass::Untrusted => IsolationKind::FreshContainerOrVm,
            TrustClass::Trusted => IsolationKind::FreshContainer,
            TrustClass::Protected => IsolationKind::DedicatedContainerOrVm,
        };
        let namespace = format!("{}:{repo}{job_id}", repo.len());
        Self {
            kind,
            allow_secrets: trust_class != TrustClass::Untrusted,
            requires_approval: trust_class == TrustClass::Protected,
            limited_network: trust_class == TrustClass::Untrusted,
            workspace_namespace: namespace.clone(),
            cache_namespace: format!("{trust_class:?}:{namespace}"),
            log_namespace: namespace,
        }
    }

    pub fn fenced_cache_namespace(&self, fence: u64) -> String {
        format!("{}:{fence}", self.cache_namespace)
    }
}

pub const DEFAULT_MAX_ATTEMPTS: u64 = 3;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct JobBinding {
    pub provider: Option<String>,
    pub instance: Option<String>,
    pub commit: String,
    pub tree: String,
    pub base: String,
    pub workflow_digest: String,
    pub environment: String,
}

impl JobBinding {
    pub fn is_complete(&self) -> bool {
        !self.commit.trim().is_empty()
            && !self.tree.trim().is_empty()
            && !self.base.trim().is_empty()
            && !self.workflow_digest.trim().is_empty()
            && !self.environment.trim().is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobCommand {
    pub image: String,
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobStatus {
    Queued,
    Leased,
    Completed,
    Failed,
    Uncertain,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSpec {
    pub id: String,
    pub repository: String,
    pub policy: ResolvedJobPolicy,
    pub publishes: bool,
    pub protected_approved: bool,
    pub binding: JobBinding,
    pub command: Option<JobCommand>,
    pub max_attempts: u64,
}

impl JobSpec {
    pub fn has_required_publish_trust(&self) -> bool {
        !self.publishes || self.policy.effective.trust_class == TrustClass::Protected
    }

    pub fn isolation(&self) -> JobIsolationSpec {
        JobIsolationSpec::for_trust_class(
            self.policy.effective.trust_class,
            &self.repository,
            &self.id,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobLease {
    pub job_id: String,
    pub runner_id: String,
    pub fence: u64,
    pub leased_at_ms: u64,
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobOutcome {
    Passed,
    Failed,
    Infrastructure,
    Quota,
    Canceled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStream {
    Stdout,
    Stderr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogChunk {
    pub stream: LogStream,
    pub text: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashedBlobRef {
    pub name: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobResultSubmission {
    pub outcome: JobOutcome,
    pub artifacts: Vec<HashedBlobRef>,
    pub spent_cost_micro_usd: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CacheLookupOutcome {
    Hit(Vec<u8>),
    Miss,
    CorruptFallbackToMiss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunnerError {
    UnknownRunner,
    DuplicateRunner,
    UnknownJob,
    DuplicateJob,
    JobNotFinished,
    InvalidTransition,
    IneligibleRunner,
    InactiveLease,
    WrongRunner,
    StaleFence,
    ExpiredLease,
    InvalidDuration,
    InvalidJob,
    InvalidBlob,
    Unauthorized,
    BudgetExceeded,
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnknownRunner => "unknown runner",
            Self::DuplicateRunner => "runner already exists",
            Self::UnknownJob => "unknown job",
            Self::DuplicateJob => "job already exists",
            Self::JobNotFinished => "job is not completed or failed",
            Self::InvalidTransition => "invalid runner status transition",
            Self::IneligibleRunner => "runner is not eligible",
            Self::InactiveLease => "job has no active lease",
            Self::WrongRunner => "lease belongs to another runner",
            Self::StaleFence => "stale lease fence",
            Self::ExpiredLease => "lease expired",
            Self::InvalidDuration => "invalid lease duration",
            Self::InvalidJob => "invalid job policy or identity",
            Self::InvalidBlob => "blob hash or size does not match",
            Self::Unauthorized => "invalid or revoked runner credentials",
            Self::BudgetExceeded => "job exceeded duration or cost budget",
        })
    }
}

impl core::error::Error for RunnerError {}

pub fn check_budget(
    budget: JobBudget,
    elapsed_ms: u64,
    spent_micro_usd: u64,
) -> Result<(), RunnerError> {
    if budget.max_duration_secs == 0 || budget.max_cost_micro_usd == 0 {
        return Err(RunnerError::BudgetExceeded);
    }
    let max_duration_ms = budget.max_duration_secs.saturating_mul(1_000);
    if elapsed_ms > max_duration_ms || spent_micro_usd > budget.max_cost_micro_usd {
        return Err(RunnerError::BudgetExceeded);
    }
    Ok(())
}

pub fn next_job_status(
    outcome: JobOutcome,
    publishes: bool,
    fence: u64,
    max_attempts: u64,
    budget_exhausted: bool,
) -> JobStatus {
    match outcome {
        JobOutcome::Passed => JobStatus::Completed,
        JobOutcome::Failed => JobStatus::Failed,
        JobOutcome::Infrastructure | JobOutcome::Quota | JobOutcome::Canceled => {
            if publishes {
                JobStatus::Uncertain
            } else if outcome == JobOutcome::Quota && budget_exhausted {
                JobStatus::Failed
            } else if fence < max_attempts.max(1) {
                JobStatus::Queued
            } else {
                JobStatus::Failed
            }
        }
    }
}

pub fn lease_eligible(runner: &RunnerRecord, job: &JobSpec) -> bool {
    let policy = &job.policy.effective;
    runner.status == RunnerStatus::Approved
        && runner.trust_class == policy.trust_class
        && job.has_required_publish_trust()
        && policy.budget.max_duration_secs > 0
        && policy.budget.max_cost_micro_usd > 0
        && runner.capabilities.platform == policy.runner.platform
        && runner.capabilities.arch == policy.runner.arch
        && policy
            .runner
            .tools
            .iter()
            .all(|tool| runner.capabilities.tools.contains(tool))
        && (policy.trust_class != TrustClass::Protected || job.protected_approved)
}

pub fn validate_lease(
    lease: &JobLease,
    runner: &RunnerRecord,
    fence: u64,
    now_ms: u64,
) -> Result<(), RunnerError> {
    if lease.fence != fence {
        Err(RunnerError::StaleFence)
    } else if lease.runner_id != runner.id {
        Err(RunnerError::WrongRunner)
    } else if !matches!(
        runner.status,
        RunnerStatus::Approved | RunnerStatus::Draining
    ) {
        Err(RunnerError::IneligibleRunner)
    } else if now_ms >= lease.expires_at_ms {
        Err(RunnerError::ExpiredLease)
    } else {
        Ok(())
    }
}

pub fn expired_job_status(publishes: bool) -> JobStatus {
    if publishes {
        JobStatus::Uncertain
    } else {
        JobStatus::Queued
    }
}

pub fn lease_deadline(
    leased_at_ms: u64,
    now_ms: u64,
    duration_ms: u64,
    budget: JobBudget,
) -> Result<u64, RunnerError> {
    let deadline = leased_at_ms.saturating_add(budget.max_duration_secs.saturating_mul(1_000));
    let expires = now_ms
        .saturating_add(duration_ms)
        .min(deadline)
        .min(i64::MAX as u64);
    if expires <= now_ms {
        Err(RunnerError::InvalidDuration)
    } else {
        Ok(expires)
    }
}

pub fn verify_blob_digest(blob: &HashedBlobRef, actual_sha256: &str, actual_size: u64) -> bool {
    blob.size_bytes == actual_size
        && blob.sha256.len() == 64
        && blob.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        && blob.sha256.eq_ignore_ascii_case(actual_sha256)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn trunk() -> TrunkPolicy {
        TrunkPolicy {
            checks: vec!["test".into()],
            trust_class: TrustClass::Protected,
            runner: RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec!["cargo".into()],
            },
            budget: JobBudget {
                max_duration_secs: 1,
                max_cost_micro_usd: 50,
            },
            secrets: vec!["release".into()],
        }
    }

    #[test]
    fn policy_only_accepts_authority_from_trunk() {
        let trunk = trunk();
        let change = ChangeRequest {
            checks: Some(vec![]),
            trust_class: Some(TrustClass::Trusted),
            runner: Some(RunnerConstraints {
                platform: "windows".into(),
                ..trunk.runner.clone()
            }),
            budget: Some(JobBudget {
                max_duration_secs: 50,
                max_cost_micro_usd: 100,
            }),
            secrets: Some(vec!["admin".into()]),
        };
        let resolved = resolve_job_policy(&trunk, &change, true);
        assert_eq!(resolved.effective.trust_class, TrustClass::Untrusted);
        assert!(resolved.effective.secrets.is_empty());
        assert_eq!(resolved.effective.checks, trunk.checks);
        assert_eq!(resolved.effective.runner, trunk.runner);
        assert_eq!(resolved.effective.budget, trunk.budget);
        assert_eq!(
            resolved.ignored_overrides,
            vec![
                IgnoredOverride::Checks,
                IgnoredOverride::TrustClass,
                IgnoredOverride::Runner,
                IgnoredOverride::Budget,
                IgnoredOverride::Secrets
            ]
        );
        let unchanged = resolve_job_policy(&trunk, &ChangeRequest::default(), false);
        assert_eq!(unchanged.effective, trunk);
        assert!(unchanged.ignored_overrides.is_empty());
        let untrusted = TrunkPolicy {
            trust_class: TrustClass::Untrusted,
            ..trunk
        };
        assert!(
            resolve_job_policy(&untrusted, &change, false)
                .effective
                .secrets
                .is_empty()
        );
    }

    #[test]
    fn approval_eligibility_and_namespaces_follow_trust() {
        let trunk = trunk();
        let mut job = JobSpec {
            id: "test".into(),
            repository: "repo".into(),
            publishes: true,
            protected_approved: false,
            policy: resolve_job_policy(&trunk, &ChangeRequest::default(), false),
            binding: JobBinding {
                provider: Some("supremal".into()),
                instance: Some("local".into()),
                commit: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
                tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".into(),
                base: "cccccccccccccccccccccccccccccccccccccccc".into(),
                workflow_digest: "sha256:wf".into(),
                environment: "linux/x86_64".into(),
            },
            command: None,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        };
        let mut runner = RunnerRecord {
            id: "r".into(),
            status: RunnerStatus::Approved,
            trust_class: TrustClass::Protected,
            capabilities: trunk.runner.clone(),
            credential_digest: None,
        };
        assert!(!lease_eligible(&runner, &job));
        assert!(job.isolation().requires_approval);
        assert_eq!(job.isolation().kind, IsolationKind::DedicatedContainerOrVm);
        job.protected_approved = true;
        assert!(lease_eligible(&runner, &job));
        for trust in [TrustClass::Untrusted, TrustClass::Trusted] {
            let mut lower_trust_job = job.clone();
            lower_trust_job.policy.effective.trust_class = trust;
            let mut lower_trust_runner = runner.clone();
            lower_trust_runner.trust_class = trust;
            assert!(!lease_eligible(&lower_trust_runner, &lower_trust_job));
        }
        runner.capabilities.tools.clear();
        assert!(!lease_eligible(&runner, &job));
        let untrusted = JobIsolationSpec::for_trust_class(TrustClass::Untrusted, "repo", "test");
        let other = JobIsolationSpec::for_trust_class(TrustClass::Untrusted, "repo", "other");
        assert_eq!(untrusted.kind, IsolationKind::FreshContainerOrVm);
        assert!(untrusted.limited_network);
        assert!(!untrusted.allow_secrets);
        assert_ne!(other.workspace_namespace, untrusted.workspace_namespace);
        assert_ne!(other.cache_namespace, untrusted.cache_namespace);
        assert_ne!(other.log_namespace, untrusted.log_namespace);
        let trusted = JobIsolationSpec::for_trust_class(TrustClass::Trusted, "repo", "test");
        assert_eq!(trusted.kind, IsolationKind::FreshContainer);
        assert_ne!(trusted.cache_namespace, untrusted.cache_namespace);
    }

    #[test]
    fn revoked_runners_and_invalid_leases_are_refused() {
        use RunnerStatus::{Approved, Draining, Pending, Revoked};
        assert!(Pending.permits_transition(Approved));
        assert!(Approved.permits_transition(Draining));
        assert!(Draining.permits_transition(Revoked));
        assert!(!Revoked.permits_transition(Approved));
        let mut runner = RunnerRecord {
            id: "r".into(),
            status: Draining,
            trust_class: TrustClass::Protected,
            capabilities: trunk().runner,
            credential_digest: None,
        };
        let lease = JobLease {
            job_id: "j".into(),
            runner_id: "r".into(),
            fence: 2,
            leased_at_ms: 0,
            expires_at_ms: 10,
        };
        assert_eq!(validate_lease(&lease, &runner, 2, 9), Ok(()));
        assert_eq!(
            validate_lease(&lease, &runner, 1, 9),
            Err(RunnerError::StaleFence)
        );
        assert_eq!(
            validate_lease(&lease, &runner, 2, 10),
            Err(RunnerError::ExpiredLease)
        );
        runner.status = Revoked;
        assert_eq!(
            validate_lease(&lease, &runner, 2, 9),
            Err(RunnerError::IneligibleRunner)
        );
        runner.id = "other".into();
        assert_eq!(
            validate_lease(&lease, &runner, 2, 9),
            Err(RunnerError::WrongRunner)
        );
        assert_eq!(expired_job_status(true), JobStatus::Uncertain);
        assert_eq!(expired_job_status(false), JobStatus::Queued);
        assert_eq!(lease_deadline(0, 500, 700, trunk().budget), Ok(1000));
        assert_eq!(
            lease_deadline(0, 1000, 700, trunk().budget),
            Err(RunnerError::InvalidDuration)
        );
        assert_eq!(
            lease_deadline(0, 0, 0, trunk().budget),
            Err(RunnerError::InvalidDuration)
        );
    }

    #[test]
    fn blob_reference_requires_correct_sha256_and_size() {
        let digest = "a".repeat(64);
        let mut reference = HashedBlobRef {
            name: "out".into(),
            sha256: digest.to_ascii_uppercase(),
            size_bytes: 1,
        };
        assert!(verify_blob_digest(&reference, &digest, 1));
        assert!(!verify_blob_digest(&reference, &digest, 0));
        assert!(!verify_blob_digest(&reference, &"e".repeat(64), 1));
        reference.sha256.clear();
        assert!(!verify_blob_digest(&reference, "", 1));
    }

    #[test]
    fn budget_and_typed_outcome_transitions_enforce_guardrails() {
        let budget = JobBudget {
            max_duration_secs: 10,
            max_cost_micro_usd: 500,
        };
        assert_eq!(check_budget(budget, 10_000, 500), Ok(()));
        assert_eq!(
            check_budget(budget, 10_001, 500),
            Err(RunnerError::BudgetExceeded)
        );
        assert_eq!(
            check_budget(budget, 5_000, 501),
            Err(RunnerError::BudgetExceeded)
        );
        assert_eq!(
            check_budget(
                JobBudget {
                    max_duration_secs: 10,
                    max_cost_micro_usd: 0
                },
                0,
                0
            ),
            Err(RunnerError::BudgetExceeded)
        );

        assert_eq!(
            next_job_status(JobOutcome::Infrastructure, false, 1, 3, false),
            JobStatus::Queued
        );
        assert_eq!(
            next_job_status(JobOutcome::Canceled, false, 2, 3, false),
            JobStatus::Queued
        );
        assert_eq!(
            next_job_status(JobOutcome::Quota, false, 1, 3, false),
            JobStatus::Queued
        );
        assert_eq!(
            next_job_status(JobOutcome::Quota, false, 1, 3, true),
            JobStatus::Failed
        );
        assert_eq!(
            next_job_status(JobOutcome::Infrastructure, false, 3, 3, false),
            JobStatus::Failed
        );
        assert_eq!(
            next_job_status(JobOutcome::Infrastructure, true, 1, 3, false),
            JobStatus::Uncertain
        );

        let iso = JobIsolationSpec::for_trust_class(TrustClass::Untrusted, "repo", "job");
        assert_ne!(iso.fenced_cache_namespace(1), iso.fenced_cache_namespace(2));
    }
}
