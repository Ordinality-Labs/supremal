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

pub const DEFAULT_MAX_ATTEMPTS: u64 = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobBudget {
    pub max_duration_secs: u64,
    pub max_cost_micro_usd: u64,
    pub max_attempts: u64,
}

impl JobBudget {
    pub const fn max_duration_ms(self) -> u64 {
        self.max_duration_secs.saturating_mul(1_000)
    }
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
    pub cost_micro_usd: Option<u64>,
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
        })
    }
}

impl core::error::Error for RunnerError {}

pub fn lease_eligible(runner: &RunnerRecord, job: &JobSpec) -> bool {
    let policy = &job.policy.effective;
    runner.status == RunnerStatus::Approved
        && runner.trust_class == policy.trust_class
        && job.has_required_publish_trust()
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

pub fn estimated_lease_cost_micro_usd(window_ms: u64, budget: JobBudget) -> u64 {
    let max_duration_ms = budget.max_duration_ms();
    if window_ms == 0 || max_duration_ms == 0 || budget.max_cost_micro_usd == 0 {
        return 0;
    }
    let scaled = u128::from(window_ms) * u128::from(budget.max_cost_micro_usd);
    let cost = scaled / u128::from(max_duration_ms);
    u64::try_from(cost).unwrap_or(u64::MAX)
}

pub fn budget_exhausted(
    attempts: u64,
    elapsed_ms: u64,
    cost_micro_usd: u64,
    budget: JobBudget,
) -> bool {
    attempts >= budget.max_attempts
        || elapsed_ms >= budget.max_duration_ms()
        || cost_micro_usd >= budget.max_cost_micro_usd
}

pub fn expired_job_status(publishes: bool) -> JobStatus {
    if publishes {
        JobStatus::Uncertain
    } else {
        JobStatus::Queued
    }
}

pub fn expired_job_status_for_budget(
    publishes: bool,
    attempts: u64,
    elapsed_ms: u64,
    cost_micro_usd: u64,
    budget: JobBudget,
) -> JobStatus {
    if publishes {
        JobStatus::Uncertain
    } else if budget_exhausted(attempts, elapsed_ms, cost_micro_usd, budget) {
        JobStatus::Failed
    } else {
        JobStatus::Queued
    }
}

pub fn lease_deadline(
    leased_at_ms: u64,
    now_ms: u64,
    duration_ms: u64,
    elapsed_ms: u64,
    budget: JobBudget,
) -> Result<u64, RunnerError> {
    let remaining_ms = budget.max_duration_ms().saturating_sub(elapsed_ms);
    let deadline = leased_at_ms.saturating_add(remaining_ms);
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
                max_attempts: 2,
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
                max_attempts: 10,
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
        };
        let mut runner = RunnerRecord {
            id: "r".into(),
            status: RunnerStatus::Approved,
            trust_class: TrustClass::Protected,
            capabilities: trunk.runner.clone(),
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
        assert_eq!(lease_deadline(0, 500, 700, 0, trunk().budget), Ok(1000));
        assert_eq!(
            lease_deadline(0, 1000, 700, 0, trunk().budget),
            Err(RunnerError::InvalidDuration)
        );
        assert_eq!(
            lease_deadline(0, 0, 0, 0, trunk().budget),
            Err(RunnerError::InvalidDuration)
        );
    }

    #[test]
    fn cumulative_budgets_cap_attempts_duration_and_cost() {
        let budget = JobBudget {
            max_duration_secs: 60,
            max_cost_micro_usd: 600,
            max_attempts: 2,
        };
        assert!(!budget_exhausted(1, 40_000, 400, budget));
        assert!(budget_exhausted(2, 40_000, 400, budget));
        assert!(budget_exhausted(1, 60_000, 400, budget));
        assert!(budget_exhausted(1, 40_000, 600, budget));

        assert_eq!(
            expired_job_status_for_budget(true, 2, 60_000, 600, budget),
            JobStatus::Uncertain
        );
        assert_eq!(
            expired_job_status_for_budget(false, 1, 40_000, 400, budget),
            JobStatus::Queued
        );
        assert_eq!(
            expired_job_status_for_budget(false, 2, 40_000, 400, budget),
            JobStatus::Failed
        );

        assert_eq!(estimated_lease_cost_micro_usd(40_000, budget), 400);
        assert_eq!(estimated_lease_cost_micro_usd(60_000, budget), 600);
        assert_eq!(estimated_lease_cost_micro_usd(0, budget), 0);

        assert_eq!(
            lease_deadline(40_000, 40_000, 30_000, 40_000, budget),
            Ok(60_000)
        );
        assert_eq!(
            lease_deadline(40_000, 60_000, 10_000, 40_000, budget),
            Err(RunnerError::InvalidDuration)
        );
        assert_eq!(
            lease_deadline(40_000, 40_000, 10_000, 60_000, budget),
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
}
