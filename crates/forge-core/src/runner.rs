//! Trunk authority, runner eligibility, and lease rules.

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::check_class::{CheckClass, can_skip_check};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobBudget {
    pub max_duration_secs: u64,
    pub max_cost_micro_usd: u64,
}

/// Validate a lowercase hexadecimal Git object ID (SHA-1 or SHA-256).
pub fn is_valid_oid(value: &str) -> bool {
    matches!(value.len(), 40 | 64)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Exact candidate identity and optional batch membership bound to a runner job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateBinding {
    pub commit: String,
    pub tree: String,
    pub base: String,
    pub workflow_digest: String,
    pub batch_id: Option<String>,
    pub included_changes: Vec<String>,
}

impl CandidateBinding {
    /// Returns true when all candidate OIDs and metadata are well-formed.
    pub fn is_valid(&self) -> bool {
        is_valid_oid(&self.commit)
            && is_valid_oid(&self.tree)
            && is_valid_oid(&self.base)
            && self.commit.len() == self.tree.len()
            && self.commit.len() == self.base.len()
            && !self.workflow_digest.trim().is_empty()
            && self
                .batch_id
                .as_deref()
                .is_none_or(|id| !id.trim().is_empty())
            && !self
                .included_changes
                .iter()
                .any(|change| change.trim().is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrunkPolicy {
    pub checks: Vec<String>,
    pub check_classes: BTreeMap<String, CheckClass>,
    pub trust_class: TrustClass,
    pub runner: RunnerConstraints,
    pub budget: JobBudget,
    /// References to allowed secrets, not credential values.
    pub secrets: Vec<String>,
}

impl TrunkPolicy {
    /// Effective [`CheckClass`] for a check, defaulting to [`CheckClass::WholeTree`].
    pub fn check_class(&self, check: &str) -> CheckClass {
        self.check_classes
            .get(check)
            .copied()
            .unwrap_or(CheckClass::WholeTree)
    }

    /// Resolved check classes for every check configured in this trunk policy.
    pub fn resolved_check_classes(&self) -> BTreeMap<String, CheckClass> {
        let mut classes = self.check_classes.clone();
        for check in &self.checks {
            classes
                .entry(check.clone())
                .or_insert(CheckClass::WholeTree);
        }
        classes
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangeRequest {
    pub checks: Option<Vec<String>>,
    pub check_classes: Option<BTreeMap<String, CheckClass>>,
    pub trust_class: Option<TrustClass>,
    pub runner: Option<RunnerConstraints>,
    pub budget: Option<JobBudget>,
    pub secrets: Option<Vec<String>>,
    pub candidate: Option<CandidateBinding>,
    pub workflow_digest: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IgnoredOverride {
    Checks,
    CheckClasses,
    TrustClass,
    Runner,
    Budget,
    Secrets,
    Candidate,
    WorkflowDigest,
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
        (
            change.check_classes.is_some(),
            IgnoredOverride::CheckClasses,
        ),
        (change.trust_class.is_some(), IgnoredOverride::TrustClass),
        (change.runner.is_some(), IgnoredOverride::Runner),
        (change.budget.is_some(), IgnoredOverride::Budget),
        (change.secrets.is_some(), IgnoredOverride::Secrets),
        (change.candidate.is_some(), IgnoredOverride::Candidate),
        (
            change.workflow_digest.is_some(),
            IgnoredOverride::WorkflowDigest,
        ),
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
    pub candidate: Option<CandidateBinding>,
}

impl JobSpec {
    pub fn has_required_publish_trust(&self) -> bool {
        !self.publishes || self.policy.effective.trust_class == TrustClass::Protected
    }

    pub fn check_class(&self, check: &str) -> CheckClass {
        self.policy.effective.check_class(check)
    }

    pub fn allows_verdict_reuse(&self, check: &str) -> bool {
        self.check_class(check).allows_reuse()
    }

    pub fn can_skip_check(&self, check: &str, path_filter_matched: bool) -> bool {
        can_skip_check(self.check_class(check), path_filter_matched)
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
            check_classes: BTreeMap::new(),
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
            check_classes: Some(BTreeMap::from([("test".into(), CheckClass::Local)])),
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
            candidate: Some(CandidateBinding {
                commit: "a".repeat(40),
                tree: "b".repeat(40),
                base: "c".repeat(40),
                workflow_digest: "sha256:forged".into(),
                batch_id: Some("batch-forged".into()),
                included_changes: vec!["999".into()],
            }),
            workflow_digest: Some("sha256:forged".into()),
        };
        let resolved = resolve_job_policy(&trunk, &change, true);
        assert_eq!(resolved.effective.trust_class, TrustClass::Untrusted);
        assert!(resolved.effective.secrets.is_empty());
        assert_eq!(resolved.effective.checks, trunk.checks);
        assert_eq!(resolved.effective.check_classes, trunk.check_classes);
        assert_eq!(
            resolved.effective.check_class("test"),
            CheckClass::WholeTree
        );
        assert_eq!(resolved.effective.runner, trunk.runner);
        assert_eq!(resolved.effective.budget, trunk.budget);
        assert_eq!(
            resolved.ignored_overrides,
            vec![
                IgnoredOverride::Checks,
                IgnoredOverride::CheckClasses,
                IgnoredOverride::TrustClass,
                IgnoredOverride::Runner,
                IgnoredOverride::Budget,
                IgnoredOverride::Secrets,
                IgnoredOverride::Candidate,
                IgnoredOverride::WorkflowDigest,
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
    fn job_spec_binds_candidate_metadata_and_defaults_check_class_to_whole_tree() {
        let trunk = trunk();
        let candidate = CandidateBinding {
            commit: "a".repeat(40),
            tree: "b".repeat(40),
            base: "c".repeat(40),
            workflow_digest: "sha256:workflow-1".into(),
            batch_id: Some("batch-42".into()),
            included_changes: vec!["pr-10".into(), "pr-11".into()],
        };
        assert!(candidate.is_valid());
        let relax_attempt = ChangeRequest {
            check_classes: Some(BTreeMap::from([("test".into(), CheckClass::Composable)])),
            ..ChangeRequest::default()
        };
        let resolved = resolve_job_policy(&trunk, &relax_attempt, false);
        assert_eq!(
            resolved.ignored_overrides,
            vec![IgnoredOverride::CheckClasses]
        );

        let job = JobSpec {
            id: "batch-job-1".into(),
            repository: "owner/repo".into(),
            policy: resolved,
            publishes: false,
            protected_approved: true,
            candidate: Some(candidate.clone()),
        };
        assert_eq!(job.candidate.as_ref(), Some(&candidate));
        assert_eq!(job.check_class("test"), CheckClass::WholeTree);
        assert!(!job.allows_verdict_reuse("test"));
        assert!(!job.can_skip_check("test", false));
        assert!(!job.can_skip_check("test", true));

        let mut bad_oid = candidate.clone();
        bad_oid.commit = "A".repeat(40);
        assert!(!bad_oid.is_valid());

        let mut mismatched_len = candidate;
        mismatched_len.tree = "b".repeat(64);
        assert!(!mismatched_len.is_valid());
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
            candidate: None,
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
}
