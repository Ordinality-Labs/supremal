//! Provider evidence must be pinned to the checkout actually exercised by the job.

use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};

/// GitHub's immutable commit object, not a current ref or PR head lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitObject {
    pub oid: String,
    pub tree: Option<String>,
    pub parents: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TestedCandidate {
    pub commit: Option<String>,
    pub tree: Option<String>,
    pub base: Option<String>,
}

impl TestedCandidate {
    pub(crate) fn resolve(
        commit: Option<&str>,
        base: Option<&str>,
        object: Option<&CommitObject>,
    ) -> Self {
        let commit = commit.and_then(normalize_oid);
        let tree = object
            .filter(|obj| normalize_oid(&obj.oid) == commit)
            .and_then(|obj| obj.tree.as_deref())
            .and_then(normalize_oid);
        Self {
            commit,
            tree,
            base: base.and_then(normalize_oid),
        }
    }

    /// Attach metadata from the exact run, with trust supplied by local policy.
    pub fn bind(self, check: ReportedCheck) -> CiResult {
        CiResult {
            binding: CheckBinding {
                tree: self.tree,
                commit: self.commit,
                base: self.base,
                check: check.name,
                workflow_digest: check.workflow_digest,
                environment: check.environment,
                reporter: check.reporter,
                event: check.event,
                scope: check.scope,
            },
            reporter_trust: check.reporter_trust,
            attempt: check.attempt.filter(|attempt| *attempt > 0),
            conclusion: check.conclusion,
            run_id: check.run_id.filter(|id| *id > 0),
            job_id: check.job_id.filter(|id| *id > 0),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportedCheck {
    pub name: Option<String>,
    pub workflow_digest: Option<String>,
    pub environment: Option<String>,
    pub reporter: Option<String>,
    pub event: Option<String>,
    pub scope: Option<String>,
    pub reporter_trust: ReporterTrust,
    pub attempt: Option<u32>,
    pub conclusion: Option<String>,
    pub run_id: Option<u64>,
    pub job_id: Option<u64>,
}

pub(crate) fn normalize_oid(oid: &str) -> Option<String> {
    let trimmed = oid.trim();
    if matches!(trimmed.len(), 40 | 64)
        && trimmed.bytes().all(|byte| byte.is_ascii_hexdigit())
        && trimmed.bytes().any(|byte| byte != b'0')
    {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

pub(crate) fn is_oid(oid: &str) -> bool {
    normalize_oid(oid).is_some()
}
