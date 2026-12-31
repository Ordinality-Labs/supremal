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
        let commit = commit.filter(|oid| is_oid(oid));
        let tree = object
            .filter(|obj| Some(obj.oid.as_str()) == commit)
            .and_then(|obj| obj.tree.as_deref())
            .filter(|oid| is_oid(oid));
        Self {
            commit: commit.map(str::to_owned),
            tree: tree.map(str::to_owned),
            base: base.filter(|oid| is_oid(oid)).map(str::to_owned),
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
            },
            reporter_trust: check.reporter_trust,
            attempt: check.attempt.filter(|attempt| *attempt > 0),
            conclusion: check.conclusion,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportedCheck {
    pub name: Option<String>,
    pub workflow_digest: Option<String>,
    pub environment: Option<String>,
    pub reporter: Option<String>,
    pub reporter_trust: ReporterTrust,
    pub attempt: Option<u32>,
    pub conclusion: Option<String>,
}

pub(crate) fn is_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid.bytes().all(|byte| byte.is_ascii_hexdigit())
        && oid.bytes().any(|byte| byte != b'0')
}
