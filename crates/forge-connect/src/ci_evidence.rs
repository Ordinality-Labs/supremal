//! Provider evidence must be pinned to the checkout actually exercised by the job.

use forge_core::ci_evidence::{BoundCiResult, CheckBinding, IdentityClaims, ReporterTrust};
use forge_core::failure_class::ExitReason;
use forge_core::result_applicability::InputFingerprints;

use crate::model::CheckEntry;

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
    pub fn bind(self, check: ReportedCheck) -> BoundCiResult {
        let verdict = BoundCiResult::verdict_from_conclusion(check.conclusion.as_deref());
        let exit_reason = check.exit_reason.unwrap_or_else(|| {
            BoundCiResult::exit_reason_from_conclusion(check.conclusion.as_deref())
        });
        BoundCiResult {
            id: check.id.unwrap_or_default(),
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
            verdict,
            identity_claims: check.identity_claims,
            exit_reason,
            diagnostics: check.diagnostics,
            passed_tests: check.passed_tests,
            delayed_landings: Vec::new(),
            inputs: InputFingerprints::new(),
        }
    }
}

/// Convert a provider [`CheckEntry`] and resolved [`TestedCandidate`] into a
/// canonical [`BoundCiResult`]. Missing fields remain `None` (never guessed).
pub fn partial_result_from_check_entry(
    entry: &CheckEntry,
    candidate: TestedCandidate,
    reporter_trust: ReporterTrust,
) -> BoundCiResult {
    let id = entry
        .database_id
        .filter(|id| *id > 0)
        .map(|id| format!("check-run:{id}"));
    let conclusion = entry.conclusion.clone().or_else(|| entry.status.clone());
    candidate.bind(ReportedCheck {
        id,
        name: (!entry.name.trim().is_empty()).then(|| entry.name.clone()),
        workflow_digest: entry.workflow_digest.clone(),
        environment: entry.environment.clone(),
        reporter: entry.reporter.clone(),
        reporter_trust,
        attempt: entry.attempt,
        conclusion,
        exit_reason: None,
        diagnostics: entry.diagnostics.clone(),
        passed_tests: Vec::new(),
        identity_claims: IdentityClaims::default(),
    })
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportedCheck {
    pub id: Option<String>,
    pub name: Option<String>,
    pub workflow_digest: Option<String>,
    pub environment: Option<String>,
    pub reporter: Option<String>,
    pub reporter_trust: ReporterTrust,
    pub attempt: Option<u32>,
    pub conclusion: Option<String>,
    pub exit_reason: Option<ExitReason>,
    pub diagnostics: Vec<String>,
    pub passed_tests: Vec<String>,
    pub identity_claims: IdentityClaims,
}

pub(crate) fn is_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid.bytes().all(|byte| byte.is_ascii_hexdigit())
        && oid.bytes().any(|byte| byte != b'0')
}
