//! Exact CI evidence. Unknown observations never grant authority.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::failure_class::{ExitReason, FailureClass, classify};
use crate::result_applicability::{
    Applicability, CandidateSpec, InputFingerprints, ReuseLogEntry, ReusePolicy,
    VerifiedDeclaration, compare_result,
};
use crate::trunk::{
    CheckJudgmentInput, CheckVerdict, HostGateStatus, TrunkStatus, VerdictDecision, classify_trunk,
    judge_check,
};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Claim {
    Same,
    Different,
    #[default]
    Unknown,
}

/// Each claim needs its own evidence; none implies any of the others.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IdentityClaims {
    pub intent: Claim,
    pub content: Claim,
    pub review: Claim,
    pub tested_candidate: Claim,
}

/// Each absent field is unknown, not a wildcard.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckBinding {
    pub tree: Option<String>,
    pub commit: Option<String>,
    pub base: Option<String>,
    pub check: Option<String>,
    pub workflow_digest: Option<String>,
    pub environment: Option<String>,
    pub reporter: Option<String>,
}

impl CheckBinding {
    /// Returns true only when every required binding field is present and non-empty.
    pub fn is_complete(&self) -> bool {
        known(&self.tree).is_some()
            && known(&self.commit).is_some()
            && known(&self.base).is_some()
            && known(&self.check).is_some()
            && known(&self.workflow_digest).is_some()
            && known(&self.environment).is_some()
            && known(&self.reporter).is_some()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReporterTrust {
    Trusted,
    Untrusted,
    #[default]
    Unknown,
}

/// Canonical bound CI observation unifying binding metadata, trust, verdict,
/// identity claims, exit reason, diagnostics, and declared-input fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundCiResult {
    /// Distinct execution or result ID used for reuse audit logs and failure deduplication.
    pub id: String,
    pub binding: CheckBinding,
    /// Determined by the ingesting trust policy, never by the result payload.
    pub reporter_trust: ReporterTrust,
    pub attempt: Option<u32>,
    /// The reporter's original conclusion, even if unrecognized.
    pub conclusion: Option<String>,
    /// Verdict for this observation.
    pub verdict: CheckVerdict,
    /// Four independent identity claims; none is inferred from another (R7.3).
    pub identity_claims: IdentityClaims,
    /// Structured exit reason reported by the runner or inferred from conclusion.
    pub exit_reason: ExitReason,
    /// Diagnostic lines observed for this attempt.
    pub diagnostics: Vec<String>,
    /// Names of tests observed passing in this attempt.
    pub passed_tests: Vec<String>,
    /// Distinct change IDs whose landing was delayed by this attempt.
    pub delayed_landings: Vec<String>,
    /// Fingerprints of declared inputs for cross-tree reuse.
    pub inputs: InputFingerprints,
}

impl Default for BoundCiResult {
    fn default() -> Self {
        Self {
            id: String::new(),
            binding: CheckBinding::default(),
            reporter_trust: ReporterTrust::Unknown,
            attempt: None,
            conclusion: None,
            verdict: CheckVerdict::NotEvaluated,
            identity_claims: IdentityClaims::default(),
            exit_reason: ExitReason::Unknown,
            diagnostics: Vec::new(),
            passed_tests: Vec::new(),
            delayed_landings: Vec::new(),
            inputs: InputFingerprints::new(),
        }
    }
}

/// Backwards-compatible alias for [`BoundCiResult`].
pub type CiResult = BoundCiResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Applies,
    Stale,
    CannotTell,
    Untrusted,
    NotSuccessful,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuleMatch {
    pub tree: Comparison,
    pub commit: Comparison,
    pub base: Comparison,
    pub check: Comparison,
    pub workflow_digest: Comparison,
    pub environment: Comparison,
    pub reporter: Comparison,
    pub attempt: Comparison,
    pub conclusion: Comparison,
}

impl RuleMatch {
    pub fn satisfies(self) -> bool {
        [
            self.tree,
            self.commit,
            self.base,
            self.check,
            self.workflow_digest,
            self.environment,
            self.reporter,
            self.attempt,
            self.conclusion,
        ]
        .into_iter()
        .all(|part| part == Comparison::Applies)
    }
}

impl BoundCiResult {
    /// Derive a [`CheckVerdict`] from a raw provider conclusion without guessing on unknown values.
    pub fn verdict_from_conclusion(conclusion: Option<&str>) -> CheckVerdict {
        match conclusion.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) if raw.eq_ignore_ascii_case("success") => CheckVerdict::Pass,
            Some(raw)
                if raw.eq_ignore_ascii_case("failure")
                    || raw.eq_ignore_ascii_case("action_required") =>
            {
                CheckVerdict::Fail
            }
            _ => CheckVerdict::NotEvaluated,
        }
    }

    /// Derive an [`ExitReason`] from a raw provider conclusion without guessing.
    pub fn exit_reason_from_conclusion(conclusion: Option<&str>) -> ExitReason {
        match conclusion.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) if raw.eq_ignore_ascii_case("success") => ExitReason::Passed,
            Some(raw)
                if raw.eq_ignore_ascii_case("failure")
                    || raw.eq_ignore_ascii_case("action_required") =>
            {
                ExitReason::Failed
            }
            _ => ExitReason::Unknown,
        }
    }

    /// Compare against a rule's expected binding. No cross-tree reuse.
    pub fn compare(&self, expected: &CheckBinding) -> RuleMatch {
        use Comparison::{Applies, CannotTell, NotSuccessful, Untrusted};
        let actual = &self.binding;
        RuleMatch {
            tree: compare(&actual.tree, &expected.tree),
            commit: compare(&actual.commit, &expected.commit),
            base: compare(&actual.base, &expected.base),
            check: compare(&actual.check, &expected.check),
            workflow_digest: compare(&actual.workflow_digest, &expected.workflow_digest),
            environment: compare(&actual.environment, &expected.environment),
            reporter: match self.reporter_trust {
                ReporterTrust::Trusted => compare(&actual.reporter, &expected.reporter),
                ReporterTrust::Untrusted => Untrusted,
                ReporterTrust::Unknown => CannotTell,
            },
            attempt: if self.attempt.is_some_and(|attempt| attempt > 0) {
                Applies
            } else {
                CannotTell
            },
            conclusion: match known(&self.conclusion) {
                Some(raw) if raw.eq_ignore_ascii_case("success") => Applies,
                Some(_) => NotSuccessful,
                None => CannotTell,
            },
        }
    }
}

/// Summary of the highest-priority trusted, applicable failing check for next-step routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckFailureSummary {
    pub check_name: String,
    pub class: FailureClass,
    pub diagnostic: Option<String>,
    pub suggest_rerun: bool,
    pub binding_applicable: bool,
}

/// Output of evaluating one [`BoundCiResult`] through the canonical pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedCheck {
    pub check_name: String,
    pub result: BoundCiResult,
    pub applicability: Applicability,
    pub verdict: VerdictDecision,
    pub failure_class: Option<FailureClass>,
    pub suggest_rerun: bool,
    pub diagnostic: Option<String>,
    pub identity_claims: IdentityClaims,
}

/// Structured output of the canonical `#![no_std]` CI evaluation pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineEvaluation {
    pub checks: Vec<EvaluatedCheck>,
    pub trunk_status: TrunkStatus,
    pub failure_summary: Option<CheckFailureSummary>,
}

/// Single `#![no_std]` evaluation pipeline:
/// 1. Classifies failures across all recorded attempts (`Code`, `Flaky`, `Infrastructure`, `Quota`, `Unknown`).
/// 2. Checks exact binding and declared-input applicability against `candidate` (logging cross-tree reuse).
/// 3. Judges each check via [`judge_check`] and computes [`TrunkStatus`] via [`classify_trunk`].
/// 4. Produces a structured [`CheckFailureSummary`] for [`crate::next_step::decide_next_step`].
pub fn evaluate_ci_results<E>(
    results: &[BoundCiResult],
    candidate: &CandidateSpec,
    declarations: &BTreeMap<String, (&VerifiedDeclaration<'_>, ReusePolicy)>,
    host_gate: HostGateStatus,
    mut append_reuse_log: impl FnMut(&ReuseLogEntry) -> Result<(), E>,
) -> Result<PipelineEvaluation, E> {
    let report = classify(results);
    let mut evaluated = Vec::with_capacity(results.len());

    for result in results {
        let check_name = result
            .binding
            .check
            .clone()
            .unwrap_or_else(|| String::from("unknown"));
        let mut per_check_candidate = candidate.clone();
        if per_check_candidate.check_name.is_none() {
            per_check_candidate.check_name = result.binding.check.clone();
        }
        let decl_entry = result
            .binding
            .check
            .as_deref()
            .and_then(|name| declarations.get(name));
        let (verified_decl, policy) = match decl_entry {
            Some(&(decl, policy)) => (Some(decl), policy),
            None => (None, ReusePolicy::default()),
        };

        let applicability = compare_result(
            result,
            &per_check_candidate,
            verified_decl,
            policy,
            &mut append_reuse_log,
        )?;

        let verdict = judge_check(&CheckJudgmentInput {
            observed: Some(result),
            applicability: Some(&applicability),
            evaluated: None,
            previous_verdict: None,
            declares_inputs: verified_decl.is_some(),
            inputs_unchanged: applicability.satisfies_rule(),
            change_edits_checker: false,
        });

        let matching_failures: Vec<_> = report
            .failures
            .iter()
            .filter(|failure| {
                failure.attempt == result.id.as_str()
                    && failure.check == result.binding.check.as_deref().unwrap_or("")
            })
            .collect();

        let (failure_class, suggest_rerun, diagnostic) =
            if let Some(primary) = pick_primary_failure(&matching_failures) {
                (
                    Some(primary.class),
                    primary.suggest_rerun(),
                    primary.diagnostic.map(String::from),
                )
            } else if verdict.verdict == CheckVerdict::Fail {
                (
                    Some(FailureClass::Unknown),
                    false,
                    result.diagnostics.first().cloned(),
                )
            } else {
                (None, false, None)
            };

        evaluated.push(EvaluatedCheck {
            check_name,
            result: result.clone(),
            applicability,
            verdict,
            failure_class,
            suggest_rerun,
            diagnostic,
            identity_claims: result.identity_claims,
        });
    }

    // Use the latest observation per check name for aggregate trunk health and failure summary.
    let mut latest_by_check: BTreeMap<&str, &EvaluatedCheck> = BTreeMap::new();
    for check in &evaluated {
        latest_by_check.insert(check.check_name.as_str(), check);
    }
    let verdicts: Vec<VerdictDecision> = latest_by_check
        .values()
        .map(|check| check.verdict)
        .collect();
    let trunk_status = classify_trunk(&verdicts, host_gate);

    let mut failure_summary: Option<CheckFailureSummary> = None;
    for check in latest_by_check.values() {
        if !check.applicability.satisfies_rule()
            || check.result.reporter_trust != ReporterTrust::Trusted
            || check.verdict.verdict != CheckVerdict::Fail
        {
            continue;
        }
        let class = check.failure_class.unwrap_or(FailureClass::Unknown);
        let candidate_summary = CheckFailureSummary {
            check_name: check.check_name.clone(),
            class,
            diagnostic: check.diagnostic.clone(),
            suggest_rerun: check.suggest_rerun,
            binding_applicable: true,
        };
        let replace = match &failure_summary {
            None => true,
            Some(current) => failure_priority(class) > failure_priority(current.class),
        };
        if replace {
            failure_summary = Some(candidate_summary);
        }
    }

    Ok(PipelineEvaluation {
        checks: evaluated,
        trunk_status,
        failure_summary,
    })
}

fn failure_priority(class: FailureClass) -> u8 {
    match class {
        FailureClass::Code => 5,
        FailureClass::Quota => 4,
        FailureClass::Infrastructure => 3,
        FailureClass::Flaky => 2,
        FailureClass::Unknown => 1,
    }
}

fn pick_primary_failure<'a>(
    failures: &[&'a crate::failure_class::ClassifiedFailure<'a>],
) -> Option<&'a crate::failure_class::ClassifiedFailure<'a>> {
    failures
        .iter()
        .copied()
        .max_by_key(|failure| failure_priority(failure.class))
}

fn known(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|s| !s.trim().is_empty())
}

fn compare(actual: &Option<String>, expected: &Option<String>) -> Comparison {
    match (known(actual), known(expected)) {
        (Some(left), Some(right)) if left == right => Comparison::Applies,
        (Some(_), Some(_)) => Comparison::Stale,
        _ => Comparison::CannotTell,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn successful_result() -> BoundCiResult {
        BoundCiResult {
            id: "run-1".into(),
            binding: CheckBinding {
                tree: Some("tree".into()),
                commit: Some("commit".into()),
                base: Some("base".into()),
                check: Some("test".into()),
                workflow_digest: Some("workflow".into()),
                environment: Some("linux".into()),
                reporter: Some("app:1".into()),
            },
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(1),
            conclusion: Some("SUCCESS".into()),
            verdict: CheckVerdict::Pass,
            exit_reason: ExitReason::Passed,
            ..BoundCiResult::default()
        }
    }

    #[test]
    fn every_missing_part_prevents_a_match() {
        let result = successful_result();
        assert!(result.compare(&result.binding).satisfies());
        for remove in [
            |r: &mut BoundCiResult| r.binding.tree = None,
            |r: &mut BoundCiResult| r.binding.commit = None,
            |r: &mut BoundCiResult| r.binding.base = None,
            |r: &mut BoundCiResult| r.binding.check = None,
            |r: &mut BoundCiResult| r.binding.workflow_digest = None,
            |r: &mut BoundCiResult| r.binding.environment = None,
            |r: &mut BoundCiResult| r.binding.reporter = None,
            |r: &mut BoundCiResult| r.reporter_trust = ReporterTrust::Unknown,
            |r: &mut BoundCiResult| r.attempt = None,
            |r: &mut BoundCiResult| r.conclusion = None,
        ] {
            let mut incomplete = result.clone();
            remove(&mut incomplete);
            assert!(!incomplete.compare(&result.binding).satisfies());
            if incomplete.binding != result.binding {
                assert!(!result.compare(&incomplete.binding).satisfies());
            }
        }
        assert!(
            !BoundCiResult::default()
                .compare(&CheckBinding::default())
                .satisfies()
        );
    }

    #[test]
    fn stale_untrusted_and_failed_results_explain_why_they_do_not_count() {
        let mut result = successful_result();
        let mut expected = result.binding.clone();
        expected.base = Some("new base".into());
        result.reporter_trust = ReporterTrust::Untrusted;
        result.conclusion = Some("future-status".into());
        let comparison = result.compare(&expected);
        assert_eq!(comparison.base, Comparison::Stale);
        assert_eq!(comparison.reporter, Comparison::Untrusted);
        assert_eq!(comparison.conclusion, Comparison::NotSuccessful);
        assert!(!comparison.satisfies());
    }

    #[test]
    fn agreeing_on_any_one_claim_leaves_the_other_three_unknown() {
        for claims in [
            IdentityClaims {
                intent: Claim::Same,
                ..IdentityClaims::default()
            },
            IdentityClaims {
                content: Claim::Same,
                ..IdentityClaims::default()
            },
            IdentityClaims {
                review: Claim::Same,
                ..IdentityClaims::default()
            },
            IdentityClaims {
                tested_candidate: Claim::Same,
                ..IdentityClaims::default()
            },
        ] {
            assert_eq!(
                [
                    claims.intent,
                    claims.content,
                    claims.review,
                    claims.tested_candidate
                ]
                .into_iter()
                .filter(|claim| *claim == Claim::Unknown)
                .count(),
                3
            );
        }
    }

    #[test]
    fn pipeline_classifies_infra_failure_without_routing_to_code_repair() {
        let result = BoundCiResult {
            id: "run-infra".into(),
            binding: CheckBinding {
                tree: Some("tree-a".into()),
                commit: Some("commit-a".into()),
                base: Some("base-a".into()),
                check: Some("check (linux)".into()),
                workflow_digest: Some("wf-1".into()),
                environment: Some("ubuntu-latest".into()),
                reporter: Some("github-actions".into()),
            },
            reporter_trust: ReporterTrust::Trusted,
            attempt: Some(1),
            conclusion: Some("FAILURE".into()),
            verdict: CheckVerdict::Fail,
            exit_reason: ExitReason::Failed,
            diagnostics: vec!["Lost communication with the runner".into()],
            ..BoundCiResult::default()
        };
        let candidate = CandidateSpec::from_binding(result.binding.clone(), true, BTreeMap::new());
        let eval = evaluate_ci_results(
            &[result],
            &candidate,
            &BTreeMap::new(),
            HostGateStatus::Red,
            |_| Ok::<_, ()>(()),
        )
        .unwrap();
        let summary = eval.failure_summary.expect("failure summary");
        assert_eq!(summary.class, FailureClass::Infrastructure);
        assert!(summary.suggest_rerun);
        assert!(summary.binding_applicable);
    }
}
