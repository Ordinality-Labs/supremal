//! Exact CI evidence. Unknown observations never grant authority.

use alloc::string::String;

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReporterTrust {
    Trusted,
    Untrusted,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CiResult {
    pub binding: CheckBinding,
    /// Determined by the ingesting trust policy, never by the result payload.
    pub reporter_trust: ReporterTrust,
    pub attempt: Option<u32>,
    /// The reporter's original conclusion, even if unrecognized.
    pub conclusion: Option<String>,
}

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

impl CiResult {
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

    fn successful_result() -> CiResult {
        CiResult {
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
        }
    }

    #[test]
    fn every_missing_part_prevents_a_match() {
        let result = successful_result();
        assert!(result.compare(&result.binding).satisfies());
        for remove in [
            |r: &mut CiResult| r.binding.tree = None,
            |r: &mut CiResult| r.binding.commit = None,
            |r: &mut CiResult| r.binding.base = None,
            |r: &mut CiResult| r.binding.check = None,
            |r: &mut CiResult| r.binding.workflow_digest = None,
            |r: &mut CiResult| r.binding.environment = None,
            |r: &mut CiResult| r.binding.reporter = None,
            |r: &mut CiResult| r.reporter_trust = ReporterTrust::Unknown,
            |r: &mut CiResult| r.attempt = None,
            |r: &mut CiResult| r.conclusion = None,
        ] {
            let mut incomplete = result.clone();
            remove(&mut incomplete);
            assert!(!incomplete.compare(&result.binding).satisfies());
            if incomplete.binding != result.binding {
                assert!(!result.compare(&incomplete.binding).satisfies());
            }
        }
        assert!(
            !CiResult::default()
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
}
