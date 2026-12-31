//! Pure, `#![no_std]` check classification rules and contradiction learning (Design §7, R3.3).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::trunk::CheckVerdict;

/// Classification of a check's dependency scope (Design §7).
///
/// New checks always start as [`CheckClass::WholeTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckClass {
    /// Depends only on the files the change touches; can be judged on the change alone.
    Local,
    /// If two changes pass apart, they pass together; can be reused when declared inputs match.
    Composable,
    /// Depends on the repository as a whole; must run on every candidate, never skipped or reused.
    #[default]
    WholeTree,
    /// Depends on time, network, or a service; never reused.
    External,
}

impl CheckClass {
    /// Canonical lowercase label matching Design §7.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Composable => "composable",
            Self::WholeTree => "whole-tree",
            Self::External => "external",
        }
    }

    /// Parse a canonical check class name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "composable" => Some(Self::Composable),
            "whole-tree" => Some(Self::WholeTree),
            "external" => Some(Self::External),
            _ => None,
        }
    }

    /// Returns true when the check must run on every candidate without skipping.
    pub const fn must_run_on_every_candidate(self) -> bool {
        matches!(self, Self::WholeTree)
    }

    /// Returns true when a verdict for this check class may ever be reused.
    ///
    /// Whole-tree and external checks are never reused.
    pub const fn allows_reuse(self) -> bool {
        matches!(self, Self::Local | Self::Composable)
    }
}

/// Policy decision for whether a check must run on a candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateCheckPolicy {
    MustRun,
    MayReuse,
}

/// Decide whether a check must run on a candidate or may reuse a prior verdict.
///
/// Whole-tree and external checks always return [`CandidateCheckPolicy::MustRun`].
pub const fn candidate_check_policy(
    class: CheckClass,
    declared_inputs_unchanged: bool,
    reuse_enabled: bool,
) -> CandidateCheckPolicy {
    match class {
        CheckClass::WholeTree | CheckClass::External => CandidateCheckPolicy::MustRun,
        CheckClass::Local | CheckClass::Composable => {
            if reuse_enabled && declared_inputs_unchanged {
                CandidateCheckPolicy::MayReuse
            } else {
                CandidateCheckPolicy::MustRun
            }
        }
    }
}

/// Returns true only when a check may be skipped because no watched path changed.
///
/// Whole-tree and external checks are never skipped.
pub const fn can_skip_check(class: CheckClass, path_filter_matched: bool) -> bool {
    match class {
        CheckClass::WholeTree | CheckClass::External => false,
        CheckClass::Local | CheckClass::Composable => !path_filter_matched,
    }
}

/// Returns true only when a prior verdict may be reused for a candidate.
///
/// Whole-tree checks are never reused (they must run on every candidate).
/// External checks are never reused (they depend on time, network, or external state).
pub const fn can_reuse_verdict(
    class: CheckClass,
    same_exact_tree: bool,
    declared_inputs_match: bool,
    reuse_enabled: bool,
) -> bool {
    match class {
        CheckClass::WholeTree | CheckClass::External => false,
        CheckClass::Local | CheckClass::Composable => {
            same_exact_tree || (reuse_enabled && declared_inputs_match)
        }
    }
}

/// Actor attempting to change a check's class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassChangeActor {
    /// A repository owner making an explicit policy decision.
    Owner,
    /// An agent (cannot relax a check class).
    Agent,
    /// Repository file or PR text (cannot relax a check class).
    RepositoryConfig,
    /// Automated process (cannot relax a check class).
    Automation,
}

/// Error returned when a check class relaxation is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassChangeError {
    /// Only an owner can relax a check's class.
    OwnerRequired,
    /// Owner identity and reason must both be non-empty.
    MissingReasonOrActor,
}

/// Outcome of an observation or manual class transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassTransition {
    Unchanged,
    Relaxed,
    Tightened,
    /// A relaxed check was moved back to whole-tree after a contradicting result.
    DemotedToWholeTree,
    /// A check already classified as whole-tree gained a new contradicting example.
    ConfirmedWholeTree,
}

/// Observed verdicts for two changes tested separately and together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairCheckObservation {
    pub change_a: u64,
    pub change_b: u64,
    pub batch_id: Option<u64>,
    pub a_alone: CheckVerdict,
    pub b_alone: CheckVerdict,
    pub combined: CheckVerdict,
    pub detail: String,
}

impl PairCheckObservation {
    /// Returns true when both changes passed apart and failed together.
    pub const fn is_contradiction(&self) -> bool {
        matches!(self.a_alone, CheckVerdict::Pass)
            && matches!(self.b_alone, CheckVerdict::Pass)
            && matches!(self.combined, CheckVerdict::Fail)
    }
}

/// Concrete historical example showing a check cannot be local or composable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContradictionEvidence {
    pub check: String,
    pub change_a: u64,
    pub change_b: u64,
    pub batch_id: Option<u64>,
    pub detail: String,
}

/// Provenance of a check's current classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassSource {
    /// New checks start as whole-tree by default.
    Default,
    /// Explicitly set by an owner.
    OwnerDecision { owner: String, reason: String },
    /// Learned or forced back to whole-tree from a pass-apart, fail-together result.
    Contradiction(ContradictionEvidence),
}

/// Classification record for a single check, including provenance and evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckClassification {
    pub name: String,
    pub class: CheckClass,
    pub source: ClassSource,
    pub evidence: Vec<ContradictionEvidence>,
}

impl CheckClassification {
    /// Create a new check classification. New checks always start as [`CheckClass::WholeTree`].
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            class: CheckClass::WholeTree,
            source: ClassSource::Default,
            evidence: Vec::new(),
        }
    }

    /// Relax (or change) a check's class. Only [`ClassChangeActor::Owner`] is permitted.
    pub fn relax(
        &mut self,
        target: CheckClass,
        actor: ClassChangeActor,
        owner: impl Into<String>,
        reason: impl Into<String>,
    ) -> Result<ClassTransition, ClassChangeError> {
        if actor != ClassChangeActor::Owner {
            return Err(ClassChangeError::OwnerRequired);
        }
        let owner = owner.into();
        let reason = reason.into();
        if owner.trim().is_empty() || reason.trim().is_empty() {
            return Err(ClassChangeError::MissingReasonOrActor);
        }

        let prev = self.class;
        self.class = target;
        self.source = ClassSource::OwnerDecision { owner, reason };

        if prev == target {
            Ok(ClassTransition::Unchanged)
        } else if target == CheckClass::WholeTree {
            Ok(ClassTransition::Tightened)
        } else {
            Ok(ClassTransition::Relaxed)
        }
    }

    /// Record a pair observation from history or rehearsal.
    ///
    /// Any "pass apart, fail together" observation immediately moves the check
    /// to [`CheckClass::WholeTree`] and stores the contradicting example as evidence.
    pub fn record_pair_observation(&mut self, obs: PairCheckObservation) -> ClassTransition {
        if !obs.is_contradiction() {
            return ClassTransition::Unchanged;
        }

        let ev = ContradictionEvidence {
            check: self.name.clone(),
            change_a: obs.change_a,
            change_b: obs.change_b,
            batch_id: obs.batch_id,
            detail: obs.detail,
        };
        let was_whole_tree = self.class == CheckClass::WholeTree;
        self.class = CheckClass::WholeTree;
        self.source = ClassSource::Contradiction(ev.clone());
        self.evidence.push(ev);

        if was_whole_tree {
            ClassTransition::ConfirmedWholeTree
        } else {
            ClassTransition::DemotedToWholeTree
        }
    }

    /// Replay a sequence of pair observations in event order, returning how many
    /// contradictions were recorded.
    pub fn learn_from_history(&mut self, observations: &[PairCheckObservation]) -> usize {
        let mut contradictions = 0;
        for obs in observations {
            let transition = self.record_pair_observation(obs.clone());
            if matches!(
                transition,
                ClassTransition::DemotedToWholeTree | ClassTransition::ConfirmedWholeTree
            ) {
                contradictions += 1;
            }
        }
        contradictions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_checks_start_as_whole_tree() {
        let c = CheckClassification::new("file-size-ratchet");
        assert_eq!(c.class, CheckClass::WholeTree);
        assert_eq!(CheckClass::default(), CheckClass::WholeTree);
        assert_eq!(c.source, ClassSource::Default);
        assert!(c.evidence.is_empty());
    }

    #[test]
    fn only_owner_can_relax_a_class_and_contradiction_moves_it_back() {
        let mut c = CheckClassification::new("file-size-ratchet");

        // Non-owner actors are refused.
        for actor in [
            ClassChangeActor::Agent,
            ClassChangeActor::RepositoryConfig,
            ClassChangeActor::Automation,
        ] {
            assert_eq!(
                c.relax(CheckClass::Composable, actor, "bot", "looks independent"),
                Err(ClassChangeError::OwnerRequired)
            );
            assert_eq!(c.class, CheckClass::WholeTree);
        }

        // Empty owner or reason is refused.
        assert_eq!(
            c.relax(
                CheckClass::Composable,
                ClassChangeActor::Owner,
                "",
                "reason"
            ),
            Err(ClassChangeError::MissingReasonOrActor)
        );
        assert_eq!(
            c.relax(
                CheckClass::Composable,
                ClassChangeActor::Owner,
                "daniel",
                "   "
            ),
            Err(ClassChangeError::MissingReasonOrActor)
        );

        // Owner can relax to Composable.
        assert_eq!(
            c.relax(
                CheckClass::Composable,
                ClassChangeActor::Owner,
                "daniel",
                "assumed per-file baseline independence"
            ),
            Ok(ClassTransition::Relaxed)
        );
        assert_eq!(c.class, CheckClass::Composable);

        // Pass-apart, fail-together observation moves it straight back to WholeTree with evidence.
        let transition = c.record_pair_observation(PairCheckObservation {
            change_a: 4918,
            change_b: 4884,
            batch_id: Some(5011),
            a_alone: CheckVerdict::Pass,
            b_alone: CheckVerdict::Pass,
            combined: CheckVerdict::Fail,
            detail: String::from(
                "both PRs touched docs/prototypes/ and passed apart, failed file-size-ratchet together",
            ),
        });
        assert_eq!(transition, ClassTransition::DemotedToWholeTree);
        assert_eq!(c.class, CheckClass::WholeTree);
        assert_eq!(c.evidence.len(), 1);
        assert_eq!(c.evidence[0].change_a, 4918);
        assert_eq!(c.evidence[0].change_b, 4884);
        assert_eq!(c.evidence[0].batch_id, Some(5011));
        assert!(matches!(c.source, ClassSource::Contradiction(_)));
    }

    #[test]
    fn non_contradicting_observations_do_not_demote() {
        let mut c = CheckClassification::new("cargo-fmt");
        c.relax(
            CheckClass::Local,
            ClassChangeActor::Owner,
            "daniel",
            "formatting is per-file",
        )
        .unwrap();

        // Both pass together -> unchanged.
        assert_eq!(
            c.record_pair_observation(PairCheckObservation {
                change_a: 1,
                change_b: 2,
                batch_id: None,
                a_alone: CheckVerdict::Pass,
                b_alone: CheckVerdict::Pass,
                combined: CheckVerdict::Pass,
                detail: String::from("clean"),
            }),
            ClassTransition::Unchanged
        );

        // One failed alone -> not a pass-apart contradiction.
        assert_eq!(
            c.record_pair_observation(PairCheckObservation {
                change_a: 1,
                change_b: 2,
                batch_id: None,
                a_alone: CheckVerdict::Fail,
                b_alone: CheckVerdict::Pass,
                combined: CheckVerdict::Fail,
                detail: String::from("change_a already failed"),
            }),
            ClassTransition::Unchanged
        );

        // Combined not evaluated -> not a contradiction.
        assert_eq!(
            c.record_pair_observation(PairCheckObservation {
                change_a: 1,
                change_b: 2,
                batch_id: None,
                a_alone: CheckVerdict::Pass,
                b_alone: CheckVerdict::Pass,
                combined: CheckVerdict::NotEvaluated,
                detail: String::from("timed out"),
            }),
            ClassTransition::Unchanged
        );

        assert_eq!(c.class, CheckClass::Local);
        assert!(c.evidence.is_empty());
    }

    #[test]
    fn whole_tree_checks_are_never_skipped_or_reused() {
        // WholeTree: never skipped, never reused, always MustRun.
        assert!(!can_skip_check(CheckClass::WholeTree, false));
        assert!(!can_skip_check(CheckClass::WholeTree, true));
        assert!(!can_reuse_verdict(CheckClass::WholeTree, true, true, true));
        assert!(!can_reuse_verdict(CheckClass::WholeTree, false, true, true));
        assert_eq!(
            candidate_check_policy(CheckClass::WholeTree, true, true),
            CandidateCheckPolicy::MustRun
        );
        assert!(CheckClass::WholeTree.must_run_on_every_candidate());
        assert!(!CheckClass::WholeTree.allows_reuse());

        // External: never skipped, never reused, always MustRun.
        assert!(!can_skip_check(CheckClass::External, false));
        assert!(!can_reuse_verdict(CheckClass::External, true, true, true));
        assert_eq!(
            candidate_check_policy(CheckClass::External, true, true),
            CandidateCheckPolicy::MustRun
        );

        // Composable & Local: reusable only when enabled and inputs match.
        assert!(can_skip_check(CheckClass::Local, false));
        assert!(!can_skip_check(CheckClass::Local, true));
        assert_eq!(
            candidate_check_policy(CheckClass::Composable, true, true),
            CandidateCheckPolicy::MayReuse
        );
        assert_eq!(
            candidate_check_policy(CheckClass::Composable, true, false),
            CandidateCheckPolicy::MustRun
        );
        assert_eq!(
            candidate_check_policy(CheckClass::Composable, false, true),
            CandidateCheckPolicy::MustRun
        );
        assert!(can_reuse_verdict(CheckClass::Composable, false, true, true));
        assert!(!can_reuse_verdict(
            CheckClass::Composable,
            false,
            true,
            false
        ));
    }

    #[test]
    fn file_size_ratchet_classified_as_whole_tree_with_evidence() {
        let mut ratchet = CheckClassification::new("file-size-ratchet");
        let count = ratchet.learn_from_history(&[PairCheckObservation {
            change_a: 4568,
            change_b: 4493,
            batch_id: Some(4631),
            a_alone: CheckVerdict::Pass,
            b_alone: CheckVerdict::Pass,
            combined: CheckVerdict::Fail,
            detail: String::from(
                "file-size-ratchet baseline mismatch when combining two changes touching tracked files",
            ),
        }]);
        assert_eq!(count, 1);
        assert_eq!(ratchet.class, CheckClass::WholeTree);
        assert_eq!(ratchet.evidence.len(), 1);
        assert_eq!(ratchet.evidence[0].check, "file-size-ratchet");
    }
}
