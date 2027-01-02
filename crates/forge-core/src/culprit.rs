//! Pure, `#![no_std]` culprit search, repair selection, and exposure rules (Design §4).

use crate::queue_control::TRUNK_FIX_LABEL;
use crate::trunk::CheckVerdict;

/// Past this many commits between the last pass and current tip, switch from
/// linear walk-back to binary search (bisection by halves).
pub const BISECT_THRESHOLD: usize = 16;

/// Maximum number of open changes tested when searching for a trunk repair.
pub const MAX_REPAIR_CANDIDATES: usize = 20;

/// Default label names that exclude a pull request from repair eligibility.
pub const DEFAULT_HOLD_LABELS: &[&str] = &["hold"];

/// Default merge-queue bot author logins excluded from repair eligibility.
pub const DEFAULT_BATCH_AUTHOR_LOGINS: &[&str] = &["mergify[bot]", "app/mergify", "mergify"];

/// Default head branch prefixes used by merge-queue batch PRs.
pub const DEFAULT_BATCH_HEAD_REF_PREFIXES: &[&str] = &["mergify/merge-queue/"];

/// Strategy chosen when searching for the first failing trunk commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchStrategy {
    Linear,
    Bisect,
}

/// Result of locating the first failing commit along first-parent history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CulpritSearchResult {
    /// Index of the first failing commit in `0..len` (0 is oldest, `len-1` newest).
    pub first_bad_index: Option<usize>,
    pub strategy: SearchStrategy,
    pub probes: usize,
}

/// Find the first failing commit index in `0..len` assuming `0` is the last
/// known passing commit (or possibly failing) and `len - 1` is currently failing.
///
/// Uses linear walk-back for `<= 16` commits and binary search past 16 commits.
/// `is_bad(i)` returns `Some(true)` for fail, `Some(false)` for pass, or `None`
/// for unevaluated.
pub fn find_first_bad<F>(len: usize, mut is_bad: F) -> CulpritSearchResult
where
    F: FnMut(usize) -> Option<bool>,
{
    if len == 0 {
        return CulpritSearchResult {
            first_bad_index: None,
            strategy: SearchStrategy::Linear,
            probes: 0,
        };
    }

    let mut probes = 0_usize;
    if len <= BISECT_THRESHOLD {
        let mut first_bad: Option<usize> = None;
        let mut idx = len;
        while idx > 0 {
            idx -= 1;
            probes += 1;
            match is_bad(idx) {
                Some(true) => first_bad = Some(idx),
                Some(false) => break,
                None => {}
            }
        }
        return CulpritSearchResult {
            first_bad_index: first_bad,
            strategy: SearchStrategy::Linear,
            probes,
        };
    }

    // Bisect by halves over [low, high].
    let mut low = 0_usize;
    let mut high = len - 1;
    let mut first_bad: Option<usize> = None;
    while low <= high {
        let mid = low + (high - low) / 2;
        probes += 1;
        match is_bad(mid) {
            Some(true) => {
                first_bad = Some(mid);
                if mid == 0 {
                    break;
                }
                high = mid - 1;
            }
            Some(false) => {
                low = mid + 1;
            }
            None => {
                // Probe outward from mid within [low, high] to find the nearest
                // evaluated commit without discarding either side of the bracket.
                let mut left_none = mid;
                let mut right_none = mid;
                let mut offset = 1_usize;
                let mut found: Option<(usize, bool)> = None;

                loop {
                    let can_left = mid - low >= offset;
                    let can_right = high - mid >= offset;
                    if !can_left && !can_right {
                        break;
                    }

                    if can_left {
                        let cand = mid - offset;
                        probes += 1;
                        match is_bad(cand) {
                            Some(bad) => {
                                found = Some((cand, bad));
                                break;
                            }
                            None => {
                                left_none = cand;
                            }
                        }
                    }

                    if can_right {
                        let cand = mid + offset;
                        probes += 1;
                        match is_bad(cand) {
                            Some(bad) => {
                                found = Some((cand, bad));
                                break;
                            }
                            None => {
                                right_none = cand;
                            }
                        }
                    }

                    offset += 1;
                }

                match found {
                    Some((cand, true)) => {
                        first_bad = Some(cand);
                        if cand < mid {
                            if cand == low {
                                break;
                            }
                            high = cand - 1;
                        } else {
                            if left_none <= low {
                                break;
                            }
                            high = left_none - 1;
                        }
                    }
                    Some((cand, false)) => {
                        if cand < mid {
                            if right_none >= high {
                                break;
                            }
                            low = right_none + 1;
                        } else {
                            if cand >= high {
                                break;
                            }
                            low = cand + 1;
                        }
                    }
                    None => {
                        break;
                    }
                }
            }
        }
    }

    CulpritSearchResult {
        first_bad_index: first_bad,
        strategy: SearchStrategy::Bisect,
        probes,
    }
}

/// Summary of the landing that broke the trunk and whether its batch ran the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakageReport {
    pub landing_pr: u64,
    pub batch_number: Option<u64>,
    pub check_ran_in_batch: bool,
    pub skipped_check_jobs: usize,
}

/// Raw proposal metadata inspected by [`RepairEligibilityPolicy`].
#[derive(Debug, PartialEq, Eq)]
pub struct RepairCandidateMetadata<'a, S = &'a str> {
    pub is_draft: bool,
    pub labels: &'a [S],
    pub labels_complete: bool,
    pub is_cross_repository: Option<bool>,
    pub author: Option<&'a str>,
    pub head_ref: Option<&'a str>,
}

impl<S> Clone for RepairCandidateMetadata<'_, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<S> Copy for RepairCandidateMetadata<'_, S> {}

/// Policy controlling which open pull requests are eligible to be tested as
/// trunk repair candidates before [`MAX_REPAIR_CANDIDATES`] is applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairEligibilityPolicy<'a> {
    pub exclude_drafts: bool,
    pub exclude_cross_repository: bool,
    /// When `false` (default), `is_cross_repository: None` is rejected
    /// conservatively so missing fork metadata never misclassifies a fork as
    /// a same-repository pull request.
    pub allow_unknown_cross_repository: bool,
    /// When `true` (default) and `hold_labels` is non-empty, pull requests with
    /// truncated or incomplete label lists are conservatively excluded.
    pub require_complete_labels: bool,
    pub hold_labels: &'a [&'a str],
    pub batch_author_logins: &'a [&'a str],
    pub batch_head_ref_prefixes: &'a [&'a str],
}

impl RepairEligibilityPolicy<'static> {
    /// Production default policy matching `.mergify.yml` and `trunk_fix_labeler.py`.
    pub const fn production_default() -> Self {
        Self {
            exclude_drafts: true,
            exclude_cross_repository: true,
            allow_unknown_cross_repository: false,
            require_complete_labels: true,
            hold_labels: DEFAULT_HOLD_LABELS,
            batch_author_logins: DEFAULT_BATCH_AUTHOR_LOGINS,
            batch_head_ref_prefixes: DEFAULT_BATCH_HEAD_REF_PREFIXES,
        }
    }
}

impl Default for RepairEligibilityPolicy<'static> {
    fn default() -> Self {
        Self::production_default()
    }
}

/// Reason a pull request was excluded from trunk repair candidate search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairIneligibilityReason {
    Draft,
    HoldLabel,
    IncompleteLabels,
    CrossRepositoryFork,
    UnknownRepositoryOrigin,
    MergeQueueBatchAuthor,
    MergeQueueBatchBranch,
}

/// Returns `true` when any label matches [`TRUNK_FIX_LABEL`] (ASCII
/// case-insensitive), used to populate `IncidentRepair.has_priority_label`.
pub fn has_priority_label<S: AsRef<str>>(labels: &[S]) -> bool {
    labels
        .iter()
        .any(|label| label.as_ref().eq_ignore_ascii_case(TRUNK_FIX_LABEL))
}

/// Evaluate whether a pull request is eligible for trunk repair search under
/// `policy`.
pub fn check_repair_eligibility<S: AsRef<str>>(
    metadata: &RepairCandidateMetadata<'_, S>,
    policy: &RepairEligibilityPolicy<'_>,
) -> Result<(), RepairIneligibilityReason> {
    if policy.exclude_drafts && metadata.is_draft {
        return Err(RepairIneligibilityReason::Draft);
    }
    if !policy.hold_labels.is_empty() {
        if metadata.labels.iter().any(|label| {
            policy
                .hold_labels
                .iter()
                .any(|hold| label.as_ref().eq_ignore_ascii_case(hold))
        }) {
            return Err(RepairIneligibilityReason::HoldLabel);
        }
        if policy.require_complete_labels && !metadata.labels_complete {
            return Err(RepairIneligibilityReason::IncompleteLabels);
        }
    }
    if policy.exclude_cross_repository {
        match metadata.is_cross_repository {
            Some(true) => return Err(RepairIneligibilityReason::CrossRepositoryFork),
            None if !policy.allow_unknown_cross_repository => {
                return Err(RepairIneligibilityReason::UnknownRepositoryOrigin);
            }
            _ => {}
        }
    }
    if let Some(author) = metadata.author {
        let trimmed = author.trim();
        if policy
            .batch_author_logins
            .iter()
            .any(|bot| trimmed.eq_ignore_ascii_case(bot))
        {
            return Err(RepairIneligibilityReason::MergeQueueBatchAuthor);
        }
    }
    if let Some(head_ref) = metadata.head_ref {
        let trimmed = head_ref.trim();
        if policy
            .batch_head_ref_prefixes
            .iter()
            .any(|prefix| !prefix.is_empty() && trimmed.starts_with(prefix))
        {
            return Err(RepairIneligibilityReason::MergeQueueBatchBranch);
        }
    }
    Ok(())
}

/// Convenience boolean predicate for [`check_repair_eligibility`].
pub fn is_repair_candidate_eligible<S: AsRef<str>>(
    metadata: &RepairCandidateMetadata<'_, S>,
    policy: &RepairEligibilityPolicy<'_>,
) -> bool {
    check_repair_eligibility(metadata, policy).is_ok()
}

/// An open change revision paired with raw proposal metadata for eligibility
/// filtering before [`MAX_REPAIR_CANDIDATES`] is applied.
#[derive(Debug, PartialEq, Eq)]
pub struct QualifiedRepairCandidate<'a, R: Copy, S = &'a str> {
    pub candidate: RepairCandidate<R>,
    pub metadata: RepairCandidateMetadata<'a, S>,
}

impl<R: Copy, S> Clone for QualifiedRepairCandidate<'_, R, S> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R: Copy, S> Copy for QualifiedRepairCandidate<'_, R, S> {}

/// Filter candidates with [`check_repair_eligibility`] before applying
/// [`MAX_REPAIR_CANDIDATES`], then test up to [`MAX_REPAIR_CANDIDATES`]
/// eligible open changes that touch a failing file, newest-first.
/// Only an explicit [`CheckVerdict::Pass`] marks a change as the repair.
pub fn find_eligible_repair<R: Copy, S: AsRef<str>, F>(
    candidates: &[QualifiedRepairCandidate<'_, R, S>],
    policy: &RepairEligibilityPolicy<'_>,
    mut check_merged_tree: F,
) -> RepairOutcome<R>
where
    F: FnMut(&RepairCandidate<R>) -> CheckVerdict,
{
    let mut tested = 0_usize;
    for entry in candidates {
        if check_repair_eligibility(&entry.metadata, policy).is_err() {
            continue;
        }
        if !entry.candidate.touches_failing_file {
            continue;
        }
        if tested >= MAX_REPAIR_CANDIDATES {
            break;
        }
        tested += 1;
        if check_merged_tree(&entry.candidate) == CheckVerdict::Pass {
            return RepairOutcome::Found {
                pr_number: entry.candidate.pr_number,
                revision: entry.candidate.revision,
            };
        }
    }
    RepairOutcome::NoneFound { tested }
}

/// An open change revision considered as a possible repair for a broken trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairCandidate<R: Copy> {
    pub pr_number: u64,
    pub revision: R,
    pub touches_failing_file: bool,
}

/// Outcome of testing open changes against the broken trunk tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome<R: Copy> {
    /// A candidate whose merged tree passed the failing check.
    Found { pr_number: u64, revision: R },
    /// No candidate repaired the trunk. Never offers a guess.
    NoneFound { tested: usize },
}

/// Test up to [`MAX_REPAIR_CANDIDATES`] open changes that touch a failing file.
/// Candidates must be supplied newest-first by the caller.
/// Only an explicit [`CheckVerdict::Pass`] marks a change as the repair.
pub fn find_repair<R: Copy, F>(
    candidates: &[RepairCandidate<R>],
    mut check_merged_tree: F,
) -> RepairOutcome<R>
where
    F: FnMut(&RepairCandidate<R>) -> CheckVerdict,
{
    let mut tested = 0_usize;
    for candidate in candidates {
        if !candidate.touches_failing_file {
            continue;
        }
        if tested >= MAX_REPAIR_CANDIDATES {
            break;
        }
        tested += 1;
        if check_merged_tree(candidate) == CheckVerdict::Pass {
            return RepairOutcome::Found {
                pr_number: candidate.pr_number,
                revision: candidate.revision,
            };
        }
    }
    RepairOutcome::NoneFound { tested }
}

/// Declares whether a landing batch can skip a check that can still fail on trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckSkipRule<'a> {
    pub check_name: &'a str,
    pub skippable_by_batch: bool,
    pub can_fail_on_trunk: bool,
    pub skip_paths: &'a [&'a str],
}

/// Returns true when a landing batch can skip this check while a trunk commit
/// can still fail it.
pub const fn is_check_exposed(rule: &CheckSkipRule<'_>) -> bool {
    rule.skippable_by_batch && rule.can_fail_on_trunk && !rule.skip_paths.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_walk_back_for_up_to_16_commits() {
        let len = 10;
        let culprit = 6;
        let res = find_first_bad(len, |i| Some(i >= culprit));
        assert_eq!(res.strategy, SearchStrategy::Linear);
        assert_eq!(res.first_bad_index, Some(culprit));
        assert_eq!(res.probes, 5); // probes 9, 8, 7, 6, 5
    }

    #[test]
    fn bisects_by_halves_past_16_commits() {
        let len = 454;
        let culprit = 312;
        let res = find_first_bad(len, |i| Some(i >= culprit));
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(culprit));
        assert!(
            res.probes <= 10,
            "expected logarithmic probes, got {}",
            res.probes
        );
    }

    #[test]
    fn bisect_finds_earlier_culprit_when_midpoint_is_unevaluated_32() {
        let len = 32;
        let culprit = 10;
        let unevaluated = 15;
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if i == unevaluated {
                None
            } else {
                Some(i >= culprit)
            }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(culprit));
    }

    #[test]
    fn bisect_finds_earlier_culprit_when_midpoint_is_unevaluated_454() {
        let len = 454;
        let culprit = 200;
        let unevaluated = 226;
        let mut seen = [false; 454];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if i == unevaluated {
                None
            } else {
                Some(i >= culprit)
            }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(culprit));
    }

    #[test]
    fn bisect_handles_multi_commit_unevaluated_bands_without_reprobing() {
        // Unevaluated band [10..=20] spans the midpoint 15; culprit at 8 is earlier.
        let len = 32;
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if (10..=20).contains(&i) {
                None
            } else {
                Some(i >= 8)
            }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(8));

        // Unevaluated band [10..=20] starts at the true transition; first evaluated bad is 21.
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if (10..=20).contains(&i) {
                None
            } else {
                Some(i >= 10)
            }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(21));

        // Unevaluated band [12..=18] with evaluated bad found on the right side first (at 19)
        // when the left side is unevaluated out to 11.
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if (11..=18).contains(&i) {
                None
            } else {
                Some(i >= 19)
            }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(19));
    }

    #[test]
    fn bisect_handles_all_unevaluated_history() {
        let len = 32;
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            None
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, None);
        assert_eq!(res.probes, len);
    }

    #[test]
    fn bisect_handles_boundary_culprits_with_unevaluated_midpoints() {
        let len = 32;

        // Culprit at index 0 with unevaluated midpoint.
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if i == 15 { None } else { Some(true) }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(0));

        // Culprit at index 0 when every other commit is unevaluated.
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if i == 0 { Some(true) } else { None }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(0));

        // Culprit at len - 1 with unevaluated midpoint.
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if i == 15 { None } else { Some(i == len - 1) }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(len - 1));

        // Culprit at len - 1 when every other commit is unevaluated.
        let mut seen = [false; 32];
        let res = find_first_bad(len, |i| {
            assert!(!seen[i], "index {i} was probed more than once");
            seen[i] = true;
            if i == len - 1 { Some(true) } else { None }
        });
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(len - 1));
        assert_eq!(res.probes, len);
    }

    #[test]
    fn picks_5092_1741_revision_and_rejects_1738_revision() {
        let candidates = [
            RepairCandidate {
                pr_number: 5092,
                revision: "17:41",
                touches_failing_file: true,
            },
            RepairCandidate {
                pr_number: 5092,
                revision: "17:38",
                touches_failing_file: true,
            },
            RepairCandidate {
                pr_number: 9999,
                revision: "unrelated",
                touches_failing_file: false,
            },
        ];

        // Only 17:41 passes on the merged tree; 17:38 fails.
        let found = find_repair(&candidates, |c| {
            if c.pr_number == 5092 && c.revision == "17:41" {
                CheckVerdict::Pass
            } else {
                CheckVerdict::Fail
            }
        });
        assert_eq!(
            found,
            RepairOutcome::Found {
                pr_number: 5092,
                revision: "17:41"
            }
        );

        // When only 17:38 is present, it is NOT picked as a repair.
        let only_old = find_repair(&candidates[1..], |_| CheckVerdict::Fail);
        assert_eq!(only_old, RepairOutcome::NoneFound { tested: 1 });
    }

    #[test]
    fn caps_repair_search_at_20_and_never_guesses_on_not_evaluated() {
        let candidates = [RepairCandidate {
            pr_number: 1,
            revision: "r1",
            touches_failing_file: true,
        }; 30];

        let outcome = find_repair(&candidates, |_| CheckVerdict::NotEvaluated);
        assert_eq!(
            outcome,
            RepairOutcome::NoneFound {
                tested: MAX_REPAIR_CANDIDATES
            }
        );
    }

    #[test]
    fn exposure_report_flags_file_size_ratchet() {
        let ratchet = CheckSkipRule {
            check_name: "file-size-ratchet",
            skippable_by_batch: true,
            can_fail_on_trunk: true,
            skip_paths: &["docs/prototypes/", "scripts/experiment-2/"],
        };
        let always_on = CheckSkipRule {
            check_name: "privacy-hygiene-guard",
            skippable_by_batch: false,
            can_fail_on_trunk: true,
            skip_paths: &[],
        };

        assert!(is_check_exposed(&ratchet));
        assert!(!is_check_exposed(&always_on));
    }

    #[test]
    fn breakage_reports_recorded_window_skips() {
        let reports = [
            BreakageReport {
                landing_pr: 4568,
                batch_number: Some(4631),
                check_ran_in_batch: false,
                skipped_check_jobs: 2,
            },
            BreakageReport {
                landing_pr: 4884,
                batch_number: Some(5011),
                check_ran_in_batch: false,
                skipped_check_jobs: 2,
            },
            BreakageReport {
                landing_pr: 4851,
                batch_number: Some(5178),
                check_ran_in_batch: false,
                skipped_check_jobs: 2,
            },
        ];
        let prs: [u64; 3] = [
            reports[0].landing_pr,
            reports[1].landing_pr,
            reports[2].landing_pr,
        ];
        assert_eq!(prs, [4568, 4884, 4851]);
        assert!(
            reports
                .iter()
                .all(|r| !r.check_ran_in_batch && r.skipped_check_jobs == 2)
        );
    }

    fn eligible_meta() -> RepairCandidateMetadata<'static> {
        RepairCandidateMetadata {
            is_draft: false,
            labels: &[],
            labels_complete: true,
            is_cross_repository: Some(false),
            author: Some("maintainer"),
            head_ref: Some("fix/trunk-breakage"),
        }
    }

    #[test]
    fn eligibility_filter_excludes_draft_hold_fork_unknown_origin_and_batch_prs() {
        let policy = RepairEligibilityPolicy::default();
        assert_eq!(check_repair_eligibility(&eligible_meta(), &policy), Ok(()));
        assert!(is_repair_candidate_eligible(&eligible_meta(), &policy));

        assert_eq!(
            check_repair_eligibility(
                &RepairCandidateMetadata {
                    is_draft: true,
                    ..eligible_meta()
                },
                &policy,
            ),
            Err(RepairIneligibilityReason::Draft)
        );

        assert_eq!(
            check_repair_eligibility(
                &RepairCandidateMetadata {
                    labels: &["Hold"],
                    ..eligible_meta()
                },
                &policy,
            ),
            Err(RepairIneligibilityReason::HoldLabel)
        );

        assert_eq!(
            check_repair_eligibility(
                &RepairCandidateMetadata {
                    labels_complete: false,
                    ..eligible_meta()
                },
                &policy,
            ),
            Err(RepairIneligibilityReason::IncompleteLabels)
        );

        assert_eq!(
            check_repair_eligibility(
                &RepairCandidateMetadata {
                    is_cross_repository: Some(true),
                    ..eligible_meta()
                },
                &policy,
            ),
            Err(RepairIneligibilityReason::CrossRepositoryFork)
        );

        // Missing fork origin is rejected conservatively by default, and allowed only if opted in.
        let unknown_origin = RepairCandidateMetadata {
            is_cross_repository: None,
            ..eligible_meta()
        };
        assert_eq!(
            check_repair_eligibility(&unknown_origin, &policy),
            Err(RepairIneligibilityReason::UnknownRepositoryOrigin)
        );
        let permissive_origin = RepairEligibilityPolicy {
            allow_unknown_cross_repository: true,
            ..policy
        };
        assert_eq!(
            check_repair_eligibility(&unknown_origin, &permissive_origin),
            Ok(())
        );

        for bot in ["mergify[bot]", "app/mergify", "Mergify"] {
            assert_eq!(
                check_repair_eligibility(
                    &RepairCandidateMetadata {
                        author: Some(bot),
                        ..eligible_meta()
                    },
                    &policy,
                ),
                Err(RepairIneligibilityReason::MergeQueueBatchAuthor)
            );
        }

        assert_eq!(
            check_repair_eligibility(
                &RepairCandidateMetadata {
                    head_ref: Some("mergify/merge-queue/main/pr-5178"),
                    ..eligible_meta()
                },
                &policy,
            ),
            Err(RepairIneligibilityReason::MergeQueueBatchBranch)
        );
    }

    #[test]
    fn twenty_five_ineligible_prs_do_not_exhaust_max_repair_candidates() {
        let mut candidates = alloc::vec::Vec::new();
        for i in 0..25_u64 {
            let metadata = match i % 5 {
                0 => RepairCandidateMetadata {
                    is_draft: true,
                    ..eligible_meta()
                },
                1 => RepairCandidateMetadata {
                    labels: &["hold"],
                    ..eligible_meta()
                },
                2 => RepairCandidateMetadata {
                    is_cross_repository: Some(true),
                    ..eligible_meta()
                },
                3 => RepairCandidateMetadata {
                    author: Some("mergify[bot]"),
                    ..eligible_meta()
                },
                _ => RepairCandidateMetadata {
                    head_ref: Some("mergify/merge-queue/main/batch-1"),
                    ..eligible_meta()
                },
            };
            candidates.push(QualifiedRepairCandidate {
                candidate: RepairCandidate {
                    pr_number: 1000 + i,
                    revision: "ineligible",
                    touches_failing_file: true,
                },
                metadata,
            });
        }
        candidates.push(QualifiedRepairCandidate {
            candidate: RepairCandidate {
                pr_number: 5092,
                revision: "fix-sha",
                touches_failing_file: true,
            },
            metadata: eligible_meta(),
        });

        let mut tested_prs = alloc::vec::Vec::new();
        let outcome = find_eligible_repair(&candidates, &RepairEligibilityPolicy::default(), |c| {
            tested_prs.push(c.pr_number);
            if c.pr_number == 5092 {
                CheckVerdict::Pass
            } else {
                CheckVerdict::Fail
            }
        });
        assert_eq!(
            outcome,
            RepairOutcome::Found {
                pr_number: 5092,
                revision: "fix-sha",
            }
        );
        assert_eq!(tested_prs, alloc::vec![5092]);
    }

    #[test]
    fn has_priority_label_matches_trunk_fix_case_insensitively() {
        assert!(has_priority_label(&["trunk-fix"]));
        assert!(has_priority_label(&["ci", "Trunk-Fix"]));
        assert!(!has_priority_label(&["hold", "bug"]));
        let empty: &[&str] = &[];
        assert!(!has_priority_label(empty));
    }
}
