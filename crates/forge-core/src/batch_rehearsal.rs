//! Pure, `#![no_std]` next-batch candidate rehearsal rules (Design §8, R3.2).
//!
//! Builds cumulative candidates in queue order (`[c0]`, `[c0, c1]`, ...), runs
//! fast whole-tree checks on every clean candidate and reports the first change
//! and check at which the batch breaks.

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::check_class::CheckClass;
use crate::trunk::{CheckVerdict, NotEvaluatedReason};

/// A queued change awaiting landing, in queue order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMember {
    pub change_id: u64,
    pub revision: String,
    /// True if this change edits a checker script/tool, which prevents running
    /// the checker outside a sandbox (Design §4).
    pub edits_checker: bool,
    /// Optional parent change ID when this change is stacked on another queued change.
    pub parent_change_id: Option<u64>,
}

/// Specification of a check considered during batch rehearsal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateCheckSpec {
    pub name: String,
    pub class: CheckClass,
    pub fast: bool,
    /// True when the checker must execute code from the candidate tree.
    pub requires_sandbox: bool,
}

/// Outcome of merging the next queued change onto the accumulated candidate.
///
/// Explicitly calls a merge success a `CleanTextMerge` (never "compatible",
/// per Design §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateMergeOutcome {
    CleanTextMerge {
        /// Opaque handle (e.g. Git commit or tree OID) used as base for the next
        /// step and as `{tree}` for whole-tree checks.
        tree_oid: String,
    },
    Conflict {
        paths: Vec<String>,
    },
}

/// Raw outcome reported by the adapter after running a check on a candidate tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateCheckOutcome {
    pub check: String,
    pub class: CheckClass,
    pub verdict: CheckVerdict,
    pub reason: Option<NotEvaluatedReason>,
    /// Whether the checker came from the trusted trunk commit (`{tool}`).
    pub used_trusted_trunk_tool: bool,
    pub ran_in_sandbox: bool,
    pub diagnostic: Option<String>,
}

/// Overall status of one cumulative candidate step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateStatus {
    /// Clean text merge and every required fast whole-tree check passed.
    CleanTextMergeAndChecksPassed,
    /// Text merge conflicted before checks could run.
    MergeConflict,
    /// Clean text merge, but at least one fast whole-tree check failed.
    CheckFailed { failing_checks: Vec<String> },
    /// Clean text merge, no failures, but at least one fast whole-tree check
    /// could not be evaluated. Never reported as clean.
    Incomplete { unevaluated_checks: Vec<String> },
}

/// Result for one cumulative candidate prefix (`queue[0..=position]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateStepResult {
    pub position: usize,
    pub added_change: u64,
    pub included_changes: Vec<u64>,
    pub merge: CandidateMergeOutcome,
    pub checks: Vec<CandidateCheckOutcome>,
    pub status: CandidateStatus,
}

/// Why a candidate first broke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BreakageKind {
    MergeConflict {
        paths: Vec<String>,
    },
    CheckFailed {
        check: String,
        diagnostic: Option<String>,
    },
}

/// First change in queue order at which the next batch breaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstBreakage {
    pub position: usize,
    pub change_id: u64,
    pub kind: BreakageKind,
}

/// Full report of rehearsing the next batch incrementally in queue order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchRehearsalReport {
    pub trunk_commit: String,
    pub steps: Vec<CandidateStepResult>,
    pub first_breakage: Option<FirstBreakage>,
    pub covered_members: usize,
    pub total_members: usize,
    /// True only when every queued member was rehearsed and no whole-tree check
    /// was left `NotEvaluated`.
    pub complete: bool,
}

impl BatchRehearsalReport {
    /// Returns true when the batch is flagged as breaking before it lands.
    pub const fn is_flagged(&self) -> bool {
        self.first_breakage.is_some()
    }
}

/// Build cumulative candidates in queue order (`[c0]`, `[c0, c1]`, ...) and run
/// every fast whole-tree check on each clean candidate. The third callback
/// argument tells the runner whether the check must be sandboxed.
///
/// Invariants enforced by this function:
/// - Fast whole-tree checks are never skipped and never reused across candidates.
/// - A pass or fail needs a sandbox when the check requires one or any included
///   change modifies a checker. Otherwise only trusted trunk tools may run outside it.
/// - A run with any `NotEvaluated` whole-tree check or unmerged trailing members
///   is marked `complete = false` and never presented as clean.
pub fn rehearse_next_batch<M, C>(
    trunk_commit: &str,
    queue: &[QueueMember],
    checks: &[CandidateCheckSpec],
    mut merge_next: M,
    mut run_check: C,
) -> BatchRehearsalReport
where
    M: FnMut(&str, &QueueMember) -> CandidateMergeOutcome,
    C: FnMut(&str, &CandidateCheckSpec, bool) -> CandidateCheckOutcome,
{
    let fast_whole_tree: Vec<&CandidateCheckSpec> = checks
        .iter()
        .filter(|c| c.fast && c.class.must_run_on_every_candidate())
        .collect();

    let mut index_by_change = BTreeMap::new();
    for (idx, member) in queue.iter().enumerate() {
        index_by_change.entry(member.change_id).or_insert(idx);
    }
    let mut children_by_idx: Vec<Vec<usize>> = vec![Vec::new(); queue.len()];
    let mut in_degree: Vec<usize> = vec![0; queue.len()];
    for (idx, member) in queue.iter().enumerate() {
        if let Some(parent_id) = member.parent_change_id
            && let Some(&parent_idx) = index_by_change.get(&parent_id)
        {
            children_by_idx[parent_idx].push(idx);
            in_degree[idx] += 1;
        }
    }
    let mut ready: BTreeSet<usize> = (0..queue.len()).filter(|&i| in_degree[i] == 0).collect();
    let mut ordered_indices = Vec::with_capacity(queue.len());
    while let Some(idx) = ready.pop_first() {
        ordered_indices.push(idx);
        for &child_idx in &children_by_idx[idx] {
            in_degree[child_idx] -= 1;
            if in_degree[child_idx] == 0 {
                ready.insert(child_idx);
            }
        }
    }

    let mut current_base = String::from(trunk_commit);
    let mut included_changes = Vec::with_capacity(ordered_indices.len());
    let mut steps = Vec::with_capacity(ordered_indices.len());
    let mut first_breakage: Option<FirstBreakage> = None;
    let mut any_member_edits_checker = false;
    let mut complete = ordered_indices.len() == queue.len();

    for (position, &idx) in ordered_indices.iter().enumerate() {
        let member = &queue[idx];
        included_changes.push(member.change_id);
        any_member_edits_checker |= member.edits_checker;

        let merge = merge_next(&current_base, member);
        match merge {
            CandidateMergeOutcome::Conflict { ref paths } => {
                if first_breakage.is_none() {
                    first_breakage = Some(FirstBreakage {
                        position,
                        change_id: member.change_id,
                        kind: BreakageKind::MergeConflict {
                            paths: paths.clone(),
                        },
                    });
                }
                steps.push(CandidateStepResult {
                    position,
                    added_change: member.change_id,
                    included_changes: included_changes.clone(),
                    merge,
                    checks: Vec::new(),
                    status: CandidateStatus::MergeConflict,
                });
                // Remaining members cannot be merged onto a conflicting candidate.
                if position + 1 < ordered_indices.len() {
                    complete = false;
                }
                break;
            }
            CandidateMergeOutcome::CleanTextMerge { ref tree_oid } => {
                let candidate_tree = tree_oid.clone();
                let mut check_outcomes = Vec::with_capacity(fast_whole_tree.len());
                let mut failing_checks = Vec::new();
                let mut unevaluated_checks = Vec::new();

                for spec in &fast_whole_tree {
                    let requires_sandbox = spec.requires_sandbox || any_member_edits_checker;
                    let mut outcome = run_check(&candidate_tree, spec, requires_sandbox);
                    outcome.class = spec.class;
                    if outcome.verdict != CheckVerdict::NotEvaluated && !outcome.ran_in_sandbox {
                        let reason = if requires_sandbox {
                            Some(if spec.requires_sandbox {
                                NotEvaluatedReason::SandboxUnavailable
                            } else {
                                NotEvaluatedReason::CheckerModifiedByChange
                            })
                        } else if !outcome.used_trusted_trunk_tool {
                            Some(NotEvaluatedReason::UntrustedReporter)
                        } else {
                            None
                        };
                        if reason.is_some() {
                            outcome.verdict = CheckVerdict::NotEvaluated;
                            outcome.reason = reason;
                        }
                    }

                    match outcome.verdict {
                        CheckVerdict::Pass => {}
                        CheckVerdict::Fail => {
                            if first_breakage.is_none() {
                                first_breakage = Some(FirstBreakage {
                                    position,
                                    change_id: member.change_id,
                                    kind: BreakageKind::CheckFailed {
                                        check: outcome.check.clone(),
                                        diagnostic: outcome.diagnostic.clone(),
                                    },
                                });
                            }
                            failing_checks.push(outcome.check.clone());
                        }
                        CheckVerdict::NotEvaluated => {
                            complete = false;
                            unevaluated_checks.push(outcome.check.clone());
                        }
                    }
                    check_outcomes.push(outcome);
                }

                let status = if !failing_checks.is_empty() {
                    CandidateStatus::CheckFailed { failing_checks }
                } else if !unevaluated_checks.is_empty() {
                    CandidateStatus::Incomplete { unevaluated_checks }
                } else {
                    CandidateStatus::CleanTextMergeAndChecksPassed
                };

                steps.push(CandidateStepResult {
                    position,
                    added_change: member.change_id,
                    included_changes: included_changes.clone(),
                    merge,
                    checks: check_outcomes,
                    status,
                });
                current_base = candidate_tree;
            }
        }
    }

    let covered_members = steps.len();
    BatchRehearsalReport {
        trunk_commit: String::from(trunk_commit),
        steps,
        first_breakage,
        covered_members,
        total_members: queue.len(),
        complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::vec;

    fn ratchet_spec() -> CandidateCheckSpec {
        CandidateCheckSpec {
            name: String::from("file-size-ratchet"),
            class: CheckClass::WholeTree,
            fast: true,
            requires_sandbox: false,
        }
    }

    fn member(id: u64) -> QueueMember {
        QueueMember {
            change_id: id,
            revision: format!("rev-{id}"),
            edits_checker: false,
            parent_change_id: None,
        }
    }

    #[test]
    fn flags_all_three_recorded_breaking_batches_in_event_order() {
        // Matches fixtures/mergify/breaking_batches.json and expected.json:
        //   batch #4631: members [4568, 4493] -> #4568 breaks file-size-ratchet
        //   batch #5011: members [4918, 4884] -> #4884 breaks file-size-ratchet
        //   batch #5178: members [4851, 4907] -> #4851 breaks file-size-ratchet
        let recorded_batches: [(u64, [u64; 2], u64); 3] = [
            (4631, [4568, 4493], 4568),
            (5011, [4918, 4884], 4884),
            (5178, [4851, 4907], 4851),
        ];
        let checks = vec![ratchet_spec()];

        for (batch_num, members, expected_culprit) in recorded_batches {
            let queue: Vec<QueueMember> = members.iter().copied().map(member).collect();
            let mut invocations = 0_usize;

            let report = rehearse_next_batch(
                &format!("main-before-{batch_num}"),
                &queue,
                &checks,
                |base, m| CandidateMergeOutcome::CleanTextMerge {
                    tree_oid: format!("{base}+{}", m.change_id),
                },
                |tree, spec, _| {
                    invocations += 1;
                    let fails = tree.contains(&format!("+{expected_culprit}"));
                    CandidateCheckOutcome {
                        check: spec.name.clone(),
                        class: spec.class,
                        verdict: if fails {
                            CheckVerdict::Fail
                        } else {
                            CheckVerdict::Pass
                        },
                        reason: None,
                        used_trusted_trunk_tool: true,
                        ran_in_sandbox: false,
                        diagnostic: fails.then(|| String::from("file-size-ratchet over baseline")),
                    }
                },
            );

            assert!(report.is_flagged(), "batch #{batch_num} must be flagged");
            assert!(report.complete);
            assert_eq!(
                invocations,
                members.len(),
                "whole-tree check must run on every candidate without skipping or reusing"
            );

            let breakage = report.first_breakage.as_ref().unwrap();
            assert_eq!(breakage.change_id, expected_culprit);
            assert_eq!(
                breakage.kind,
                BreakageKind::CheckFailed {
                    check: String::from("file-size-ratchet"),
                    diagnostic: Some(String::from("file-size-ratchet over baseline")),
                }
            );
        }
    }

    #[test]
    fn reports_first_breaking_change_when_second_change_breaks_candidate() {
        let queue = vec![member(101), member(102), member(103)];
        let checks = vec![
            ratchet_spec(),
            CandidateCheckSpec {
                name: String::from("slow-whole-tree"),
                class: CheckClass::WholeTree,
                fast: false,
                requires_sandbox: false,
            },
            CandidateCheckSpec {
                name: String::from("local-lint"),
                class: CheckClass::Local,
                fast: true,
                requires_sandbox: false,
            },
        ];

        let report = rehearse_next_batch(
            "trunk-0",
            &queue,
            &checks,
            |base, m| CandidateMergeOutcome::CleanTextMerge {
                tree_oid: format!("{base}+{}", m.change_id),
            },
            |tree, spec, _| {
                // Only fast whole-tree checks should be invoked here.
                assert_eq!(spec.name, "file-size-ratchet");
                let fails = tree.contains("+102");
                CandidateCheckOutcome {
                    check: spec.name.clone(),
                    class: spec.class,
                    verdict: if fails {
                        CheckVerdict::Fail
                    } else {
                        CheckVerdict::Pass
                    },
                    reason: None,
                    used_trusted_trunk_tool: true,
                    ran_in_sandbox: false,
                    diagnostic: None,
                }
            },
        );

        assert_eq!(report.steps.len(), 3);
        assert_eq!(
            report.steps[0].status,
            CandidateStatus::CleanTextMergeAndChecksPassed
        );
        assert_eq!(
            report.steps[1].status,
            CandidateStatus::CheckFailed {
                failing_checks: vec![String::from("file-size-ratchet")]
            }
        );
        let breakage = report.first_breakage.unwrap();
        assert_eq!(breakage.position, 1);
        assert_eq!(breakage.change_id, 102);
    }

    #[test]
    fn stops_on_merge_conflict_and_marks_trailing_members_incomplete() {
        let queue = vec![member(10), member(20), member(30)];
        let checks = vec![ratchet_spec()];

        let report = rehearse_next_batch(
            "trunk-0",
            &queue,
            &checks,
            |base, m| {
                if m.change_id == 20 {
                    CandidateMergeOutcome::Conflict {
                        paths: vec![String::from("src/lib.rs")],
                    }
                } else {
                    CandidateMergeOutcome::CleanTextMerge {
                        tree_oid: format!("{base}+{}", m.change_id),
                    }
                }
            },
            |_tree, spec, _| CandidateCheckOutcome {
                check: spec.name.clone(),
                class: spec.class,
                verdict: CheckVerdict::Pass,
                reason: None,
                used_trusted_trunk_tool: true,
                ran_in_sandbox: false,
                diagnostic: None,
            },
        );

        assert_eq!(report.covered_members, 2);
        assert_eq!(report.total_members, 3);
        assert!(!report.complete);
        let breakage = report.first_breakage.unwrap();
        assert_eq!(breakage.position, 1);
        assert_eq!(breakage.change_id, 20);
        assert_eq!(
            breakage.kind,
            BreakageKind::MergeConflict {
                paths: vec![String::from("src/lib.rs")]
            }
        );
    }

    #[test]
    fn refuses_untrusted_checker_and_checker_editing_changes() {
        let mut editing = member(77);
        editing.edits_checker = true;
        let queue = vec![member(76), editing];
        let checks = vec![ratchet_spec()];

        let mut runs = 0_usize;
        let report = rehearse_next_batch(
            "trunk-0",
            &queue,
            &checks,
            |base, m| CandidateMergeOutcome::CleanTextMerge {
                tree_oid: format!("{base}+{}", m.change_id),
            },
            |_tree, spec, requires_sandbox| {
                runs += 1;
                assert_eq!(requires_sandbox, runs == 2);
                // Simulate an adapter that forgot to use the trusted trunk tool.
                CandidateCheckOutcome {
                    check: spec.name.clone(),
                    class: spec.class,
                    verdict: CheckVerdict::Pass,
                    reason: None,
                    used_trusted_trunk_tool: false,
                    ran_in_sandbox: false,
                    diagnostic: None,
                }
            },
        );

        // Step 0 ran but was forced to NotEvaluated because used_trusted_trunk_tool was false.
        // Step 1 requested a sandbox, so the unsandboxed report is rejected as well.
        assert_eq!(runs, 2);
        assert!(!report.complete);
        assert_eq!(
            report.steps[0].checks[0].verdict,
            CheckVerdict::NotEvaluated
        );
        assert_eq!(
            report.steps[0].checks[0].reason,
            Some(NotEvaluatedReason::UntrustedReporter)
        );
        assert_eq!(
            report.steps[1].checks[0].verdict,
            CheckVerdict::NotEvaluated
        );
        assert_eq!(
            report.steps[1].checks[0].reason,
            Some(NotEvaluatedReason::CheckerModifiedByChange)
        );
    }

    #[test]
    fn accepts_only_sandboxed_verdicts_when_explicitly_required() {
        let checks = [CandidateCheckSpec {
            requires_sandbox: true,
            ..ratchet_spec()
        }];
        let queue = [member(1), member(2), member(3), member(4)];
        let report = rehearse_next_batch(
            "trunk",
            &queue,
            &checks,
            |_, m| CandidateMergeOutcome::CleanTextMerge {
                tree_oid: m.revision.clone(),
            },
            |tree, spec, requires_sandbox| {
                assert!(requires_sandbox);
                CandidateCheckOutcome {
                    check: spec.name.clone(),
                    class: spec.class,
                    verdict: match tree {
                        "rev-1" | "rev-2" => CheckVerdict::Pass,
                        "rev-3" => CheckVerdict::Fail,
                        _ => CheckVerdict::NotEvaluated,
                    },
                    reason: (tree == "rev-4").then_some(NotEvaluatedReason::SandboxUnavailable),
                    used_trusted_trunk_tool: tree == "rev-1",
                    ran_in_sandbox: matches!(tree, "rev-2" | "rev-3"),
                    diagnostic: None,
                }
            },
        );
        assert_eq!(
            report.steps[0].checks[0].reason,
            Some(NotEvaluatedReason::SandboxUnavailable)
        );
        assert_eq!(report.steps[1].checks[0].verdict, CheckVerdict::Pass);
        assert!(report.steps[1].checks[0].ran_in_sandbox);
        assert_eq!(report.steps[2].checks[0].verdict, CheckVerdict::Fail);
        assert!(report.steps[2].checks[0].ran_in_sandbox);
        assert_eq!(
            report.steps[3].checks[0].reason,
            Some(NotEvaluatedReason::SandboxUnavailable)
        );
        assert!(!report.complete);
    }

    #[test]
    fn rehearses_stack_parent_before_child_regardless_of_queue_order() {
        let mut child = member(202);
        child.parent_change_id = Some(201);
        let mut grandchild = member(203);
        grandchild.parent_change_id = Some(202);
        let parent = member(201);
        let queue = [child, grandchild, parent];

        let mut merged_bases = Vec::new();
        let report = rehearse_next_batch(
            "trunk",
            &queue,
            &[],
            |base, m| {
                merged_bases.push((String::from(base), m.change_id));
                CandidateMergeOutcome::CleanTextMerge {
                    tree_oid: format!("{base}+{}", m.change_id),
                }
            },
            |_tree, _spec, _| unreachable!(),
        );

        assert!(report.complete);
        assert_eq!(report.covered_members, 3);
        assert_eq!(
            merged_bases,
            vec![
                (String::from("trunk"), 201),
                (String::from("trunk+201"), 202),
                (String::from("trunk+201+202"), 203),
            ]
        );
    }

    #[test]
    fn marks_report_incomplete_when_stack_dependency_cycle_exists() {
        let mut a = member(1);
        a.parent_change_id = Some(2);
        let mut b = member(2);
        b.parent_change_id = Some(1);
        let ok = member(3);

        let report = rehearse_next_batch(
            "trunk",
            &[a, b, ok],
            &[],
            |base, m| CandidateMergeOutcome::CleanTextMerge {
                tree_oid: format!("{base}+{}", m.change_id),
            },
            |_tree, _spec, _| unreachable!(),
        );

        assert!(!report.complete);
        assert_eq!(report.covered_members, 1);
        assert_eq!(report.total_members, 3);
        assert_eq!(report.steps[0].added_change, 3);
    }
}
