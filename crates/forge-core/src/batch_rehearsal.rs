//! Pure, `#![no_std]` next-batch candidate rehearsal rules (Design §8, R3.2).
//!
//! Builds cumulative candidates in queue order (`[c0]`, `[c0, c1]`, ...), runs
//! fast whole-tree checks on every clean candidate and reports the first change
//! and check at which the batch breaks.

extern crate alloc;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;

use crate::check_class::CheckClass;
use crate::rehearsal::ConflictEdge;
use crate::trunk::{CheckVerdict, NotEvaluatedReason};

/// A queued change awaiting landing, in queue order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueMember {
    pub change_id: u64,
    pub revision: String,
    /// True if this change edits a checker script/tool, which prevents running
    /// the checker outside a sandbox (Design §4).
    pub edits_checker: bool,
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

    /// Convert check failures recorded in this report into canonicalized
    /// pairwise [`ConflictEdge`] values carrying `whole_tree_check: Some(check)`.
    pub fn check_failure_conflict_edges<F>(&self, change_label: F) -> Vec<ConflictEdge>
    where
        F: FnMut(u64) -> String,
    {
        check_failure_conflict_edges(self, change_label)
    }
}

/// Convert `BatchRehearsalReport` entries with `CandidateStatus::CheckFailed` or
/// `BreakageKind::CheckFailed` into canonicalized, deduplicated [`ConflictEdge`]
/// values carrying `whole_tree_check: Some(check)`.
///
/// For each failing step, pairs every earlier included change in the cumulative
/// batch with `step.added_change`. Single-change steps (no earlier change to
/// pair with) and empty/self labels are skipped.
pub fn check_failure_conflict_edges<F>(
    report: &BatchRehearsalReport,
    mut change_label: F,
) -> Vec<ConflictEdge>
where
    F: FnMut(u64) -> String,
{
    let mut edges = BTreeSet::<(String, String, String)>::new();

    for step in &report.steps {
        let mut checks = BTreeSet::<String>::new();
        if let CandidateStatus::CheckFailed { failing_checks } = &step.status {
            for check in failing_checks {
                if !check.trim().is_empty() {
                    checks.insert(check.clone());
                }
            }
        }
        if let Some(breakage) = &report.first_breakage
            && breakage.position == step.position
            && breakage.change_id == step.added_change
            && let BreakageKind::CheckFailed { check, .. } = &breakage.kind
            && !check.trim().is_empty()
        {
            checks.insert(check.clone());
        }
        if checks.is_empty() {
            continue;
        }

        let added = change_label(step.added_change);
        if added.trim().is_empty() {
            continue;
        }
        for &earlier_id in &step.included_changes {
            if earlier_id == step.added_change {
                continue;
            }
            let earlier = change_label(earlier_id);
            if earlier.trim().is_empty() || earlier == added {
                continue;
            }
            let (a, b) = if earlier < added {
                (earlier, added.clone())
            } else {
                (added.clone(), earlier)
            };
            for check in &checks {
                edges.insert((a.clone(), b.clone(), check.clone()));
            }
        }
    }

    edges
        .into_iter()
        .map(|(change_a, change_b, check)| ConflictEdge {
            change_a,
            change_b,
            paths: Vec::new(),
            derived_rule: None,
            whole_tree_check: Some(check),
        })
        .collect()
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

    let mut current_base = String::from(trunk_commit);
    let mut included_changes = Vec::with_capacity(queue.len());
    let mut steps = Vec::with_capacity(queue.len());
    let mut first_breakage: Option<FirstBreakage> = None;
    let mut any_member_edits_checker = false;
    let mut complete = true;

    for (position, member) in queue.iter().enumerate() {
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
                if position + 1 < queue.len() {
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
    fn bridges_check_failed_steps_and_first_breakage_to_conflict_edges() {
        let queue = vec![member(101), member(102), member(103)];
        let checks = vec![
            ratchet_spec(),
            CandidateCheckSpec {
                name: String::from("workspace-lint"),
                class: CheckClass::WholeTree,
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
                let fails = tree.contains("+102") && !tree.contains("+103");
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

        let edges = report.check_failure_conflict_edges(|id| format!("pr-{id}"));
        assert_eq!(
            edges,
            vec![
                ConflictEdge {
                    change_a: String::from("pr-101"),
                    change_b: String::from("pr-102"),
                    paths: Vec::new(),
                    derived_rule: None,
                    whole_tree_check: Some(String::from("file-size-ratchet")),
                },
                ConflictEdge {
                    change_a: String::from("pr-101"),
                    change_b: String::from("pr-102"),
                    paths: Vec::new(),
                    derived_rule: None,
                    whole_tree_check: Some(String::from("workspace-lint")),
                },
            ]
        );
    }

    #[test]
    fn bridge_handles_first_breakage_only_and_skips_solo_or_non_check_steps() {
        let report = BatchRehearsalReport {
            trunk_commit: String::from("trunk"),
            steps: vec![
                CandidateStepResult {
                    position: 0,
                    added_change: 1,
                    included_changes: vec![1],
                    merge: CandidateMergeOutcome::CleanTextMerge {
                        tree_oid: String::from("t1"),
                    },
                    checks: Vec::new(),
                    status: CandidateStatus::CheckFailed {
                        failing_checks: vec![String::from("solo-check")],
                    },
                },
                CandidateStepResult {
                    position: 1,
                    added_change: 2,
                    included_changes: vec![1, 2],
                    merge: CandidateMergeOutcome::CleanTextMerge {
                        tree_oid: String::from("t2"),
                    },
                    checks: Vec::new(),
                    status: CandidateStatus::CleanTextMergeAndChecksPassed,
                },
            ],
            first_breakage: Some(FirstBreakage {
                position: 1,
                change_id: 2,
                kind: BreakageKind::CheckFailed {
                    check: String::from("file-size-ratchet"),
                    diagnostic: None,
                },
            }),
            covered_members: 2,
            total_members: 2,
            complete: true,
        };

        let edges = check_failure_conflict_edges(&report, |id| format!("branch-{id}"));
        assert_eq!(
            edges,
            vec![ConflictEdge {
                change_a: String::from("branch-1"),
                change_b: String::from("branch-2"),
                paths: Vec::new(),
                derived_rule: None,
                whole_tree_check: Some(String::from("file-size-ratchet")),
            }]
        );
    }
}
