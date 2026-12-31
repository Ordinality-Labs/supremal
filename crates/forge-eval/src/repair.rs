//! Trunk check evaluation and newest-first repair candidate orchestration
//! wired to `forge_core::culprit::find_repair` and `forge_core::trunk::judge_check`.

use forge_core::culprit::{RepairCandidate, RepairOutcome, find_repair};
use forge_core::trunk::{
    CheckVerdict, HostGateStatus, NotEvaluatedReason, TrunkStatus, VerdictBasis, VerdictDecision,
    classify_trunk,
};
use forge_git::{ManagedMirror, MaterializedMerge};

use crate::EvalError;
use crate::config::{TrunkCheckConfig, normalize_repo_path};
use crate::worker::{EvalPolicy, execute_check_isolated, judge_worker_outcome};

/// An open change revision considered as a potential repair for a broken trunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenChange {
    pub pr_number: u64,
    pub revision: String,
    /// Monotonic or epoch timestamp (seconds) used to order candidates newest-first.
    pub updated_at_secs: u64,
    /// Optional pre-computed touched paths. When empty, `forge-eval` computes
    /// changed paths from the mirror (`trunk_tip...revision`).
    pub touched_paths: Vec<String>,
}

/// Evaluation record for one candidate merged into the broken trunk tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateEvaluation {
    pub pr_number: u64,
    pub revision: String,
    pub merge_clean: bool,
    pub conflict_paths: Vec<String>,
    pub decision: VerdictDecision,
    pub diagnostic: Option<String>,
    pub elapsed_ms: u64,
}

/// Owned summary of [`forge_core::culprit::RepairOutcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairOutcomeSummary {
    Found { pr_number: u64, revision: String },
    NoneFound { tested: usize },
}

/// Complete report from searching open changes for a repair to a failing check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairSearchReport {
    pub check_name: String,
    pub trunk_commit: String,
    pub trusted_trunk_commit: String,
    pub failing_files: Vec<String>,
    pub outcome: RepairOutcomeSummary,
    pub evaluations: Vec<CandidateEvaluation>,
}

/// Evaluation record for one configured check run on the trunk tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkCheckEvaluation {
    pub name: String,
    pub decision: VerdictDecision,
    pub diagnostic: Option<String>,
    pub elapsed_ms: u64,
}

/// Combined trunk evaluation report from running configured checks on `trunk_tip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkEvaluationReport {
    pub trunk_commit: String,
    pub trusted_trunk_commit: String,
    pub status: TrunkStatus,
    pub checks: Vec<TrunkCheckEvaluation>,
}

/// Evaluate all configured `checks` on `trunk_tip`, running `{tool}` checked out
/// from `trusted_trunk_commit` against `{tree}` exported read-only from `trunk_tip`.
pub fn evaluate_trunk_checks(
    mirror: &ManagedMirror,
    trusted_trunk_commit: &str,
    trunk_tip: &str,
    checks: &[TrunkCheckConfig],
    host_gate: HostGateStatus,
    policy: &EvalPolicy,
) -> Result<TrunkEvaluationReport, EvalError> {
    let trusted_oid = mirror.rev_parse(trusted_trunk_commit)?;
    let trunk_oid = mirror.rev_parse(trunk_tip)?;

    let tool_wt = mirror.create_worktree(&trusted_oid)?;
    let exported_tree = mirror.export_tree(&trunk_oid)?;

    let mut results = Vec::with_capacity(checks.len());
    let mut decisions = Vec::with_capacity(checks.len());
    for check in checks {
        let outcome =
            execute_check_isolated(check, tool_wt.path(), exported_tree.path(), false, policy);
        let decision = judge_worker_outcome(&outcome);
        decisions.push(decision);
        results.push(TrunkCheckEvaluation {
            name: check.name.clone(),
            decision,
            diagnostic: outcome.diagnostic,
            elapsed_ms: outcome.elapsed_ms,
        });
    }

    drop(exported_tree);
    drop(tool_wt);

    let status = classify_trunk(&decisions, host_gate);
    Ok(TrunkEvaluationReport {
        trunk_commit: trunk_oid,
        trusted_trunk_commit: trusted_oid,
        status,
        checks: results,
    })
}

/// Search open changes for a repair to a broken trunk check.
///
/// Orders open changes newest-first, filters to those touching any path in
/// `failing_files`, enforces the 20-candidate cap via `forge_core::culprit::find_repair`
/// (`MAX_REPAIR_CANDIDATES`), merges each candidate into `trunk_tip` via
/// `ManagedMirror::trial_merge_export`, and runs `{tool}` from `trusted_trunk_commit`
/// against the read-only exported `{tree}`.
///
/// Drops each candidate's `ExportedTreeGuard` (and underlying `ScratchGuard`)
/// deterministically immediately after it finishes, and drops the `{tool}`
/// `WorktreeGuard` before returning.
pub fn find_repair_for_check(
    mirror: &ManagedMirror,
    trusted_trunk_commit: &str,
    trunk_tip: &str,
    check: &TrunkCheckConfig,
    failing_files: &[String],
    open_changes: &[OpenChange],
    policy: &EvalPolicy,
) -> Result<RepairSearchReport, EvalError> {
    let trusted_oid = mirror.rev_parse(trusted_trunk_commit)?;
    let trunk_oid = mirror.rev_parse(trunk_tip)?;

    let normalized_failing: Vec<String> = failing_files
        .iter()
        .map(|p| normalize_repo_path(p))
        .filter(|p| !p.is_empty())
        .collect();

    // Sort open changes newest-first (tie-break by PR number descending).
    let mut sorted_changes = open_changes.to_vec();
    sorted_changes.sort_by(|a, b| {
        b.updated_at_secs
            .cmp(&a.updated_at_secs)
            .then_with(|| b.pr_number.cmp(&a.pr_number))
    });

    struct PreparedCandidate {
        pr_number: u64,
        revision_oid: String,
        changed_paths: Vec<String>,
        touches_failing_file: bool,
    }

    let mut prepared = Vec::with_capacity(sorted_changes.len());
    for change in &sorted_changes {
        let rev_oid = mirror.rev_parse(&change.revision)?;
        let changed_paths = if change.touched_paths.is_empty() {
            mirror.changed_paths(&trunk_oid, &rev_oid)?
        } else {
            change
                .touched_paths
                .iter()
                .map(|p| normalize_repo_path(p))
                .collect()
        };
        let touches_failing_file = !normalized_failing.is_empty()
            && changed_paths
                .iter()
                .any(|p| path_matches_any(p, &normalized_failing));
        prepared.push(PreparedCandidate {
            pr_number: change.pr_number,
            revision_oid: rev_oid,
            changed_paths,
            touches_failing_file,
        });
    }

    let core_candidates: Vec<RepairCandidate<usize>> = prepared
        .iter()
        .enumerate()
        .map(|(idx, c)| RepairCandidate {
            pr_number: c.pr_number,
            revision: idx,
            touches_failing_file: c.touches_failing_file,
        })
        .collect();

    let tool_wt = mirror.create_worktree(&trusted_oid)?;
    let mut evaluations = Vec::new();
    let mut fatal_git_err: Option<EvalError> = None;

    let core_outcome = find_repair(&core_candidates, |cand| {
        if fatal_git_err.is_some() {
            return CheckVerdict::NotEvaluated;
        }
        let prep = &prepared[cand.revision];
        let edits_checker = check.edits_checker(&prep.changed_paths);

        // If the candidate edits the checker or the check cannot separate {tool}
        // from {tree} and no sandbox is available, skip execution cleanly and
        // judge through forge_core::trunk::judge_check.
        if (edits_checker || !check.can_separate_tool_and_tree()) && !policy.sandbox.is_available()
        {
            let worker = execute_check_isolated(
                check,
                tool_wt.path(),
                tool_wt.path(),
                edits_checker,
                policy,
            );
            let decision = judge_worker_outcome(&worker);
            evaluations.push(CandidateEvaluation {
                pr_number: prep.pr_number,
                revision: prep.revision_oid.clone(),
                merge_clean: true,
                conflict_paths: Vec::new(),
                decision,
                diagnostic: worker.diagnostic,
                elapsed_ms: worker.elapsed_ms,
            });
            return decision.verdict;
        }

        let merged = match mirror.trial_merge_export(&trunk_oid, &prep.revision_oid) {
            Ok(m) => m,
            Err(err) => {
                fatal_git_err = Some(EvalError::Git(err));
                return CheckVerdict::NotEvaluated;
            }
        };

        match merged {
            MaterializedMerge::Conflict { conflict_paths, .. } => {
                let decision = VerdictDecision {
                    verdict: CheckVerdict::NotEvaluated,
                    basis: VerdictBasis::NotEvaluated,
                    reason: Some(NotEvaluatedReason::Absent),
                    ran_in_sandbox: false,
                };
                evaluations.push(CandidateEvaluation {
                    pr_number: prep.pr_number,
                    revision: prep.revision_oid.clone(),
                    merge_clean: false,
                    conflict_paths,
                    decision,
                    diagnostic: Some(String::from("candidate conflicts with trunk tip")),
                    elapsed_ms: 0,
                });
                decision.verdict
            }
            MaterializedMerge::Clean(exported_tree) => {
                let worker = execute_check_isolated(
                    check,
                    tool_wt.path(),
                    exported_tree.path(),
                    edits_checker,
                    policy,
                );
                // Deterministic cleanup of ScratchGuard + exported {tree} after each candidate.
                drop(exported_tree);

                let decision = judge_worker_outcome(&worker);
                evaluations.push(CandidateEvaluation {
                    pr_number: prep.pr_number,
                    revision: prep.revision_oid.clone(),
                    merge_clean: true,
                    conflict_paths: Vec::new(),
                    decision,
                    diagnostic: worker.diagnostic,
                    elapsed_ms: worker.elapsed_ms,
                });
                decision.verdict
            }
        }
    });

    drop(tool_wt);

    if let Some(err) = fatal_git_err {
        return Err(err);
    }

    let outcome = match core_outcome {
        RepairOutcome::Found {
            pr_number,
            revision,
        } => RepairOutcomeSummary::Found {
            pr_number,
            revision: prepared[revision].revision_oid.clone(),
        },
        RepairOutcome::NoneFound { tested } => RepairOutcomeSummary::NoneFound { tested },
    };

    Ok(RepairSearchReport {
        check_name: check.name.clone(),
        trunk_commit: trunk_oid,
        trusted_trunk_commit: trusted_oid,
        failing_files: normalized_failing,
        outcome,
        evaluations,
    })
}

fn path_matches_any(changed: &str, targets: &[String]) -> bool {
    let norm_changed = normalize_repo_path(changed);
    targets.iter().any(|target| {
        if let Some(dir) = target.strip_suffix('/') {
            norm_changed == dir || norm_changed.starts_with(target)
        } else {
            norm_changed == *target
        }
    })
}
