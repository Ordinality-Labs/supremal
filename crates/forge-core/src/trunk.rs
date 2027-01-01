//! Pure, `#![no_std]` trunk health and verdict evaluation rules (Design §4).

/// Verdict for a single check on a single exact tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckVerdict {
    Pass,
    Fail,
    NotEvaluated,
}

/// How a verdict was obtained, in strict precedence order (Design §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictBasis {
    Observed,
    Evaluated,
    Carried,
    NotEvaluated,
}

/// Explicit reason a check could not be judged as pass or fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotEvaluatedReason {
    Skipped,
    Neutral,
    Cancelled,
    Absent,
    TimedOut,
    MemoryLimit,
    DiskLimit,
    ProcessLimit,
    NetworkBlocked,
    SandboxUnavailable,
    CheckerModifiedByChange,
    UntrustedTool,
    InputsChanged,
    UntrustedReporter,
    UnknownConclusion,
}

/// Conclusion reported by a host check run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObservedConclusion {
    Success,
    Failure,
    Skipped,
    Neutral,
    Cancelled,
    TimedOut,
    Other,
}

/// Observed check run metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservedRun {
    pub conclusion: ObservedConclusion,
    pub trusted_reporter: bool,
}

/// Result of running a configured fast check from `{tool}` on `{tree}`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvaluationRun {
    pub passed: bool,
    /// True only when the checker came from a trusted trunk commit, never from
    /// the change being judged.
    pub used_trusted_tool: bool,
    pub hit_timeout: bool,
    pub hit_memory_limit: bool,
    pub hit_network_block: bool,
    pub hit_disk_limit: bool,
    pub hit_process_limit: bool,
    pub sandbox_unavailable: bool,
    pub ran_in_sandbox: bool,
}

/// All inputs required to judge one `(commit, check)` pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckJudgmentInput {
    pub observed: Option<ObservedRun>,
    pub evaluated: Option<EvaluationRun>,
    pub previous_verdict: Option<CheckVerdict>,
    pub declares_inputs: bool,
    pub inputs_unchanged: bool,
    pub change_edits_checker: bool,
}

/// Final verdict for one `(commit, check)` pair with its basis and reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerdictDecision {
    pub verdict: CheckVerdict,
    pub basis: VerdictBasis,
    pub reason: Option<NotEvaluatedReason>,
    pub ran_in_sandbox: bool,
}

/// Judge a single check in strict Design §4 order:
/// Observed -> Evaluated -> Carried -> NotEvaluated.
///
/// A skipped, neutral, cancelled, timed-out, or untrusted run is never a pass.
pub const fn judge_check(input: &CheckJudgmentInput) -> VerdictDecision {
    let mut fallback_reason = NotEvaluatedReason::Absent;

    // 1. Observed (trusted reporter only; non-terminal conclusions never pass).
    if let Some(obs) = input.observed {
        if !obs.trusted_reporter {
            fallback_reason = NotEvaluatedReason::UntrustedReporter;
        } else {
            match obs.conclusion {
                ObservedConclusion::Success => {
                    return VerdictDecision {
                        verdict: CheckVerdict::Pass,
                        basis: VerdictBasis::Observed,
                        reason: None,
                        ran_in_sandbox: false,
                    };
                }
                ObservedConclusion::Failure => {
                    return VerdictDecision {
                        verdict: CheckVerdict::Fail,
                        basis: VerdictBasis::Observed,
                        reason: None,
                        ran_in_sandbox: false,
                    };
                }
                ObservedConclusion::Skipped => fallback_reason = NotEvaluatedReason::Skipped,
                ObservedConclusion::Neutral => fallback_reason = NotEvaluatedReason::Neutral,
                ObservedConclusion::Cancelled => fallback_reason = NotEvaluatedReason::Cancelled,
                ObservedConclusion::TimedOut => fallback_reason = NotEvaluatedReason::TimedOut,
                ObservedConclusion::Other => {
                    fallback_reason = NotEvaluatedReason::UnknownConclusion;
                }
            }
        }
    }

    // 2. Evaluated (checker edits require a sandbox; unsandboxed runs require a
    //    trusted trunk tool; limit hits stay NotEvaluated).
    if let Some(eval) = input.evaluated {
        let reason = if eval.sandbox_unavailable {
            Some(NotEvaluatedReason::SandboxUnavailable)
        } else if input.change_edits_checker && !eval.ran_in_sandbox {
            Some(NotEvaluatedReason::CheckerModifiedByChange)
        } else if !eval.used_trusted_tool && !eval.ran_in_sandbox {
            Some(NotEvaluatedReason::UntrustedTool)
        } else if eval.hit_timeout {
            Some(NotEvaluatedReason::TimedOut)
        } else if eval.hit_memory_limit {
            Some(NotEvaluatedReason::MemoryLimit)
        } else if eval.hit_disk_limit {
            Some(NotEvaluatedReason::DiskLimit)
        } else if eval.hit_process_limit {
            Some(NotEvaluatedReason::ProcessLimit)
        } else if eval.hit_network_block {
            Some(NotEvaluatedReason::NetworkBlocked)
        } else {
            None
        };
        if reason.is_some() {
            return VerdictDecision {
                verdict: CheckVerdict::NotEvaluated,
                basis: VerdictBasis::NotEvaluated,
                reason,
                ran_in_sandbox: eval.ran_in_sandbox,
            };
        }
        return VerdictDecision {
            verdict: if eval.passed {
                CheckVerdict::Pass
            } else {
                CheckVerdict::Fail
            },
            basis: VerdictBasis::Evaluated,
            reason: None,
            ran_in_sandbox: eval.ran_in_sandbox,
        };
    }

    // 3. Carried: failure carries forward until a pass; pass carries forward
    //    only when the check declares its inputs and none changed.
    if let Some(prev) = input.previous_verdict {
        match prev {
            CheckVerdict::Fail => {
                return VerdictDecision {
                    verdict: CheckVerdict::Fail,
                    basis: VerdictBasis::Carried,
                    reason: None,
                    ran_in_sandbox: false,
                };
            }
            CheckVerdict::Pass => {
                if input.declares_inputs && input.inputs_unchanged {
                    return VerdictDecision {
                        verdict: CheckVerdict::Pass,
                        basis: VerdictBasis::Carried,
                        reason: None,
                        ran_in_sandbox: false,
                    };
                }
                if input.declares_inputs && !input.inputs_unchanged {
                    fallback_reason = NotEvaluatedReason::InputsChanged;
                }
            }
            CheckVerdict::NotEvaluated => {}
        }
    }

    // 4. NotEvaluated.
    VerdictDecision {
        verdict: CheckVerdict::NotEvaluated,
        basis: VerdictBasis::NotEvaluated,
        reason: Some(fallback_reason),
        ran_in_sandbox: false,
    }
}

/// Overall trunk health derived from Supremal's check verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrunkHealth {
    Working,
    Broken,
    Unknown,
}

/// The host's own required gate status, displayed beside Supremal's verdict
/// and never allowed to replace it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostGateStatus {
    Green,
    Red,
    Unknown,
}

/// Combined trunk status shown to people and agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrunkStatus {
    pub health: TrunkHealth,
    pub host_gate: HostGateStatus,
}

/// Compute overall trunk health from individual check verdicts.
///
/// Broken if any verdict is Fail, Unknown if any is NotEvaluated (or empty),
/// and Working otherwise.
pub fn classify_trunk(verdicts: &[VerdictDecision], host_gate: HostGateStatus) -> TrunkStatus {
    if verdicts.is_empty() {
        return TrunkStatus {
            health: TrunkHealth::Unknown,
            host_gate,
        };
    }

    let mut has_unknown = false;
    for decision in verdicts {
        match decision.verdict {
            CheckVerdict::Fail => {
                return TrunkStatus {
                    health: TrunkHealth::Broken,
                    host_gate,
                };
            }
            CheckVerdict::NotEvaluated => has_unknown = true,
            CheckVerdict::Pass => {}
        }
    }

    TrunkStatus {
        health: if has_unknown {
            TrunkHealth::Unknown
        } else {
            TrunkHealth::Working
        },
        host_gate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_input() -> CheckJudgmentInput {
        CheckJudgmentInput {
            observed: None,
            evaluated: None,
            previous_verdict: None,
            declares_inputs: false,
            inputs_unchanged: false,
            change_edits_checker: false,
        }
    }

    #[test]
    fn skipped_neutral_cancelled_never_become_pass() {
        for (conclusion, expected_reason) in [
            (ObservedConclusion::Skipped, NotEvaluatedReason::Skipped),
            (ObservedConclusion::Neutral, NotEvaluatedReason::Neutral),
            (ObservedConclusion::Cancelled, NotEvaluatedReason::Cancelled),
            (ObservedConclusion::TimedOut, NotEvaluatedReason::TimedOut),
            (
                ObservedConclusion::Other,
                NotEvaluatedReason::UnknownConclusion,
            ),
        ] {
            let d = judge_check(&CheckJudgmentInput {
                observed: Some(ObservedRun {
                    conclusion,
                    trusted_reporter: true,
                }),
                ..empty_input()
            });
            assert_eq!(d.verdict, CheckVerdict::NotEvaluated);
            assert_eq!(d.basis, VerdictBasis::NotEvaluated);
            assert_eq!(d.reason, Some(expected_reason));
        }
    }

    #[test]
    fn failure_carries_forward_until_pass_and_green_host_gate_cannot_hide_it() {
        let carried_fail = judge_check(&CheckJudgmentInput {
            observed: Some(ObservedRun {
                conclusion: ObservedConclusion::Skipped,
                trusted_reporter: true,
            }),
            previous_verdict: Some(CheckVerdict::Fail),
            ..empty_input()
        });
        assert_eq!(carried_fail.verdict, CheckVerdict::Fail);
        assert_eq!(carried_fail.basis, VerdictBasis::Carried);

        // Dec 30 11:46–16:53: host gate green, ratchet broken -> trunk is Broken.
        let status = classify_trunk(&[carried_fail], HostGateStatus::Green);
        assert_eq!(status.health, TrunkHealth::Broken);
        assert_eq!(status.host_gate, HostGateStatus::Green);

        let passed = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun {
                passed: true,
                used_trusted_tool: true,
                hit_timeout: false,
                hit_memory_limit: false,
                hit_network_block: false,
                ..EvaluationRun::default()
            }),
            previous_verdict: Some(CheckVerdict::Fail),
            ..empty_input()
        });
        assert_eq!(passed.verdict, CheckVerdict::Pass);
        assert_eq!(passed.basis, VerdictBasis::Evaluated);
    }

    #[test]
    fn pass_carries_only_when_declared_inputs_are_unchanged() {
        let unchanged = judge_check(&CheckJudgmentInput {
            previous_verdict: Some(CheckVerdict::Pass),
            declares_inputs: true,
            inputs_unchanged: true,
            ..empty_input()
        });
        assert_eq!(unchanged.verdict, CheckVerdict::Pass);
        assert_eq!(unchanged.basis, VerdictBasis::Carried);

        let changed = judge_check(&CheckJudgmentInput {
            previous_verdict: Some(CheckVerdict::Pass),
            declares_inputs: true,
            inputs_unchanged: false,
            ..empty_input()
        });
        assert_eq!(changed.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(changed.reason, Some(NotEvaluatedReason::InputsChanged));

        let undeclared = judge_check(&CheckJudgmentInput {
            previous_verdict: Some(CheckVerdict::Pass),
            declares_inputs: false,
            inputs_unchanged: true,
            ..empty_input()
        });
        assert_eq!(undeclared.verdict, CheckVerdict::NotEvaluated);
    }

    #[test]
    fn change_editing_checker_cannot_be_judged_by_its_own_version() {
        let self_judged = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun {
                passed: true,
                used_trusted_tool: false,
                hit_timeout: false,
                hit_memory_limit: false,
                hit_network_block: false,
                ..EvaluationRun::default()
            }),
            change_edits_checker: true,
            ..empty_input()
        });
        assert_eq!(self_judged.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(
            self_judged.reason,
            Some(NotEvaluatedReason::CheckerModifiedByChange)
        );

        let trusted_tool = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun {
                passed: false,
                used_trusted_tool: true,
                hit_timeout: false,
                hit_memory_limit: false,
                hit_network_block: false,
                ..EvaluationRun::default()
            }),
            change_edits_checker: true,
            ..empty_input()
        });
        assert_eq!(trusted_tool.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(trusted_tool.reason, self_judged.reason);
        assert!(!trusted_tool.ran_in_sandbox);

        for (passed, verdict) in [(true, CheckVerdict::Pass), (false, CheckVerdict::Fail)] {
            let sandboxed = judge_check(&CheckJudgmentInput {
                evaluated: Some(EvaluationRun {
                    passed,
                    ran_in_sandbox: true,
                    ..EvaluationRun::default()
                }),
                change_edits_checker: true,
                ..empty_input()
            });
            assert_eq!(sandboxed.verdict, verdict);
            assert_eq!(sandboxed.basis, VerdictBasis::Evaluated);
            assert!(sandboxed.ran_in_sandbox);
        }
    }

    #[test]
    fn resource_and_network_limits_produce_not_evaluated() {
        for (eval, expected) in [
            (
                EvaluationRun {
                    passed: true,
                    used_trusted_tool: true,
                    hit_timeout: true,
                    hit_memory_limit: false,
                    hit_network_block: false,
                    ..EvaluationRun::default()
                },
                NotEvaluatedReason::TimedOut,
            ),
            (
                EvaluationRun {
                    passed: true,
                    used_trusted_tool: true,
                    hit_timeout: false,
                    hit_memory_limit: true,
                    hit_network_block: false,
                    ..EvaluationRun::default()
                },
                NotEvaluatedReason::MemoryLimit,
            ),
            (
                EvaluationRun {
                    passed: true,
                    used_trusted_tool: true,
                    hit_timeout: false,
                    hit_memory_limit: false,
                    hit_network_block: true,
                    ..EvaluationRun::default()
                },
                NotEvaluatedReason::NetworkBlocked,
            ),
            (
                EvaluationRun {
                    passed: true,
                    hit_disk_limit: true,
                    ran_in_sandbox: true,
                    ..EvaluationRun::default()
                },
                NotEvaluatedReason::DiskLimit,
            ),
            (
                EvaluationRun {
                    passed: true,
                    hit_process_limit: true,
                    ran_in_sandbox: true,
                    ..EvaluationRun::default()
                },
                NotEvaluatedReason::ProcessLimit,
            ),
            (
                EvaluationRun {
                    sandbox_unavailable: true,
                    ..EvaluationRun::default()
                },
                NotEvaluatedReason::SandboxUnavailable,
            ),
        ] {
            let d = judge_check(&CheckJudgmentInput {
                evaluated: Some(eval),
                ..empty_input()
            });
            assert_eq!(d.verdict, CheckVerdict::NotEvaluated);
            assert_eq!(d.reason, Some(expected));
            assert_eq!(d.ran_in_sandbox, eval.ran_in_sandbox);
        }
    }

    #[test]
    fn absent_observed_run_stays_distinct_from_unknown_conclusion() {
        let absent = judge_check(&empty_input());
        assert_eq!(absent.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(absent.basis, VerdictBasis::NotEvaluated);
        assert_eq!(absent.reason, Some(NotEvaluatedReason::Absent));

        let unknown = judge_check(&CheckJudgmentInput {
            observed: Some(ObservedRun {
                conclusion: ObservedConclusion::Other,
                trusted_reporter: true,
            }),
            ..empty_input()
        });
        assert_eq!(unknown.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(unknown.basis, VerdictBasis::NotEvaluated);
        assert_eq!(unknown.reason, Some(NotEvaluatedReason::UnknownConclusion));
    }

    #[test]
    fn unsandboxed_untrusted_tool_is_not_evaluated_but_sandboxed_is_allowed() {
        for passed in [true, false] {
            let unsandboxed = judge_check(&CheckJudgmentInput {
                evaluated: Some(EvaluationRun {
                    passed,
                    used_trusted_tool: false,
                    ran_in_sandbox: false,
                    ..EvaluationRun::default()
                }),
                ..empty_input()
            });
            assert_eq!(unsandboxed.verdict, CheckVerdict::NotEvaluated);
            assert_eq!(unsandboxed.basis, VerdictBasis::NotEvaluated);
            assert_eq!(unsandboxed.reason, Some(NotEvaluatedReason::UntrustedTool));
            assert!(!unsandboxed.ran_in_sandbox);
        }

        for (passed, expected_verdict) in [(true, CheckVerdict::Pass), (false, CheckVerdict::Fail)]
        {
            let sandboxed = judge_check(&CheckJudgmentInput {
                evaluated: Some(EvaluationRun {
                    passed,
                    used_trusted_tool: false,
                    ran_in_sandbox: true,
                    ..EvaluationRun::default()
                }),
                ..empty_input()
            });
            assert_eq!(sandboxed.verdict, expected_verdict);
            assert_eq!(sandboxed.basis, VerdictBasis::Evaluated);
            assert_eq!(sandboxed.reason, None);
            assert!(sandboxed.ran_in_sandbox);
        }
    }

    #[test]
    fn untrusted_reporter_is_not_accepted_as_pass() {
        let d = judge_check(&CheckJudgmentInput {
            observed: Some(ObservedRun {
                conclusion: ObservedConclusion::Success,
                trusted_reporter: false,
            }),
            ..empty_input()
        });
        assert_eq!(d.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(d.reason, Some(NotEvaluatedReason::UntrustedReporter));
    }

    #[test]
    fn default_evaluation_run_fails_closed_as_untrusted_tool() {
        let default_run = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun::default()),
            ..empty_input()
        });
        assert_eq!(default_run.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(default_run.basis, VerdictBasis::NotEvaluated);
        assert_eq!(default_run.reason, Some(NotEvaluatedReason::UntrustedTool));
        assert!(!default_run.ran_in_sandbox);
    }

    #[test]
    fn evaluation_guard_precedence_preserves_sandbox_and_checker_reasons() {
        let sandbox_unavailable = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun {
                passed: true,
                used_trusted_tool: false,
                ran_in_sandbox: false,
                sandbox_unavailable: true,
                hit_timeout: true,
                ..EvaluationRun::default()
            }),
            change_edits_checker: true,
            ..empty_input()
        });
        assert_eq!(sandbox_unavailable.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(sandbox_unavailable.basis, VerdictBasis::NotEvaluated);
        assert_eq!(
            sandbox_unavailable.reason,
            Some(NotEvaluatedReason::SandboxUnavailable)
        );

        let checker_modified = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun {
                passed: true,
                used_trusted_tool: false,
                ran_in_sandbox: false,
                sandbox_unavailable: false,
                hit_timeout: true,
                ..EvaluationRun::default()
            }),
            change_edits_checker: true,
            ..empty_input()
        });
        assert_eq!(checker_modified.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(checker_modified.basis, VerdictBasis::NotEvaluated);
        assert_eq!(
            checker_modified.reason,
            Some(NotEvaluatedReason::CheckerModifiedByChange)
        );

        let untrusted_over_limit = judge_check(&CheckJudgmentInput {
            evaluated: Some(EvaluationRun {
                passed: true,
                used_trusted_tool: false,
                ran_in_sandbox: false,
                hit_timeout: true,
                ..EvaluationRun::default()
            }),
            ..empty_input()
        });
        assert_eq!(untrusted_over_limit.verdict, CheckVerdict::NotEvaluated);
        assert_eq!(untrusted_over_limit.basis, VerdictBasis::NotEvaluated);
        assert_eq!(
            untrusted_over_limit.reason,
            Some(NotEvaluatedReason::UntrustedTool)
        );
    }

    #[test]
    fn classifies_working_broken_and_unknown_trunks() {
        let pass = VerdictDecision {
            verdict: CheckVerdict::Pass,
            basis: VerdictBasis::Observed,
            reason: None,
            ran_in_sandbox: false,
        };
        let fail = VerdictDecision {
            verdict: CheckVerdict::Fail,
            basis: VerdictBasis::Evaluated,
            reason: None,
            ran_in_sandbox: false,
        };
        let unknown = VerdictDecision {
            verdict: CheckVerdict::NotEvaluated,
            basis: VerdictBasis::NotEvaluated,
            reason: Some(NotEvaluatedReason::Absent),
            ran_in_sandbox: false,
        };

        assert_eq!(
            classify_trunk(&[pass], HostGateStatus::Green).health,
            TrunkHealth::Working
        );
        assert_eq!(
            classify_trunk(&[pass, unknown], HostGateStatus::Green).health,
            TrunkHealth::Unknown
        );
        assert_eq!(
            classify_trunk(&[pass, unknown, fail], HostGateStatus::Green).health,
            TrunkHealth::Broken
        );
        assert_eq!(
            classify_trunk(&[], HostGateStatus::Green).health,
            TrunkHealth::Unknown
        );
    }
}
