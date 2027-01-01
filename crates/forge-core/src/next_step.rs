//! Pure, `#![no_std]` next-step decision table for open changes (Design §6).

use crate::failure_class::FailureClass;

/// Exactly one recommended action for an open change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    Wait,
    Repair,
    Decide,
    Unknown,
}

/// Who or what can act on the next step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    Agent,
    Maintainer,
    None,
}

/// Stable rule metadata for each row of the Design §6 decision table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionRule {
    pub order: u8,
    pub step: NextStep,
    pub reason_code: &'static str,
    pub message: &'static str,
    pub actor: Actor,
    pub do_not_push: bool,
}

/// Single authoritative table matching Design §6 in strict priority order.
pub const NEXT_STEP_TABLE: [DecisionRule; 8] = [
    DecisionRule {
        order: 1,
        step: NextStep::Unknown,
        reason_code: "data_missing_or_stale",
        message: "Required data is missing or too old to decide safely.",
        actor: Actor::None,
        do_not_push: false,
    },
    DecisionRule {
        order: 2,
        step: NextStep::Repair,
        reason_code: "own_check_failed",
        message: "Current revision fails a check that passes on the trunk.",
        actor: Actor::Agent,
        do_not_push: false,
    },
    DecisionRule {
        order: 3,
        step: NextStep::Repair,
        reason_code: "conflicts_with_trunk",
        message: "Change conflicts with the trunk.",
        actor: Actor::Agent,
        do_not_push: false,
    },
    DecisionRule {
        order: 4,
        step: NextStep::Decide,
        reason_code: "repairs_open_incident",
        message: "Open incident present and this change repairs it; offer to move to the front.",
        actor: Actor::Maintainer,
        do_not_push: true,
    },
    DecisionRule {
        order: 5,
        step: NextStep::Wait,
        reason_code: "open_incident",
        message: "Not caused by this change. Do not push; pushing loses its place in the queue.",
        actor: Actor::None,
        do_not_push: true,
    },
    DecisionRule {
        order: 6,
        step: NextStep::Decide,
        reason_code: "needs_decision",
        message: "Needs a review, release from hold, budget, or policy decision.",
        actor: Actor::Maintainer,
        do_not_push: false,
    },
    DecisionRule {
        order: 7,
        step: NextStep::Wait,
        reason_code: "queued_sibling_conflict",
        message: "Will conflict with a change ahead of it. Wait until repair is needed.",
        actor: Actor::None,
        do_not_push: true,
    },
    DecisionRule {
        order: 8,
        step: NextStep::Wait,
        reason_code: "queued_or_running",
        message: "Checks are running or change is queued. Do not push; pushing loses its place.",
        actor: Actor::None,
        do_not_push: true,
    },
];

/// Non-repair decision rules for trusted, applicable non-code CI failures (R9.3).
pub const INFRASTRUCTURE_FAILURE_RULE: DecisionRule = DecisionRule {
    order: 2,
    step: NextStep::Wait,
    reason_code: "infrastructure_failure",
    message: "Check failed due to infrastructure; do not push a code repair. Wait or rerun once.",
    actor: Actor::None,
    do_not_push: true,
};

pub const QUOTA_FAILURE_RULE: DecisionRule = DecisionRule {
    order: 2,
    step: NextStep::Decide,
    reason_code: "quota_failure",
    message: "Check failed due to quota or rate limit; maintainer decision required. Do not push.",
    actor: Actor::Maintainer,
    do_not_push: true,
};

pub const FLAKY_FAILURE_RULE: DecisionRule = DecisionRule {
    order: 2,
    step: NextStep::Wait,
    reason_code: "flaky_check_failure",
    message: "Check failed on a known flaky test; wait or rerun instead of pushing a code repair.",
    actor: Actor::None,
    do_not_push: true,
};

pub const UNKNOWN_FAILURE_RULE: DecisionRule = DecisionRule {
    order: 2,
    step: NextStep::Unknown,
    reason_code: "unknown_check_failure",
    message: "Check failed with an unclassified error; inspect evidence before pushing a repair.",
    actor: Actor::None,
    do_not_push: true,
};

/// Structured proof for the selected [`NextStepDecision`] (Design §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStepEvidence<'a> {
    /// Rule 1 (`data_missing_or_stale`): what could not be read and since when.
    MissingOrStale {
        source: Option<&'a str>,
        since: Option<&'a str>,
    },
    /// Rule 2 (`own_check_failed`): the failing job, failure summary, and repro command.
    OwnCheckFailed {
        job: Option<&'a str>,
        failure: Option<&'a str>,
        repro_command: Option<&'a str>,
    },
    /// Non-code check failure (`infrastructure_failure`, `quota_failure`, `flaky_check_failure`, `unknown_check_failure`).
    NonCodeCheckFailure {
        job: Option<&'a str>,
        failure: Option<&'a str>,
        class: FailureClass,
        suggest_rerun: bool,
    },
    /// Rule 3 (`conflicts_with_trunk`): conflicting paths and the landing that caused it.
    ConflictsWithTrunk {
        paths: &'a [&'a str],
        landing: Option<&'a str>,
    },
    /// Rule 4 (`repairs_open_incident`): open incident repaired by this change.
    RepairsOpenIncident { incident_id: Option<&'a str> },
    /// Rule 5 (`open_incident`): open incident blocking the queue.
    OpenIncident { incident_id: Option<&'a str> },
    /// Rule 6 (`needs_decision`): who can decide (review, hold release, budget, or policy).
    NeedsDecision { decision_owner: Option<&'a str> },
    /// Rule 7 (`queued_sibling_conflict`): blocking change ahead, conflicting paths, and when repair is needed.
    QueuedSiblingConflict {
        blocking_change: Option<&'a str>,
        paths: &'a [&'a str],
        repair_needed_when: Option<&'a str>,
    },
    /// Rule 8 (`queued_or_running`): queue position and normal duration in milliseconds.
    QueuedOrRunning {
        queue_position: Option<u32>,
        normal_duration_ms: Option<u64>,
    },
}

/// Current state of an open change evaluated against [`NEXT_STEP_TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeState<'a> {
    pub data_missing_or_stale: bool,
    pub missing_source: Option<&'a str>,
    pub missing_since: Option<&'a str>,
    pub own_check_failed_while_trunk_passes: bool,
    /// Classification of the failing check. Only `Some(FailureClass::Code)` with
    /// `failing_binding_applicable == true` routes to `NextStep::Repair`.
    pub failing_class: Option<FailureClass>,
    /// True only when the failing check came from a trusted reporter with a complete,
    /// applicable binding to the current candidate.
    pub failing_binding_applicable: bool,
    /// True when the classifier recommends a single infrastructure rerun.
    pub suggest_rerun: bool,
    pub failing_job: Option<&'a str>,
    pub failing_summary: Option<&'a str>,
    pub repro_command: Option<&'a str>,
    pub conflicts_with_trunk: bool,
    pub trunk_conflict_paths: &'a [&'a str],
    pub trunk_conflict_landing: Option<&'a str>,
    pub incident_open: bool,
    pub repairs_open_incident: bool,
    pub incident_id: Option<&'a str>,
    pub needs_decision: bool,
    pub decision_owner: Option<&'a str>,
    pub conflicts_with_change_ahead: bool,
    pub blocking_change: Option<&'a str>,
    pub sibling_conflict_paths: &'a [&'a str],
    pub repair_needed_when: Option<&'a str>,
    pub queued: bool,
    pub queue_position: Option<u32>,
    pub normal_duration_ms: Option<u64>,
    pub evidence_age_ms: u64,
}

impl ChangeState<'_> {
    /// Baseline state with all flags cleared and no borrowed evidence populated.
    pub const EMPTY: Self = Self {
        data_missing_or_stale: false,
        missing_source: None,
        missing_since: None,
        own_check_failed_while_trunk_passes: false,
        failing_class: None,
        failing_binding_applicable: false,
        suggest_rerun: false,
        failing_job: None,
        failing_summary: None,
        repro_command: None,
        conflicts_with_trunk: false,
        trunk_conflict_paths: &[],
        trunk_conflict_landing: None,
        incident_open: false,
        repairs_open_incident: false,
        incident_id: None,
        needs_decision: false,
        decision_owner: None,
        conflicts_with_change_ahead: false,
        blocking_change: None,
        sibling_conflict_paths: &[],
        repair_needed_when: None,
        queued: false,
        queue_position: None,
        normal_duration_ms: None,
        evidence_age_ms: 0,
    };
}

impl Default for ChangeState<'_> {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Complete next-step answer with reason code, structured evidence, age, actor, and push warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextStepDecision<'a> {
    pub rule_order: u8,
    pub step: NextStep,
    pub reason_code: &'static str,
    pub message: &'static str,
    pub actor: Actor,
    pub evidence: NextStepEvidence<'a>,
    pub evidence_age_ms: u64,
    pub do_not_push: bool,
}

const fn from_rule<'a>(
    rule: DecisionRule,
    evidence_age_ms: u64,
    queued: bool,
    evidence: NextStepEvidence<'a>,
) -> NextStepDecision<'a> {
    NextStepDecision {
        rule_order: rule.order,
        step: rule.step,
        reason_code: rule.reason_code,
        message: rule.message,
        actor: rule.actor,
        evidence,
        evidence_age_ms,
        do_not_push: rule.do_not_push || (queued && !matches!(rule.step, NextStep::Repair)),
    }
}

/// Return the single first-matching rule from [`NEXT_STEP_TABLE`] for `state`.
pub const fn decide_next_step<'a>(state: &ChangeState<'a>) -> NextStepDecision<'a> {
    let (rule, evidence) = if state.data_missing_or_stale {
        (
            NEXT_STEP_TABLE[0],
            NextStepEvidence::MissingOrStale {
                source: state.missing_source,
                since: state.missing_since,
            },
        )
    } else if state.own_check_failed_while_trunk_passes {
        if !state.failing_binding_applicable {
            (
                NEXT_STEP_TABLE[0],
                NextStepEvidence::MissingOrStale {
                    source: match state.failing_job {
                        Some(job) => Some(job),
                        None => state.missing_source,
                    },
                    since: state.missing_since,
                },
            )
        } else {
            match state.failing_class {
                Some(FailureClass::Code) => (
                    NEXT_STEP_TABLE[1],
                    NextStepEvidence::OwnCheckFailed {
                        job: state.failing_job,
                        failure: state.failing_summary,
                        repro_command: state.repro_command,
                    },
                ),
                Some(FailureClass::Infrastructure) => (
                    INFRASTRUCTURE_FAILURE_RULE,
                    NextStepEvidence::NonCodeCheckFailure {
                        job: state.failing_job,
                        failure: state.failing_summary,
                        class: FailureClass::Infrastructure,
                        suggest_rerun: state.suggest_rerun,
                    },
                ),
                Some(FailureClass::Quota) => (
                    QUOTA_FAILURE_RULE,
                    NextStepEvidence::NonCodeCheckFailure {
                        job: state.failing_job,
                        failure: state.failing_summary,
                        class: FailureClass::Quota,
                        suggest_rerun: false,
                    },
                ),
                Some(FailureClass::Flaky) => (
                    FLAKY_FAILURE_RULE,
                    NextStepEvidence::NonCodeCheckFailure {
                        job: state.failing_job,
                        failure: state.failing_summary,
                        class: FailureClass::Flaky,
                        suggest_rerun: false,
                    },
                ),
                Some(FailureClass::Unknown) | None => (
                    UNKNOWN_FAILURE_RULE,
                    NextStepEvidence::NonCodeCheckFailure {
                        job: state.failing_job,
                        failure: state.failing_summary,
                        class: FailureClass::Unknown,
                        suggest_rerun: false,
                    },
                ),
            }
        }
    } else if state.conflicts_with_trunk {
        (
            NEXT_STEP_TABLE[2],
            NextStepEvidence::ConflictsWithTrunk {
                paths: state.trunk_conflict_paths,
                landing: state.trunk_conflict_landing,
            },
        )
    } else if state.incident_open && state.repairs_open_incident {
        (
            NEXT_STEP_TABLE[3],
            NextStepEvidence::RepairsOpenIncident {
                incident_id: state.incident_id,
            },
        )
    } else if state.incident_open {
        (
            NEXT_STEP_TABLE[4],
            NextStepEvidence::OpenIncident {
                incident_id: state.incident_id,
            },
        )
    } else if state.needs_decision {
        (
            NEXT_STEP_TABLE[5],
            NextStepEvidence::NeedsDecision {
                decision_owner: state.decision_owner,
            },
        )
    } else if state.conflicts_with_change_ahead {
        (
            NEXT_STEP_TABLE[6],
            NextStepEvidence::QueuedSiblingConflict {
                blocking_change: state.blocking_change,
                paths: state.sibling_conflict_paths,
                repair_needed_when: state.repair_needed_when,
            },
        )
    } else {
        (
            NEXT_STEP_TABLE[7],
            NextStepEvidence::QueuedOrRunning {
                queue_position: state.queue_position,
                normal_duration_ms: state.normal_duration_ms,
            },
        )
    };
    from_rule(rule, state.evidence_age_ms, state.queued, evidence)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_state<'a>() -> ChangeState<'a> {
        ChangeState {
            evidence_age_ms: 1_000,
            ..ChangeState::EMPTY
        }
    }

    #[test]
    fn queued_change_during_incident_says_wait_and_do_not_push() {
        let d = decide_next_step(&ChangeState {
            incident_open: true,
            incident_id: Some("inc-2026-001"),
            queued: true,
            ..base_state()
        });
        assert_eq!(d.rule_order, 5);
        assert_eq!(d.step, NextStep::Wait);
        assert_eq!(d.reason_code, "open_incident");
        assert_eq!(
            d.evidence,
            NextStepEvidence::OpenIncident {
                incident_id: Some("inc-2026-001"),
            }
        );
        assert_eq!(d.evidence_age_ms, 1_000);
        assert!(d.do_not_push);
        assert!(d.message.contains("Do not push"));
    }

    #[test]
    fn own_failing_test_still_says_repair_during_incident() {
        let d = decide_next_step(&ChangeState {
            incident_open: true,
            incident_id: Some("inc-2026-001"),
            own_check_failed_while_trunk_passes: true,
            failing_class: Some(FailureClass::Code),
            failing_binding_applicable: true,
            failing_job: Some("check (linux)"),
            failing_summary: Some("forge-core next_step::tests::case"),
            repro_command: Some("cargo nextest run -p forge-core"),
            queued: true,
            ..base_state()
        });
        assert_eq!(d.rule_order, 2);
        assert_eq!(d.step, NextStep::Repair);
        assert_eq!(d.reason_code, "own_check_failed");
        assert_eq!(d.actor, Actor::Agent);
        assert_eq!(
            d.evidence,
            NextStepEvidence::OwnCheckFailed {
                job: Some("check (linux)"),
                failure: Some("forge-core next_step::tests::case"),
                repro_command: Some("cargo nextest run -p forge-core"),
            }
        );
        assert!(!d.do_not_push);
    }

    #[test]
    fn non_code_and_inapplicable_failures_never_route_to_repair() {
        for (class, expected_step, expected_reason, expected_actor) in [
            (
                FailureClass::Infrastructure,
                NextStep::Wait,
                "infrastructure_failure",
                Actor::None,
            ),
            (
                FailureClass::Quota,
                NextStep::Decide,
                "quota_failure",
                Actor::Maintainer,
            ),
            (
                FailureClass::Flaky,
                NextStep::Wait,
                "flaky_check_failure",
                Actor::None,
            ),
            (
                FailureClass::Unknown,
                NextStep::Unknown,
                "unknown_check_failure",
                Actor::None,
            ),
        ] {
            let d = decide_next_step(&ChangeState {
                own_check_failed_while_trunk_passes: true,
                failing_class: Some(class),
                failing_binding_applicable: true,
                suggest_rerun: class == FailureClass::Infrastructure,
                failing_job: Some("check (linux)"),
                failing_summary: Some("Lost communication with the runner"),
                ..base_state()
            });
            assert_ne!(d.step, NextStep::Repair);
            assert_eq!(d.step, expected_step);
            assert_eq!(d.reason_code, expected_reason);
            assert_eq!(d.actor, expected_actor);
            assert!(d.do_not_push);
        }

        let inapplicable = decide_next_step(&ChangeState {
            own_check_failed_while_trunk_passes: true,
            failing_class: Some(FailureClass::Code),
            failing_binding_applicable: false,
            failing_job: Some("check (linux)"),
            ..base_state()
        });
        assert_eq!(inapplicable.step, NextStep::Unknown);
        assert_eq!(inapplicable.reason_code, "data_missing_or_stale");
    }

    #[test]
    fn stale_or_missing_data_always_returns_unknown_with_missing_or_stale_evidence() {
        let trunk_paths = ["crates/forge-core/src/lib.rs"];
        let d = decide_next_step(&ChangeState {
            data_missing_or_stale: true,
            missing_source: Some("trunk_verdict"),
            missing_since: Some("2026-04-01T11:46:00Z"),
            own_check_failed_while_trunk_passes: true,
            failing_job: Some("check (linux)"),
            repro_command: Some("cargo test"),
            conflicts_with_trunk: true,
            trunk_conflict_paths: &trunk_paths,
            trunk_conflict_landing: Some("#4568"),
            incident_open: true,
            incident_id: Some("inc-9"),
            evidence_age_ms: 900_000,
            ..base_state()
        });
        assert_eq!(d.rule_order, 1);
        assert_eq!(d.step, NextStep::Unknown);
        assert_eq!(d.reason_code, "data_missing_or_stale");
        assert_eq!(
            d.evidence,
            NextStepEvidence::MissingOrStale {
                source: Some("trunk_verdict"),
                since: Some("2026-04-01T11:46:00Z"),
            }
        );
        assert_eq!(d.evidence_age_ms, 900_000);
        assert!(!d.do_not_push);
    }

    #[test]
    fn matches_every_row_in_priority_order_with_matching_evidence() {
        let trunk_paths = ["Cargo.toml", "crates/forge-core/src/next_step.rs"];
        let trunk_conflict = decide_next_step(&ChangeState {
            conflicts_with_trunk: true,
            trunk_conflict_paths: &trunk_paths,
            trunk_conflict_landing: Some("#4884"),
            incident_open: true,
            incident_id: Some("inc-42"),
            evidence_age_ms: 2_500,
            ..base_state()
        });
        assert_eq!(trunk_conflict.rule_order, 3);
        assert_eq!(trunk_conflict.step, NextStep::Repair);
        assert_eq!(trunk_conflict.reason_code, "conflicts_with_trunk");
        assert_eq!(
            trunk_conflict.evidence,
            NextStepEvidence::ConflictsWithTrunk {
                paths: &trunk_paths,
                landing: Some("#4884"),
            }
        );
        assert_eq!(trunk_conflict.evidence_age_ms, 2_500);
        assert!(!trunk_conflict.do_not_push);

        let repair_incident = decide_next_step(&ChangeState {
            incident_open: true,
            repairs_open_incident: true,
            incident_id: Some("inc-42"),
            evidence_age_ms: 3_000,
            ..base_state()
        });
        assert_eq!(repair_incident.rule_order, 4);
        assert_eq!(repair_incident.step, NextStep::Decide);
        assert_eq!(repair_incident.reason_code, "repairs_open_incident");
        assert_eq!(repair_incident.actor, Actor::Maintainer);
        assert_eq!(
            repair_incident.evidence,
            NextStepEvidence::RepairsOpenIncident {
                incident_id: Some("inc-42"),
            }
        );
        assert_eq!(repair_incident.evidence_age_ms, 3_000);
        assert!(repair_incident.do_not_push);

        let decision = decide_next_step(&ChangeState {
            needs_decision: true,
            decision_owner: Some("@maintainers"),
            conflicts_with_change_ahead: true,
            evidence_age_ms: 4_000,
            ..base_state()
        });
        assert_eq!(decision.rule_order, 6);
        assert_eq!(decision.step, NextStep::Decide);
        assert_eq!(decision.reason_code, "needs_decision");
        assert_eq!(decision.actor, Actor::Maintainer);
        assert_eq!(
            decision.evidence,
            NextStepEvidence::NeedsDecision {
                decision_owner: Some("@maintainers"),
            }
        );
        assert_eq!(decision.evidence_age_ms, 4_000);
        assert!(!decision.do_not_push);

        let sibling_paths = ["docs/schemas/next.schema.json"];
        let sibling_conflict = decide_next_step(&ChangeState {
            conflicts_with_change_ahead: true,
            blocking_change: Some("pr-101"),
            sibling_conflict_paths: &sibling_paths,
            repair_needed_when: Some("after pr-101 lands"),
            evidence_age_ms: 5_000,
            ..base_state()
        });
        assert_eq!(sibling_conflict.rule_order, 7);
        assert_eq!(sibling_conflict.step, NextStep::Wait);
        assert_eq!(sibling_conflict.reason_code, "queued_sibling_conflict");
        assert_eq!(
            sibling_conflict.evidence,
            NextStepEvidence::QueuedSiblingConflict {
                blocking_change: Some("pr-101"),
                paths: &sibling_paths,
                repair_needed_when: Some("after pr-101 lands"),
            }
        );
        assert_eq!(sibling_conflict.evidence_age_ms, 5_000);
        assert!(sibling_conflict.do_not_push);

        let queued = decide_next_step(&ChangeState {
            queued: true,
            queue_position: Some(3),
            normal_duration_ms: Some(180_000),
            evidence_age_ms: 6_000,
            ..base_state()
        });
        assert_eq!(queued.rule_order, 8);
        assert_eq!(queued.step, NextStep::Wait);
        assert_eq!(queued.reason_code, "queued_or_running");
        assert_eq!(
            queued.evidence,
            NextStepEvidence::QueuedOrRunning {
                queue_position: Some(3),
                normal_duration_ms: Some(180_000),
            }
        );
        assert_eq!(queued.evidence_age_ms, 6_000);
        assert!(queued.do_not_push);
        assert!(queued.message.contains("loses its place"));
    }

    #[test]
    fn optional_queue_evidence_fields_can_be_absent() {
        const DECISION: NextStepDecision<'static> = decide_next_step(&ChangeState {
            queued: true,
            evidence_age_ms: 500,
            ..ChangeState::EMPTY
        });
        assert_eq!(DECISION.rule_order, 8);
        assert_eq!(DECISION.step, NextStep::Wait);
        assert_eq!(
            DECISION.evidence,
            NextStepEvidence::QueuedOrRunning {
                queue_position: None,
                normal_duration_ms: None,
            }
        );
        assert_eq!(DECISION.evidence_age_ms, 500);
        const { assert!(DECISION.do_not_push) };
    }
}
