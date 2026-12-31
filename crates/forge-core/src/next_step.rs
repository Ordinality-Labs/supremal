//! Pure, `#![no_std]` next-step decision table for open changes (Design §6).

/// Exactly one recommended action for an open change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    Wait,
    Repair,
    Decide,
    Unknown,
}

impl NextStep {
    /// Stable lowercase step label serialized into `ordinality.forge.v1` JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wait => "wait",
            Self::Repair => "repair",
            Self::Decide => "decide",
            Self::Unknown => "unknown",
        }
    }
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

/// Current state of an open change evaluated against [`NEXT_STEP_TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeState {
    pub data_missing_or_stale: bool,
    pub own_check_failed_while_trunk_passes: bool,
    pub conflicts_with_trunk: bool,
    pub incident_open: bool,
    pub repairs_open_incident: bool,
    pub needs_decision: bool,
    pub conflicts_with_change_ahead: bool,
    pub queued: bool,
    pub evidence_age_ms: u64,
}

/// Complete next-step answer with reason code, evidence age, actor, and push warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextStepDecision {
    pub rule_order: u8,
    pub step: NextStep,
    pub reason_code: &'static str,
    pub message: &'static str,
    pub actor: Actor,
    pub evidence_age_ms: u64,
    pub do_not_push: bool,
}

const fn from_rule(rule: DecisionRule, evidence_age_ms: u64, queued: bool) -> NextStepDecision {
    NextStepDecision {
        rule_order: rule.order,
        step: rule.step,
        reason_code: rule.reason_code,
        message: rule.message,
        actor: rule.actor,
        evidence_age_ms,
        do_not_push: rule.do_not_push || (queued && !matches!(rule.step, NextStep::Repair)),
    }
}

/// Return the single first-matching rule from [`NEXT_STEP_TABLE`] for `state`.
pub const fn decide_next_step(state: &ChangeState) -> NextStepDecision {
    let idx = if state.data_missing_or_stale {
        0
    } else if state.own_check_failed_while_trunk_passes {
        1
    } else if state.conflicts_with_trunk {
        2
    } else if state.incident_open && state.repairs_open_incident {
        3
    } else if state.incident_open {
        4
    } else if state.needs_decision {
        5
    } else if state.conflicts_with_change_ahead {
        6
    } else {
        7
    };
    from_rule(NEXT_STEP_TABLE[idx], state.evidence_age_ms, state.queued)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_state() -> ChangeState {
        ChangeState {
            data_missing_or_stale: false,
            own_check_failed_while_trunk_passes: false,
            conflicts_with_trunk: false,
            incident_open: false,
            repairs_open_incident: false,
            needs_decision: false,
            conflicts_with_change_ahead: false,
            queued: false,
            evidence_age_ms: 1_000,
        }
    }

    #[test]
    fn queued_change_during_incident_says_wait_and_do_not_push() {
        let d = decide_next_step(&ChangeState {
            incident_open: true,
            queued: true,
            ..base_state()
        });
        assert_eq!(d.step, NextStep::Wait);
        assert_eq!(d.reason_code, "open_incident");
        assert!(d.do_not_push);
        assert!(d.message.contains("Do not push"));
    }

    #[test]
    fn own_failing_test_still_says_repair_during_incident() {
        let d = decide_next_step(&ChangeState {
            incident_open: true,
            own_check_failed_while_trunk_passes: true,
            queued: true,
            ..base_state()
        });
        assert_eq!(d.step, NextStep::Repair);
        assert_eq!(d.reason_code, "own_check_failed");
        assert_eq!(d.actor, Actor::Agent);
        assert!(!d.do_not_push);
    }

    #[test]
    fn stale_or_missing_data_always_returns_unknown() {
        let d = decide_next_step(&ChangeState {
            data_missing_or_stale: true,
            own_check_failed_while_trunk_passes: true,
            incident_open: true,
            evidence_age_ms: 900_000,
            ..base_state()
        });
        assert_eq!(d.step, NextStep::Unknown);
        assert_eq!(d.reason_code, "data_missing_or_stale");
        assert_eq!(d.evidence_age_ms, 900_000);
    }

    #[test]
    fn matches_every_row_in_priority_order() {
        assert_eq!(
            decide_next_step(&ChangeState {
                conflicts_with_trunk: true,
                incident_open: true,
                ..base_state()
            })
            .reason_code,
            "conflicts_with_trunk"
        );
        assert_eq!(
            decide_next_step(&ChangeState {
                incident_open: true,
                repairs_open_incident: true,
                ..base_state()
            })
            .reason_code,
            "repairs_open_incident"
        );
        assert_eq!(
            decide_next_step(&ChangeState {
                needs_decision: true,
                conflicts_with_change_ahead: true,
                ..base_state()
            })
            .reason_code,
            "needs_decision"
        );
        assert_eq!(
            decide_next_step(&ChangeState {
                conflicts_with_change_ahead: true,
                ..base_state()
            })
            .reason_code,
            "queued_sibling_conflict"
        );
        let q = decide_next_step(&ChangeState {
            queued: true,
            ..base_state()
        });
        assert_eq!(q.step, NextStep::Wait);
        assert_eq!(q.reason_code, "queued_or_running");
        assert!(q.do_not_push);
        assert!(q.message.contains("loses its place"));
    }
}
