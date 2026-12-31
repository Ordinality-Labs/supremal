//! Pure, `#![no_std]` next-step decision table for open changes (Design §6).

use crate::incident::{Incident, IncidentStatus};

/// Exactly one recommended action for an open change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    Wait,
    Repair,
    Decide,
    Unknown,
}

impl NextStep {
    /// Canonical lowercase name used in CLI and MCP JSON payloads.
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

impl Actor {
    /// Canonical lowercase name used in CLI and MCP JSON payloads.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Maintainer => "maintainer",
            Self::None => "none",
        }
    }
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

/// Incident flags derived for one open change from active incidents and the
/// current trunk tip and PR head revisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncidentNextStepFlags {
    pub incident_open: bool,
    pub repairs_open_incident: bool,
}

/// Derive `incident_open` and `repairs_open_incident` from `incidents` and
/// exact current revision SHAs.
///
/// Only open incidents set `incident_open`, and only a repair attachment pinned
/// to both `pr_head_sha` and `current_trunk_tip_sha` sets
/// `repairs_open_incident`.
pub fn derive_incident_flags(
    incidents: &[Incident],
    pr_number: u64,
    pr_head_sha: &str,
    current_trunk_tip_sha: &str,
) -> IncidentNextStepFlags {
    let mut incident_open = false;
    let mut repairs_open_incident = false;
    for incident in incidents {
        if incident.status == IncidentStatus::Open {
            incident_open = true;
            if incident.has_valid_repair_for(pr_number, pr_head_sha, current_trunk_tip_sha) {
                repairs_open_incident = true;
            }
        }
    }
    IncidentNextStepFlags {
        incident_open,
        repairs_open_incident,
    }
}

/// Apply derived incident flags onto `state` so [`decide_next_step`] evaluates
/// Row 4 (`Decide`) and Row 5 (`Wait`) from live incident records.
pub fn apply_incident_state(
    state: ChangeState,
    incidents: &[Incident],
    pr_number: u64,
    pr_head_sha: &str,
    current_trunk_tip_sha: &str,
) -> ChangeState {
    let flags = derive_incident_flags(incidents, pr_number, pr_head_sha, current_trunk_tip_sha);
    ChangeState {
        incident_open: flags.incident_open,
        repairs_open_incident: flags.repairs_open_incident,
        ..state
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
    use crate::incident::{attach_repair, close_incident, open_incident, parse_failure_signature};
    use crate::trunk::CheckVerdict;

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

    #[test]
    fn derives_row4_decide_only_for_exact_pinned_repair_revision() {
        let sig = parse_failure_signature(
            "check (linux static)",
            "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
        );
        let inc = open_incident(sig, 1_000, None);
        let inc_with_repair = attach_repair(
            &inc,
            5092,
            "sha-5092-1741",
            "trunk-tip-1",
            CheckVerdict::Pass,
            1_500,
        );
        let incidents = [inc_with_repair.clone()];

        // Matching PR #5092 revision 17:41 and trunk-tip-1 -> Row 4 Decide.
        let repair_state = apply_incident_state(
            base_state(),
            &incidents,
            5092,
            "sha-5092-1741",
            "trunk-tip-1",
        );
        assert!(repair_state.incident_open);
        assert!(repair_state.repairs_open_incident);
        let d_repair = decide_next_step(&repair_state);
        assert_eq!(d_repair.rule_order, 4);
        assert_eq!(d_repair.step, NextStep::Decide);
        assert_eq!(d_repair.reason_code, "repairs_open_incident");
        assert_eq!(d_repair.actor, Actor::Maintainer);
        assert!(d_repair.do_not_push);

        // Older PR #5092 revision 17:38 -> Row 5 Wait.
        let old_rev_state = apply_incident_state(
            base_state(),
            &incidents,
            5092,
            "sha-5092-1738",
            "trunk-tip-1",
        );
        assert!(old_rev_state.incident_open);
        assert!(!old_rev_state.repairs_open_incident);
        let d_old = decide_next_step(&old_rev_state);
        assert_eq!(d_old.rule_order, 5);
        assert_eq!(d_old.step, NextStep::Wait);
        assert_eq!(d_old.reason_code, "open_incident");

        // Trunk advanced -> stale repair -> Row 5 Wait.
        let moved_trunk_state = apply_incident_state(
            base_state(),
            &incidents,
            5092,
            "sha-5092-1741",
            "trunk-tip-2",
        );
        assert!(!moved_trunk_state.repairs_open_incident);
        assert_eq!(decide_next_step(&moved_trunk_state).rule_order, 5);

        // Unrelated PR -> Row 5 Wait.
        let other_pr_state =
            apply_incident_state(base_state(), &incidents, 6000, "sha-6000", "trunk-tip-1");
        assert!(other_pr_state.incident_open);
        assert!(!other_pr_state.repairs_open_incident);
        assert_eq!(decide_next_step(&other_pr_state).rule_order, 5);

        // Closed incident clears both flags -> Row 8 Wait (queued_or_running).
        let closed = [close_incident(
            &inc_with_repair,
            CheckVerdict::Pass,
            "trunk-tip-2",
            2_000,
        )];
        let after_close =
            apply_incident_state(base_state(), &closed, 5092, "sha-5092-1741", "trunk-tip-2");
        assert!(!after_close.incident_open);
        assert!(!after_close.repairs_open_incident);
        assert_eq!(decide_next_step(&after_close).rule_order, 8);
    }
}
