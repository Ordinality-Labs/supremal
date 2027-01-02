//! Pure, `#![no_std]` next-step decision table for open changes (Design §6).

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

const fn select_message(rule: DecisionRule, do_not_push: bool, queued: bool) -> &'static str {
    if !do_not_push {
        return rule.message;
    }

    match (rule.order, queued) {
        (1, true) => {
            "Required data is missing or too old to decide safely. Do not push; pushing loses its place in the queue."
        }
        (1, false) => {
            "Required data is missing or too old to decide safely. Do not push until the hold clears."
        }
        (4, true) => {
            "Open incident present and this change repairs it; offer to move to the front. Do not push; pushing loses its place in the queue."
        }
        (4, false) => {
            "Open incident present and this change repairs it; offer to move to the front. Do not push while waiting for a maintainer decision."
        }
        (5, true) => rule.message,
        (5, false) => "Not caused by this change. Do not push while the incident is open.",
        (6, true) => {
            "Needs a review, release from hold, budget, or policy decision. Do not push; pushing loses its place in the queue."
        }
        (6, false) => {
            "Needs a review, release from hold, budget, or policy decision. Do not push while waiting for a decision."
        }
        (7, true) => {
            "Will conflict with a change ahead of it. Wait until repair is needed. Do not push; pushing loses its place in the queue."
        }
        (7, false) => {
            "Will conflict with a change ahead of it. Do not push; wait until repair is needed."
        }
        (8, true) => rule.message,
        (8, false) => "Checks are running. Do not push while checks are running.",
        _ => rule.message,
    }
}

const fn from_rule<'a>(
    rule: DecisionRule,
    evidence_age_ms: u64,
    queued: bool,
    evidence: NextStepEvidence<'a>,
) -> NextStepDecision<'a> {
    let do_not_push = rule.do_not_push || (queued && !matches!(rule.step, NextStep::Repair));
    NextStepDecision {
        rule_order: rule.order,
        step: rule.step,
        reason_code: rule.reason_code,
        message: select_message(rule, do_not_push, queued),
        actor: rule.actor,
        evidence,
        evidence_age_ms,
        do_not_push,
    }
}

/// Return the single first-matching rule from [`NEXT_STEP_TABLE`] for `state`.
pub const fn decide_next_step<'a>(state: &ChangeState<'a>) -> NextStepDecision<'a> {
    let (idx, evidence) = if state.data_missing_or_stale {
        (
            0,
            NextStepEvidence::MissingOrStale {
                source: state.missing_source,
                since: state.missing_since,
            },
        )
    } else if state.own_check_failed_while_trunk_passes {
        (
            1,
            NextStepEvidence::OwnCheckFailed {
                job: state.failing_job,
                failure: state.failing_summary,
                repro_command: state.repro_command,
            },
        )
    } else if state.conflicts_with_trunk {
        (
            2,
            NextStepEvidence::ConflictsWithTrunk {
                paths: state.trunk_conflict_paths,
                landing: state.trunk_conflict_landing,
            },
        )
    } else if state.incident_open && state.repairs_open_incident {
        (
            3,
            NextStepEvidence::RepairsOpenIncident {
                incident_id: state.incident_id,
            },
        )
    } else if state.incident_open {
        (
            4,
            NextStepEvidence::OpenIncident {
                incident_id: state.incident_id,
            },
        )
    } else if state.needs_decision {
        (
            5,
            NextStepEvidence::NeedsDecision {
                decision_owner: state.decision_owner,
            },
        )
    } else if state.conflicts_with_change_ahead {
        (
            6,
            NextStepEvidence::QueuedSiblingConflict {
                blocking_change: state.blocking_change,
                paths: state.sibling_conflict_paths,
                repair_needed_when: state.repair_needed_when,
            },
        )
    } else {
        (
            7,
            NextStepEvidence::QueuedOrRunning {
                queue_position: state.queue_position,
                normal_duration_ms: state.normal_duration_ms,
            },
        )
    };
    from_rule(
        NEXT_STEP_TABLE[idx],
        state.evidence_age_ms,
        state.queued,
        evidence,
    )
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

    #[test]
    fn push_warnings_match_do_not_push_and_queue_state_across_all_rules() {
        let cases: [(u8, ChangeState<'_>); 8] = [
            (
                1,
                ChangeState {
                    data_missing_or_stale: true,
                    ..base_state()
                },
            ),
            (
                2,
                ChangeState {
                    own_check_failed_while_trunk_passes: true,
                    ..base_state()
                },
            ),
            (
                3,
                ChangeState {
                    conflicts_with_trunk: true,
                    ..base_state()
                },
            ),
            (
                4,
                ChangeState {
                    incident_open: true,
                    repairs_open_incident: true,
                    ..base_state()
                },
            ),
            (
                5,
                ChangeState {
                    incident_open: true,
                    ..base_state()
                },
            ),
            (
                6,
                ChangeState {
                    needs_decision: true,
                    ..base_state()
                },
            ),
            (
                7,
                ChangeState {
                    conflicts_with_change_ahead: true,
                    ..base_state()
                },
            ),
            (8, base_state()),
        ];

        for (expected_order, state) in cases {
            for queued in [false, true] {
                let d = decide_next_step(&ChangeState { queued, ..state });
                assert_eq!(d.rule_order, expected_order);

                if matches!(d.step, NextStep::Repair) {
                    assert!(
                        !d.do_not_push,
                        "repair rule {expected_order} must not set do_not_push (queued={queued})"
                    );
                }

                assert_eq!(
                    d.message.contains("Do not push"),
                    d.do_not_push,
                    "rule {expected_order} (queued={queued}) message {:?} disagreed with do_not_push={}",
                    d.message,
                    d.do_not_push
                );

                if d.do_not_push {
                    if queued {
                        assert!(
                            d.message.contains("loses its place"),
                            "queued rule {expected_order} should warn about queue loss: {:?}",
                            d.message
                        );
                    } else {
                        assert!(
                            !d.message.contains("loses its place") && !d.message.contains("queue"),
                            "unqueued rule {expected_order} must not mention queue loss: {:?}",
                            d.message
                        );
                    }
                }
            }
        }

        // Verify unqueued Rule 5 specifically omits queue-loss text while keeping the push hold.
        let unqueued_incident = decide_next_step(&ChangeState {
            incident_open: true,
            queued: false,
            ..base_state()
        });
        assert_eq!(unqueued_incident.rule_order, 5);
        assert!(unqueued_incident.do_not_push);
        assert!(unqueued_incident.message.contains("Do not push"));
        assert!(!unqueued_incident.message.contains("loses its place"));
        assert!(!unqueued_incident.message.contains("queue"));

        // Verify non-queued hold messages for rules that can gain do_not_push without being queued
        // (e.g., incident-held Unknown or Decide states) work in const evaluation.
        const UNQUEUED_RULE1_HOLD: &str = select_message(NEXT_STEP_TABLE[0], true, false);
        const UNQUEUED_RULE6_HOLD: &str = select_message(NEXT_STEP_TABLE[5], true, false);
        assert!(UNQUEUED_RULE1_HOLD.contains("Do not push"));
        assert!(!UNQUEUED_RULE1_HOLD.contains("queue"));
        assert!(!UNQUEUED_RULE1_HOLD.contains("loses its place"));
        assert!(UNQUEUED_RULE6_HOLD.contains("Do not push"));
        assert!(!UNQUEUED_RULE6_HOLD.contains("queue"));
        assert!(!UNQUEUED_RULE6_HOLD.contains("loses its place"));
    }
}
