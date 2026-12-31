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

/// Which required data source could not be read or is too old (Design §6 row 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DataSource {
    TrunkVerdict,
    ChangeChecks,
    HostState,
    MergeQueue,
    Mirror,
}

impl DataSource {
    /// Stable machine-readable identifier for this data source.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrunkVerdict => "trunk_verdict",
            Self::ChangeChecks => "change_checks",
            Self::HostState => "host_state",
            Self::MergeQueue => "merge_queue",
            Self::Mirror => "mirror",
        }
    }
}

/// Structured staleness metadata for Design §6 row 1: what could not be read
/// and since when.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleData {
    pub source: DataSource,
    pub since_ms: u64,
}

/// Non-blocking fallback rule when no Design §6 table row applies (for example,
/// an unqueued change with no checks running and no blockers).
pub const IDLE_FALLBACK_RULE: DecisionRule = DecisionRule {
    order: 0,
    step: NextStep::Unknown,
    reason_code: "idle_or_unqueued",
    message: "No checks are running and the change is not queued.",
    actor: Actor::None,
    do_not_push: false,
};

/// Current state of an open change evaluated against [`NEXT_STEP_TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeState {
    pub stale_data: Option<StaleData>,
    pub own_check_failed_while_trunk_passes: bool,
    pub conflicts_with_trunk: bool,
    pub incident_open: bool,
    pub repairs_open_incident: bool,
    pub needs_decision: bool,
    pub conflicts_with_change_ahead: bool,
    pub queued: bool,
    pub checks_running: bool,
    pub evidence_age_ms: u64,
}

/// Complete next-step answer with reason code, evidence age, actor, staleness
/// metadata, and push warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextStepDecision {
    pub rule_order: u8,
    pub step: NextStep,
    pub reason_code: &'static str,
    pub message: &'static str,
    pub actor: Actor,
    pub evidence_age_ms: u64,
    pub stale_data: Option<StaleData>,
    pub do_not_push: bool,
}

const fn from_rule(
    rule: DecisionRule,
    evidence_age_ms: u64,
    queued: bool,
    stale_data: Option<StaleData>,
) -> NextStepDecision {
    NextStepDecision {
        rule_order: rule.order,
        step: rule.step,
        reason_code: rule.reason_code,
        message: rule.message,
        actor: rule.actor,
        evidence_age_ms,
        stale_data,
        do_not_push: rule.do_not_push || (queued && !matches!(rule.step, NextStep::Repair)),
    }
}

/// Return the single first-matching rule from [`NEXT_STEP_TABLE`] for `state`,
/// or [`IDLE_FALLBACK_RULE`] when no row applies.
pub const fn decide_next_step(state: &ChangeState) -> NextStepDecision {
    if state.stale_data.is_some() {
        return from_rule(
            NEXT_STEP_TABLE[0],
            state.evidence_age_ms,
            state.queued,
            state.stale_data,
        );
    }

    let rule = if state.own_check_failed_while_trunk_passes {
        NEXT_STEP_TABLE[1]
    } else if state.conflicts_with_trunk {
        NEXT_STEP_TABLE[2]
    } else if state.incident_open && state.repairs_open_incident {
        NEXT_STEP_TABLE[3]
    } else if state.incident_open {
        NEXT_STEP_TABLE[4]
    } else if state.needs_decision {
        NEXT_STEP_TABLE[5]
    } else if state.conflicts_with_change_ahead {
        NEXT_STEP_TABLE[6]
    } else if state.queued || state.checks_running {
        NEXT_STEP_TABLE[7]
    } else {
        IDLE_FALLBACK_RULE
    };

    from_rule(rule, state.evidence_age_ms, state.queued, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn base_state() -> ChangeState {
        ChangeState {
            stale_data: None,
            own_check_failed_while_trunk_passes: false,
            conflicts_with_trunk: false,
            incident_open: false,
            repairs_open_incident: false,
            needs_decision: false,
            conflicts_with_change_ahead: false,
            queued: false,
            checks_running: false,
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
        assert_eq!(d.rule_order, 5);
        assert_eq!(d.step, NextStep::Wait);
        assert_eq!(d.reason_code, "open_incident");
        assert!(d.do_not_push);
        assert!(d.message.contains("Do not push"));
        assert_eq!(d.stale_data, None);
    }

    #[test]
    fn own_failing_test_still_says_repair_during_incident() {
        let d = decide_next_step(&ChangeState {
            incident_open: true,
            own_check_failed_while_trunk_passes: true,
            queued: true,
            ..base_state()
        });
        assert_eq!(d.rule_order, 2);
        assert_eq!(d.step, NextStep::Repair);
        assert_eq!(d.reason_code, "own_check_failed");
        assert_eq!(d.actor, Actor::Agent);
        assert!(!d.do_not_push);
        assert_eq!(d.stale_data, None);
    }

    #[test]
    fn stale_or_missing_data_always_returns_unknown_with_metadata() {
        let stale = StaleData {
            source: DataSource::TrunkVerdict,
            since_ms: 1_700_000_000_000,
        };
        let d = decide_next_step(&ChangeState {
            stale_data: Some(stale),
            own_check_failed_while_trunk_passes: true,
            conflicts_with_trunk: true,
            incident_open: true,
            checks_running: true,
            evidence_age_ms: 900_000,
            ..base_state()
        });
        assert_eq!(d.rule_order, 1);
        assert_eq!(d.step, NextStep::Unknown);
        assert_eq!(d.reason_code, "data_missing_or_stale");
        assert_eq!(d.evidence_age_ms, 900_000);
        assert_eq!(d.stale_data, Some(stale));
        assert!(!d.do_not_push);

        let queued_stale = decide_next_step(&ChangeState {
            stale_data: Some(StaleData {
                source: DataSource::MergeQueue,
                since_ms: 42_000,
            }),
            queued: true,
            ..base_state()
        });
        assert_eq!(queued_stale.rule_order, 1);
        assert_eq!(queued_stale.step, NextStep::Unknown);
        assert!(queued_stale.do_not_push);
        assert_eq!(
            queued_stale.stale_data,
            Some(StaleData {
                source: DataSource::MergeQueue,
                since_ms: 42_000,
            })
        );
    }

    #[test]
    fn idle_unqueued_change_returns_non_blocking_fallback() {
        let d = decide_next_step(&base_state());
        assert_eq!(d.rule_order, 0);
        assert_eq!(d.step, NextStep::Unknown);
        assert_eq!(d.reason_code, "idle_or_unqueued");
        assert_eq!(d.actor, Actor::None);
        assert!(!d.do_not_push);
        assert_eq!(d.stale_data, None);
        assert_eq!(d.evidence_age_ms, 1_000);
    }

    #[test]
    fn checks_running_without_queued_matches_row_8() {
        let d = decide_next_step(&ChangeState {
            checks_running: true,
            queued: false,
            ..base_state()
        });
        assert_eq!(d.rule_order, 8);
        assert_eq!(d.step, NextStep::Wait);
        assert_eq!(d.reason_code, "queued_or_running");
        assert_eq!(d.actor, Actor::None);
        assert!(d.do_not_push);
        assert_eq!(d.stale_data, None);
    }

    #[test]
    fn queued_without_checks_running_matches_row_8() {
        let d = decide_next_step(&ChangeState {
            queued: true,
            checks_running: false,
            ..base_state()
        });
        assert_eq!(d.rule_order, 8);
        assert_eq!(d.step, NextStep::Wait);
        assert_eq!(d.reason_code, "queued_or_running");
        assert!(d.do_not_push);
        assert!(d.message.contains("loses its place"));
        assert_eq!(d.stale_data, None);
    }

    #[test]
    fn matches_every_row_in_priority_order() {
        assert_eq!(
            decide_next_step(&ChangeState {
                stale_data: Some(StaleData {
                    source: DataSource::HostState,
                    since_ms: 100,
                }),
                own_check_failed_while_trunk_passes: true,
                ..base_state()
            })
            .reason_code,
            "data_missing_or_stale"
        );
        assert_eq!(
            decide_next_step(&ChangeState {
                own_check_failed_while_trunk_passes: true,
                conflicts_with_trunk: true,
                ..base_state()
            })
            .reason_code,
            "own_check_failed"
        );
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
                incident_open: true,
                needs_decision: true,
                ..base_state()
            })
            .reason_code,
            "open_incident"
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
                queued: true,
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
    fn decide_next_step_is_const_evaluable() {
        const IDLE: NextStepDecision = decide_next_step(&base_state());
        const {
            assert!(!IDLE.do_not_push);
        }
        assert_eq!(IDLE.reason_code, "idle_or_unqueued");

        const STALE_STATE: ChangeState = ChangeState {
            stale_data: Some(StaleData {
                source: DataSource::ChangeChecks,
                since_ms: 5_000,
            }),
            ..base_state()
        };
        const STALE: NextStepDecision = decide_next_step(&STALE_STATE);
        assert_eq!(STALE.rule_order, 1);
        assert_eq!(
            STALE.stale_data,
            Some(StaleData {
                source: DataSource::ChangeChecks,
                since_ms: 5_000,
            })
        );
        assert_eq!(DataSource::TrunkVerdict.as_str(), "trunk_verdict");
        assert_eq!(DataSource::ChangeChecks.as_str(), "change_checks");
        assert_eq!(DataSource::HostState.as_str(), "host_state");
        assert_eq!(DataSource::MergeQueue.as_str(), "merge_queue");
        assert_eq!(DataSource::Mirror.as_str(), "mirror");
    }
}
