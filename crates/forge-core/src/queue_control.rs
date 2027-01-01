//! Grant-scoped policy for protecting the queue during a trunk incident.

use alloc::vec::Vec;

pub const TRUNK_FIX_LABEL: &str = "trunk-fix";
pub const DEFAULT_MAX_PAUSE_DURATION_MS: i64 = 60 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueRepairStrategy {
    /// The host's priority rule must match `trunk-fix` and allow check interruption.
    PriorityOnly,
    /// The operator has configured a Mergify freeze that excludes `trunk-fix`.
    /// The controller does not create or lift scheduled freezes.
    FreezeExcludingRepairLabel,
    /// Hard-pause only until a ready repair can enter the priority lane.
    PauseThenPriority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrunkIncident<'a> {
    Passing,
    Suspected,
    Confirmed { reason: &'a str },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecognizedRepair {
    pub pull_request: u64,
    pub has_priority_label: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PauseOwner {
    Supremal { deadline_ms: i64 },
    SupremalFreeze { deadline_ms: i64 },
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueActionKind {
    Pause,
    Resume,
    LabelTrunkFix,
    ChangePriority,
}

/// Issued by the operator; one actor can only use it on one repository.
#[derive(Debug, Clone, Copy)]
pub struct QueueActionGrant<'a> {
    pub automation_generation: i64,
    pub repository: &'a str,
    pub actor: &'a str,
    pub kinds: &'a [QueueActionKind],
    pub expires_at_ms: i64,
}

/// Active recurring UTC freeze window evaluated from trusted-trunk configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveFreeze<'a> {
    pub window_id: &'a str,
    pub reason: &'a str,
    pub ends_at_ms: i64,
}

/// Operator-requested priority tier swap for a pull request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityChangeRequest<'a> {
    pub pull_request: u64,
    pub target_tier: &'a str,
    pub target_label: &'a str,
    pub remove_labels: &'a [&'a str],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueAction<'a> {
    Pause {
        reason: &'a str,
        deadline_ms: i64,
    },
    Resume,
    LabelTrunkFix {
        pull_request: u64,
    },
    FreezePause {
        window_id: &'a str,
        reason: &'a str,
        deadline_ms: i64,
    },
    FreezeResume,
    ChangePriority {
        pull_request: u64,
        target_tier: &'a str,
        target_label: &'a str,
        remove_labels: &'a [&'a str],
    },
}

impl QueueAction<'_> {
    pub const fn kind(self) -> QueueActionKind {
        match self {
            Self::Pause { .. } | Self::FreezePause { .. } => QueueActionKind::Pause,
            Self::Resume | Self::FreezeResume { .. } => QueueActionKind::Resume,
            Self::LabelTrunkFix { .. } => QueueActionKind::LabelTrunkFix,
            Self::ChangePriority { .. } => QueueActionKind::ChangePriority,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAttention {
    PauseTimeLimitExceeded,
    PauseStateUnconfirmed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueDecision<'a> {
    Recommended(QueueAction<'a>),
    Granted(QueueAction<'a>),
    AskOperator(OperatorAttention),
}

#[derive(Debug, Clone, Copy)]
pub struct QueuePolicy {
    pub strategy: QueueRepairStrategy,
    pub max_pause_duration_ms: i64,
}

impl Default for QueuePolicy {
    fn default() -> Self {
        Self {
            strategy: QueueRepairStrategy::PriorityOnly,
            max_pause_duration_ms: DEFAULT_MAX_PAUSE_DURATION_MS,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct QueueInput<'a> {
    pub repository: &'a str,
    pub actor: &'a str,
    pub now_ms: i64,
    pub incident: TrunkIncident<'a>,
    pub repair: Option<RecognizedRepair>,
    pub pause: Option<PauseOwner>,
    pub active_freeze: Option<ActiveFreeze<'a>>,
    pub priority_change: Option<PriorityChangeRequest<'a>>,
}

impl QueuePolicy {
    /// Execute decisions in order and stop on a failure. Opening the fast lane
    /// requires the label to be present or applied before lifting our pause.
    pub fn decide<'a>(
        self,
        input: QueueInput<'a>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Vec<QueueDecision<'a>> {
        let mut decisions = Vec::new();
        let (owned_incident_pause, owned_freeze_pause) = match input.pause {
            Some(PauseOwner::Supremal { deadline_ms }) => {
                if input.now_ms >= deadline_ms {
                    decisions.push(QueueDecision::AskOperator(
                        OperatorAttention::PauseTimeLimitExceeded,
                    ));
                }
                (true, false)
            }
            Some(PauseOwner::SupremalFreeze { deadline_ms }) => {
                if input.now_ms >= deadline_ms {
                    decisions.push(QueueDecision::AskOperator(
                        OperatorAttention::PauseTimeLimitExceeded,
                    ));
                }
                (false, true)
            }
            Some(PauseOwner::Human) | None => (false, false),
        };
        let allowed = |action: QueueAction<'_>| {
            grant.is_some_and(|g| {
                !input.actor.is_empty()
                    && g.actor == input.actor
                    && !input.repository.is_empty()
                    && g.repository.eq_ignore_ascii_case(input.repository)
                    && input.now_ms < g.expires_at_ms
                    && g.kinds.contains(&action.kind())
                    // Do not take a pause we lack permission to lift.
                    && (action.kind() != QueueActionKind::Pause
                        || g.kinds.contains(&QueueActionKind::Resume))
            })
        };
        let mut add = |action, prerequisite| {
            let granted = prerequisite && allowed(action);
            decisions.push(if granted {
                QueueDecision::Granted(action)
            } else {
                QueueDecision::Recommended(action)
            });
            granted
        };

        if let Some(change) = input.priority_change
            && change.pull_request > 0
            && !change.target_tier.trim().is_empty()
            && !change.target_label.trim().is_empty()
        {
            add(
                QueueAction::ChangePriority {
                    pull_request: change.pull_request,
                    target_tier: change.target_tier,
                    target_label: change.target_label,
                    remove_labels: change.remove_labels,
                },
                true,
            );
        }

        let mut took_pause = false;
        match input.incident {
            TrunkIncident::Passing if owned_incident_pause => {
                add(QueueAction::Resume, true);
            }
            TrunkIncident::Confirmed { reason } => {
                if let Some(repair) = input.repair {
                    let prioritized = repair.has_priority_label
                        || add(
                            QueueAction::LabelTrunkFix {
                                pull_request: repair.pull_request,
                            },
                            true,
                        );
                    if owned_incident_pause {
                        add(QueueAction::Resume, prioritized);
                    }
                } else if self.strategy == QueueRepairStrategy::PauseThenPriority
                    && input.pause.is_none()
                    && self.max_pause_duration_ms > 0
                    && !reason.trim().is_empty()
                {
                    add(
                        QueueAction::Pause {
                            reason,
                            deadline_ms: input.now_ms.saturating_add(self.max_pause_duration_ms),
                        },
                        true,
                    );
                    took_pause = true;
                }
            }
            _ => {}
        }

        // Scheduled freeze windows apply when no human or incident pause holds the queue,
        // and only lift a Supremal-owned freeze pause once the window ends and trunk passes.
        if let Some(freeze) = input.active_freeze {
            if !took_pause
                && input.pause.is_none()
                && !freeze.window_id.trim().is_empty()
                && !freeze.reason.trim().is_empty()
                && freeze.ends_at_ms > input.now_ms
            {
                add(
                    QueueAction::FreezePause {
                        window_id: freeze.window_id,
                        reason: freeze.reason,
                        deadline_ms: freeze.ends_at_ms,
                    },
                    true,
                );
            }
        } else if owned_freeze_pause && matches!(input.incident, TrunkIncident::Passing) {
            add(QueueAction::FreezeResume, true);
        }

        decisions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const POLICY: QueuePolicy = QueuePolicy {
        strategy: QueueRepairStrategy::PauseThenPriority,
        max_pause_duration_ms: 30,
    };
    const INPUT: QueueInput<'static> = QueueInput {
        repository: "owner/repo",
        actor: "forge",
        now_ms: 10,
        incident: TrunkIncident::Confirmed { reason: "incident" },
        repair: None,
        pause: None,
        active_freeze: None,
        priority_change: None,
    };
    const GRANT: QueueActionGrant<'static> = QueueActionGrant {
        automation_generation: 0,
        repository: "Owner/Repo",
        actor: "forge",
        kinds: &[
            QueueActionKind::Pause,
            QueueActionKind::Resume,
            QueueActionKind::LabelTrunkFix,
        ],
        expires_at_ms: 20,
    };
    const PAUSE: QueueAction<'static> = QueueAction::Pause {
        reason: "incident",
        deadline_ms: 40,
    };
    const REPAIR: RecognizedRepair = RecognizedRepair {
        pull_request: 7,
        has_priority_label: false,
    };
    const LABEL: QueueAction<'static> = QueueAction::LabelTrunkFix { pull_request: 7 };

    #[test]
    fn soft_strategies_never_hard_pause_and_use_the_priority_label() {
        for strategy in [
            QueueRepairStrategy::PriorityOnly,
            QueueRepairStrategy::FreezeExcludingRepairLabel,
        ] {
            let policy = QueuePolicy { strategy, ..POLICY };
            assert!(policy.decide(INPUT, Some(GRANT)).is_empty());
            assert_eq!(
                policy.decide(
                    QueueInput {
                        repair: Some(REPAIR),
                        ..INPUT
                    },
                    Some(GRANT)
                ),
                vec![QueueDecision::Granted(LABEL)]
            );
        }
    }

    #[test]
    fn a_suspected_incident_never_pauses() {
        assert!(
            POLICY
                .decide(
                    QueueInput {
                        incident: TrunkIncident::Suspected,
                        ..INPUT
                    },
                    Some(GRANT)
                )
                .is_empty()
        );
    }

    #[test]
    fn absent_wrong_expired_or_incomplete_grants_can_only_recommend() {
        for grant in [
            None,
            Some(QueueActionGrant {
                repository: "owner/other",
                ..GRANT
            }),
            Some(QueueActionGrant {
                actor: "someone else",
                ..GRANT
            }),
            Some(QueueActionGrant {
                expires_at_ms: 10,
                ..GRANT
            }),
            Some(QueueActionGrant {
                kinds: &[QueueActionKind::Pause],
                ..GRANT
            }),
        ] {
            assert_eq!(
                POLICY.decide(INPUT, grant),
                vec![QueueDecision::Recommended(PAUSE)]
            );
        }
        assert_eq!(
            POLICY.decide(INPUT, Some(GRANT)),
            vec![QueueDecision::Granted(PAUSE)]
        );
    }

    #[test]
    fn a_human_pause_is_not_lifted_even_when_trunk_passes() {
        let input = QueueInput {
            pause: Some(PauseOwner::Human),
            ..INPUT
        };
        assert!(
            POLICY
                .decide(
                    QueueInput {
                        incident: TrunkIncident::Passing,
                        ..input
                    },
                    Some(GRANT)
                )
                .is_empty()
        );
        assert_eq!(
            POLICY.decide(
                QueueInput {
                    repair: Some(REPAIR),
                    ..input
                },
                Some(GRANT)
            ),
            vec![QueueDecision::Granted(LABEL)]
        );
    }

    #[test]
    fn an_owned_pause_is_lifted_after_the_label_or_after_trunk_passes() {
        let input = QueueInput {
            pause: Some(PauseOwner::Supremal { deadline_ms: 15 }),
            repair: Some(REPAIR),
            ..INPUT
        };
        let resume_only = QueueActionGrant {
            kinds: &[QueueActionKind::Resume],
            ..GRANT
        };
        assert_eq!(
            POLICY.decide(input, Some(resume_only)),
            vec![
                QueueDecision::Recommended(LABEL),
                QueueDecision::Recommended(QueueAction::Resume)
            ]
        );
        assert_eq!(
            POLICY.decide(input, Some(GRANT)),
            vec![
                QueueDecision::Granted(LABEL),
                QueueDecision::Granted(QueueAction::Resume)
            ]
        );
        assert_eq!(
            POLICY.decide(
                QueueInput {
                    now_ms: 15,
                    incident: TrunkIncident::Passing,
                    ..input
                },
                Some(GRANT)
            ),
            vec![
                QueueDecision::AskOperator(OperatorAttention::PauseTimeLimitExceeded),
                QueueDecision::Granted(QueueAction::Resume)
            ]
        );
    }

    #[test]
    fn change_priority_requires_matching_unexpired_grant() {
        let remove = ["priority:normal"];
        let request = PriorityChangeRequest {
            pull_request: 42,
            target_tier: "high",
            target_label: "priority:high",
            remove_labels: &remove,
        };
        let input = QueueInput {
            incident: TrunkIncident::Passing,
            priority_change: Some(request),
            ..INPUT
        };
        let expected = QueueAction::ChangePriority {
            pull_request: 42,
            target_tier: "high",
            target_label: "priority:high",
            remove_labels: &remove,
        };
        // Grant without ChangePriority only recommends.
        assert_eq!(
            POLICY.decide(input, Some(GRANT)),
            vec![QueueDecision::Recommended(expected)]
        );
        // Matching unexpired grant allows ChangePriority.
        let priority_grant = QueueActionGrant {
            kinds: &[QueueActionKind::ChangePriority],
            ..GRANT
        };
        assert_eq!(
            POLICY.decide(input, Some(priority_grant)),
            vec![QueueDecision::Granted(expected)]
        );
        // Expired grant only recommends.
        let expired = QueueActionGrant {
            expires_at_ms: 10,
            ..priority_grant
        };
        assert_eq!(
            POLICY.decide(input, Some(expired)),
            vec![QueueDecision::Recommended(expected)]
        );
    }

    #[test]
    fn scheduled_freeze_pauses_and_resumes_without_overriding_human_pause() {
        let freeze = ActiveFreeze {
            window_id: "weekend-freeze",
            reason: "Weekend merge freeze",
            ends_at_ms: 100,
        };
        let opening = QueueInput {
            incident: TrunkIncident::Passing,
            active_freeze: Some(freeze),
            ..INPUT
        };
        assert_eq!(
            POLICY.decide(opening, Some(GRANT)),
            vec![QueueDecision::Granted(QueueAction::FreezePause {
                window_id: "weekend-freeze",
                reason: "Weekend merge freeze",
                deadline_ms: 100,
            })]
        );
        // Human pause is never overridden when freeze opens or ends.
        let human_during_freeze = QueueInput {
            pause: Some(PauseOwner::Human),
            ..opening
        };
        assert!(POLICY.decide(human_during_freeze, Some(GRANT)).is_empty());
        let human_after_freeze = QueueInput {
            active_freeze: None,
            ..human_during_freeze
        };
        assert!(POLICY.decide(human_after_freeze, Some(GRANT)).is_empty());

        // Supremal freeze pause is lifted when the window ends and trunk passes.
        let ending = QueueInput {
            incident: TrunkIncident::Passing,
            pause: Some(PauseOwner::SupremalFreeze { deadline_ms: 100 }),
            active_freeze: None,
            ..INPUT
        };
        assert_eq!(
            POLICY.decide(ending, Some(GRANT)),
            vec![QueueDecision::Granted(QueueAction::FreezeResume)]
        );
    }
}
