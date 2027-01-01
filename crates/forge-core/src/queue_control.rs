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
    Human,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueActionKind {
    Pause,
    Resume,
    LabelTrunkFix,
    EnqueuePullRequest,
    DequeuePullRequest,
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

impl QueueActionGrant<'_> {
    pub fn allows(
        &self,
        repository: &str,
        actor: &str,
        now_ms: i64,
        action: QueueAction<'_>,
    ) -> bool {
        !actor.is_empty()
            && self.actor == actor
            && !repository.is_empty()
            && self.repository.eq_ignore_ascii_case(repository)
            && now_ms < self.expires_at_ms
            && self.kinds.contains(&action.kind())
            // Do not take a pause we lack permission to lift.
            && (action.kind() != QueueActionKind::Pause
                || self.kinds.contains(&QueueActionKind::Resume))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueAction<'a> {
    Pause { reason: &'a str, deadline_ms: i64 },
    Resume,
    LabelTrunkFix { pull_request: u64 },
    EnqueuePullRequest { pull_request: u64, jump: bool },
    DequeuePullRequest { pull_request: u64 },
}

impl QueueAction<'_> {
    pub const fn kind(self) -> QueueActionKind {
        match self {
            Self::Pause { .. } => QueueActionKind::Pause,
            Self::Resume => QueueActionKind::Resume,
            Self::LabelTrunkFix { .. } => QueueActionKind::LabelTrunkFix,
            Self::EnqueuePullRequest { .. } => QueueActionKind::EnqueuePullRequest,
            Self::DequeuePullRequest { .. } => QueueActionKind::DequeuePullRequest,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperatorAttention {
    PauseTimeLimitExceeded,
    PauseStateUnconfirmed,
    PauseUnsupportedByHost,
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
        let owned_pause = if let Some(PauseOwner::Supremal { deadline_ms }) = input.pause {
            if input.now_ms >= deadline_ms {
                decisions.push(QueueDecision::AskOperator(
                    OperatorAttention::PauseTimeLimitExceeded,
                ));
            }
            true
        } else {
            false
        };
        let allowed = |action: QueueAction<'_>| {
            grant.is_some_and(|g| g.allows(input.repository, input.actor, input.now_ms, action))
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
        match input.incident {
            TrunkIncident::Passing if owned_pause => {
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
                    if owned_pause {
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
                }
            }
            _ => {}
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
    fn enqueue_and_dequeue_actions_require_matching_grants() {
        let enqueue = QueueAction::EnqueuePullRequest {
            pull_request: 12,
            jump: true,
        };
        let dequeue = QueueAction::DequeuePullRequest { pull_request: 12 };
        assert_eq!(enqueue.kind(), QueueActionKind::EnqueuePullRequest);
        assert_eq!(dequeue.kind(), QueueActionKind::DequeuePullRequest);

        let native_grant = QueueActionGrant {
            kinds: &[
                QueueActionKind::EnqueuePullRequest,
                QueueActionKind::DequeuePullRequest,
            ],
            ..GRANT
        };
        assert!(native_grant.allows("owner/repo", "forge", 10, enqueue));
        assert!(native_grant.allows("owner/repo", "forge", 10, dequeue));
        assert!(!GRANT.allows("owner/repo", "forge", 10, enqueue));
        assert!(!native_grant.allows("owner/repo", "forge", 20, enqueue));
        assert!(!native_grant.allows("other/repo", "forge", 10, dequeue));
    }
}
