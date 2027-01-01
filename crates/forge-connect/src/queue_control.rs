//! Drive a repository's queue from fresh host state and a trusted incident observation.

use forge_core::action::{ActionClass, ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_core::queue_control::{
    ActiveFreeze, OperatorAttention, PauseOwner, PriorityChangeRequest, QueueAction,
    QueueActionGrant, QueueDecision, QueueInput, QueuePolicy, RecognizedRepair, TRUNK_FIX_LABEL,
    TrunkIncident,
};
use forge_store::{
    NewAction, NewActionLogEntry, PersistedQueuePause, QueuePauseUpdate, SqliteStore, StoreError,
};

use crate::action::Dispatch;
use crate::github::GitHubPrLabelTransport;
use crate::mergify::{
    HostPause, MergifyHttpTransport, MergifyQueuePauseTransport, QUEUE_PAUSE_API_VERSION,
    parse_queue_pause,
};
use crate::model::TransportError;

pub struct QueueController<R, W, G> {
    pub read: R,
    pub write: W,
    pub github: G,
    pub policy: QueuePolicy,
}

#[derive(Debug, Clone, Copy)]
pub struct QueueObservation<'a> {
    pub repository: &'a str,
    pub actor: &'a str,
    pub now_ms: i64,
    pub incident: TrunkIncident<'a>,
    pub repair: Option<RecognizedRepair>,
    pub active_freeze: Option<ActiveFreeze<'a>>,
    pub priority_change: Option<PriorityChangeRequest<'a>>,
}

/// Build an auditable A1 [`ActionPreview`] for a mutually exclusive priority tier label swap.
pub fn preview_priority_change(
    account: &str,
    repository: &str,
    request: PriorityChangeRequest<'_>,
    expected_revision: &str,
    idempotency_key: &str,
) -> ActionPreview {
    let effect = if request.remove_labels.is_empty() {
        format!(
            "set priority tier '{}' (+{})",
            request.target_tier, request.target_label
        )
    } else {
        format!(
            "set priority tier '{}' (+{}, -{})",
            request.target_tier,
            request.target_label,
            request.remove_labels.join(", -")
        )
    };
    ActionPreview {
        account: account.to_owned(),
        target: ActionTarget {
            repository: repository.to_owned(),
            subject: format!("pull/{}", request.pull_request),
        },
        expected_revision: expected_revision.to_owned(),
        effect,
        cost: format!(
            "{} host label write(s)",
            request.remove_labels.len().saturating_add(1)
        ),
        action_class: ActionClass::A1,
        action_kind: ActionKind::ChangePriority,
        idempotency_key: idempotency_key.to_owned(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueOutcome<'a> {
    Recommended(QueueAction<'a>),
    Applied(QueueAction<'a>),
    AskOperator(OperatorAttention),
}

#[derive(Debug)]
pub enum QueueControlError {
    InvalidObservation,
    Store(StoreError),
    Host(TransportError),
}

impl From<StoreError> for QueueControlError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<TransportError> for QueueControlError {
    fn from(err: TransportError) -> Self {
        Self::Host(err)
    }
}

impl<R: MergifyHttpTransport, W: MergifyQueuePauseTransport, G: GitHubPrLabelTransport>
    QueueController<R, W, G>
{
    pub fn reconcile<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<Vec<QueueOutcome<'a>>, QueueControlError> {
        let QueueObservation {
            repository,
            actor,
            now_ms,
            incident,
            repair,
            active_freeze,
            priority_change,
        } = observation;
        if !valid_repository(repository)
            || repair.is_some_and(|repair| repair.pull_request == 0)
            || priority_change.is_some_and(|change| change.pull_request == 0)
        {
            return Err(QueueControlError::InvalidObservation);
        }
        let generation = store.automation_generation()?;
        if store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let grant = grant.filter(|grant| grant.automation_generation == generation);
        let url = format!("https://api.mergify.com/v1/repos/{repository}/merge-queue/pause");
        let persisted = store.queue_pause(repository)?;
        let remote = self.read_pause(&url)?;
        let local = persisted.as_ref();
        // An open queue read-back also settles a lost resume response or a
        // pause that an operator lifted. There is no remote write here.
        if local.is_some() && remote == HostPause::Open {
            store.clear_queue_pause(repository)?;
        }
        let ownership = local.and_then(|local| matching_pause(&remote, local));
        let pause = match (&remote, ownership) {
            (HostPause::Open, _) => None,
            (_, Some(pause)) => Some(pause),
            _ => Some(PauseOwner::Human),
        };
        let decisions = self.policy.decide(
            QueueInput {
                repository,
                actor,
                now_ms,
                incident,
                repair,
                pause,
                active_freeze,
                priority_change,
            },
            grant,
        );
        let mut outcomes = Vec::new();
        if local.is_some_and(|p| p.host_paused_at.is_none()) && pause == Some(PauseOwner::Human) {
            outcomes.push(QueueOutcome::AskOperator(
                OperatorAttention::PauseStateUnconfirmed,
            ));
        }
        for decision in decisions {
            match decision {
                QueueDecision::Recommended(action) => {
                    outcomes.push(QueueOutcome::Recommended(action))
                }
                QueueDecision::AskOperator(attention) => {
                    outcomes.push(QueueOutcome::AskOperator(attention))
                }
                QueueDecision::Granted(action) => {
                    match action {
                        QueueAction::Pause {
                            reason,
                            deadline_ms,
                        } => {
                            let reason =
                                store.record_queue_pause(repository, reason, deadline_ms)?;
                            if !self.apply_host_pause(
                                store,
                                observation,
                                &url,
                                &reason,
                                generation,
                            )? {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                        }
                        QueueAction::FreezePause {
                            window_id,
                            reason,
                            deadline_ms,
                        } => {
                            let reason = store.record_freeze_pause(
                                repository,
                                window_id,
                                reason,
                                deadline_ms,
                            )?;
                            if !self.apply_host_pause(
                                store,
                                observation,
                                &url,
                                &reason,
                                generation,
                            )? {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                        }
                        QueueAction::Resume | QueueAction::FreezeResume => {
                            // Recheck after any label write: the operator may have
                            // replaced the pause with a human pause.
                            let current = self.read_pause(&url)?;
                            if current != remote {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                            let reason =
                                &local.expect("a Supremal pause has local ownership").reason;
                            let attempt = QueueAttempt::begin(
                                store,
                                observation,
                                ActionKind::ResumeQueue,
                                "queue",
                                reason,
                                "Mergify queue application",
                                generation,
                            )?;
                            let result = self
                                .write
                                .delete_pause(
                                    &url,
                                    QUEUE_PAUSE_API_VERSION,
                                    Dispatch::new(store, generation),
                                )
                                .and_then(|()| self.read_pause(&url));
                            let confirmed = matches!(result, Ok(HostPause::Open));
                            attempt.finish(
                                store,
                                confirmed,
                                confirmed.then_some(QueuePauseUpdate::Clear { repository, reason }),
                            )?;
                            if result? != HostPause::Open {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                        }
                        QueueAction::LabelTrunkFix { pull_request } => {
                            self.github.authorize_for_store(store, repository)?;
                            let attempt = QueueAttempt::begin(
                                store,
                                observation,
                                ActionKind::AddLabel,
                                &format!("pull/{pull_request}"),
                                TRUNK_FIX_LABEL,
                                &self.github.account(),
                                generation,
                            )?;
                            let result = self.github.add_label(
                                repository,
                                pull_request,
                                TRUNK_FIX_LABEL,
                                Dispatch::new(store, generation),
                            );
                            attempt.finish(store, result.is_ok(), None)?;
                            result?;
                        }
                        QueueAction::ChangePriority {
                            pull_request,
                            target_tier,
                            target_label,
                            remove_labels,
                        } => {
                            self.github.authorize_for_store(store, repository)?;
                            let effect = if remove_labels.is_empty() {
                                format!("priority:{target_tier} (+{target_label})")
                            } else {
                                format!(
                                    "priority:{target_tier} (+{target_label}, -{})",
                                    remove_labels.join(", -")
                                )
                            };
                            let attempt = QueueAttempt::begin(
                                store,
                                observation,
                                ActionKind::ChangePriority,
                                &format!("pull/{pull_request}"),
                                &effect,
                                &self.github.account(),
                                generation,
                            )?;
                            let mut swap_result = Ok(());
                            for &stale in remove_labels {
                                if stale.eq_ignore_ascii_case(target_label) {
                                    continue;
                                }
                                if let Err(err) = self.github.remove_label(
                                    repository,
                                    pull_request,
                                    stale,
                                    Dispatch::new(store, generation),
                                ) {
                                    swap_result = Err(err);
                                    break;
                                }
                            }
                            if swap_result.is_ok() {
                                swap_result = self.github.add_label(
                                    repository,
                                    pull_request,
                                    target_label,
                                    Dispatch::new(store, generation),
                                );
                            }
                            attempt.finish(store, swap_result.is_ok(), None)?;
                            swap_result?;
                        }
                    }
                    outcomes.push(QueueOutcome::Applied(action));
                }
            }
        }
        Ok(outcomes)
    }

    fn apply_host_pause(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'_>,
        url: &str,
        reason: &str,
        generation: i64,
    ) -> Result<bool, QueueControlError> {
        let attempt = QueueAttempt::begin(
            store,
            observation,
            ActionKind::PauseQueue,
            "queue",
            reason,
            "Mergify queue application",
            generation,
        )?;
        let result = self
            .write
            .put_pause(
                url,
                QUEUE_PAUSE_API_VERSION,
                &serde_json::json!({ "reason": reason }),
                Dispatch::new(store, generation),
            )
            .and_then(|reply| parse_queue_pause(&reply));
        let pause = match result {
            Ok(HostPause::Paused {
                reason: Some(actual),
                paused_at: Some(at),
            }) if actual == reason => Ok(Some(at)),
            Ok(_) => Ok(None),
            Err(error) => Err(error),
        };
        let confirmed = pause.as_ref().ok().and_then(|at| at.as_deref());
        attempt.finish(
            store,
            confirmed.is_some(),
            confirmed.map(|at| QueuePauseUpdate::Confirm {
                repository: observation.repository,
                reason,
                at,
            }),
        )?;
        Ok(pause?.is_some())
    }

    fn read_pause(&mut self, url: &str) -> Result<HostPause, TransportError> {
        parse_queue_pause(&self.read.get(url, QUEUE_PAUSE_API_VERSION)?)
    }
}

struct QueueAttempt(NewActionLogEntry);

impl QueueAttempt {
    fn begin(
        store: &mut SqliteStore,
        observation: QueueObservation<'_>,
        kind: ActionKind,
        subject: &str,
        effect: &str,
        account: &str,
        generation: i64,
    ) -> Result<Self, StoreError> {
        if store.is_automation_stopped()? || store.automation_generation()? != generation {
            return Err(StoreError::AutomationStopped);
        }
        let id = store.new_action_id()?;
        let payload = serde_json::json!({
            "kind": kind.as_str(), "repository": observation.repository, "subject": subject,
            "expected_revision": "queue observation", "effect": effect, "cost": "one host write",
        })
        .to_string();
        let state = ActionState::Sending.as_str().to_owned();
        let log = NewActionLogEntry {
            action_id: id.clone(),
            idempotency_key: id.clone(),
            event_kind: state.clone(),
            state: state.clone(),
            initiator: observation.actor.to_owned(),
            agent: None,
            executor: observation.actor.to_owned(),
            account: account.to_owned(),
            grant_id: None,
            detail: "queue send started".to_owned(),
            created_at_ms: observation.now_ms,
        };
        store.record_action_with_log(
            &NewAction {
                id: id.clone(),
                idempotency_key: id,
                action_class: kind.class().as_str().to_owned(),
                state,
                actor: observation.actor.to_owned(),
                account: log.account.clone(),
                grant_id: None,
                payload,
                outcome: None,
                created_at_ms: observation.now_ms,
                updated_at_ms: observation.now_ms,
            },
            &log,
        )?;
        Ok(Self(log))
    }

    fn finish(
        mut self,
        store: &mut SqliteStore,
        confirmed: bool,
        queue: Option<QueuePauseUpdate<'_>>,
    ) -> Result<(), StoreError> {
        let (state, detail) = if confirmed {
            (ActionState::Confirmed, "queue effect confirmed")
        } else {
            (ActionState::Unconfirmed, "queue effect unconfirmed")
        };
        self.0.state = state.as_str().to_owned();
        self.0.event_kind = self.0.state.clone();
        self.0.detail = detail.to_owned();
        match queue {
            Some(queue) => store.update_action_state_and_queue_pause(
                ActionState::Sending.as_str(),
                Some(detail),
                &self.0,
                queue,
            ),
            None => store.update_action_state(ActionState::Sending.as_str(), Some(detail), &self.0),
        }
    }
}

fn matching_pause(host: &HostPause, local: &PersistedQueuePause) -> Option<PauseOwner> {
    let HostPause::Paused {
        reason: Some(reason),
        paused_at: Some(at),
    } = host
    else {
        return None;
    };
    if reason != &local.reason
        || !local
            .host_paused_at
            .as_ref()
            .is_none_or(|expected| expected == at)
    {
        return None;
    }
    Some(if local.freeze_window_id.is_some() {
        PauseOwner::SupremalFreeze {
            deadline_ms: local.deadline_ms,
        }
    } else {
        PauseOwner::Supremal {
            deadline_ms: local.deadline_ms,
        }
    })
}

pub(crate) fn valid_repository(repository: &str) -> bool {
    let Some((owner, name)) = repository.split_once('/') else {
        return false;
    };
    (1..=40).contains(&owner.len())
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && (1..=100).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
