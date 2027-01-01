//! Drive a repository's queue from fresh host state and a trusted incident observation.

use forge_core::action::{ActionActors, ActionDenial, ActionKind, ActionState};
use forge_core::queue_control::{
    OperatorAttention, PauseOwner, QueueAction, QueueActionGrant, QueueDecision, QueueInput,
    QueuePolicy, RecognizedRepair, TRUNK_FIX_LABEL, TrunkIncident,
};
use forge_store::{
    NewAction, NewActionLogEntry, PersistedQueuePause, QueuePauseUpdate, SqliteStore, StoreError,
    sha256_hex,
};

use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    Dispatch, GitHubSubject,
};
use crate::ci_evidence::is_oid;
use crate::mergify::{
    HostPause, MergifyHttpTransport, MergifyQueuePauseTransport, QUEUE_PAUSE_API_VERSION,
    parse_queue_pause,
};
use crate::model::TransportError;

pub struct QueueController<R, W, G> {
    pub read: R,
    pub write: W,
    pub github: G,
    pub account: String,
    pub policy: QueuePolicy,
}

#[derive(Debug, Clone, Copy)]
pub struct QueueObservation<'a> {
    pub repository: &'a str,
    pub actor: &'a str,
    pub now_ms: i64,
    pub incident: TrunkIncident<'a>,
    pub repair: Option<RecognizedRepair<'a>>,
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
    Action(ActionError),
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

impl From<ActionError> for QueueControlError {
    fn from(err: ActionError) -> Self {
        match err {
            ActionError::Store(err) => Self::Store(err),
            ActionError::Transport(err) => Self::Host(err),
            other => Self::Action(other),
        }
    }
}

impl<R: MergifyHttpTransport, W: MergifyQueuePauseTransport, G: ActionTransport>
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
        } = observation;
        if !valid_repository(repository)
            || repair.is_some_and(|repair| repair.pull_request == 0 || !is_oid(repair.head_sha))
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
                            let attempt = QueueAttempt::begin(
                                store,
                                observation,
                                ActionKind::PauseQueue,
                                "queue",
                                &reason,
                                "Mergify queue application",
                                generation,
                            )?;
                            let result = self
                                .write
                                .put_pause(
                                    &url,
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
                                    repository,
                                    reason: &reason,
                                    at,
                                }),
                            )?;
                            if pause?.is_none() {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                        }
                        QueueAction::Resume => {
                            // Recheck after the label write: the operator may have
                            // replaced the pause while the repair was prioritized.
                            let current = self.read_pause(&url)?;
                            if current != remote {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                            if matches!(incident, TrunkIncident::Confirmed { .. })
                                && let Some(repair) = repair
                            {
                                let target = format!("pull/{}", repair.pull_request);
                                let live_revision =
                                    self.github.read_revision(repository, &target)?;
                                if live_revision != repair.head_sha {
                                    outcomes.push(QueueOutcome::AskOperator(
                                        OperatorAttention::RepairRevisionChanged,
                                    ));
                                    break;
                                }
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
                        QueueAction::LabelTrunkFix {
                            pull_request,
                            head_sha,
                        } => {
                            let idempotency_key = format!(
                                "queue-label:{repository}:pull/{pull_request}:{head_sha}:{TRUNK_FIX_LABEL}"
                            );
                            let preview = AddLabelAction {
                                repository: repository.to_owned(),
                                subject: GitHubSubject::PullRequest(pull_request),
                                label: TRUNK_FIX_LABEL.to_owned(),
                            }
                            .preview(
                                &self.account,
                                head_sha,
                                &idempotency_key,
                            );
                            let request = ActionRequest {
                                id: format!(
                                    "queue-label-{}",
                                    sha256_hex(idempotency_key.as_bytes())
                                ),
                                preview,
                                actors: ActionActors {
                                    initiator: actor.to_owned(),
                                    agent: None,
                                    executor: actor.to_owned(),
                                    account: self.account.clone(),
                                },
                                grant_id: grant
                                    .map(|g| g.id.to_owned())
                                    .filter(|id| !id.trim().is_empty()),
                                approval: None,
                            };
                            let record = ActionPipeline::new(store, &self.github).execute(
                                &request,
                                |_| {
                                    Ok(ActionConditions {
                                        now_ms,
                                        permission_allowed: true,
                                        policy_allowed: true,
                                    })
                                },
                            )?;
                            match ActionState::parse(&record.state) {
                                Some(ActionState::Confirmed) => {}
                                Some(ActionState::Superseded)
                                    if record.outcome.as_deref()
                                        == Some(ActionDenial::Revision.reason()) =>
                                {
                                    outcomes.push(QueueOutcome::AskOperator(
                                        OperatorAttention::RepairRevisionChanged,
                                    ));
                                    break;
                                }
                                _ => {
                                    outcomes.push(QueueOutcome::AskOperator(
                                        OperatorAttention::RepairLabelNotConfirmed,
                                    ));
                                    break;
                                }
                            }
                        }
                    }
                    outcomes.push(QueueOutcome::Applied(action));
                }
            }
        }
        Ok(outcomes)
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
    (reason == &local.reason
        && local
            .host_paused_at
            .as_ref()
            .is_none_or(|expected| expected == at))
    .then_some(PauseOwner::Supremal {
        deadline_ms: local.deadline_ms,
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
