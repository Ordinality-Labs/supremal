//! Drive a repository's queue from fresh host state and a trusted incident observation.

use forge_core::queue_control::{
    OperatorAttention, PauseOwner, QueueAction, QueueActionGrant, QueueDecision, QueueInput,
    QueuePolicy, RecognizedRepair, TRUNK_FIX_LABEL, TrunkIncident,
};
use forge_store::{PersistedQueuePause, SqliteStore, StoreError};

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
        } = observation;
        if !valid_repository(repository) || repair.is_some_and(|repair| repair.pull_request == 0) {
            return Err(QueueControlError::InvalidObservation);
        }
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
                            let reply = self.write.put_pause(
                                &url,
                                QUEUE_PAUSE_API_VERSION,
                                &serde_json::json!({ "reason": reason }),
                            )?;
                            let HostPause::Paused {
                                reason: Some(actual),
                                paused_at: Some(at),
                            } = parse_queue_pause(&reply)?
                            else {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            };
                            if actual != reason {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                            store.confirm_queue_pause(repository, &at)?;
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
                            self.write.delete_pause(&url, QUEUE_PAUSE_API_VERSION)?;
                            if self.read_pause(&url)? != HostPause::Open {
                                outcomes.push(QueueOutcome::AskOperator(
                                    OperatorAttention::PauseStateUnconfirmed,
                                ));
                                break;
                            }
                            store.clear_queue_pause(repository)?;
                        }
                        QueueAction::LabelTrunkFix { pull_request } => {
                            self.github
                                .add_label(repository, pull_request, TRUNK_FIX_LABEL)?;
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

fn valid_repository(repository: &str) -> bool {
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
