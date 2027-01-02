//! Drive a repository's queue from fresh host state and a trusted incident observation.

use forge_core::action::{
    ActionClass, ActionKind, ActionState, ActorRole, Grant, validate_grant_create,
};
use forge_core::queue_control::{
    DequeuedCandidate, OperatorAttention, PauseOwner, QueueAction, QueueActionGrant,
    QueueActionKind, QueueDecision, QueueInput, QueuePolicy, REQUEUE_COMMAND, RecognizedRepair,
    TRUNK_FIX_LABEL, TrunkFixCandidate, TrunkIncident, is_github_actions_bot_identity,
};
use forge_store::{
    GrantRecord, NewAction, NewActionLogEntry, PersistedQueuePause, QueuePauseUpdate, SqliteStore,
    StoreError,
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
    pub trunk_fix_candidates: &'a [TrunkFixCandidate<'a>],
    pub failing_checks: &'a [&'a str],
    pub dequeued_candidates: &'a [DequeuedCandidate<'a>],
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

/// Owned queue grant resolved from SQLite `action_grants` with rate-limit verification.
#[derive(Debug, Clone)]
pub struct ResolvedQueueGrant {
    pub id: String,
    pub automation_generation: i64,
    pub repository: String,
    pub actor: String,
    pub kinds: Vec<QueueActionKind>,
    pub expires_at_ms: i64,
    pub remaining_budget: u64,
}

impl ResolvedQueueGrant {
    pub fn as_grant(&self) -> QueueActionGrant<'_> {
        QueueActionGrant {
            automation_generation: self.automation_generation,
            repository: &self.repository,
            actor: &self.actor,
            kinds: &self.kinds,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

/// Resolve and validate a human-issued A1 `Grant` from SQLite for queue reconciliation.
pub fn resolve_queue_grant(
    store: &SqliteStore,
    grant_id: &str,
    actor: &str,
    repository: &str,
    now_ms: i64,
) -> Result<Option<ResolvedQueueGrant>, StoreError> {
    let Some(record) = store.get_grant(grant_id)? else {
        return Ok(None);
    };
    let Some(grant) = parse_grant_record(&record) else {
        return Ok(None);
    };
    if validate_grant_create(&grant).is_err()
        || grant.actor != actor
        || !grant.repository.eq_ignore_ascii_case(repository)
        || grant.expires_at_ms <= now_ms
        || grant.max_class < ActionClass::A1
    {
        return Ok(None);
    }
    let recent = store
        .count_grant_actions_since(&grant.id, now_ms.saturating_sub(grant.rate_limit_window_ms))?;
    let limit = u64::from(grant.rate_limit_count);
    if recent >= limit {
        return Ok(None);
    }
    let kinds: Vec<QueueActionKind> = grant
        .kinds
        .iter()
        .filter_map(|kind| QueueActionKind::from_action_kind(*kind))
        .collect();
    if kinds.is_empty() {
        return Ok(None);
    }
    let generation = store.automation_generation()?;
    Ok(Some(ResolvedQueueGrant {
        id: grant.id,
        automation_generation: generation,
        repository: grant.repository,
        actor: grant.actor,
        kinds,
        expires_at_ms: grant.expires_at_ms,
        remaining_budget: limit - recent,
    }))
}

fn parse_grant_record(record: &GrantRecord) -> Option<Grant> {
    let max_class = ActionClass::parse(&record.max_class)?;
    let kinds = record
        .kinds
        .split(',')
        .map(ActionKind::parse)
        .collect::<Option<Vec<_>>>()?;
    Some(Grant {
        id: record.id.clone(),
        actor: record.actor.clone(),
        repository: record.repository.clone(),
        max_class,
        kinds,
        expires_at_ms: record.expires_at_ms,
        rate_limit_count: record.rate_limit_count,
        rate_limit_window_ms: record.rate_limit_window_ms,
        issued_by: record.issued_by.clone(),
        issued_by_role: ActorRole::Human,
    })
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
            trunk_fix_candidates,
            failing_checks,
            dequeued_candidates,
        } = observation;
        if !valid_repository(repository) || repair.is_some_and(|repair| repair.pull_request == 0) {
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
        let supremal_labels: Vec<u64> = store
            .list_trunk_fix_labels(repository)?
            .into_iter()
            .map(|row| row.pull_request)
            .collect();
        let hydrated_dequeued: Vec<DequeuedCandidate<'a>> = dequeued_candidates
            .iter()
            .map(|candidate| {
                let persisted_attempts = store
                    .requeue_attempt(repository, candidate.pull_request, candidate.head_sha)?
                    .map_or(0, |row| row.attempts);
                Ok(DequeuedCandidate {
                    prior_attempts_for_sha: candidate
                        .prior_attempts_for_sha
                        .max(persisted_attempts),
                    ..*candidate
                })
            })
            .collect::<Result<_, StoreError>>()?;
        let decisions = self.policy.decide(
            QueueInput {
                repository,
                actor,
                now_ms,
                incident,
                repair,
                pause,
                supremal_trunk_fix_labels: &supremal_labels,
                trunk_fix_candidates,
                failing_checks,
                dequeued_candidates: &hydrated_dequeued,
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
                            let head_sha = trunk_fix_candidates
                                .iter()
                                .find(|c| c.pull_request == pull_request)
                                .map_or("", |c| c.head_sha);
                            store.record_trunk_fix_label(
                                repository,
                                pull_request,
                                head_sha,
                                now_ms,
                            )?;
                        }
                        QueueAction::RemoveTrunkFixLabel { pull_request } => {
                            self.github.authorize_for_store(store, repository)?;
                            let attempt = QueueAttempt::begin(
                                store,
                                observation,
                                ActionKind::RemoveLabel,
                                &format!("pull/{pull_request}"),
                                TRUNK_FIX_LABEL,
                                &self.github.account(),
                                generation,
                            )?;
                            let result = self.github.remove_label(
                                repository,
                                pull_request,
                                TRUNK_FIX_LABEL,
                                Dispatch::new(store, generation),
                            );
                            attempt.finish(store, result.is_ok(), None)?;
                            result?;
                            store.remove_trunk_fix_label(repository, pull_request)?;
                        }
                        QueueAction::RequeuePullRequest {
                            pull_request,
                            head_sha,
                            unproven_stacked_batch,
                        } => {
                            if self.github.is_github_actions_bot()
                                || is_github_actions_bot_identity(&self.github.account())
                                || is_github_actions_bot_identity(actor)
                            {
                                return Err(TransportError::Failed(
                                    "requeue commands require a non-github-actions[bot] account"
                                        .to_owned(),
                                )
                                .into());
                            }
                            self.github.authorize_for_store(store, repository)?;
                            let attempt = QueueAttempt::begin(
                                store,
                                observation,
                                ActionKind::RequeuePullRequest,
                                &format!("pull/{pull_request}"),
                                REQUEUE_COMMAND,
                                &self.github.account(),
                                generation,
                            )?;
                            let result = self.github.requeue_pull_request(
                                repository,
                                pull_request,
                                REQUEUE_COMMAND,
                                Dispatch::new(store, generation),
                            );
                            attempt.finish(store, result.is_ok(), None)?;
                            result?;
                            store.record_requeue_attempt(
                                repository,
                                pull_request,
                                head_sha,
                                now_ms,
                                unproven_stacked_batch,
                            )?;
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
