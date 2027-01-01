//! Drive a repository's queue from fresh host state and a trusted incident observation.

use forge_core::action::{ActionKind, ActionState};
use forge_core::queue_control::{
    OperatorAttention, PauseOwner, QueueAction, QueueActionGrant, QueueDecision, QueueInput,
    QueuePolicy, RecognizedRepair, TRUNK_FIX_LABEL, TrunkIncident,
};
use forge_store::{
    NewAction, NewActionLogEntry, PersistedQueuePause, QueuePauseUpdate, SqliteStore, StoreError,
};

use crate::action::{
    ActionTransport, DequeuePullRequestAction, Dispatch, EnqueuePullRequestAction,
};
use crate::github::GitHubPrLabelTransport;
use crate::mergify::{
    HostPause, MergifyHttpTransport, MergifyQueuePauseTransport, QUEUE_PAUSE_API_VERSION,
    parse_queue_pause,
};
use crate::model::TransportError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendPauseState {
    Unsupported,
    Open,
    Paused {
        owner: PauseOwner,
        unconfirmed: bool,
    },
}

/// Provider-neutral queue control backend implemented by Mergify and GitHub
/// native merge queues.
pub trait QueueControlBackend {
    fn supports_pause(&self) -> bool {
        true
    }

    fn repair_action(&self, repair: RecognizedRepair) -> Option<QueueAction<'static>> {
        (!repair.has_priority_label).then_some(QueueAction::LabelTrunkFix {
            pull_request: repair.pull_request,
        })
    }

    fn observe_pause(
        &mut self,
        store: &mut SqliteStore,
        repository: &str,
    ) -> Result<BackendPauseState, QueueControlError>;

    fn apply_action<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        action: QueueAction<'a>,
        generation: i64,
    ) -> Result<Option<OperatorAttention>, QueueControlError>;
}

pub struct BackendQueueController<B> {
    pub backend: B,
    pub policy: QueuePolicy,
}

impl<B: QueueControlBackend> BackendQueueController<B> {
    pub fn new(backend: B, policy: QueuePolicy) -> Self {
        Self { backend, policy }
    }

    pub fn reconcile<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<Vec<QueueOutcome<'a>>, QueueControlError> {
        reconcile_with_backend(&mut self.backend, self.policy, store, observation, grant)
    }

    pub fn apply_action<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        action: QueueAction<'a>,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<QueueOutcome<'a>, QueueControlError> {
        apply_explicit_action(&mut self.backend, store, observation, action, grant)
    }

    pub fn enqueue_pull_request<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        pull_request: u64,
        jump: bool,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<QueueOutcome<'a>, QueueControlError> {
        self.apply_action(
            store,
            observation,
            QueueAction::EnqueuePullRequest { pull_request, jump },
            grant,
        )
    }

    pub fn dequeue_pull_request<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        pull_request: u64,
        grant: Option<QueueActionGrant<'_>>,
    ) -> Result<QueueOutcome<'a>, QueueControlError> {
        self.apply_action(
            store,
            observation,
            QueueAction::DequeuePullRequest { pull_request },
            grant,
        )
    }
}

pub struct MergifyQueueBackend<R, W, G> {
    pub read: R,
    pub write: W,
    pub github: G,
    last_remote_pause: Option<HostPause>,
    last_local_pause: Option<PersistedQueuePause>,
}

impl<R, W, G> MergifyQueueBackend<R, W, G> {
    pub fn new(read: R, write: W, github: G) -> Self {
        Self {
            read,
            write,
            github,
            last_remote_pause: None,
            last_local_pause: None,
        }
    }
}

impl<R: MergifyHttpTransport, W: MergifyQueuePauseTransport, G: GitHubPrLabelTransport>
    QueueControlBackend for MergifyQueueBackend<R, W, G>
{
    fn observe_pause(
        &mut self,
        store: &mut SqliteStore,
        repository: &str,
    ) -> Result<BackendPauseState, QueueControlError> {
        mergify_observe_pause(
            &mut self.read,
            &mut self.last_remote_pause,
            &mut self.last_local_pause,
            store,
            repository,
        )
    }

    fn apply_action<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        action: QueueAction<'a>,
        generation: i64,
    ) -> Result<Option<OperatorAttention>, QueueControlError> {
        mergify_apply_action(
            &mut self.read,
            &mut self.write,
            &mut self.github,
            self.last_remote_pause.as_ref(),
            self.last_local_pause.as_ref(),
            store,
            observation,
            action,
            generation,
        )
    }
}

pub struct GitHubNativeQueueBackend<T> {
    transport: T,
    account: String,
}

impl<T: ActionTransport> GitHubNativeQueueBackend<T> {
    pub fn new(transport: T, account: impl Into<String>) -> Self {
        Self {
            transport,
            account: account.into(),
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
}

impl<T: ActionTransport> QueueControlBackend for GitHubNativeQueueBackend<T> {
    fn supports_pause(&self) -> bool {
        false
    }

    fn repair_action(&self, repair: RecognizedRepair) -> Option<QueueAction<'static>> {
        (!repair.has_priority_label).then_some(QueueAction::EnqueuePullRequest {
            pull_request: repair.pull_request,
            jump: true,
        })
    }

    fn observe_pause(
        &mut self,
        _store: &mut SqliteStore,
        _repository: &str,
    ) -> Result<BackendPauseState, QueueControlError> {
        Ok(BackendPauseState::Unsupported)
    }

    fn apply_action<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        action: QueueAction<'a>,
        generation: i64,
    ) -> Result<Option<OperatorAttention>, QueueControlError> {
        let QueueObservation { repository, .. } = observation;
        match action {
            QueueAction::Pause { .. } | QueueAction::Resume => {
                Ok(Some(OperatorAttention::PauseUnsupportedByHost))
            }
            QueueAction::LabelTrunkFix { .. } => Err(QueueControlError::InvalidObservation),
            QueueAction::EnqueuePullRequest { pull_request, jump } => {
                if pull_request == 0 {
                    return Err(QueueControlError::InvalidObservation);
                }
                let subject = format!("pull/{pull_request}");
                let head_oid = self.transport.read_revision(repository, &subject)?;
                let idempotency_key = format!(
                    "queue-enqueue-{repository}-{pull_request}-{head_oid}-{}",
                    observation.now_ms
                );
                let preview = EnqueuePullRequestAction {
                    repository: repository.to_owned(),
                    pull_request,
                    jump,
                }
                .preview(&self.account, &head_oid, &idempotency_key);
                if !self.transport.permission_allowed(&preview)? {
                    return Err(TransportError::Failed(
                        "GitHub merge queue write permission denied".to_owned(),
                    )
                    .into());
                }
                let attempt = QueueAttempt::begin(
                    store,
                    observation,
                    ActionKind::EnqueuePullRequest,
                    &subject,
                    &preview.effect,
                    &self.account,
                    generation,
                )?;
                let send_result = self
                    .transport
                    .send(&preview, Dispatch::new(store, generation));
                let confirmed = match &send_result {
                    Ok(_) => self
                        .transport
                        .read_effect_applied(&preview)
                        .unwrap_or(false),
                    Err(_) => false,
                };
                attempt.finish(store, confirmed, None)?;
                send_result?;
                if !confirmed {
                    return Err(TransportError::Failed(
                        "GitHub merge queue enqueue was not confirmed by read-back".to_owned(),
                    )
                    .into());
                }
                Ok(None)
            }
            QueueAction::DequeuePullRequest { pull_request } => {
                if pull_request == 0 {
                    return Err(QueueControlError::InvalidObservation);
                }
                let subject = format!("pull/{pull_request}");
                let head_oid = self.transport.read_revision(repository, &subject)?;
                let idempotency_key = format!(
                    "queue-dequeue-{repository}-{pull_request}-{head_oid}-{}",
                    observation.now_ms
                );
                let preview = DequeuePullRequestAction {
                    repository: repository.to_owned(),
                    pull_request,
                }
                .preview(&self.account, &head_oid, &idempotency_key);
                if !self.transport.permission_allowed(&preview)? {
                    return Err(TransportError::Failed(
                        "GitHub merge queue write permission denied".to_owned(),
                    )
                    .into());
                }
                let attempt = QueueAttempt::begin(
                    store,
                    observation,
                    ActionKind::DequeuePullRequest,
                    &subject,
                    &preview.effect,
                    &self.account,
                    generation,
                )?;
                let send_result = self
                    .transport
                    .send(&preview, Dispatch::new(store, generation));
                let confirmed = match &send_result {
                    Ok(_) => self
                        .transport
                        .read_effect_applied(&preview)
                        .unwrap_or(false),
                    Err(_) => false,
                };
                attempt.finish(store, confirmed, None)?;
                send_result?;
                if !confirmed {
                    return Err(TransportError::Failed(
                        "GitHub merge queue dequeue was not confirmed by read-back".to_owned(),
                    )
                    .into());
                }
                Ok(None)
            }
        }
    }
}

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

struct MergifyRefBackend<'b, R, W, G> {
    read: &'b mut R,
    write: &'b mut W,
    github: &'b mut G,
    last_remote_pause: Option<HostPause>,
    last_local_pause: Option<PersistedQueuePause>,
}

impl<R: MergifyHttpTransport, W: MergifyQueuePauseTransport, G: GitHubPrLabelTransport>
    QueueControlBackend for MergifyRefBackend<'_, R, W, G>
{
    fn observe_pause(
        &mut self,
        store: &mut SqliteStore,
        repository: &str,
    ) -> Result<BackendPauseState, QueueControlError> {
        mergify_observe_pause(
            self.read,
            &mut self.last_remote_pause,
            &mut self.last_local_pause,
            store,
            repository,
        )
    }

    fn apply_action<'a>(
        &mut self,
        store: &mut SqliteStore,
        observation: QueueObservation<'a>,
        action: QueueAction<'a>,
        generation: i64,
    ) -> Result<Option<OperatorAttention>, QueueControlError> {
        mergify_apply_action(
            self.read,
            self.write,
            self.github,
            self.last_remote_pause.as_ref(),
            self.last_local_pause.as_ref(),
            store,
            observation,
            action,
            generation,
        )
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
        let mut backend = MergifyRefBackend {
            read: &mut self.read,
            write: &mut self.write,
            github: &mut self.github,
            last_remote_pause: None,
            last_local_pause: None,
        };
        reconcile_with_backend(&mut backend, self.policy, store, observation, grant)
    }
}

fn reconcile_with_backend<'a, B: QueueControlBackend>(
    backend: &mut B,
    policy: QueuePolicy,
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
    let generation = store.automation_generation()?;
    if store.is_automation_stopped()? {
        return Err(StoreError::AutomationStopped.into());
    }
    let grant = grant.filter(|grant| grant.automation_generation == generation);
    let pause_state = backend.observe_pause(store, repository)?;
    let (pause, unconfirmed_pause) = match pause_state {
        BackendPauseState::Unsupported | BackendPauseState::Open => (None, false),
        BackendPauseState::Paused { owner, unconfirmed } => (Some(owner), unconfirmed),
    };
    let decisions = policy.decide(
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
    if unconfirmed_pause {
        outcomes.push(QueueOutcome::AskOperator(
            OperatorAttention::PauseStateUnconfirmed,
        ));
    }
    for decision in decisions {
        let decision = match decision {
            QueueDecision::Recommended(QueueAction::LabelTrunkFix { .. })
            | QueueDecision::Granted(QueueAction::LabelTrunkFix { .. }) => {
                let Some(repair) = repair else {
                    continue;
                };
                let Some(action) = backend.repair_action(repair) else {
                    continue;
                };
                if grant.is_some_and(|g| g.allows(repository, actor, now_ms, action)) {
                    QueueDecision::Granted(action)
                } else {
                    QueueDecision::Recommended(action)
                }
            }
            QueueDecision::Recommended(QueueAction::Pause { .. } | QueueAction::Resume)
            | QueueDecision::Granted(QueueAction::Pause { .. } | QueueAction::Resume)
                if !backend.supports_pause() =>
            {
                QueueDecision::AskOperator(OperatorAttention::PauseUnsupportedByHost)
            }
            other => other,
        };
        match decision {
            QueueDecision::Recommended(action) => {
                outcomes.push(QueueOutcome::Recommended(action));
            }
            QueueDecision::AskOperator(attention) => {
                outcomes.push(QueueOutcome::AskOperator(attention));
            }
            QueueDecision::Granted(action) => {
                if let Some(attention) =
                    backend.apply_action(store, observation, action, generation)?
                {
                    outcomes.push(QueueOutcome::AskOperator(attention));
                    break;
                }
                outcomes.push(QueueOutcome::Applied(action));
            }
        }
    }
    Ok(outcomes)
}

fn apply_explicit_action<'a, B: QueueControlBackend>(
    backend: &mut B,
    store: &mut SqliteStore,
    observation: QueueObservation<'a>,
    action: QueueAction<'a>,
    grant: Option<QueueActionGrant<'_>>,
) -> Result<QueueOutcome<'a>, QueueControlError> {
    let QueueObservation {
        repository,
        actor,
        now_ms,
        ..
    } = observation;
    if !valid_repository(repository) {
        return Err(QueueControlError::InvalidObservation);
    }
    let generation = store.automation_generation()?;
    if store.is_automation_stopped()? {
        return Err(StoreError::AutomationStopped.into());
    }
    if matches!(action, QueueAction::Pause { .. } | QueueAction::Resume)
        && !backend.supports_pause()
    {
        return Ok(QueueOutcome::AskOperator(
            OperatorAttention::PauseUnsupportedByHost,
        ));
    }
    let allowed = grant
        .filter(|grant| grant.automation_generation == generation)
        .is_some_and(|grant| grant.allows(repository, actor, now_ms, action));
    if !allowed {
        return Ok(QueueOutcome::Recommended(action));
    }
    if let Some(attention) = backend.apply_action(store, observation, action, generation)? {
        return Ok(QueueOutcome::AskOperator(attention));
    }
    Ok(QueueOutcome::Applied(action))
}

fn mergify_observe_pause<R: MergifyHttpTransport>(
    read: &mut R,
    last_remote_pause: &mut Option<HostPause>,
    last_local_pause: &mut Option<PersistedQueuePause>,
    store: &mut SqliteStore,
    repository: &str,
) -> Result<BackendPauseState, QueueControlError> {
    let url = format!("https://api.mergify.com/v1/repos/{repository}/merge-queue/pause");
    let persisted = store.queue_pause(repository)?;
    let remote = parse_queue_pause(&read.get(&url, QUEUE_PAUSE_API_VERSION)?)?;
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
    let unconfirmed =
        local.is_some_and(|p| p.host_paused_at.is_none()) && pause == Some(PauseOwner::Human);
    *last_remote_pause = Some(remote);
    *last_local_pause = persisted;
    Ok(match pause {
        None => BackendPauseState::Open,
        Some(owner) => BackendPauseState::Paused { owner, unconfirmed },
    })
}

#[allow(clippy::too_many_arguments)]
fn mergify_apply_action<'a, R, W, G>(
    read: &mut R,
    write: &mut W,
    github: &mut G,
    last_remote_pause: Option<&HostPause>,
    last_local_pause: Option<&PersistedQueuePause>,
    store: &mut SqliteStore,
    observation: QueueObservation<'a>,
    action: QueueAction<'a>,
    generation: i64,
) -> Result<Option<OperatorAttention>, QueueControlError>
where
    R: MergifyHttpTransport,
    W: MergifyQueuePauseTransport,
    G: GitHubPrLabelTransport,
{
    let repository = observation.repository;
    let url = format!("https://api.mergify.com/v1/repos/{repository}/merge-queue/pause");
    match action {
        QueueAction::Pause {
            reason,
            deadline_ms,
        } => {
            let reason = store.record_queue_pause(repository, reason, deadline_ms)?;
            let attempt = QueueAttempt::begin(
                store,
                observation,
                ActionKind::PauseQueue,
                "queue",
                &reason,
                "Mergify queue application",
                generation,
            )?;
            let result = write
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
                return Ok(Some(OperatorAttention::PauseStateUnconfirmed));
            }
            Ok(None)
        }
        QueueAction::Resume => {
            // Recheck after the label write: the operator may have
            // replaced the pause while the repair was prioritized.
            let current = parse_queue_pause(&read.get(&url, QUEUE_PAUSE_API_VERSION)?)?;
            if last_remote_pause.is_some_and(|remote| current != *remote) {
                return Ok(Some(OperatorAttention::PauseStateUnconfirmed));
            }
            let reason = &last_local_pause
                .expect("a Supremal pause has local ownership")
                .reason;
            let attempt = QueueAttempt::begin(
                store,
                observation,
                ActionKind::ResumeQueue,
                "queue",
                reason,
                "Mergify queue application",
                generation,
            )?;
            let result = write
                .delete_pause(
                    &url,
                    QUEUE_PAUSE_API_VERSION,
                    Dispatch::new(store, generation),
                )
                .and_then(|()| parse_queue_pause(&read.get(&url, QUEUE_PAUSE_API_VERSION)?));
            let confirmed = matches!(result, Ok(HostPause::Open));
            attempt.finish(
                store,
                confirmed,
                confirmed.then_some(QueuePauseUpdate::Clear { repository, reason }),
            )?;
            if result? != HostPause::Open {
                return Ok(Some(OperatorAttention::PauseStateUnconfirmed));
            }
            Ok(None)
        }
        QueueAction::LabelTrunkFix { pull_request } => {
            github.authorize_for_store(store, repository)?;
            let attempt = QueueAttempt::begin(
                store,
                observation,
                ActionKind::AddLabel,
                &format!("pull/{pull_request}"),
                TRUNK_FIX_LABEL,
                &github.account(),
                generation,
            )?;
            let result = github.add_label(
                repository,
                pull_request,
                TRUNK_FIX_LABEL,
                Dispatch::new(store, generation),
            );
            attempt.finish(store, result.is_ok(), None)?;
            result?;
            Ok(None)
        }
        QueueAction::EnqueuePullRequest { .. } | QueueAction::DequeuePullRequest { .. } => {
            Err(QueueControlError::InvalidObservation)
        }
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
