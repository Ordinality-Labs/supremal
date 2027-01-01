//! Durable authorization, execution, and read-back of host actions.

mod github;

use std::fmt;
use std::io::Read;
use std::process::{Child, ExitStatus};
use std::time::Duration;

use forge_core::action::{
    ActionActors, ActionClass, ActionDenial, ActionKind, ActionPreview, ActionState, ActionTarget,
    ActorRole, Authorization, AuthorizationCheck, Grant, GrantError, HumanApproval,
    authorize_and_recheck, validate_grant_create, validate_grant_renew, validate_grant_widen,
};
use forge_store::{
    ActionRecord, GrantRecord, NewAction, NewActionLogEntry, SqliteStore, StoreError,
};

use crate::TransportError;

pub use github::{AddLabelAction, GhCliActionTransport, GitHubRefresh, GitHubSubject};

#[cfg(test)]
mod stop_tests;

/// A transport must use this at the actual local handoff, not during preparation
/// or while waiting for the response.
pub struct Dispatch<'a> {
    store: &'a SqliteStore,
    generation: i64,
}

impl<'a> Dispatch<'a> {
    pub(crate) fn new(store: &'a SqliteStore, generation: i64) -> Self {
        Self { store, generation }
    }

    pub fn start<T>(
        &self,
        initiate: impl FnOnce() -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        let _fence = self
            .store
            .automation_fence(self.generation)
            .map_err(|error| TransportError::Failed(error.to_string()))?;
        initiate()
    }

    #[allow(clippy::disallowed_methods)]
    pub(crate) fn wait_for_child(
        &self,
        mut child: Child,
    ) -> Result<(ExitStatus, Vec<u8>), TransportError> {
        let error = || TransportError::Failed("dispatched request outcome unconfirmed".to_owned());
        let stdout = child.stdout.take();
        std::thread::scope(|scope| {
            let read = scope.spawn(move || {
                let mut bytes = Vec::new();
                if let Some(mut stdout) = stdout {
                    stdout.read_to_end(&mut bytes)?;
                }
                Ok::<_, std::io::Error>(bytes)
            });
            let status = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break Ok(status),
                    Ok(None)
                        if matches!(self.store.is_automation_stopped(), Ok(false))
                            && matches!(self.store.automation_generation(), Ok(generation) if generation == self.generation) =>
                        {}
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break Err(error());
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }?;
            let bytes = read.join().map_err(|_| error())?.map_err(|_| error())?;
            Ok((status, bytes))
        })
    }
}

pub trait ActionTransport {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError>;

    /// False means the effect is known not to have happened, or repeating it is
    /// safe at the host. Return an error if the outcome cannot be established.
    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError>;

    /// Execute exactly the previewed effect. A0 actions must not mutate the host.
    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError>;

    /// Additional provider permission checks where the host exposes them.
    fn permission_allowed(&self, _preview: &ActionPreview) -> Result<bool, TransportError> {
        Ok(true)
    }
}

pub struct ActionRequest {
    pub id: String,
    pub preview: ActionPreview,
    pub actors: ActionActors,
    pub grant_id: Option<String>,
    pub approval: Option<HumanApproval>,
}

impl ActionRequest {
    pub fn matches_record(&self, record: &ActionRecord) -> bool {
        record.id == self.id
            && record.idempotency_key == self.preview.idempotency_key
            && record.payload == intent_payload(self)
            && record.grant_id == self.grant_id
    }
}

/// Conditions are supplied by the trusted caller at each check, not snapshotted
/// in the request. A failure to read them must fail closed.
pub struct ActionConditions {
    pub now_ms: i64,
    pub permission_allowed: bool,
    pub policy_allowed: bool,
}

#[derive(Debug)]
pub enum ActionError {
    Store(StoreError),
    Transport(TransportError),
    Grant(GrantError),
    Invalid(&'static str),
}

impl fmt::Display for ActionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => error.fmt(f),
            Self::Transport(error) => error.fmt(f),
            Self::Grant(error) => write!(f, "grant rejected: {error:?}"),
            Self::Invalid(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for ActionError {}

impl From<StoreError> for ActionError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

impl From<TransportError> for ActionError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<GrantError> for ActionError {
    fn from(value: GrantError) -> Self {
        Self::Grant(value)
    }
}

pub struct ActionPipeline<'a, T: ?Sized> {
    store: &'a mut SqliteStore,
    transport: &'a T,
}

impl<'a, T: ActionTransport + ?Sized> ActionPipeline<'a, T> {
    pub fn new(store: &'a mut SqliteStore, transport: &'a T) -> Self {
        Self { store, transport }
    }

    pub fn create_grant(&mut self, grant: &Grant, now_ms: i64) -> Result<(), ActionError> {
        let generation = self.store.automation_generation()?;
        validate_grant_create(grant)?;
        if grant.expires_at_ms <= now_ms || self.store.get_grant(&grant.id)?.is_some() {
            return Err(ActionError::Invalid("grant is expired or already exists"));
        }
        Ok(self
            .store
            .save_grant_for_generation(&grant_record(grant, now_ms), generation)?)
    }

    pub fn widen_grant(&mut self, role: ActorRole, replacement: &Grant) -> Result<(), ActionError> {
        let generation = self.store.automation_generation()?;
        validate_grant_widen(role, replacement)?;
        let existing = self
            .store
            .get_grant(&replacement.id)?
            .ok_or(ActionError::Invalid("unknown grant"))?;
        if replacement.actor != existing.actor || replacement.repository != existing.repository {
            return Err(ActionError::Invalid(
                "grant actor and repository cannot change",
            ));
        }
        Ok(self.store.save_grant_for_generation(
            &grant_record(replacement, existing.created_at_ms),
            generation,
        )?)
    }

    pub fn renew_grant(
        &mut self,
        role: ActorRole,
        id: &str,
        expires_at_ms: i64,
    ) -> Result<(), ActionError> {
        let generation = self.store.automation_generation()?;
        validate_grant_renew(role)?;
        let mut record = self
            .store
            .get_grant(id)?
            .ok_or(ActionError::Invalid("unknown grant"))?;
        if expires_at_ms <= record.expires_at_ms {
            return Err(ActionError::Invalid("renewal must extend the grant expiry"));
        }
        record.expires_at_ms = expires_at_ms;
        Ok(self.store.save_grant_for_generation(&record, generation)?)
    }

    pub fn execute(
        &mut self,
        request: &ActionRequest,
        mut conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        let generation = self.store.automation_generation()?;
        if self.store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let preview = &request.preview;
        let payload = intent_payload(request);
        let mut state = if let Some(existing) = self
            .store
            .get_action_by_idempotency_key(&preview.idempotency_key)?
        {
            if !request.matches_record(&existing) {
                return Err(ActionError::Invalid(
                    "idempotency key belongs to a different intent",
                ));
            }
            ActionState::parse(&existing.state)
                .ok_or(ActionError::Invalid("unknown stored action state"))?
        } else {
            let now = conditions(preview)?.now_ms;
            if self.store.is_automation_stopped()?
                || self.store.automation_generation()? != generation
            {
                return Err(StoreError::AutomationStopped.into());
            }
            let log = event(request, ActionState::Drafted, "intent", &payload, now);
            self.store.record_action_with_log(
                &NewAction {
                    id: request.id.clone(),
                    idempotency_key: preview.idempotency_key.clone(),
                    action_class: preview.action_class.as_str().to_owned(),
                    state: ActionState::Drafted.as_str().to_owned(),
                    actor: request.actors.requesting_actor().to_owned(),
                    account: request.actors.account.clone(),
                    grant_id: request.grant_id.clone(),
                    payload: payload.clone(),
                    outcome: None,
                    created_at_ms: now,
                    updated_at_ms: now,
                },
                &log,
            )?;
            ActionState::Drafted
        };

        loop {
            if self.store.is_automation_stopped()?
                || self.store.automation_generation()? != generation
            {
                break;
            }
            let (next, detail, now) = match state {
                ActionState::Drafted => (
                    ActionState::Previewed,
                    "preview recorded".to_owned(),
                    conditions(preview)?.now_ms,
                ),
                ActionState::Previewed => {
                    let live = conditions(preview)?;
                    match self.authorize(request, &live, None)? {
                        Authorization::Allowed => (
                            ActionState::Approved,
                            "authorization recorded".to_owned(),
                            live.now_ms,
                        ),
                        Authorization::Refused(reason) => (
                            ActionState::Refused,
                            reason.reason().to_owned(),
                            live.now_ms,
                        ),
                        Authorization::Superseded(_) => unreachable!(),
                    }
                }
                ActionState::Approved | ActionState::NotSent => {
                    if state == ActionState::NotSent && !self.can_retry(request)? {
                        break;
                    }
                    if !self.transport.permission_allowed(preview)? {
                        self.transition(
                            request,
                            state,
                            ActionState::Superseded,
                            ActionDenial::Permission.reason(),
                            conditions(preview)?.now_ms,
                        )?;
                        break;
                    }
                    let revision = self
                        .transport
                        .read_revision(&preview.target.repository, &preview.target.subject)?;
                    let live = conditions(preview)?;
                    match self.authorize(request, &live, Some(&revision))? {
                        Authorization::Allowed => {
                            self.transition(
                                request,
                                state,
                                ActionState::Sending,
                                "send started",
                                live.now_ms,
                            )?;
                            // Once Sending is durable, a crash or error must go through read-back.
                            let (next, detail) = match self
                                .transport
                                .send(preview, Dispatch::new(self.store, generation))
                            {
                                Ok(outcome) => (ActionState::Confirmed, outcome),
                                Err(error) => (ActionState::Unconfirmed, error.to_string()),
                            };
                            self.transition(
                                request,
                                ActionState::Sending,
                                next,
                                &detail,
                                live.now_ms,
                            )?;
                            state = next;
                            continue;
                        }
                        Authorization::Superseded(reason) => (
                            ActionState::Superseded,
                            reason.reason().to_owned(),
                            live.now_ms,
                        ),
                        Authorization::Refused(_) => unreachable!(),
                    }
                }
                ActionState::Sending => (
                    ActionState::Unconfirmed,
                    "send interrupted".to_owned(),
                    conditions(preview)?.now_ms,
                ),
                ActionState::Unconfirmed => {
                    let now = conditions(preview)?.now_ms;
                    match self.recover(request, now)? {
                        Some((next, detail)) => (next, detail.to_owned(), now),
                        None => break,
                    }
                }
                ActionState::Confirmed | ActionState::Superseded | ActionState::Refused => break,
            };
            self.transition(request, state, next, &detail, now)?;
            state = next;
        }

        self.store
            .get_action(&request.id)?
            .ok_or(ActionError::Invalid("missing action"))
    }

    /// Reconcile any actions left in `Sending` or `Unconfirmed` state by
    /// transitioning `Sending` rows to `Unconfirmed` and performing host
    /// read-back via [`ActionTransport::read_effect_applied`].
    ///
    /// Fails closed when automation is stopped or when host read-back returns
    /// an error.
    pub fn reconcile_stuck(&mut self, now_ms: i64) -> Result<Vec<ActionRecord>, ActionError> {
        let generation = self.store.automation_generation()?;
        if self.store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let stuck = self.store.list_stuck_actions()?;
        let mut reconciled = Vec::with_capacity(stuck.len());
        for record in stuck {
            if self.store.is_automation_stopped()?
                || self.store.automation_generation()? != generation
            {
                break;
            }
            let Some(mut state) = ActionState::parse(&record.state) else {
                continue;
            };
            if !matches!(state, ActionState::Sending | ActionState::Unconfirmed) {
                continue;
            }
            let actors = actors_from_record(&record);
            if state == ActionState::Sending {
                let entry = log_entry_for_record(
                    &record,
                    &actors,
                    ActionState::Unconfirmed,
                    ActionState::Unconfirmed.as_str(),
                    "send interrupted",
                    now_ms,
                );
                self.store.update_action_state(
                    ActionState::Sending.as_str(),
                    Some("send interrupted"),
                    &entry,
                )?;
                state = ActionState::Unconfirmed;
            }
            let Some(preview) = preview_from_record(&record) else {
                let entry = log_entry_for_record(
                    &record,
                    &actors,
                    ActionState::Unconfirmed,
                    "read_back_failed",
                    "unparseable action payload",
                    now_ms,
                );
                self.store.append_action_log(&entry)?;
                if let Some(updated) = self.store.get_action(&record.id)? {
                    reconciled.push(updated);
                }
                continue;
            };
            match self.transport.read_effect_applied(&preview) {
                Ok(true) => {
                    let detail = "effect confirmed by read-back";
                    let entry = log_entry_for_record(
                        &record,
                        &actors,
                        ActionState::Confirmed,
                        ActionState::Confirmed.as_str(),
                        detail,
                        now_ms,
                    );
                    self.store
                        .update_action_state(state.as_str(), Some(detail), &entry)?;
                }
                Ok(false) => {
                    let detail = "effect absent on read-back";
                    let entry = log_entry_for_record(
                        &record,
                        &actors,
                        ActionState::NotSent,
                        ActionState::NotSent.as_str(),
                        detail,
                        now_ms,
                    );
                    self.store
                        .update_action_state(state.as_str(), Some(detail), &entry)?;
                }
                Err(error) => {
                    let entry = log_entry_for_record(
                        &record,
                        &actors,
                        ActionState::Unconfirmed,
                        "read_back_failed",
                        &error.to_string(),
                        now_ms,
                    );
                    self.store.append_action_log(&entry)?;
                }
            }
            if let Some(updated) = self.store.get_action(&record.id)? {
                reconciled.push(updated);
            }
        }
        Ok(reconciled)
    }

    fn authorize(
        &self,
        request: &ActionRequest,
        conditions: &ActionConditions,
        revision: Option<&str>,
    ) -> Result<Authorization, ActionError> {
        let grant = request
            .grant_id
            .as_deref()
            .map(|id| self.store.get_grant(id))
            .transpose()?
            .flatten()
            .map(parse_grant)
            .transpose()?;
        let recent_grant_actions = match &grant {
            Some(grant) => self.store.count_grant_actions_since(
                &grant.id,
                conditions.now_ms.saturating_sub(grant.rate_limit_window_ms),
            )?,
            None => 0,
        };
        Ok(authorize_and_recheck(
            &AuthorizationCheck {
                automation_stopped: self.store.is_automation_stopped()?,
                preview: &request.preview,
                actors: &request.actors,
                grant: grant.as_ref(),
                approval: request.approval.as_ref(),
                now_ms: conditions.now_ms,
                recent_grant_actions,
                permission_allowed: conditions.permission_allowed,
                policy_allowed: conditions.policy_allowed,
            },
            revision,
        ))
    }

    fn can_retry(&self, request: &ActionRequest) -> Result<bool, ActionError> {
        let log = self.store.list_action_log(&request.id)?;
        Ok(!log
            .iter()
            .any(|log| log.entry.event_kind == "automation_stopped")
            && log
                .iter()
                .filter(|log| log.entry.state == ActionState::Sending.as_str())
                .count()
                < 2)
    }

    fn recover(
        &mut self,
        request: &ActionRequest,
        now: i64,
    ) -> Result<Option<(ActionState, &'static str)>, ActionError> {
        match self.transport.read_effect_applied(&request.preview) {
            Ok(true) => Ok(Some((
                ActionState::Confirmed,
                "effect confirmed by read-back",
            ))),
            Ok(false) => Ok(Some((ActionState::NotSent, "effect absent on read-back"))),
            Err(error) => {
                self.store.append_action_log(&event(
                    request,
                    ActionState::Unconfirmed,
                    "read_back_failed",
                    &error.to_string(),
                    now,
                ))?;
                Ok(None)
            }
        }
    }

    fn transition(
        &mut self,
        request: &ActionRequest,
        previous: ActionState,
        next: ActionState,
        detail: &str,
        now: i64,
    ) -> Result<(), ActionError> {
        if !previous.can_transition_to(next) {
            return Err(ActionError::Invalid("invalid action state transition"));
        }
        let outcome = match next {
            ActionState::Drafted
            | ActionState::Previewed
            | ActionState::Approved
            | ActionState::Sending => None,
            _ => Some(detail),
        };
        self.store.update_action_state(
            previous.as_str(),
            outcome,
            &event(request, next, next.as_str(), detail, now),
        )?;
        Ok(())
    }
}

fn intent_payload(request: &ActionRequest) -> String {
    let preview = &request.preview;
    serde_json::json!({
        "kind": preview.action_kind.as_str(), "class": preview.action_class.as_str(),
        "repository": preview.target.repository, "subject": preview.target.subject,
        "expected_revision": preview.expected_revision, "effect": preview.effect, "cost": preview.cost,
        "account": preview.account, "actor_account": request.actors.account,
        "initiator": request.actors.initiator, "agent": request.actors.agent,
        "executor": request.actors.executor,
        "approval": request.approval.as_ref().map(|approval| serde_json::json!({
            "approver": approval.approver, "at_ms": approval.approved_at_ms,
            "human": approval.approver_role == ActorRole::Human, "same_preview": approval.preview == *preview,
        })),
    }).to_string()
}

fn event(
    request: &ActionRequest,
    state: ActionState,
    kind: &str,
    detail: &str,
    now: i64,
) -> NewActionLogEntry {
    NewActionLogEntry {
        action_id: request.id.clone(),
        idempotency_key: request.preview.idempotency_key.clone(),
        event_kind: kind.to_owned(),
        state: state.as_str().to_owned(),
        initiator: request.actors.initiator.clone(),
        agent: request.actors.agent.clone(),
        executor: request.actors.executor.clone(),
        account: request.actors.account.clone(),
        grant_id: request.grant_id.clone(),
        detail: detail.to_owned(),
        created_at_ms: now,
    }
}

fn log_entry_for_record(
    record: &ActionRecord,
    actors: &ActionActors,
    state: ActionState,
    kind: &str,
    detail: &str,
    now: i64,
) -> NewActionLogEntry {
    NewActionLogEntry {
        action_id: record.id.clone(),
        idempotency_key: record.idempotency_key.clone(),
        event_kind: kind.to_owned(),
        state: state.as_str().to_owned(),
        initiator: actors.initiator.clone(),
        agent: actors.agent.clone(),
        executor: actors.executor.clone(),
        account: actors.account.clone(),
        grant_id: record.grant_id.clone(),
        detail: detail.to_owned(),
        created_at_ms: now,
    }
}

fn preview_from_record(action: &ActionRecord) -> Option<ActionPreview> {
    let payload: serde_json::Value = serde_json::from_str(&action.payload).ok()?;
    let kind = ActionKind::parse(payload["kind"].as_str()?)?;
    Some(ActionPreview {
        action_kind: kind,
        action_class: kind.class(),
        target: ActionTarget {
            repository: payload["repository"].as_str()?.to_owned(),
            subject: payload["subject"].as_str()?.to_owned(),
        },
        expected_revision: payload["expected_revision"].as_str()?.to_owned(),
        effect: payload["effect"].as_str()?.to_owned(),
        cost: payload["cost"].as_str()?.to_owned(),
        account: payload["account"]
            .as_str()
            .unwrap_or(&action.account)
            .to_owned(),
        idempotency_key: action.idempotency_key.clone(),
    })
}

fn actors_from_record(action: &ActionRecord) -> ActionActors {
    let payload: Option<serde_json::Value> = serde_json::from_str(&action.payload).ok();
    let field = |name: &str| {
        payload
            .as_ref()
            .and_then(|value| value[name].as_str())
            .map(str::to_owned)
    };
    ActionActors {
        initiator: field("initiator").unwrap_or_else(|| action.actor.clone()),
        agent: field("agent"),
        executor: field("executor").unwrap_or_else(|| "sup serve".to_owned()),
        account: field("actor_account").unwrap_or_else(|| action.account.clone()),
    }
}

fn grant_record(grant: &Grant, now: i64) -> GrantRecord {
    GrantRecord {
        id: grant.id.clone(),
        actor: grant.actor.clone(),
        repository: grant.repository.clone(),
        max_class: grant.max_class.as_str().to_owned(),
        kinds: grant
            .kinds
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(","),
        expires_at_ms: grant.expires_at_ms,
        rate_limit_count: grant.rate_limit_count,
        rate_limit_window_ms: grant.rate_limit_window_ms,
        issued_by: grant.issued_by.clone(),
        created_at_ms: now,
    }
}

fn parse_grant(record: GrantRecord) -> Result<Grant, ActionError> {
    Ok(Grant {
        id: record.id,
        actor: record.actor,
        repository: record.repository,
        max_class: ActionClass::parse(&record.max_class)
            .ok_or(ActionError::Invalid("unknown grant class"))?,
        kinds: record
            .kinds
            .split(',')
            .map(|kind| ActionKind::parse(kind).ok_or(ActionError::Invalid("unknown grant kind")))
            .collect::<Result<_, _>>()?,
        expires_at_ms: record.expires_at_ms,
        rate_limit_count: record.rate_limit_count,
        rate_limit_window_ms: record.rate_limit_window_ms,
        issued_by: record.issued_by,
        issued_by_role: ActorRole::Human,
    })
}
