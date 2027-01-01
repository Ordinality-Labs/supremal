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
    validate_human_approval,
};
use forge_store::{
    ActionApproval, ActionRecord, GrantRecord, NewAction, NewActionLogEntry, SqliteStore,
    StoreError, sha256_hex,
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

    /// Persist an action intent and transition it to `Previewed` without
    /// authorizing or invoking `transport.send`.
    pub fn preview(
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
        let state = if let Some(existing) = self
            .store
            .get_action_by_idempotency_key(&preview.idempotency_key)?
        {
            if !request.matches_record(&existing) {
                return Err(ActionError::Invalid(
                    "idempotency key belongs to a different intent",
                ));
            }
            let existing_state = ActionState::parse(&existing.state)
                .ok_or(ActionError::Invalid("unknown stored action state"))?;
            if existing_state != ActionState::Drafted {
                return Ok(existing);
            }
            existing_state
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
                    payload,
                    outcome: None,
                    created_at_ms: now,
                    updated_at_ms: now,
                },
                &log,
            )?;
            ActionState::Drafted
        };

        if state == ActionState::Drafted
            && !self.store.is_automation_stopped()?
            && self.store.automation_generation()? == generation
        {
            let now = conditions(preview)?.now_ms;
            self.transition(
                request,
                ActionState::Drafted,
                ActionState::Previewed,
                "preview recorded",
                now,
            )?;
        }

        self.store
            .get_action(&request.id)?
            .ok_or(ActionError::Invalid("missing action"))
    }

    /// Authorize a `Previewed` action and transition it to `Approved` (persisting
    /// human approval metadata atomically when supplied) or `Refused`.
    pub fn approve(
        &mut self,
        request: &ActionRequest,
        approval: Option<&HumanApproval>,
        mut conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        let generation = self.store.automation_generation()?;
        if self.store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let preview = &request.preview;
        let existing = self
            .store
            .get_action_by_idempotency_key(&preview.idempotency_key)?
            .ok_or(ActionError::Invalid(
                "action must be previewed before approval",
            ))?;
        if !request.matches_record(&existing) {
            return Err(ActionError::Invalid(
                "idempotency key belongs to a different intent",
            ));
        }
        let state = ActionState::parse(&existing.state)
            .ok_or(ActionError::Invalid("unknown stored action state"))?;
        if state != ActionState::Previewed {
            return Err(ActionError::Invalid("action is not in previewed state"));
        }

        let live = conditions(preview)?;
        if self.store.is_automation_stopped()? || self.store.automation_generation()? != generation
        {
            return self
                .store
                .get_action(&request.id)?
                .ok_or(ActionError::Invalid("missing action"));
        }

        let effective_approval = approval.or(request.approval.as_ref());
        let authorization = if let Some(human_approval) = effective_approval
            && !validate_human_approval(human_approval, preview, live.now_ms)
        {
            Authorization::Refused(ActionDenial::HumanApproval)
        } else {
            self.authorize_with_approval(request, effective_approval, &live, None)?
        };

        match authorization {
            Authorization::Allowed => {
                if let Some(human_approval) = effective_approval {
                    let persisted = ActionApproval {
                        approver: human_approval.approver.clone(),
                        role: human_approval.approver_role.as_str().to_owned(),
                        approved_at_ms: human_approval.approved_at_ms,
                        expires_at_ms: human_approval.expires_at_ms,
                        preview_digest: preview_digest(&human_approval.preview),
                    };
                    let log = event(
                        request,
                        ActionState::Approved,
                        ActionState::Approved.as_str(),
                        "authorization recorded",
                        live.now_ms,
                    );
                    self.store.record_action_approval(&persisted, &log)?;
                } else {
                    self.transition(
                        request,
                        ActionState::Previewed,
                        ActionState::Approved,
                        "authorization recorded",
                        live.now_ms,
                    )?;
                }
            }
            Authorization::Refused(reason) => {
                self.transition(
                    request,
                    ActionState::Previewed,
                    ActionState::Refused,
                    reason.reason(),
                    live.now_ms,
                )?;
            }
            Authorization::Superseded(_) => unreachable!(),
        }

        self.store
            .get_action(&request.id)?
            .ok_or(ActionError::Invalid("missing action"))
    }

    /// Recheck live conditions, revision, grant, and approval expiry for an
    /// `Approved` (or in-flight/recoverable) action and dispatch it via transport.
    pub fn send(
        &mut self,
        request: &ActionRequest,
        mut conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        let generation = self.store.automation_generation()?;
        if self.store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let preview = &request.preview;
        let existing = self
            .store
            .get_action_by_idempotency_key(&preview.idempotency_key)?
            .ok_or(ActionError::Invalid(
                "action must be approved before sending",
            ))?;
        if !request.matches_record(&existing) {
            return Err(ActionError::Invalid(
                "idempotency key belongs to a different intent",
            ));
        }
        let mut state = ActionState::parse(&existing.state)
            .ok_or(ActionError::Invalid("unknown stored action state"))?;
        if matches!(state, ActionState::Drafted | ActionState::Previewed) {
            return Err(ActionError::Invalid(
                "action must be approved before sending",
            ));
        }
        let stored_approval = approval_from_record(&existing, preview);
        let effective_approval = stored_approval.as_ref().or(request.approval.as_ref());

        loop {
            if self.store.is_automation_stopped()?
                || self.store.automation_generation()? != generation
            {
                break;
            }
            let (next, detail, now) = match state {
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
                    match self.authorize_with_approval(
                        request,
                        effective_approval,
                        &live,
                        Some(&revision),
                    )? {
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
                ActionState::Drafted | ActionState::Previewed => unreachable!(),
            };
            self.transition(request, state, next, &detail, now)?;
            state = next;
        }

        self.store
            .get_action(&request.id)?
            .ok_or(ActionError::Invalid("missing action"))
    }

    /// Convenience wrapper running `preview`, `approve`, and `send` in sequence.
    pub fn execute(
        &mut self,
        request: &ActionRequest,
        mut conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        let generation = self.store.automation_generation()?;
        let record = self.preview(request, &mut conditions)?;
        if self.store.is_automation_stopped()? || self.store.automation_generation()? != generation
        {
            return Ok(record);
        }
        let state = ActionState::parse(&record.state)
            .ok_or(ActionError::Invalid("unknown stored action state"))?;
        let record = if state == ActionState::Previewed {
            self.approve(request, request.approval.as_ref(), &mut conditions)?
        } else {
            record
        };
        if self.store.is_automation_stopped()? || self.store.automation_generation()? != generation
        {
            return Ok(record);
        }
        let state = ActionState::parse(&record.state)
            .ok_or(ActionError::Invalid("unknown stored action state"))?;
        if matches!(
            state,
            ActionState::Approved
                | ActionState::NotSent
                | ActionState::Sending
                | ActionState::Unconfirmed
        ) {
            self.send(request, &mut conditions)
        } else {
            Ok(record)
        }
    }

    fn authorize_with_approval(
        &self,
        request: &ActionRequest,
        approval: Option<&HumanApproval>,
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
                approval,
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

/// Compute a deterministic SHA-256 hex digest of an [`ActionPreview`].
pub fn preview_digest(preview: &ActionPreview) -> String {
    let canonical = serde_json::json!({
        "account": preview.account,
        "repository": preview.target.repository,
        "subject": preview.target.subject,
        "expected_revision": preview.expected_revision,
        "effect": preview.effect,
        "cost": preview.cost,
        "action_class": preview.action_class.as_str(),
        "action_kind": preview.action_kind.as_str(),
        "idempotency_key": preview.idempotency_key,
    })
    .to_string();
    sha256_hex(canonical.as_bytes())
}

/// Reconstruct an [`ActionRequest`] from a persisted [`ActionRecord`].
pub fn action_request_from_record(record: &ActionRecord) -> Result<ActionRequest, ActionError> {
    let payload: serde_json::Value = serde_json::from_str(&record.payload)
        .map_err(|_| ActionError::Invalid("corrupt stored action payload"))?;
    let str_field = |key: &str| {
        payload
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or(ActionError::Invalid(
                "missing field in stored action payload",
            ))
    };
    let action_kind = ActionKind::parse(&str_field("kind")?)
        .ok_or(ActionError::Invalid("unknown stored action kind"))?;
    let action_class = ActionClass::parse(&str_field("class")?)
        .ok_or(ActionError::Invalid("unknown stored action class"))?;
    let agent = match payload.get("agent") {
        Some(serde_json::Value::String(value)) => Some(value.clone()),
        Some(serde_json::Value::Null) | None => None,
        _ => {
            return Err(ActionError::Invalid(
                "invalid agent in stored action payload",
            ));
        }
    };
    let preview = ActionPreview {
        account: str_field("account")?,
        target: ActionTarget {
            repository: str_field("repository")?,
            subject: str_field("subject")?,
        },
        expected_revision: str_field("expected_revision")?,
        effect: str_field("effect")?,
        cost: str_field("cost")?,
        action_class,
        action_kind,
        idempotency_key: record.idempotency_key.clone(),
    };
    let actors = ActionActors {
        initiator: str_field("initiator")?,
        agent,
        executor: str_field("executor")?,
        account: str_field("actor_account")?,
    };
    Ok(ActionRequest {
        id: record.id.clone(),
        preview,
        actors,
        grant_id: record.grant_id.clone(),
        approval: None,
    })
}

fn approval_from_record(record: &ActionRecord, preview: &ActionPreview) -> Option<HumanApproval> {
    let approver = record.approval_approver.as_ref()?;
    let role = ActorRole::parse(record.approval_role.as_deref()?)?;
    let approved_at_ms = record.approved_at_ms?;
    let expires_at_ms = record.approval_expires_at_ms?;
    let digest = record.approval_preview_digest.as_deref()?;
    if digest != preview_digest(preview) {
        return None;
    }
    Some(HumanApproval {
        approver: approver.clone(),
        approver_role: role,
        approved_at_ms,
        expires_at_ms,
        preview: preview.clone(),
    })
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
