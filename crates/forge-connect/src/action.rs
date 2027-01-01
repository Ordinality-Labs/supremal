//! Durable authorization, execution, and read-back of host actions.

mod github;

use std::borrow::BorrowMut;
use std::fmt;
use std::io::Read;
use std::path::Path;
use std::process::{Child, ExitStatus};
use std::time::Duration;

use forge_core::action::{
    ActionActors, ActionClass, ActionDenial, ActionKind, ActionPreview, ActionState, ActorRole,
    Authorization, AuthorizationCheck, Grant, GrantError, HumanApproval, authorize_and_recheck,
    validate_grant_create, validate_grant_renew, validate_grant_widen,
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
    db_path: &'a Path,
    generation: i64,
}

impl<'a> Dispatch<'a> {
    pub(crate) fn new(store: &'a SqliteStore, generation: i64) -> Self {
        Self::for_path(store.path(), generation)
    }

    pub(crate) fn for_path(db_path: &'a Path, generation: i64) -> Self {
        Self {
            db_path,
            generation,
        }
    }

    pub fn start<T>(
        &self,
        initiate: impl FnOnce() -> Result<T, TransportError>,
    ) -> Result<T, TransportError> {
        let store = SqliteStore::open_readonly(self.db_path)
            .map_err(|error| TransportError::Failed(error.to_string()))?;
        let _fence = store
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
        let store = match SqliteStore::open_readonly(self.db_path) {
            Ok(store) => store,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error());
            }
        };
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
                        if matches!(store.is_automation_stopped(), Ok(false))
                            && matches!(store.automation_generation(), Ok(generation) if generation == self.generation) =>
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
        conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        execute_with_session(&mut *self.store, self.transport, request, conditions)
    }

    /// Execute an action using short-lived `SqliteStore::open` transactions so
    /// the database writer lock is released before every remote transport call.
    pub fn execute_at(
        db_path: &Path,
        transport: &T,
        request: &ActionRequest,
        conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        Self::execute_with_writer(
            db_path,
            |path| SqliteStore::open(path),
            transport,
            request,
            conditions,
        )
    }

    /// Execute an action using short-lived writer handles returned by
    /// `open_writer`, dropping each writer lock before invoking any
    /// [`ActionTransport`] method.
    pub fn execute_with_writer<S, F>(
        db_path: &Path,
        open_writer: F,
        transport: &T,
        request: &ActionRequest,
        conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError>
    where
        S: BorrowMut<SqliteStore>,
        F: FnMut(&Path) -> Result<S, StoreError>,
    {
        let mut session = PathStoreSession {
            db_path,
            open_writer,
        };
        execute_with_session(&mut session, transport, request, conditions)
    }
}

trait StoreSession {
    fn db_path(&self) -> &Path;

    fn with_store<R>(
        &mut self,
        op: impl FnOnce(&mut SqliteStore) -> Result<R, ActionError>,
    ) -> Result<R, ActionError>;

    fn with_readonly<R>(
        &mut self,
        op: impl FnOnce(&SqliteStore) -> Result<R, ActionError>,
    ) -> Result<R, ActionError>;
}

impl StoreSession for SqliteStore {
    fn db_path(&self) -> &Path {
        self.path()
    }

    fn with_store<R>(
        &mut self,
        op: impl FnOnce(&mut SqliteStore) -> Result<R, ActionError>,
    ) -> Result<R, ActionError> {
        op(self)
    }

    fn with_readonly<R>(
        &mut self,
        op: impl FnOnce(&SqliteStore) -> Result<R, ActionError>,
    ) -> Result<R, ActionError> {
        op(self)
    }
}

struct PathStoreSession<'a, F> {
    db_path: &'a Path,
    open_writer: F,
}

impl<S, F> StoreSession for PathStoreSession<'_, F>
where
    S: BorrowMut<SqliteStore>,
    F: FnMut(&Path) -> Result<S, StoreError>,
{
    fn db_path(&self) -> &Path {
        self.db_path
    }

    fn with_store<R>(
        &mut self,
        op: impl FnOnce(&mut SqliteStore) -> Result<R, ActionError>,
    ) -> Result<R, ActionError> {
        let mut store = (self.open_writer)(self.db_path)?;
        op(store.borrow_mut())
    }

    fn with_readonly<R>(
        &mut self,
        op: impl FnOnce(&SqliteStore) -> Result<R, ActionError>,
    ) -> Result<R, ActionError> {
        let store = SqliteStore::open_readonly(self.db_path)?;
        op(&store)
    }
}

fn execute_with_session<S, T>(
    session: &mut S,
    transport: &T,
    request: &ActionRequest,
    mut conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
) -> Result<ActionRecord, ActionError>
where
    S: StoreSession,
    T: ActionTransport + ?Sized,
{
    let preview = &request.preview;
    let payload = intent_payload(request);
    let (generation, mut state) = session.with_store(|store| {
        let generation = store.automation_generation()?;
        if store.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let state = if let Some(existing) =
            store.get_action_by_idempotency_key(&preview.idempotency_key)?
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
            if store.is_automation_stopped()? || store.automation_generation()? != generation {
                return Err(StoreError::AutomationStopped.into());
            }
            let log = event(request, ActionState::Drafted, "intent", &payload, now);
            store.record_action_with_log(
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
        Ok((generation, state))
    })?;

    loop {
        match state {
            ActionState::Confirmed | ActionState::Superseded | ActionState::Refused => break,
            ActionState::Drafted | ActionState::Previewed | ActionState::Sending => {
                let next = session.with_store(|store| {
                    if store.is_automation_stopped()?
                        || store.automation_generation()? != generation
                    {
                        return Ok(None);
                    }
                    let (next, detail, now) = match state {
                        ActionState::Drafted => (
                            ActionState::Previewed,
                            "preview recorded".to_owned(),
                            conditions(preview)?.now_ms,
                        ),
                        ActionState::Previewed => {
                            let live = conditions(preview)?;
                            match authorize(store, request, &live, None)? {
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
                        ActionState::Sending => (
                            ActionState::Unconfirmed,
                            "send interrupted".to_owned(),
                            conditions(preview)?.now_ms,
                        ),
                        _ => unreachable!(),
                    };
                    transition(store, request, state, next, &detail, now)?;
                    Ok(Some(next))
                })?;
                match next {
                    Some(next) => state = next,
                    None => break,
                }
            }
            ActionState::Approved | ActionState::NotSent => {
                let proceed = session.with_readonly(|store| {
                    if store.is_automation_stopped()?
                        || store.automation_generation()? != generation
                    {
                        return Ok(false);
                    }
                    if state == ActionState::NotSent && !can_retry(store, request)? {
                        return Ok(false);
                    }
                    Ok(true)
                })?;
                if !proceed {
                    break;
                }
                if !transport.permission_allowed(preview)? {
                    session.with_store(|store| {
                        if store.is_automation_stopped()?
                            || store.automation_generation()? != generation
                        {
                            return Ok(());
                        }
                        let now = conditions(preview)?.now_ms;
                        transition(
                            store,
                            request,
                            state,
                            ActionState::Superseded,
                            ActionDenial::Permission.reason(),
                            now,
                        )
                    })?;
                    break;
                }
                let revision =
                    transport.read_revision(&preview.target.repository, &preview.target.subject)?;
                let send_now = session.with_store(|store| {
                    if store.is_automation_stopped()?
                        || store.automation_generation()? != generation
                    {
                        return Ok(None);
                    }
                    let live = conditions(preview)?;
                    match authorize(store, request, &live, Some(&revision))? {
                        Authorization::Allowed => {
                            transition(
                                store,
                                request,
                                state,
                                ActionState::Sending,
                                "send started",
                                live.now_ms,
                            )?;
                            Ok(Some(live.now_ms))
                        }
                        Authorization::Superseded(reason) => {
                            transition(
                                store,
                                request,
                                state,
                                ActionState::Superseded,
                                reason.reason(),
                                live.now_ms,
                            )?;
                            Ok(None)
                        }
                        Authorization::Refused(_) => unreachable!(),
                    }
                })?;
                let Some(live_now_ms) = send_now else {
                    break;
                };
                // Once Sending is durable, a crash or error must go through read-back.
                let (next, detail) = match transport
                    .send(preview, Dispatch::for_path(session.db_path(), generation))
                {
                    Ok(outcome) => (ActionState::Confirmed, outcome),
                    Err(error) => (ActionState::Unconfirmed, error.to_string()),
                };
                state = session.with_store(|store| {
                    if let Some(current) = store.get_action(&request.id)?
                        && ActionState::parse(&current.state) != Some(ActionState::Sending)
                    {
                        return ActionState::parse(&current.state)
                            .ok_or(ActionError::Invalid("unknown stored action state"));
                    }
                    transition(
                        store,
                        request,
                        ActionState::Sending,
                        next,
                        &detail,
                        live_now_ms,
                    )?;
                    Ok(next)
                })?;
            }
            ActionState::Unconfirmed => {
                let proceed = session.with_readonly(|store| {
                    Ok(!store.is_automation_stopped()?
                        && store.automation_generation()? == generation)
                })?;
                if !proceed {
                    break;
                }
                let now = conditions(preview)?.now_ms;
                let read_back = transport.read_effect_applied(preview);
                let next = session.with_store(|store| {
                    if let Some(current) = store.get_action(&request.id)?
                        && ActionState::parse(&current.state) != Some(ActionState::Unconfirmed)
                    {
                        return Ok(None);
                    }
                    match read_back {
                        Ok(true) => {
                            transition(
                                store,
                                request,
                                ActionState::Unconfirmed,
                                ActionState::Confirmed,
                                "effect confirmed by read-back",
                                now,
                            )?;
                            Ok(Some(ActionState::Confirmed))
                        }
                        Ok(false) => {
                            transition(
                                store,
                                request,
                                ActionState::Unconfirmed,
                                ActionState::NotSent,
                                "effect absent on read-back",
                                now,
                            )?;
                            Ok(Some(ActionState::NotSent))
                        }
                        Err(error) => {
                            store.append_action_log(&event(
                                request,
                                ActionState::Unconfirmed,
                                "read_back_failed",
                                &error.to_string(),
                                now,
                            ))?;
                            Ok(None)
                        }
                    }
                })?;
                match next {
                    Some(next) => state = next,
                    None => break,
                }
            }
        }
    }

    session
        .with_readonly(|store| Ok(store.get_action(&request.id)?))?
        .ok_or(ActionError::Invalid("missing action"))
}

fn authorize(
    store: &SqliteStore,
    request: &ActionRequest,
    conditions: &ActionConditions,
    revision: Option<&str>,
) -> Result<Authorization, ActionError> {
    let grant = request
        .grant_id
        .as_deref()
        .map(|id| store.get_grant(id))
        .transpose()?
        .flatten()
        .map(parse_grant)
        .transpose()?;
    let recent_grant_actions = match &grant {
        Some(grant) => store.count_grant_actions_since(
            &grant.id,
            conditions.now_ms.saturating_sub(grant.rate_limit_window_ms),
        )?,
        None => 0,
    };
    Ok(authorize_and_recheck(
        &AuthorizationCheck {
            automation_stopped: store.is_automation_stopped()?,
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

fn can_retry(store: &SqliteStore, request: &ActionRequest) -> Result<bool, ActionError> {
    let log = store.list_action_log(&request.id)?;
    Ok(!log
        .iter()
        .any(|log| log.entry.event_kind == "automation_stopped")
        && log
            .iter()
            .filter(|log| log.entry.state == ActionState::Sending.as_str())
            .count()
            < 2)
}

fn transition(
    store: &mut SqliteStore,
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
    store.update_action_state(
        previous.as_str(),
        outcome,
        &event(request, next, next.as_str(), detail, now),
    )?;
    Ok(())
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
