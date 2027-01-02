use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

use forge_connect::GhCliTransport;
use forge_connect::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionDenial, ActionPreview, ActionState};
use forge_store::profile::Profile;
use forge_store::{ActionRecord, GrantRecord, SqliteStore, StoreError};
use serde_json::{Value, json};

use super::http::{Fault, Request, Result};
use super::{State, claims, views};

/// The session cannot choose its action actor or provider account per request.
pub struct ActionIdentity {
    pub actor: String,
    pub account: String,
}

pub(super) struct Actions {
    identity: ActionIdentity,
    transport: Box<dyn ActionTransport + Send + Sync>,
    serial: Mutex<()>,
}

impl Actions {
    pub fn actor(&self) -> &str {
        &self.identity.actor
    }

    pub fn github(mut identity: ActionIdentity, db: &Path) -> io::Result<Self> {
        let profile = Profile::from_database(db).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "actions require a profile database",
            )
        })?;
        let account = AccountId::parse(&identity.account).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "actions require a permanent GitHub account ID",
            )
        })?;
        identity.account = account.to_string();
        let transport = GhCliTransport::new(profile, account)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        Ok(Self::new(
            identity,
            Box::new(GhCliActionTransport::new(transport)),
        ))
    }

    pub fn new(
        identity: ActionIdentity,
        transport: Box<dyn ActionTransport + Send + Sync>,
    ) -> Self {
        Self {
            identity,
            transport,
            serial: Mutex::new(()),
        }
    }
}

struct Input {
    repository: String,
    subject: String,
    expected_revision: String,
    label: String,
    grant_id: Option<String>,
}

impl Input {
    fn parse(value: Value) -> Result<Self> {
        let invalid = || Fault::bad_request("invalid action fields");
        let Value::Object(mut fields) = value else {
            return Err(invalid());
        };
        let grant_id = match fields.remove("grant_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(grant)) => Some(grant),
            _ => return Err(invalid()),
        };
        let mut required = |name| match fields.remove(name) {
            Some(Value::String(value)) => Ok(value),
            _ => Err(invalid()),
        };
        if required("kind")? != "add_label" {
            return Err(invalid());
        }
        let input = Self {
            repository: required("repository")?,
            subject: required("subject")?,
            expected_revision: required("expected_revision")?,
            label: required("label")?,
            grant_id,
        };
        if !fields.is_empty() {
            return Err(invalid());
        }
        Ok(input)
    }
}

pub(super) fn preview(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    let key = idempotency_key(request)?;
    let input = Input::parse(request.body(stream, buffered)?)?;
    let actions = state.actions.as_ref().ok_or_else(|| {
        Fault::new(
            403,
            "actions_disabled",
            "no action identity configured for this session",
        )
    })?;
    let request = prepare(input, &actions.identity, key)?;
    Ok((
        200,
        views::envelope("actions preview", true, preview_json(&request.preview)),
    ))
}

pub(super) fn submit(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    let key = idempotency_key(request)?;
    let input = Input::parse(request.body(stream, buffered)?)?;
    let actions = state.actions.as_ref().ok_or_else(|| {
        Fault::new(
            403,
            "actions_disabled",
            "no action identity configured for this session",
        )
    })?;
    let request = prepare(input, &actions.identity, key)?;
    let _lock = actions.serial.lock().map_err(|_| unavailable())?;
    let mut store = SqliteStore::open(&state.db).map_err(Fault::store)?;
    if let Some(previous) = store
        .get_action_by_idempotency_key(key)
        .map_err(Fault::store)?
    {
        if !request.matches_record(&previous) {
            return Err(Fault::new(
                409,
                "idempotency_conflict",
                "key belongs to a different action intent",
            ));
        }
        if matches!(
            ActionState::parse(&previous.state),
            Some(ActionState::Confirmed | ActionState::Refused | ActionState::Superseded)
        ) {
            return result(&previous);
        }
    }
    let record = ActionPipeline::new(&mut store, actions.transport.as_ref())
        .execute(&request, |_| {
            Ok(ActionConditions {
                now_ms: claims::now_ms(),
                permission_allowed: true,
                policy_allowed: true,
            })
        })
        .map_err(|error| match error {
            ActionError::Store(StoreError::AutomationStopped) => {
                denial_fault(ActionDenial::AutomationStopped)
            }
            ActionError::Store(store_error) => Fault::store(store_error),
            _ => unavailable(),
        })?;
    result(&record)
}

fn idempotency_key(request: &Request) -> Result<&str> {
    request
        .header("idempotency-key")
        .filter(|key| {
            !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| Fault::bad_request("valid Idempotency-Key required"))
}

fn prepare(input: Input, identity: &ActionIdentity, key: &str) -> Result<ActionRequest> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    let (kind, number) = input.subject.split_once('/').ok_or_else(invalid)?;
    let number = super::http::sequence(number)?
        .try_into()
        .map_err(|_| invalid())?;
    if number == 0
        || input.repository.split('/').count() != 2
        || !input.repository.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        || input.label.trim().is_empty()
        || input.expected_revision.trim().is_empty()
        || input
            .grant_id
            .as_ref()
            .is_some_and(|grant| grant.trim().is_empty())
    {
        return Err(invalid());
    }
    let subject = match kind {
        "issue" => GitHubSubject::Issue(number),
        "pull" => GitHubSubject::PullRequest(number),
        _ => return Err(invalid()),
    };
    if input.subject != format!("{kind}/{number}") {
        return Err(invalid());
    }
    let preview = AddLabelAction {
        repository: input.repository,
        subject,
        label: input.label,
    }
    .preview(&identity.account, &input.expected_revision, key);
    Ok(ActionRequest {
        id: format!("api-{}", forge_store::sha256_hex(key.as_bytes())),
        preview,
        grant_id: input.grant_id,
        approval: None,
        actors: ActionActors {
            initiator: identity.actor.clone(),
            agent: None,
            executor: "sup serve".to_owned(),
            account: identity.account.clone(),
        },
    })
}

fn unavailable() -> Fault {
    Fault::new(503, "action_unavailable", "action could not be confirmed")
}

pub(super) fn denial_fault(denial: ActionDenial) -> Fault {
    let status = match denial {
        ActionDenial::AutomationStopped => 503,
        ActionDenial::InvalidPreview => 400,
        ActionDenial::Identity
        | ActionDenial::HumanApproval
        | ActionDenial::Grant
        | ActionDenial::Permission
        | ActionDenial::Policy => 403,
        ActionDenial::RateLimit => 429,
        ActionDenial::Revision => 409,
    };
    let fault = Fault::new(status, denial.code(), denial.reason());
    if matches!(denial, ActionDenial::AutomationStopped) {
        fault.non_retryable()
    } else {
        fault
    }
}

pub(super) fn result(record: &ActionRecord) -> Result<(u16, Value)> {
    match ActionState::parse(&record.state) {
        Some(ActionState::Confirmed) => {
            Ok((200, views::envelope("actions", true, action_json(record))))
        }
        Some(ActionState::Refused | ActionState::Superseded) => {
            let fault = record
                .outcome
                .as_deref()
                .and_then(ActionDenial::from_reason)
                .map(denial_fault)
                .unwrap_or_else(|| {
                    Fault::new(
                        403,
                        "action_refused",
                        "action denied by authorization or live checks",
                    )
                });
            Err(fault)
        }
        Some(ActionState::NotSent) => Err(Fault::new(
            503,
            "action_attempts_exhausted",
            "action was not applied and no send attempts remain",
        )
        .non_retryable()),
        _ => Err(unavailable()),
    }
}

pub(super) fn preview_json(preview: &ActionPreview) -> Value {
    json!({
        "account": views::redact_secrets(&preview.account),
        "target": {
            "repository": views::redact_secrets(&preview.target.repository),
            "subject": views::redact_secrets(&preview.target.subject),
        },
        "expected_revision": views::redact_secrets(&preview.expected_revision),
        "effect": views::redact_secrets(&preview.effect),
        "cost": views::redact_secrets(&preview.cost),
        "class": preview.action_class.as_str(),
        "kind": preview.action_kind.as_str(),
        "idempotency_key": views::redact_secrets(&preview.idempotency_key),
    })
}

pub(super) fn grant_json(record: &GrantRecord) -> Value {
    let kinds: Vec<String> = record
        .kinds
        .split(',')
        .filter(|kind| !kind.is_empty())
        .map(views::redact_secrets)
        .collect();
    json!({
        "id": views::redact_secrets(&record.id),
        "actor": views::redact_secrets(&record.actor),
        "repository": views::redact_secrets(&record.repository),
        "max_class": record.max_class,
        "kinds": kinds,
        "expires_at_ms": record.expires_at_ms,
        "rate_limit_count": record.rate_limit_count,
        "rate_limit_window_ms": record.rate_limit_window_ms,
        "issued_by": views::redact_secrets(&record.issued_by),
        "created_at_ms": record.created_at_ms,
    })
}

pub(super) fn action_json(record: &ActionRecord) -> Value {
    json!({
        "id": record.id,
        "class": record.action_class,
        "state": record.state,
        "actor": views::redact_secrets(&record.actor),
        "account": views::redact_secrets(&record.account),
        "grant_id": record.grant_id.as_deref().map(views::redact_secrets),
        "outcome": record.outcome.as_deref().map(views::redact_secrets),
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    })
}
