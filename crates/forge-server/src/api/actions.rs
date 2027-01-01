use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

use forge_connect::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject,
};
use forge_connect::{GhCliTransport, TransportError};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionDenial, ActionState, GrantError};
use forge_store::profile::Profile;
use forge_store::{ActionRecord, SqliteStore};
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
        let Value::Object(mut fields) = value else {
            return Err(Fault::bad_request(
                "invalid action fields",
                "action request body must be a JSON object",
                "action_pipeline",
                "send a JSON object matching components.schemas.ActionRequest",
            ));
        };
        let grant_id = match fields.remove("grant_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(grant)) => Some(grant),
            _ => {
                return Err(Fault::bad_request(
                    "invalid action fields",
                    "grant_id must be a string or null",
                    "action_pipeline",
                    "pass a grant_id string or omit grant_id",
                ));
            }
        };
        let mut required = |name| match fields.remove(name) {
            Some(Value::String(value)) => Ok(value),
            _ => Err(Fault::bad_request(
                "invalid action fields",
                format!("required string field '{name}' is missing or not a string"),
                "action_pipeline",
                "provide string fields kind, repository, subject, expected_revision, and label",
            )),
        };
        if required("kind")? != "add_label" {
            return Err(Fault::bad_request(
                "invalid action fields",
                "only action kind 'add_label' is supported",
                "action_pipeline",
                "set kind to \"add_label\"",
            ));
        }
        let input = Self {
            repository: required("repository")?,
            subject: required("subject")?,
            expected_revision: required("expected_revision")?,
            label: required("label")?,
            grant_id,
        };
        if !fields.is_empty() {
            let extra = fields.keys().cloned().collect::<Vec<_>>().join(", ");
            return Err(Fault::bad_request(
                "invalid action fields",
                format!("unexpected action field(s): {extra}"),
                "action_pipeline",
                "remove unsupported fields from the action request body",
            ));
        }
        Ok(input)
    }
}

pub(super) fn submit(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    let key = request
        .header("idempotency-key")
        .filter(|key| {
            !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| {
            Fault::bad_request(
                "valid Idempotency-Key required",
                "Idempotency-Key header is missing, longer than 128 bytes, or contains non-ASCII-graphic characters",
                "http_request",
                "send a non-empty ASCII graphic Idempotency-Key header up to 128 characters",
            )
        })?;
    let input = Input::parse(request.body(stream, buffered)?)?;
    let actions = state.actions.as_ref().ok_or_else(|| {
        Fault::new(
            403,
            "actions_disabled",
            "no action identity configured for this session",
            "server was started without a launch-time action actor and account",
            "action_pipeline",
            "restart sup serve with a configured action actor and GitHub account identity",
        )
    })?;
    let request = prepare(input, &actions.identity, key)?;
    let _lock = actions.serial.lock().map_err(|_| {
        Fault::new(
            503,
            "action_unavailable",
            "action execution lock is poisoned",
            "a previous action worker panicked while holding the execution lock",
            "action_pipeline",
            "restart sup serve before submitting further actions",
        )
        .non_retryable()
    })?;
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
                "an existing action with this Idempotency-Key has a different payload or grant_id",
                "action_pipeline",
                "reuse the original action payload or submit the new intent with a fresh Idempotency-Key",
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
        .map_err(action_error)?;
    result(&record)
}

fn prepare(input: Input, identity: &ActionIdentity, key: &str) -> Result<ActionRequest> {
    let invalid = |cause: &'static str, next_step: &'static str| {
        Fault::bad_request(
            "invalid action target or preview",
            cause,
            "action_pipeline",
            next_step,
        )
    };
    let (kind, number) = input.subject.split_once('/').ok_or_else(|| {
        invalid(
            "subject must be formatted as issue/<number> or pull/<number>",
            "set subject to issue/<number> or pull/<number> with a positive integer",
        )
    })?;
    let number = super::http::sequence(number)?.try_into().map_err(|_| {
        invalid(
            "subject number is out of range",
            "use a valid positive issue or pull request number",
        )
    })?;
    if number == 0 {
        return Err(invalid(
            "subject number must be greater than zero",
            "set subject to issue/<number> or pull/<number> with a positive integer",
        ));
    }
    if input.repository.split('/').count() != 2
        || !input.repository.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(invalid(
            "repository must be formatted as owner/repo using valid path characters",
            "set repository to owner/repo",
        ));
    }
    if input.label.trim().is_empty() {
        return Err(invalid(
            "label must not be blank",
            "provide a non-empty label string",
        ));
    }
    if input.expected_revision.trim().is_empty() {
        return Err(invalid(
            "expected_revision must not be blank",
            "provide the current PR head SHA or issue updated_at revision",
        ));
    }
    if input
        .grant_id
        .as_ref()
        .is_some_and(|grant| grant.trim().is_empty())
    {
        return Err(invalid(
            "grant_id must not be blank when provided",
            "pass a non-empty grant_id or omit grant_id",
        ));
    }
    let subject = match kind {
        "issue" => GitHubSubject::Issue(number),
        "pull" => GitHubSubject::PullRequest(number),
        _ => {
            return Err(invalid(
                "subject kind must be 'issue' or 'pull'",
                "set subject to issue/<number> or pull/<number>",
            ));
        }
    };
    if input.subject != format!("{kind}/{number}") {
        return Err(invalid(
            "subject number must not have leading zeros or extra formatting",
            "set subject to canonical issue/<number> or pull/<number>",
        ));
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

pub(super) fn action_error(error: ActionError) -> Fault {
    match error {
        ActionError::Store(store_error) => Fault::store(store_error),
        ActionError::Transport(TransportError::Offline(detail)) => Fault::new(
            503,
            "action_transport_offline",
            "host transport is offline",
            format!("network unavailable: {detail}"),
            "action_transport",
            "restore network connectivity to the host and retry with the same Idempotency-Key",
        ),
        ActionError::Transport(TransportError::Failed(detail)) => Fault::new(
            503,
            "action_unavailable",
            "action could not be confirmed",
            format!("transport error: {detail}"),
            "action_transport",
            "check host transport credentials and status, then retry with the same Idempotency-Key",
        ),
        ActionError::Grant(GrantError::HumanRequired) => Fault::new(
            403,
            "grant_rejected",
            "grant operation requires human authority",
            "grant rejected: human authority is required",
            "action_pipeline",
            "have a human operator issue or approve the grant",
        ),
        ActionError::Grant(GrantError::InvalidGrant) => Fault::new(
            403,
            "grant_rejected",
            "grant is invalid",
            "grant rejected: grant fields or scope are invalid",
            "action_pipeline",
            "issue a valid grant with a non-empty actor, repository, allowed action kind, and positive rate limit",
        ),
        ActionError::Invalid(reason) => Fault::bad_request(
            "invalid action state or intent",
            reason,
            "action_pipeline",
            "verify the action request and stored grant or action state before retrying",
        ),
    }
}

pub(super) fn denial_from_outcome(outcome: Option<&str>) -> Option<ActionDenial> {
    const ALL: [ActionDenial; 9] = [
        ActionDenial::AutomationStopped,
        ActionDenial::InvalidPreview,
        ActionDenial::Identity,
        ActionDenial::HumanApproval,
        ActionDenial::Grant,
        ActionDenial::RateLimit,
        ActionDenial::Permission,
        ActionDenial::Policy,
        ActionDenial::Revision,
    ];
    let outcome = outcome?;
    ALL.into_iter().find(|denial| denial.reason() == outcome)
}

pub(super) fn denial_next_step(denial: ActionDenial) -> &'static str {
    match denial {
        ActionDenial::AutomationStopped => {
            "run sup resume interactively before retrying the action"
        }
        ActionDenial::InvalidPreview => {
            "submit a complete action request with consistent target, revision, and idempotency key"
        }
        ActionDenial::Identity => {
            "restart sup serve with a valid action actor and account identity"
        }
        ActionDenial::HumanApproval => {
            "obtain a human operator's approval for this preview before retrying"
        }
        ActionDenial::Grant => {
            "issue or renew a matching unexpired grant for this actor, repository, and action kind"
        }
        ActionDenial::RateLimit => {
            "wait for the grant rate-limit window to reset or widen the grant limit before retrying"
        }
        ActionDenial::Permission => {
            "verify the bound host account has permission for this repository and action"
        }
        ActionDenial::Policy => "review the repository action policy before retrying",
        ActionDenial::Revision => {
            "refresh the target revision and resubmit with a new Idempotency-Key"
        }
    }
}

pub(super) fn result(record: &ActionRecord) -> Result<(u16, Value)> {
    let outcome = record
        .outcome
        .as_deref()
        .filter(|text| !text.trim().is_empty());
    match ActionState::parse(&record.state) {
        Some(ActionState::Confirmed) => {
            Ok((200, views::envelope("actions", true, action_json(record))))
        }
        Some(ActionState::Refused) => {
            let next_step = denial_from_outcome(outcome).map_or(
                "inspect the refusal cause in GET /api/v1/actions and fix authorization before retrying",
                denial_next_step,
            );
            Err(Fault::new(
                403,
                "action_refused",
                "action denied by authorization checks",
                outcome.unwrap_or("action was refused before send"),
                "action_pipeline",
                next_step,
            )
            .with_observed_at(record.updated_at_ms))
        }
        Some(ActionState::Superseded) => {
            let next_step = denial_from_outcome(outcome).map_or(
                "refresh live target state and resubmit with a new Idempotency-Key",
                denial_next_step,
            );
            Err(Fault::new(
                403,
                "action_superseded",
                "action superseded by live checks before send",
                outcome.unwrap_or("live checks failed before send"),
                "action_pipeline",
                next_step,
            )
            .with_observed_at(record.updated_at_ms))
        }
        Some(ActionState::NotSent) => Err(Fault::new(
            503,
            "action_attempts_exhausted",
            "action was not applied and no send attempts remain",
            outcome.unwrap_or("send failed and read-back confirmed the effect was not applied"),
            "action_pipeline",
            "inspect the transport failure and submit a new action with a fresh Idempotency-Key if still needed",
        )
        .with_observed_at(record.updated_at_ms)
        .non_retryable()),
        Some(ActionState::Unconfirmed) => Err(Fault::new(
            503,
            "action_unconfirmed",
            "action outcome could not be confirmed on read-back",
            outcome.unwrap_or(
                "send outcome is unconfirmed and host read-back did not establish whether the effect was applied",
            ),
            "action_pipeline",
            "retry with the same Idempotency-Key to reconcile via host read-back without duplicating the effect",
        )
        .with_observed_at(record.updated_at_ms)),
        _ => Err(Fault::new(
            503,
            "action_unavailable",
            "action could not be confirmed",
            outcome.map_or_else(
                || format!("action remained in nonterminal state {}", record.state),
                str::to_owned,
            ),
            "action_pipeline",
            "retry with the same Idempotency-Key to reconcile the action state",
        )
        .with_observed_at(record.updated_at_ms)),
    }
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
