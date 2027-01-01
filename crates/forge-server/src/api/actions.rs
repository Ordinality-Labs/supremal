use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

use forge_connect::GhCliTransport;
use forge_connect::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject,
};
use forge_connect::review::{
    GitHubReviewTransport, ReviewAction, ReviewExecution, ReviewTransport,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionState};
use forge_core::review::ReviewTarget;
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

pub(crate) struct Actions {
    identity: ActionIdentity,
    transport: Box<dyn ActionTransport + Send + Sync>,
    review_transport: Option<Box<dyn ReviewTransport + Send + Sync>>,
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
        let transport = GhCliTransport::new(profile.clone(), account.clone())
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        let review_gh = GhCliTransport::new(profile, account)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        Ok(
            Self::new(identity, Box::new(GhCliActionTransport::new(transport)))
                .with_review_transport(Box::new(GitHubReviewTransport::from_gh_cli(review_gh))),
        )
    }

    pub fn new(
        identity: ActionIdentity,
        transport: Box<dyn ActionTransport + Send + Sync>,
    ) -> Self {
        Self {
            identity,
            transport,
            review_transport: None,
            serial: Mutex::new(()),
        }
    }

    pub fn with_review_transport(
        mut self,
        review_transport: Box<dyn ReviewTransport + Send + Sync>,
    ) -> Self {
        self.review_transport = Some(review_transport);
        self
    }
}

enum Input {
    AddLabel {
        repository: String,
        subject: String,
        expected_revision: String,
        label: String,
        grant_id: Option<String>,
    },
    Review {
        provider: Option<String>,
        instance: Option<String>,
        repository: String,
        change: String,
        expected_revision: String,
        action: ReviewAction,
        draft_id: Option<String>,
        grant_id: Option<String>,
    },
}

impl Input {
    fn parse(value: Value) -> Result<Self> {
        let invalid = || Fault::bad_request("invalid action fields");
        let Value::Object(mut fields) = value else {
            return Err(invalid());
        };
        let optional_str =
            |fields: &mut serde_json::Map<String, Value>, name: &str| -> Result<Option<String>> {
                match fields.remove(name) {
                    None | Some(Value::Null) => Ok(None),
                    Some(Value::String(v)) => Ok(Some(v)),
                    _ => Err(invalid()),
                }
            };
        let required_str =
            |fields: &mut serde_json::Map<String, Value>, name: &str| -> Result<String> {
                match fields.remove(name) {
                    Some(Value::String(v)) => Ok(v),
                    _ => Err(invalid()),
                }
            };
        let grant_id = optional_str(&mut fields, "grant_id")?;
        let kind = required_str(&mut fields, "kind")?;
        let input = match kind.as_str() {
            "add_label" => {
                let input = Self::AddLabel {
                    repository: required_str(&mut fields, "repository")?,
                    subject: required_str(&mut fields, "subject")?,
                    expected_revision: required_str(&mut fields, "expected_revision")?,
                    label: required_str(&mut fields, "label")?,
                    grant_id,
                };
                if !fields.is_empty() {
                    return Err(invalid());
                }
                input
            }
            "comment" | "reply_review" | "resolve_thread" | "approve_review"
            | "request_changes" => {
                let provider = optional_str(&mut fields, "provider")?;
                let instance = optional_str(&mut fields, "instance")?;
                let repository = required_str(&mut fields, "repository")?;
                let change = required_str(&mut fields, "change")?;
                let expected_revision = required_str(&mut fields, "expected_revision")?;
                let draft_id = optional_str(&mut fields, "draft_id")?;
                let action = match kind.as_str() {
                    "comment" => ReviewAction::Comment {
                        body: required_str(&mut fields, "body")?,
                    },
                    "reply_review" => ReviewAction::Reply {
                        thread: required_str(&mut fields, "thread")?,
                        body: required_str(&mut fields, "body")?,
                    },
                    "resolve_thread" => ReviewAction::ResolveThread {
                        thread: required_str(&mut fields, "thread")?,
                    },
                    "approve_review" => {
                        let _ = optional_str(&mut fields, "body")?;
                        ReviewAction::Approve
                    }
                    "request_changes" => ReviewAction::RequestChanges {
                        body: required_str(&mut fields, "body")?,
                    },
                    _ => unreachable!(),
                };
                if !fields.is_empty() {
                    return Err(invalid());
                }
                Self::Review {
                    provider,
                    instance,
                    repository,
                    change,
                    expected_revision,
                    action,
                    draft_id,
                    grant_id,
                }
            }
            _ => return Err(invalid()),
        };
        Ok(input)
    }
}

pub(super) fn submit(
    state: &State,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    submit_with(state.actions.as_ref(), &state.db, request, stream, buffered)
}

pub(crate) fn submit_with(
    actions: Option<&Actions>,
    db: &Path,
    request: &Request,
    stream: &mut TcpStream,
    buffered: Vec<u8>,
) -> Result<(u16, Value)> {
    let key = request
        .header("idempotency-key")
        .filter(|key| {
            !key.is_empty() && key.len() <= 128 && key.bytes().all(|b| b.is_ascii_graphic())
        })
        .ok_or_else(|| Fault::bad_request("valid Idempotency-Key required"))?;
    let input = Input::parse(request.body(stream, buffered)?)?;
    let actions = actions.ok_or_else(|| {
        Fault::new(
            403,
            "actions_disabled",
            "no action identity configured for this session",
        )
    })?;
    match input {
        Input::AddLabel {
            repository,
            subject,
            expected_revision,
            label,
            grant_id,
        } => {
            let action_request = prepare_add_label(
                repository,
                subject,
                expected_revision,
                label,
                grant_id,
                &actions.identity,
                key,
            )?;
            let _lock = actions.serial.lock().map_err(|_| unavailable())?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            if let Some(previous) = store
                .get_action_by_idempotency_key(key)
                .map_err(Fault::store)?
            {
                if !action_request.matches_record(&previous) {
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
                .execute(&action_request, |_| {
                    Ok(ActionConditions {
                        now_ms: claims::now_ms(),
                        permission_allowed: true,
                        policy_allowed: true,
                    })
                })
                .map_err(|_| unavailable())?;
            result(&record)
        }
        Input::Review {
            provider,
            instance,
            repository,
            change,
            expected_revision,
            action,
            draft_id,
            grant_id,
        } => {
            let review_transport = actions.review_transport.as_deref().ok_or_else(|| {
                Fault::new(
                    403,
                    "review_actions_disabled",
                    "no review transport configured for this session",
                )
            })?;
            let bound = review_transport.account();
            if provider.as_deref().is_some_and(|p| p != bound.provider)
                || instance.as_deref().is_some_and(|i| i != bound.instance)
                || grant_id
                    .as_ref()
                    .is_some_and(|grant| grant.trim().is_empty())
                || draft_id
                    .as_ref()
                    .is_some_and(|draft| draft.trim().is_empty())
            {
                return Err(Fault::bad_request("invalid review action target or fields"));
            }
            let target = ReviewTarget {
                source: bound.clone(),
                repository,
                change,
            };
            let preview = action
                .preview(&target, &expected_revision, key)
                .map_err(|_| Fault::bad_request("invalid review action target or preview"))?;
            let action_request = ActionRequest {
                id: format!("api-{}", forge_store::sha256_hex(key.as_bytes())),
                preview,
                grant_id,
                approval: None,
                actors: ActionActors {
                    initiator: actions.identity.actor.clone(),
                    agent: None,
                    executor: "sup serve".to_owned(),
                    account: actions.identity.account.clone(),
                },
            };
            let _lock = actions.serial.lock().map_err(|_| unavailable())?;
            let mut store = SqliteStore::open(db).map_err(Fault::store)?;
            if let Some(previous) = store
                .get_action_by_idempotency_key(key)
                .map_err(Fault::store)?
            {
                if !action_request.matches_record(&previous) {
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
            let execution = ReviewExecution {
                target: &target,
                action: &action,
                draft_id: draft_id.as_deref(),
            };
            let record = execution
                .execute(&mut store, review_transport, &action_request, |_| {
                    Ok(ActionConditions {
                        now_ms: claims::now_ms(),
                        permission_allowed: true,
                        policy_allowed: true,
                    })
                })
                .map_err(|err| match err {
                    ActionError::Invalid(msg) => Fault::bad_request(msg),
                    _ => unavailable(),
                })?;
            result(&record)
        }
    }
}

fn prepare_add_label(
    repository: String,
    subject: String,
    expected_revision: String,
    label: String,
    grant_id: Option<String>,
    identity: &ActionIdentity,
    key: &str,
) -> Result<ActionRequest> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    let (kind, number) = subject.split_once('/').ok_or_else(invalid)?;
    let number = super::http::sequence(number)?
        .try_into()
        .map_err(|_| invalid())?;
    if number == 0
        || repository.split('/').count() != 2
        || !repository.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        || label.trim().is_empty()
        || expected_revision.trim().is_empty()
        || grant_id
            .as_ref()
            .is_some_and(|grant| grant.trim().is_empty())
    {
        return Err(invalid());
    }
    let parsed_subject = match kind {
        "issue" => GitHubSubject::Issue(number),
        "pull" => GitHubSubject::PullRequest(number),
        _ => return Err(invalid()),
    };
    if subject != format!("{kind}/{number}") {
        return Err(invalid());
    }
    let preview = AddLabelAction {
        repository,
        subject: parsed_subject,
        label,
    }
    .preview(&identity.account, &expected_revision, key);
    Ok(ActionRequest {
        id: format!("api-{}", forge_store::sha256_hex(key.as_bytes())),
        preview,
        grant_id,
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

fn result(record: &ActionRecord) -> Result<(u16, Value)> {
    match ActionState::parse(&record.state) {
        Some(ActionState::Confirmed) => {
            Ok((200, views::envelope("actions", true, action_json(record))))
        }
        Some(ActionState::Refused | ActionState::Superseded) => Err(Fault::new(
            403,
            "action_refused",
            "action denied by authorization or live checks",
        )),
        Some(ActionState::NotSent) => Err(Fault::new(
            503,
            "action_attempts_exhausted",
            "action was not applied and no send attempts remain",
        )
        .non_retryable()),
        _ => Err(unavailable()),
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
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    })
}
