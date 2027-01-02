use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

use forge_connect::GhCliTransport;
use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject, PauseQueueAction, RemoveLabelAction,
    RequeuePullRequestAction, ResumeQueueAction,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionState};
use forge_core::queue_control::{REQUEUE_COMMAND, is_github_actions_bot_identity};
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

enum ActionInputKind {
    AddLabel { subject: String, label: String },
    RemoveLabel { subject: String, label: String },
    RequeuePullRequest { subject: String, command: String },
    PauseQueue { reason: String },
    ResumeQueue,
}

struct Input {
    kind: ActionInputKind,
    repository: String,
    expected_revision: String,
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
        let take_required =
            |fields: &mut serde_json::Map<String, Value>, name: &str| match fields.remove(name) {
                Some(Value::String(value)) => Ok(value),
                _ => Err(invalid()),
            };
        let kind_name = take_required(&mut fields, "kind")?;
        let repository = take_required(&mut fields, "repository")?;
        let expected_revision = take_required(&mut fields, "expected_revision")?;
        let kind = match kind_name.as_str() {
            "add_label" => ActionInputKind::AddLabel {
                subject: take_required(&mut fields, "subject")?,
                label: take_required(&mut fields, "label")?,
            },
            "remove_label" => ActionInputKind::RemoveLabel {
                subject: take_required(&mut fields, "subject")?,
                label: take_required(&mut fields, "label")?,
            },
            "requeue_pull_request" => {
                let subject = take_required(&mut fields, "subject")?;
                let command = match fields.remove("command") {
                    None | Some(Value::Null) => REQUEUE_COMMAND.to_owned(),
                    Some(Value::String(cmd)) => cmd,
                    _ => return Err(invalid()),
                };
                ActionInputKind::RequeuePullRequest { subject, command }
            }
            "pause_queue" => {
                if let Some(subject) = fields.remove("subject")
                    && subject.as_str() != Some("queue")
                {
                    return Err(invalid());
                }
                ActionInputKind::PauseQueue {
                    reason: take_required(&mut fields, "reason")?,
                }
            }
            "resume_queue" => {
                if let Some(subject) = fields.remove("subject")
                    && subject.as_str() != Some("queue")
                {
                    return Err(invalid());
                }
                ActionInputKind::ResumeQueue
            }
            _ => return Err(invalid()),
        };
        if !fields.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            kind,
            repository,
            expected_revision,
            grant_id,
        })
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
        .ok_or_else(|| Fault::bad_request("valid Idempotency-Key required"))?;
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
        .map_err(|_| unavailable())?;
    result(&record)
}

fn parse_github_subject(raw: &str, pull_only: bool) -> Result<GitHubSubject> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    let (kind, number) = raw.split_once('/').ok_or_else(invalid)?;
    let number: u64 = super::http::sequence(number)?
        .try_into()
        .map_err(|_| invalid())?;
    if number == 0 || raw != format!("{kind}/{number}") {
        return Err(invalid());
    }
    match kind {
        "issue" if !pull_only => Ok(GitHubSubject::Issue(number)),
        "pull" => Ok(GitHubSubject::PullRequest(number)),
        _ => Err(invalid()),
    }
}

fn prepare(input: Input, identity: &ActionIdentity, key: &str) -> Result<ActionRequest> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    if input.repository.split('/').count() != 2
        || !input.repository.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
        || input.expected_revision.trim().is_empty()
        || input
            .grant_id
            .as_ref()
            .is_some_and(|grant| grant.trim().is_empty())
    {
        return Err(invalid());
    }
    let preview = match input.kind {
        ActionInputKind::AddLabel { subject, label } => {
            if label.trim().is_empty() {
                return Err(invalid());
            }
            let subject = parse_github_subject(&subject, false)?;
            AddLabelAction {
                repository: input.repository,
                subject,
                label,
            }
            .preview(&identity.account, &input.expected_revision, key)
        }
        ActionInputKind::RemoveLabel { subject, label } => {
            if label.trim().is_empty() {
                return Err(invalid());
            }
            let subject = parse_github_subject(&subject, false)?;
            RemoveLabelAction {
                repository: input.repository,
                subject,
                label,
            }
            .preview(&identity.account, &input.expected_revision, key)
        }
        ActionInputKind::RequeuePullRequest { subject, command } => {
            if command.trim().is_empty() {
                return Err(invalid());
            }
            if is_github_actions_bot_identity(&identity.actor)
                || is_github_actions_bot_identity(&identity.account)
            {
                return Err(Fault::new(
                    403,
                    "action_refused",
                    "requeue commands require a non-github-actions[bot] account",
                ));
            }
            let GitHubSubject::PullRequest(pull_request) = parse_github_subject(&subject, true)?
            else {
                return Err(invalid());
            };
            RequeuePullRequestAction {
                repository: input.repository,
                pull_request,
                command,
            }
            .preview(&identity.account, &input.expected_revision, key)
        }
        ActionInputKind::PauseQueue { reason } => {
            if reason.trim().is_empty() {
                return Err(invalid());
            }
            PauseQueueAction {
                repository: input.repository,
                reason,
            }
            .preview(&identity.account, &input.expected_revision, key)
        }
        ActionInputKind::ResumeQueue => ResumeQueueAction {
            repository: input.repository,
        }
        .preview(&identity.account, &input.expected_revision, key),
    };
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
