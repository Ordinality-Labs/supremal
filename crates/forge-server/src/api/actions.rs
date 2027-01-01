use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

use forge_connect::GhCliTransport;
use forge_connect::action::{
    ActionConditions, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject,
};
use forge_connect::review::ReviewAction;
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionPreview, ActionState, ActionTarget};
use forge_core::diff::CommentSide;
use forge_core::review::{ReviewDraftComment, ReviewVerdict};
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

enum Input {
    AddLabel {
        repository: String,
        subject: String,
        expected_revision: String,
        label: String,
        grant_id: Option<String>,
    },
    SubmitReviewBatch {
        repository: String,
        subject: String,
        expected_revision: String,
        verdict: ReviewVerdict,
        body: String,
        comments: Vec<ReviewDraftComment>,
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
        let grant_id = match fields.remove("grant_id") {
            None | Some(Value::Null) => None,
            Some(Value::String(grant)) => Some(grant),
            _ => return Err(invalid()),
        };
        let kind = match fields.remove("kind") {
            Some(Value::String(kind)) => kind,
            _ => return Err(invalid()),
        };
        let mut required = |name| match fields.remove(name) {
            Some(Value::String(value)) => Ok(value),
            _ => Err(invalid()),
        };
        match kind.as_str() {
            "add_label" => {
                let input = Self::AddLabel {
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
            "submit_review_batch" => {
                let repository = required("repository")?;
                let subject = required("subject")?;
                let expected_revision = required("expected_revision")?;
                let verdict_str = required("verdict")?;
                let verdict = ReviewVerdict::parse(&verdict_str).ok_or_else(invalid)?;
                let body = match fields.remove("body") {
                    None | Some(Value::Null) => String::new(),
                    Some(Value::String(body)) => body,
                    _ => return Err(invalid()),
                };
                let draft_id = match fields.remove("draft_id") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(id)) if !id.trim().is_empty() => Some(id),
                    _ => return Err(invalid()),
                };
                let comments = match fields.remove("comments") {
                    None | Some(Value::Null) => Vec::new(),
                    Some(Value::Array(items)) => items
                        .into_iter()
                        .map(|item| parse_draft_comment(item).ok_or_else(invalid))
                        .collect::<Result<Vec<_>>>()?,
                    _ => return Err(invalid()),
                };
                if !fields.is_empty() {
                    return Err(invalid());
                }
                Ok(Self::SubmitReviewBatch {
                    repository,
                    subject,
                    expected_revision,
                    verdict,
                    body,
                    comments,
                    draft_id,
                    grant_id,
                })
            }
            _ => Err(invalid()),
        }
    }

    fn draft_id(&self) -> Option<&str> {
        match self {
            Self::SubmitReviewBatch { draft_id, .. } => draft_id.as_deref(),
            Self::AddLabel { .. } => None,
        }
    }
}

fn parse_draft_comment(value: Value) -> Option<ReviewDraftComment> {
    let Value::Object(mut fields) = value else {
        return None;
    };
    let id = match fields.remove("id") {
        Some(Value::String(v)) => v,
        _ => return None,
    };
    let path = match fields.remove("path") {
        Some(Value::String(v)) => v,
        _ => return None,
    };
    let body = match fields.remove("body") {
        Some(Value::String(v)) => v,
        _ => return None,
    };
    let parse_u32 = |v: Option<Value>| match v {
        None | Some(Value::Null) => Some(None),
        Some(Value::Number(n)) => n.as_u64().and_then(|x| u32::try_from(x).ok()).map(Some),
        _ => None,
    };
    let start_line = parse_u32(fields.remove("start_line"))?;
    let line = parse_u32(fields.remove("line"))?;
    let side = match fields.remove("side") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(CommentSide::parse(&s)?),
        _ => return None,
    };
    if !fields.is_empty() {
        return None;
    }
    let comment = ReviewDraftComment {
        id,
        path,
        start_line,
        line,
        side,
        body,
    };
    comment.is_complete().then_some(comment)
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
    let draft_id = input.draft_id().map(str::to_owned);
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
    if ActionState::parse(&record.state) == Some(ActionState::Confirmed)
        && let Some(id) = draft_id.as_deref()
    {
        let _ = store.delete_review_draft(id);
    }
    result(&record)
}

fn validate_repository(repository: &str) -> bool {
    repository.split('/').count() == 2
        && repository.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

fn prepare(input: Input, identity: &ActionIdentity, key: &str) -> Result<ActionRequest> {
    let invalid = || Fault::bad_request("invalid action target or preview");
    let (preview, grant_id) = match input {
        Input::AddLabel {
            repository,
            subject,
            expected_revision,
            label,
            grant_id,
        } => {
            let (kind, number) = subject.split_once('/').ok_or_else(invalid)?;
            let number = super::http::sequence(number)?
                .try_into()
                .map_err(|_| invalid())?;
            if number == 0
                || !validate_repository(&repository)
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
            (preview, grant_id)
        }
        Input::SubmitReviewBatch {
            repository,
            subject,
            expected_revision,
            verdict,
            body,
            comments,
            grant_id,
            ..
        } => {
            let (kind, number) = subject.split_once('/').ok_or_else(invalid)?;
            let number: u64 = super::http::sequence(number)?
                .try_into()
                .map_err(|_| invalid())?;
            if kind != "pull"
                || number == 0
                || subject != format!("pull/{number}")
                || !validate_repository(&repository)
                || expected_revision.trim().is_empty()
                || grant_id
                    .as_ref()
                    .is_some_and(|grant| grant.trim().is_empty())
            {
                return Err(invalid());
            }
            let action = ReviewAction::SubmitBatch {
                verdict,
                body: body.clone(),
                comments: comments.clone(),
            };
            let has_content = !body.trim().is_empty()
                || !comments.is_empty()
                || verdict == ReviewVerdict::Approve;
            if !has_content || !comments.iter().all(ReviewDraftComment::is_complete) {
                return Err(invalid());
            }
            let serialized_comments: Vec<_> = comments
                .iter()
                .map(|comment| {
                    json!({
                        "id": comment.id,
                        "path": comment.path,
                        "start_line": comment.start_line,
                        "line": comment.line,
                        "side": comment.side.map(CommentSide::as_str),
                        "body": comment.body,
                    })
                })
                .collect();
            let action_kind = action.kind();
            let preview = ActionPreview {
                account: identity.account.clone(),
                target: ActionTarget {
                    repository,
                    subject,
                },
                expected_revision,
                effect: json!({
                    "action": "submit_batch",
                    "verdict": verdict.as_str(),
                    "body": body,
                    "comments": serialized_comments,
                })
                .to_string(),
                cost: if comments.is_empty() {
                    "one host review update".to_owned()
                } else {
                    format!(
                        "one host batch review ({} queued comment(s))",
                        comments.len()
                    )
                },
                action_class: action_kind.class(),
                action_kind,
                idempotency_key: key.to_owned(),
            };
            (preview, grant_id)
        }
    };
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
