use std::io;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Mutex;

#[cfg(test)]
use forge_connect::TransportError;
use forge_connect::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, AddLabelAction,
    GhCliActionTransport, GitHubSubject,
};
use forge_connect::review::{
    GhCliReviewInboxSource, GhCliReviewTransport, ReviewAction, ReviewExecution, ReviewInboxSource,
    ReviewTransport, sync_review_inbox,
};
use forge_connect::{FetchOutcome, GhCliTransport};
use forge_core::account::AccountId;
#[cfg(test)]
use forge_core::action::ActionPreview;
use forge_core::action::{ActionActors, ActionDenial, ActionKind, ActionState};
#[cfg(test)]
use forge_core::review::ReviewInboxItem;
use forge_core::review::{ReviewAccount, ReviewTarget};
use forge_store::profile::Profile;
use forge_store::review::review_item_json;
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
    review_account: ReviewAccount,
    transport: Box<dyn ActionTransport + Send + Sync>,
    review_transport: Box<dyn ReviewTransport + Send + Sync>,
    review_source: Mutex<Box<dyn ReviewInboxSource + Send>>,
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
        let review_account = ReviewAccount {
            provider: account.provider().to_owned(),
            instance: account.instance().to_owned(),
            account: account.user_id().to_owned(),
        };
        identity.account = account.to_string();
        let transport = GhCliTransport::new(profile, account)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err.to_string()))?;
        Ok(Self::with_reviews(
            identity,
            review_account,
            Box::new(GhCliActionTransport::new(transport.clone())),
            Box::new(GhCliReviewTransport::new(transport.clone())),
            Box::new(GhCliReviewInboxSource::new(transport)),
        ))
    }

    #[cfg(test)]
    pub fn new(
        identity: ActionIdentity,
        transport: Box<dyn ActionTransport + Send + Sync>,
    ) -> Self {
        let review_account = AccountId::parse(&identity.account)
            .map(|account| ReviewAccount {
                provider: account.provider().to_owned(),
                instance: account.instance().to_owned(),
                account: account.user_id().to_owned(),
            })
            .unwrap_or_else(|| ReviewAccount {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: identity.account.clone(),
            });
        Self::with_reviews(
            identity,
            review_account.clone(),
            transport,
            Box::new(UnavailableReviewBackend(review_account.clone())),
            Box::new(UnavailableReviewBackend(review_account)),
        )
    }

    pub fn with_reviews(
        identity: ActionIdentity,
        review_account: ReviewAccount,
        transport: Box<dyn ActionTransport + Send + Sync>,
        review_transport: Box<dyn ReviewTransport + Send + Sync>,
        review_source: Box<dyn ReviewInboxSource + Send>,
    ) -> Self {
        Self {
            identity,
            review_account,
            transport,
            review_transport,
            review_source: Mutex::new(review_source),
            serial: Mutex::new(()),
        }
    }
}

#[cfg(test)]
struct UnavailableReviewBackend(ReviewAccount);

#[cfg(test)]
impl ReviewInboxSource for UnavailableReviewBackend {
    fn account(&self) -> &ReviewAccount {
        &self.0
    }

    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>> {
        FetchOutcome::Denied {
            message: "review inbox sync is not configured".to_owned(),
            fetched_at_ms: claims::now_ms(),
        }
    }
}

#[cfg(test)]
impl ReviewTransport for UnavailableReviewBackend {
    fn account(&self) -> &ReviewAccount {
        &self.0
    }

    fn read_revision(&self, _: &ReviewTarget) -> std::result::Result<String, TransportError> {
        Err(TransportError::Failed(
            "review transport is not configured".to_owned(),
        ))
    }

    fn permission_allowed(
        &self,
        _: &ReviewTarget,
        _: &ReviewAction,
    ) -> std::result::Result<bool, TransportError> {
        Ok(false)
    }

    fn read_effect_applied(
        &self,
        _: &ReviewTarget,
        _: &ReviewAction,
        _: &ActionPreview,
    ) -> std::result::Result<bool, TransportError> {
        Err(TransportError::Failed(
            "review transport is not configured".to_owned(),
        ))
    }

    fn send(
        &self,
        _: &ReviewTarget,
        _: &ReviewAction,
        _: &ActionPreview,
        _: forge_connect::action::Dispatch<'_>,
    ) -> std::result::Result<String, TransportError> {
        Err(TransportError::Failed(
            "review transport is not configured".to_owned(),
        ))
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
        kind: ActionKind,
        repository: String,
        subject: String,
        expected_revision: String,
        body: Option<String>,
        thread: Option<String>,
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
        let optional =
            |fields: &mut serde_json::Map<String, Value>, name: &str| match fields.remove(name) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::String(value)) => Ok(Some(value)),
                _ => Err(invalid()),
            };
        let required =
            |fields: &mut serde_json::Map<String, Value>, name: &str| match fields.remove(name) {
                Some(Value::String(value)) => Ok(value),
                _ => Err(invalid()),
            };
        let grant_id = optional(&mut fields, "grant_id")?;
        let kind = required(&mut fields, "kind")?;
        let input = match kind.as_str() {
            "add_label" => Self::AddLabel {
                repository: required(&mut fields, "repository")?,
                subject: required(&mut fields, "subject")?,
                expected_revision: required(&mut fields, "expected_revision")?,
                label: required(&mut fields, "label")?,
                grant_id,
            },
            "comment" | "reply_review" | "resolve_thread" | "approve_review"
            | "request_changes" => {
                let kind = ActionKind::parse(&kind).ok_or_else(invalid)?;
                let repository = required(&mut fields, "repository")?;
                let subject = required(&mut fields, "subject")?;
                let expected_revision = required(&mut fields, "expected_revision")?;
                let body = optional(&mut fields, "body")?;
                let thread = optional(&mut fields, "thread")?;
                let draft_id = optional(&mut fields, "draft_id")?;
                match kind {
                    ActionKind::Comment | ActionKind::RequestChanges => {
                        if thread.is_some() || (body.is_none() && draft_id.is_none()) {
                            return Err(invalid());
                        }
                    }
                    ActionKind::ReplyReview => {
                        if thread.is_none() || (body.is_none() && draft_id.is_none()) {
                            return Err(invalid());
                        }
                    }
                    ActionKind::ResolveThread => {
                        if thread.is_none() || body.is_some() || draft_id.is_some() {
                            return Err(invalid());
                        }
                    }
                    ActionKind::ApproveReview => {
                        if thread.is_some() || body.is_some() || draft_id.is_some() {
                            return Err(invalid());
                        }
                    }
                    _ => return Err(invalid()),
                }
                Self::Review {
                    kind,
                    repository,
                    subject,
                    expected_revision,
                    body,
                    thread,
                    draft_id,
                    grant_id,
                }
            }
            _ => return Err(invalid()),
        };
        if !fields.is_empty() {
            return Err(invalid());
        }
        Ok(input)
    }
}

pub(super) fn sync_reviews(state: &State) -> Result<(u16, Value)> {
    let actions = state.actions.as_ref().ok_or_else(|| {
        Fault::new(
            403,
            "actions_disabled",
            "no action identity configured for this session",
        )
    })?;
    let _lock = actions.serial.lock().map_err(|_| unavailable())?;
    let mut source = actions.review_source.lock().map_err(|_| unavailable())?;
    let mut store = SqliteStore::open(&state.db).map_err(Fault::store)?;
    let outcome = sync_review_inbox(&mut store, source.as_mut()).map_err(Fault::store)?;
    let account = source.account();
    match outcome {
        FetchOutcome::Complete {
            value,
            fetched_at_ms,
        } => Ok((
            200,
            views::envelope(
                "reviews sync",
                true,
                json!({
                    "provider": account.provider,
                    "instance": account.instance,
                    "account": account.account,
                    "outcome": "complete",
                    "count": value.len(),
                    "fetched_at_ms": fetched_at_ms,
                    "items": value.iter().map(review_item_json).collect::<Vec<_>>(),
                }),
            ),
        )),
        FetchOutcome::Empty { fetched_at_ms } => Ok((
            200,
            views::envelope(
                "reviews sync",
                true,
                json!({
                    "provider": account.provider,
                    "instance": account.instance,
                    "account": account.account,
                    "outcome": "empty",
                    "count": 0,
                    "fetched_at_ms": fetched_at_ms,
                    "items": [],
                }),
            ),
        )),
        FetchOutcome::Denied { .. } => Err(Fault::new(
            403,
            "review_sync_denied",
            "review inbox sync denied by host or account configuration",
        )),
        FetchOutcome::RateLimited { .. } => Err(Fault::new(
            503,
            "review_sync_rate_limited",
            "review inbox sync rate limited by host",
        )),
        FetchOutcome::Partial { .. } | FetchOutcome::Stale { .. } => Err(Fault::new(
            503,
            "review_sync_incomplete",
            "review inbox sync was incomplete; existing items were preserved",
        )),
        FetchOutcome::Deleted { .. } => Err(Fault::new(
            404,
            "not_found",
            "review inbox target not found",
        )),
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
    let _lock = actions.serial.lock().map_err(|_| unavailable())?;
    let mut store = SqliteStore::open(&state.db).map_err(Fault::store)?;
    match input {
        Input::AddLabel {
            repository,
            subject,
            expected_revision,
            label,
            grant_id,
        } => {
            let request = prepare_add_label(
                repository,
                subject,
                expected_revision,
                label,
                grant_id,
                &actions.identity,
                key,
            )?;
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
        Input::Review {
            kind,
            repository,
            subject,
            expected_revision,
            body,
            thread,
            draft_id,
            grant_id,
        } => {
            let (target, action, request) = prepare_review(
                &store,
                kind,
                repository,
                subject,
                expected_revision,
                body,
                thread,
                draft_id.as_deref(),
                grant_id,
                actions,
                key,
            )?;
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
                if draft_id.is_some()
                    && previous.outcome.as_deref() == Some(ActionDenial::Revision.reason())
                {
                    return Err(Fault::new(
                        409,
                        "stale_draft",
                        "stale review draft: target revision changed; update the draft and preview before sending",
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
                .execute(
                    &mut store,
                    actions.review_transport.as_ref(),
                    &request,
                    |_| {
                        Ok(ActionConditions {
                            now_ms: claims::now_ms(),
                            permission_allowed: true,
                            policy_allowed: true,
                        })
                    },
                )
                .map_err(map_review_error)?;
            result(&record)
        }
    }
}

fn valid_repository(repository: &str) -> bool {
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
        || !valid_repository(&repository)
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

#[allow(clippy::too_many_arguments)]
fn prepare_review(
    store: &SqliteStore,
    kind: ActionKind,
    repository: String,
    subject: String,
    expected_revision: String,
    body: Option<String>,
    thread: Option<String>,
    draft_id: Option<&str>,
    grant_id: Option<String>,
    actions: &Actions,
    key: &str,
) -> Result<(ReviewTarget, ReviewAction, ActionRequest)> {
    let invalid = || Fault::bad_request("invalid review action target or preview");
    let raw_number = subject.strip_prefix("pull/").unwrap_or(&subject);
    let number: u64 = super::http::sequence(raw_number)?
        .try_into()
        .map_err(|_| invalid())?;
    if number == 0
        || raw_number != number.to_string()
        || !valid_repository(&repository)
        || expected_revision.trim().is_empty()
        || grant_id
            .as_ref()
            .is_some_and(|grant| grant.trim().is_empty())
        || draft_id.is_some_and(|id| id.trim().is_empty())
    {
        return Err(invalid());
    }
    let resolved_body = match (body, draft_id) {
        (Some(body), _) => Some(body),
        (None, Some(id)) => {
            let draft = store
                .get_review_draft(id)
                .map_err(Fault::store)?
                .ok_or_else(|| Fault::bad_request("unknown review draft"))?;
            Some(draft.body)
        }
        (None, None) => None,
    };
    let action = match kind {
        ActionKind::Comment => ReviewAction::Comment {
            body: resolved_body.ok_or_else(invalid)?,
        },
        ActionKind::ReplyReview => ReviewAction::Reply {
            thread: thread.ok_or_else(invalid)?,
            body: resolved_body.ok_or_else(invalid)?,
        },
        ActionKind::ResolveThread => ReviewAction::ResolveThread {
            thread: thread.ok_or_else(invalid)?,
        },
        ActionKind::ApproveReview => ReviewAction::Approve,
        ActionKind::RequestChanges => ReviewAction::RequestChanges {
            body: resolved_body.ok_or_else(invalid)?,
        },
        _ => return Err(invalid()),
    };
    let target = ReviewTarget {
        source: actions.review_account.clone(),
        repository,
        change: number.to_string(),
    };
    let preview = action
        .preview(&target, &expected_revision, key)
        .map_err(|_| invalid())?;
    let request = ActionRequest {
        id: format!("api-{}", forge_store::sha256_hex(key.as_bytes())),
        preview,
        grant_id,
        approval: None,
        actors: ActionActors {
            initiator: actions.identity.actor.clone(),
            agent: None,
            executor: "sup serve".to_owned(),
            account: actions.review_account.account.clone(),
        },
    };
    Ok((target, action, request))
}

fn map_review_error(error: ActionError) -> Fault {
    match error {
        ActionError::Invalid(reason) if reason.starts_with("stale review draft") => {
            Fault::new(409, "stale_draft", reason)
        }
        ActionError::Invalid(reason) => Fault::bad_request(reason),
        _ => unavailable(),
    }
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
