use forge_core::action::{ActionDenial, ActionKind, ActionPreview, ActionTarget};
use forge_core::codeowners::{CodeOwner, compute_missing_owners};
use forge_core::review::{ReviewAccount, ReviewDraft, ReviewInboxItem, ReviewTarget};
use forge_store::{ActionRecord, SqliteStore, StoreError};
use serde_json::json;

use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};
use crate::{FetchOutcome, TransportError};

pub trait ReviewInboxSource {
    fn account(&self) -> &ReviewAccount;
    fn review_inbox(&mut self) -> FetchOutcome<Vec<ReviewInboxItem>>;
}

/// Only an authoritative snapshot can remove items belonging to an account.
pub fn sync_review_inbox(
    store: &mut SqliteStore,
    source: &mut dyn ReviewInboxSource,
) -> Result<FetchOutcome<Vec<ReviewInboxItem>>, StoreError> {
    let outcome = source.review_inbox();
    match &outcome {
        FetchOutcome::Complete { value, .. } => {
            store.replace_review_items(source.account(), value)?;
        }
        FetchOutcome::Empty { .. } => store.replace_review_items(source.account(), &[])?,
        _ => {}
    }
    Ok(outcome)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewAction {
    Comment { body: String },
    Reply { thread: String, body: String },
    ResolveThread { thread: String },
    Approve,
    RequestChanges { body: String },
    RequestReviewers { reviewers: Vec<String> },
}

impl ReviewAction {
    pub const fn kind(&self) -> ActionKind {
        match self {
            Self::Comment { .. } => ActionKind::Comment,
            Self::Reply { .. } => ActionKind::ReplyReview,
            Self::ResolveThread { .. } => ActionKind::ResolveThread,
            Self::Approve => ActionKind::ApproveReview,
            Self::RequestChanges { .. } => ActionKind::RequestChanges,
            Self::RequestReviewers { .. } => ActionKind::RequestReviewers,
        }
    }

    /// Build a `RequestReviewers` action for only the required code owners who
    /// have neither approved nor already been requested. Returns `None` when
    /// no reviewers are missing.
    pub fn for_missing_codeowners<'a>(
        required: &[CodeOwner],
        approved_reviewers: impl IntoIterator<Item = &'a str>,
        pending_reviewers: impl IntoIterator<Item = &'a str>,
    ) -> Option<Self> {
        let status = compute_missing_owners(required, approved_reviewers, pending_reviewers);
        let reviewers: Vec<String> = status
            .missing_requests
            .iter()
            .filter_map(|owner| match owner {
                CodeOwner::User(_) | CodeOwner::Team { .. } => Some(owner.to_handle()),
                CodeOwner::Email(_) => None,
            })
            .collect();
        (!reviewers.is_empty()).then_some(Self::RequestReviewers { reviewers })
    }

    fn body(&self) -> Option<&str> {
        match self {
            Self::Comment { body } | Self::Reply { body, .. } | Self::RequestChanges { body } => {
                Some(body)
            }
            _ => None,
        }
    }

    fn thread(&self) -> Option<&str> {
        match self {
            Self::Reply { thread, .. } | Self::ResolveThread { thread } => Some(thread),
            _ => None,
        }
    }

    fn reviewers(&self) -> Option<&[String]> {
        match self {
            Self::RequestReviewers { reviewers } => Some(reviewers),
            _ => None,
        }
    }

    pub fn preview(
        &self,
        target: &ReviewTarget,
        revision: &str,
        idempotency_key: &str,
    ) -> Result<ActionPreview, ActionError> {
        let kind = self.kind();
        let effect = match self {
            Self::RequestReviewers { reviewers } => {
                json!({"action": kind.as_str(), "reviewers": reviewers}).to_string()
            }
            _ => json!({"action": kind.as_str(), "thread": self.thread(), "body": self.body()})
                .to_string(),
        };
        let preview = ActionPreview {
            account: target.source.account.clone(),
            target: ActionTarget {
                repository: json!([
                    target.source.provider,
                    target.source.instance,
                    target.repository,
                ])
                .to_string(),
                subject: target.change.clone(),
            },
            expected_revision: revision.to_owned(),
            effect,
            cost: "one host review update".to_owned(),
            action_class: kind.class(),
            action_kind: kind,
            idempotency_key: idempotency_key.to_owned(),
        };
        if !target.is_complete()
            || !preview.is_complete()
            || self.body().is_some_and(|body| body.trim().is_empty())
            || self.thread().is_some_and(|thread| thread.trim().is_empty())
            || self.reviewers().is_some_and(|reviewers| {
                reviewers.is_empty()
                    || reviewers.iter().any(|r| {
                        let trimmed = r.trim();
                        trimmed.is_empty()
                            || trimmed == "@"
                            || trimmed.bytes().any(|b| b.is_ascii_whitespace())
                    })
            })
        {
            return Err(ActionError::Invalid("incomplete review action"));
        }
        Ok(preview)
    }

    pub fn preview_draft(
        &self,
        draft: &ReviewDraft,
        idempotency_key: &str,
    ) -> Result<ActionPreview, ActionError> {
        if !draft.is_complete() || self.body() != Some(&draft.body) {
            return Err(ActionError::Invalid(
                "review action does not match the draft",
            ));
        }
        self.preview(&draft.target, &draft.revision, idempotency_key)
    }
}

/// A connector bound to one authenticated provider, instance and account.
pub trait ReviewTransport {
    fn account(&self) -> &ReviewAccount;
    fn read_revision(&self, target: &ReviewTarget) -> Result<String, TransportError>;
    fn permission_allowed(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
    ) -> Result<bool, TransportError>;
    /// Return false only when it is safe to dispatch the same intent again.
    fn read_effect_applied(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
    ) -> Result<bool, TransportError>;
    fn send(
        &self,
        target: &ReviewTarget,
        action: &ReviewAction,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError>;
}

pub struct ReviewExecution<'a> {
    pub target: &'a ReviewTarget,
    pub action: &'a ReviewAction,
    pub draft_id: Option<&'a str>,
}

impl ReviewExecution<'_> {
    pub fn execute(
        &self,
        store: &mut SqliteStore,
        transport: &dyn ReviewTransport,
        request: &ActionRequest,
        conditions: impl FnMut(&ActionPreview) -> Result<ActionConditions, TransportError>,
    ) -> Result<ActionRecord, ActionError> {
        let preview = &request.preview;
        let expected = if let Some(id) = self.draft_id {
            let draft = store
                .get_review_draft(id)?
                .ok_or(ActionError::Invalid("unknown review draft"))?;
            if &draft.target != self.target {
                return Err(ActionError::Invalid(
                    "draft belongs to a different review target",
                ));
            }
            self.action
                .preview_draft(&draft, &preview.idempotency_key)?
        } else {
            self.action.preview(
                self.target,
                &preview.expected_revision,
                &preview.idempotency_key,
            )?
        };
        if preview != &expected || transport.account() != &self.target.source {
            return Err(ActionError::Invalid(
                "review target, effect or account differs from the preview",
            ));
        }
        let adapter = BoundReviewTransport {
            execution: self,
            transport,
        };
        let result = ActionPipeline::new(store, &adapter).execute(request, conditions)?;
        if self.draft_id.is_some()
            && result.outcome.as_deref() == Some(ActionDenial::Revision.reason())
        {
            return Err(ActionError::Invalid(
                "stale review draft: target revision changed; update the draft and preview before sending",
            ));
        }
        Ok(result)
    }
}

struct BoundReviewTransport<'a> {
    execution: &'a ReviewExecution<'a>,
    transport: &'a dyn ReviewTransport,
}

impl ActionTransport for BoundReviewTransport<'_> {
    fn read_revision(&self, _: &str, _: &str) -> Result<String, TransportError> {
        self.transport.read_revision(self.execution.target)
    }

    fn permission_allowed(&self, _: &ActionPreview) -> Result<bool, TransportError> {
        self.transport
            .permission_allowed(self.execution.target, self.execution.action)
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.transport
            .read_effect_applied(self.execution.target, self.execution.action, preview)
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.transport.send(
            self.execution.target,
            self.execution.action,
            preview,
            dispatch,
        )
    }
}
