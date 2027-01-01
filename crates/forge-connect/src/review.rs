use forge_core::action::{ActionDenial, ActionKind, ActionPreview, ActionTarget};
use forge_core::review::{
    ReviewAccount, ReviewDraft, ReviewDraftComment, ReviewInboxItem, ReviewTarget, ReviewVerdict,
};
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
    Comment {
        body: String,
    },
    Reply {
        thread: String,
        body: String,
    },
    ResolveThread {
        thread: String,
    },
    Approve,
    RequestChanges {
        body: String,
    },
    SubmitBatch {
        verdict: ReviewVerdict,
        body: String,
        comments: Vec<ReviewDraftComment>,
    },
}

impl ReviewAction {
    pub fn from_draft(draft: &ReviewDraft) -> Result<Self, ActionError> {
        if !draft.is_complete() {
            return Err(ActionError::Invalid("incomplete review draft"));
        }
        Ok(Self::SubmitBatch {
            verdict: draft.verdict.unwrap_or(ReviewVerdict::Comment),
            body: draft.body.clone(),
            comments: draft.comments.clone(),
        })
    }

    pub const fn kind(&self) -> ActionKind {
        match self {
            Self::Comment { .. } => ActionKind::Comment,
            Self::Reply { .. } => ActionKind::ReplyReview,
            Self::ResolveThread { .. } => ActionKind::ResolveThread,
            Self::Approve => ActionKind::ApproveReview,
            Self::RequestChanges { .. } => ActionKind::RequestChanges,
            Self::SubmitBatch { verdict, .. } => match verdict {
                ReviewVerdict::Comment => ActionKind::Comment,
                ReviewVerdict::Approve => ActionKind::ApproveReview,
                ReviewVerdict::RequestChanges => ActionKind::RequestChanges,
            },
        }
    }

    fn body(&self) -> Option<&str> {
        match self {
            Self::Comment { body }
            | Self::Reply { body, .. }
            | Self::RequestChanges { body }
            | Self::SubmitBatch { body, .. } => Some(body),
            _ => None,
        }
    }

    fn thread(&self) -> Option<&str> {
        match self {
            Self::Reply { thread, .. } | Self::ResolveThread { thread } => Some(thread),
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
        let (effect, cost) = match self {
            Self::SubmitBatch {
                verdict,
                body,
                comments,
            } => {
                let has_content = !body.trim().is_empty()
                    || !comments.is_empty()
                    || *verdict == ReviewVerdict::Approve;
                if !has_content || !comments.iter().all(ReviewDraftComment::is_complete) {
                    return Err(ActionError::Invalid("incomplete batch review action"));
                }
                let serialized_comments: Vec<_> = comments
                    .iter()
                    .map(|comment| {
                        json!({
                            "id": comment.id,
                            "path": comment.path,
                            "start_line": comment.start_line,
                            "line": comment.line,
                            "side": comment.side.map(forge_core::diff::CommentSide::as_str),
                            "body": comment.body,
                        })
                    })
                    .collect();
                (
                    json!({
                        "action": "submit_batch",
                        "verdict": verdict.as_str(),
                        "body": body,
                        "comments": serialized_comments,
                    })
                    .to_string(),
                    if comments.is_empty() {
                        "one host review update".to_owned()
                    } else {
                        format!(
                            "one host batch review ({} queued comment(s))",
                            comments.len()
                        )
                    },
                )
            }
            _ => (
                json!({"action": kind.as_str(), "thread": self.thread(), "body": self.body()})
                    .to_string(),
                "one host review update".to_owned(),
            ),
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
            cost,
            action_class: kind.class(),
            action_kind: kind,
            idempotency_key: idempotency_key.to_owned(),
        };
        let missing_body = !matches!(self, Self::SubmitBatch { .. })
            && self.body().is_some_and(|body| body.trim().is_empty());
        if !target.is_complete()
            || !preview.is_complete()
            || missing_body
            || self.thread().is_some_and(|thread| thread.trim().is_empty())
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
        if !draft.is_complete() {
            return Err(ActionError::Invalid(
                "review action does not match the draft",
            ));
        }
        let matches = match self {
            Self::SubmitBatch {
                verdict,
                body,
                comments,
            } => {
                draft.verdict.unwrap_or(ReviewVerdict::Comment) == *verdict
                    && &draft.body == body
                    && &draft.comments == comments
            }
            _ => draft.comments.is_empty() && self.body() == Some(&draft.body),
        };
        if !matches {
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
