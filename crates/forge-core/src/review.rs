use alloc::{string::String, vec::Vec};

use crate::action::ActionKind;
use crate::diff::CommentSide;

macro_rules! review_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value { $($value => Some(Self::$variant),)+ _ => None }
            }
        }
    };
}

review_enum!(ReviewItemKind {
    ReviewRequest => "review_request", OpenThread => "open_thread", Mention => "mention",
});

review_enum!(ReviewNextAction {
    Review => "review", Reply => "reply", Read => "read",
});

impl ReviewItemKind {
    pub const fn next_action(self) -> ReviewNextAction {
        match self {
            Self::ReviewRequest => ReviewNextAction::Review,
            Self::OpenThread => ReviewNextAction::Reply,
            Self::Mention => ReviewNextAction::Read,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ReviewAccount {
    pub provider: String,
    pub instance: String,
    pub account: String,
}

impl ReviewAccount {
    pub fn is_complete(&self) -> bool {
        [&self.provider, &self.instance, &self.account]
            .into_iter()
            .all(|part| !part.trim().is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewTarget {
    pub source: ReviewAccount,
    pub repository: String,
    pub change: String,
}

impl ReviewTarget {
    pub fn is_complete(&self) -> bool {
        self.source.is_complete()
            && !self.repository.trim().is_empty()
            && !self.change.trim().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostApproval {
    pub provider: String,
    pub instance: String,
    pub repository: String,
    pub change: String,
    pub reviewer: String,
    pub decision: String,
}

pub fn evaluate_host_approvals(
    target: &ReviewTarget,
    approvals: Vec<HostApproval>,
) -> (Vec<HostApproval>, Vec<HostApproval>) {
    approvals.into_iter().partition(|approval| {
        approval.provider == target.source.provider
            && approval.instance == target.source.instance
            && approval.repository == target.repository
            && approval.change == target.change
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostSays {
    pub approval_state: Option<String>,
    pub approval_rules: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupremalSaw {
    pub revision: String,
    pub trunk: Option<String>,
    pub rehearsal: Option<String>,
    pub observed_at_ms: i64,
}

review_enum!(ProofVerifies {
    NotRequired => "not_required", Unknown => "unknown",
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedNow {
    pub actions: Vec<ActionKind>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FourFacts {
    pub host_says: HostSays,
    pub supremal_saw: SupremalSaw,
    pub proof_verifies: ProofVerifies,
    pub allowed_now: AllowedNow,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewInboxItem {
    pub id: String,
    pub kind: ReviewItemKind,
    pub target: ReviewTarget,
    pub title: String,
    pub facts: FourFacts,
    pub approvals: Vec<HostApproval>,
}

pub fn build_review_inbox(mut items: Vec<ReviewInboxItem>) -> Vec<ReviewInboxItem> {
    items.sort_unstable_by(|a, b| {
        (a.kind.next_action(), &a.target.source, &a.id).cmp(&(
            b.kind.next_action(),
            &b.target.source,
            &b.id,
        ))
    });
    items
}

review_enum!(ReviewVerdict {
    Comment => "comment", Approve => "approve", RequestChanges => "request_changes",
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDraftComment {
    pub id: String,
    pub path: String,
    pub start_line: Option<u32>,
    pub line: Option<u32>,
    pub side: Option<CommentSide>,
    pub body: String,
}

impl ReviewDraftComment {
    pub fn is_complete(&self) -> bool {
        if self.id.trim().is_empty() || self.path.trim().is_empty() || self.body.trim().is_empty() {
            return false;
        }
        match self.line {
            None => self.start_line.is_none() && self.side.is_none(),
            Some(end) => {
                end > 0
                    && self.side.is_some()
                    && self
                        .start_line
                        .is_none_or(|start| start > 0 && start <= end)
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDraft {
    pub id: String,
    pub target: ReviewTarget,
    pub revision: String,
    pub body: String,
    pub verdict: Option<ReviewVerdict>,
    pub comments: Vec<ReviewDraftComment>,
}

impl ReviewDraft {
    pub fn is_complete(&self) -> bool {
        let has_content = !self.body.trim().is_empty()
            || !self.comments.is_empty()
            || self.verdict == Some(ReviewVerdict::Approve);
        self.target.is_complete()
            && !self.id.trim().is_empty()
            && !self.revision.trim().is_empty()
            && has_content
            && self.comments.iter().all(ReviewDraftComment::is_complete)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DraftRevisionStatus {
    Current,
    Stale,
}

pub fn check_draft_revision(draft: &ReviewDraft, current_revision: &str) -> DraftRevisionStatus {
    if !current_revision.trim().is_empty() && draft.revision == current_revision {
        DraftRevisionStatus::Current
    } else {
        DraftRevisionStatus::Stale
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    fn sample_target() -> ReviewTarget {
        ReviewTarget {
            source: ReviewAccount {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "alice".into(),
            },
            repository: "owner/repo".into(),
            change: "42".into(),
        }
    }

    #[test]
    fn batch_draft_validates_verdict_and_anchored_comments() {
        let file_comment = ReviewDraftComment {
            id: "c1".into(),
            path: "src/lib.rs".into(),
            start_line: None,
            line: None,
            side: None,
            body: "file note".into(),
        };
        let range_comment = ReviewDraftComment {
            id: "c2".into(),
            path: "src/lib.rs".into(),
            start_line: Some(10),
            line: Some(14),
            side: Some(CommentSide::New),
            body: "range note".into(),
        };
        let batch = ReviewDraft {
            id: "batch-1".into(),
            target: sample_target(),
            revision: "rev-1".into(),
            body: String::new(),
            verdict: Some(ReviewVerdict::RequestChanges),
            comments: vec![file_comment, range_comment.clone()],
        };
        assert!(batch.is_complete());

        let approve_without_body = ReviewDraft {
            id: "approve-1".into(),
            target: sample_target(),
            revision: "rev-1".into(),
            body: String::new(),
            verdict: Some(ReviewVerdict::Approve),
            comments: Vec::new(),
        };
        assert!(approve_without_body.is_complete());

        let inverted_range = ReviewDraftComment {
            start_line: Some(15),
            line: Some(14),
            ..range_comment.clone()
        };
        assert!(!inverted_range.is_complete());

        let missing_side = ReviewDraftComment {
            side: None,
            ..range_comment
        };
        assert!(!missing_side.is_complete());
    }
}
