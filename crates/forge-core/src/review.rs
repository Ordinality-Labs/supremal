use alloc::{string::String, vec::Vec};

use crate::action::ActionKind;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReviewDraft {
    pub id: String,
    pub target: ReviewTarget,
    pub revision: String,
    pub body: String,
}

impl ReviewDraft {
    pub fn is_complete(&self) -> bool {
        self.target.is_complete()
            && [&self.id, &self.revision, &self.body]
                .into_iter()
                .all(|value| !value.trim().is_empty())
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
