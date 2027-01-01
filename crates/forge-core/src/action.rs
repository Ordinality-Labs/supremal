//! Authorization and lifecycle rules for forge actions.

use alloc::{string::String, vec::Vec};

macro_rules! named_enum {
    ($(#[$attribute:meta])* pub enum $name:ident { $($variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$attribute])*
        pub enum $name { $($variant),+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            pub fn parse(value: &str) -> Option<Self> {
                match value {
                    $($text => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

named_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub enum ActionClass { A0 => "A0", A1 => "A1", A2 => "A2", A3 => "A3" }
}

named_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ActionKind {
        Read => "read", Compute => "compute", Rehearse => "rehearse",
        AddLabel => "add_label", Comment => "comment", PauseQueue => "pause_queue",
        ReplyReview => "reply_review", ResolveThread => "resolve_thread",
        ApproveReview => "approve_review", RequestChanges => "request_changes",
        ResumeQueue => "resume_queue", ChangePriority => "change_priority", RerunJob => "rerun_job",
        DispatchJob => "dispatch_job", CancelJob => "cancel_job",
        PushBranch => "push_branch", OpenOrEditPr => "open_or_edit_pr",
        Merge => "merge", Publish => "publish", Spend => "spend", ChangePolicy => "change_policy",
        Delete => "delete", SwitchAuthority => "switch_authority",
    }
}

impl ActionKind {
    pub const ALL_CONTROLLED: [Self; 20] = [
        Self::AddLabel,
        Self::Comment,
        Self::ReplyReview,
        Self::ResolveThread,
        Self::ApproveReview,
        Self::RequestChanges,
        Self::PauseQueue,
        Self::ResumeQueue,
        Self::ChangePriority,
        Self::RerunJob,
        Self::DispatchJob,
        Self::CancelJob,
        Self::PushBranch,
        Self::OpenOrEditPr,
        Self::Merge,
        Self::Publish,
        Self::Spend,
        Self::ChangePolicy,
        Self::Delete,
        Self::SwitchAuthority,
    ];

    pub const fn class(self) -> ActionClass {
        match self {
            Self::Read | Self::Compute | Self::Rehearse => ActionClass::A0,
            Self::AddLabel
            | Self::Comment
            | Self::ReplyReview
            | Self::ResolveThread
            | Self::ApproveReview
            | Self::RequestChanges
            | Self::PauseQueue
            | Self::ResumeQueue
            | Self::ChangePriority
            | Self::RerunJob
            | Self::DispatchJob
            | Self::CancelJob => ActionClass::A1,
            Self::PushBranch | Self::OpenOrEditPr => ActionClass::A2,
            Self::Merge
            | Self::Publish
            | Self::Spend
            | Self::ChangePolicy
            | Self::Delete
            | Self::SwitchAuthority => ActionClass::A3,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActorRole {
    Human,
    Agent,
    RepositoryText,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionActors {
    pub initiator: String,
    pub agent: Option<String>,
    pub executor: String,
    pub account: String,
}

impl ActionActors {
    pub fn requesting_actor(&self) -> &str {
        self.agent.as_deref().unwrap_or(&self.initiator)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub id: String,
    pub actor: String,
    pub repository: String,
    pub max_class: ActionClass,
    pub kinds: Vec<ActionKind>,
    pub expires_at_ms: i64,
    pub rate_limit_count: u32,
    pub rate_limit_window_ms: i64,
    pub issued_by: String,
    pub issued_by_role: ActorRole,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantError {
    HumanRequired,
    InvalidGrant,
}

pub fn validate_grant_create(grant: &Grant) -> Result<(), GrantError> {
    if grant.issued_by_role != ActorRole::Human {
        return Err(GrantError::HumanRequired);
    }
    if grant.id.trim().is_empty()
        || grant.actor.trim().is_empty()
        || grant.repository.trim().is_empty()
        || grant.issued_by.trim().is_empty()
        || grant.kinds.is_empty()
        || grant
            .kinds
            .iter()
            .any(|kind| kind.class() > grant.max_class)
        || grant.rate_limit_count == 0
        || grant.rate_limit_window_ms <= 0
    {
        return Err(GrantError::InvalidGrant);
    }
    Ok(())
}

pub fn validate_grant_widen(role: ActorRole, replacement: &Grant) -> Result<(), GrantError> {
    if role != ActorRole::Human {
        return Err(GrantError::HumanRequired);
    }
    validate_grant_create(replacement)
}

pub fn validate_grant_renew(role: ActorRole) -> Result<(), GrantError> {
    validate_automation_resume(role)
}

pub fn validate_automation_resume(role: ActorRole) -> Result<(), GrantError> {
    if role != ActorRole::Human {
        return Err(GrantError::HumanRequired);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionTarget {
    pub repository: String,
    pub subject: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionPreview {
    pub account: String,
    pub target: ActionTarget,
    pub expected_revision: String,
    pub effect: String,
    pub cost: String,
    pub action_class: ActionClass,
    pub action_kind: ActionKind,
    pub idempotency_key: String,
}

impl ActionPreview {
    pub fn is_complete(&self) -> bool {
        self.action_class == self.action_kind.class()
            && [
                &self.account,
                &self.target.repository,
                &self.target.subject,
                &self.expected_revision,
                &self.effect,
                &self.cost,
                &self.idempotency_key,
            ]
            .into_iter()
            .all(|value| !value.trim().is_empty())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanApproval {
    pub approver: String,
    pub approver_role: ActorRole,
    pub approved_at_ms: i64,
    pub preview: ActionPreview,
}

named_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ActionState {
        Drafted => "drafted", Previewed => "previewed", Approved => "approved",
        Sending => "sending", Confirmed => "confirmed", Unconfirmed => "unconfirmed",
        NotSent => "not_sent", Superseded => "superseded", Refused => "refused",
    }
}

impl ActionState {
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Drafted, Self::Previewed)
                | (Self::Previewed, Self::Approved | Self::Refused)
                | (Self::Approved, Self::Sending | Self::Superseded)
                | (Self::Sending, Self::Confirmed | Self::Unconfirmed)
                | (Self::Unconfirmed, Self::Confirmed | Self::NotSent)
                | (Self::NotSent, Self::Sending | Self::Superseded)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionDenial {
    AutomationStopped,
    InvalidPreview,
    Identity,
    HumanApproval,
    Grant,
    RateLimit,
    Permission,
    Policy,
    Revision,
}

impl ActionDenial {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::AutomationStopped => "automation is stopped",
            Self::InvalidPreview => "incomplete or inconsistent preview",
            Self::Identity => "incomplete or inconsistent action identity",
            Self::HumanApproval => "this preview requires a person's approval",
            Self::Grant => "no matching unexpired grant",
            Self::RateLimit => "grant rate limit reached",
            Self::Permission => "live permission denied",
            Self::Policy => "policy disallows the action",
            Self::Revision => "target revision changed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorization {
    Allowed,
    Refused(ActionDenial),
    Superseded(ActionDenial),
}

pub struct AuthorizationCheck<'a> {
    pub automation_stopped: bool,
    pub preview: &'a ActionPreview,
    pub actors: &'a ActionActors,
    pub grant: Option<&'a Grant>,
    pub approval: Option<&'a HumanApproval>,
    pub now_ms: i64,
    pub recent_grant_actions: u64,
    pub permission_allowed: bool,
    pub policy_allowed: bool,
}

/// With no live revision this is the pre-approval check. With a live revision
/// it rechecks the approved intent immediately before a send.
pub fn authorize_and_recheck(
    check: &AuthorizationCheck<'_>,
    current_revision: Option<&str>,
) -> Authorization {
    let preview = check.preview;
    let actors = check.actors;
    let denied = if check.automation_stopped {
        Some(ActionDenial::AutomationStopped)
    } else if !preview.is_complete() {
        Some(ActionDenial::InvalidPreview)
    } else if actors.account != preview.account
        || actors.initiator.trim().is_empty()
        || actors.executor.trim().is_empty()
        || actors.requesting_actor().trim().is_empty()
    {
        Some(ActionDenial::Identity)
    } else if preview.action_class == ActionClass::A3
        && !check.approval.is_some_and(|approval| {
            approval.approver_role == ActorRole::Human
                && !approval.approver.trim().is_empty()
                && approval.approved_at_ms <= check.now_ms
                && approval.preview == *preview
        })
    {
        Some(ActionDenial::HumanApproval)
    } else if preview.action_class != ActionClass::A0 {
        match check.grant {
            Some(grant)
                if validate_grant_create(grant).is_ok()
                    && grant.actor == actors.requesting_actor()
                    && grant.repository == preview.target.repository
                    && grant.max_class >= preview.action_class
                    && grant.kinds.contains(&preview.action_kind)
                    && grant.expires_at_ms > check.now_ms =>
            {
                (check.recent_grant_actions >= u64::from(grant.rate_limit_count))
                    .then_some(ActionDenial::RateLimit)
            }
            _ => Some(ActionDenial::Grant),
        }
    } else {
        None
    };

    match denied
        .or_else(|| (!check.permission_allowed).then_some(ActionDenial::Permission))
        .or_else(|| (!check.policy_allowed).then_some(ActionDenial::Policy))
        .or_else(|| {
            current_revision
                .filter(|rev| *rev != preview.expected_revision)
                .map(|_| ActionDenial::Revision)
        }) {
        Some(reason) if current_revision.is_some() => Authorization::Superseded(reason),
        Some(reason) => Authorization::Refused(reason),
        None => Authorization::Allowed,
    }
}

#[cfg(test)]
mod tests {
    use super::{ActionClass, ActionKind};

    #[test]
    fn all_controlled_lists_every_non_a0_action_kind_without_duplicates() {
        assert_eq!(ActionKind::ALL_CONTROLLED.len(), 20);
        for (index, &kind) in ActionKind::ALL_CONTROLLED.iter().enumerate() {
            assert_ne!(kind.class(), ActionClass::A0);
            assert!(!ActionKind::ALL_CONTROLLED[..index].contains(&kind));
        }

        let all_variants = [
            ActionKind::Read,
            ActionKind::Compute,
            ActionKind::Rehearse,
            ActionKind::AddLabel,
            ActionKind::Comment,
            ActionKind::ReplyReview,
            ActionKind::ResolveThread,
            ActionKind::ApproveReview,
            ActionKind::RequestChanges,
            ActionKind::PauseQueue,
            ActionKind::ResumeQueue,
            ActionKind::ChangePriority,
            ActionKind::RerunJob,
            ActionKind::DispatchJob,
            ActionKind::CancelJob,
            ActionKind::PushBranch,
            ActionKind::OpenOrEditPr,
            ActionKind::Merge,
            ActionKind::Publish,
            ActionKind::Spend,
            ActionKind::ChangePolicy,
            ActionKind::Delete,
            ActionKind::SwitchAuthority,
        ];
        for variant in all_variants {
            let expected_controlled = match variant {
                ActionKind::Read | ActionKind::Compute | ActionKind::Rehearse => false,
                ActionKind::AddLabel
                | ActionKind::Comment
                | ActionKind::ReplyReview
                | ActionKind::ResolveThread
                | ActionKind::ApproveReview
                | ActionKind::RequestChanges
                | ActionKind::PauseQueue
                | ActionKind::ResumeQueue
                | ActionKind::ChangePriority
                | ActionKind::RerunJob
                | ActionKind::DispatchJob
                | ActionKind::CancelJob
                | ActionKind::PushBranch
                | ActionKind::OpenOrEditPr
                | ActionKind::Merge
                | ActionKind::Publish
                | ActionKind::Spend
                | ActionKind::ChangePolicy
                | ActionKind::Delete
                | ActionKind::SwitchAuthority => true,
            };
            assert_eq!(variant.class() != ActionClass::A0, expected_controlled);
            assert_eq!(
                ActionKind::ALL_CONTROLLED.contains(&variant),
                expected_controlled
            );
        }
    }
}
