//! Authorization and lifecycle rules for forge actions.

use alloc::{string::String, vec::Vec};

use crate::budget::Usage;
use crate::claim::{Claim, Delegation, normalize_repository};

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
    ClaimInactive,
    DelegationExpired,
    DelegationBudgetExceeded,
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
            Self::ClaimInactive => "no matching active claim",
            Self::DelegationExpired => "delegation has expired",
            Self::DelegationBudgetExceeded => "delegation spending budget exceeded",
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
    pub claim: Option<&'a Claim>,
    pub delegation: Option<&'a Delegation>,
    pub delegation_usage: Option<Usage>,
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
        let grant_denial = match check.grant {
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
        };
        grant_denial.or_else(|| {
            let agent = actors.agent.as_deref()?;
            check_agent_claim_and_delegation(check, agent)
        })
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

fn check_agent_claim_and_delegation(
    check: &AuthorizationCheck<'_>,
    agent: &str,
) -> Option<ActionDenial> {
    let target_repo = normalize_repository(&check.preview.target.repository);
    let Some(claim) = check.claim else {
        return Some(ActionDenial::ClaimInactive);
    };
    if claim.expires_at_ms <= check.now_ms
        || claim.owner_role != ActorRole::Agent
        || claim.owner != agent
        || claim.work.normalized_repository() != target_repo
    {
        return Some(ActionDenial::ClaimInactive);
    }
    let Some(delegation_id) = claim.delegation_id.as_deref() else {
        return Some(ActionDenial::ClaimInactive);
    };
    let Some(delegation) = check.delegation else {
        return Some(ActionDenial::ClaimInactive);
    };
    if delegation.id != delegation_id
        || delegation.agent != agent
        || delegation.work.normalized_repository() != target_repo
    {
        return Some(ActionDenial::ClaimInactive);
    }
    if delegation.expires_at_ms <= check.now_ms {
        return Some(ActionDenial::DelegationExpired);
    }
    if delegation.is_budget_exceeded(check.delegation_usage.unwrap_or_default()) {
        return Some(ActionDenial::DelegationBudgetExceeded);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::Limits;
    use crate::claim::{Scope, Work};
    use alloc::vec;

    fn sample_preview(kind: ActionKind, repo: &str) -> ActionPreview {
        ActionPreview {
            account: "acct".into(),
            target: ActionTarget {
                repository: repo.into(),
                subject: "pull/1".into(),
            },
            expected_revision: "rev-1".into(),
            effect: "add label".into(),
            cost: "none".into(),
            action_class: kind.class(),
            action_kind: kind,
            idempotency_key: "key-1".into(),
        }
    }

    fn sample_grant(actor: &str, repo: &str, kind: ActionKind) -> Grant {
        Grant {
            id: "grant-1".into(),
            actor: actor.into(),
            repository: repo.into(),
            max_class: kind.class(),
            kinds: vec![kind],
            expires_at_ms: 500,
            rate_limit_count: 10,
            rate_limit_window_ms: 60,
            issued_by: "person".into(),
            issued_by_role: ActorRole::Human,
        }
    }

    fn sample_claim(owner: &str, role: ActorRole, repo: &str, expires_at_ms: i64) -> Claim {
        Claim {
            id: 1,
            work: Work {
                scope: Scope::Incident,
                repository: repo.into(),
                target: "1".into(),
            },
            owner: owner.into(),
            owner_role: role,
            delegation_id: (role == ActorRole::Agent).then(|| "del-1".into()),
            expires_at_ms,
            heartbeat_at_ms: 50,
        }
    }

    fn sample_delegation(
        agent: &str,
        repo: &str,
        expires_at_ms: i64,
        limits: Limits,
    ) -> Delegation {
        Delegation {
            id: "del-1".into(),
            agent: agent.into(),
            work: Work {
                scope: Scope::Incident,
                repository: repo.into(),
                target: "1".into(),
            },
            expires_at_ms,
            max_attempts: 2,
            limits,
        }
    }

    #[test]
    fn agent_non_a0_requires_active_claim_and_valid_in_budget_delegation() {
        let preview = sample_preview(ActionKind::AddLabel, " Org/Repo ");
        let actors = ActionActors {
            initiator: "person".into(),
            agent: Some("bot".into()),
            executor: "local".into(),
            account: "acct".into(),
        };
        let grant = sample_grant("bot", " Org/Repo ", ActionKind::AddLabel);
        let claim = sample_claim("bot", ActorRole::Agent, "org/repo", 200);
        let delegation = sample_delegation(
            "bot",
            "org/repo",
            200,
            Limits {
                money: Some(100),
                minutes: Some(10),
            },
        );
        let base = AuthorizationCheck {
            automation_stopped: false,
            preview: &preview,
            actors: &actors,
            grant: Some(&grant),
            approval: None,
            claim: Some(&claim),
            delegation: Some(&delegation),
            delegation_usage: Some(Usage {
                money: 99,
                minutes: 9,
            }),
            now_ms: 100,
            recent_grant_actions: 0,
            permission_allowed: true,
            policy_allowed: true,
        };
        assert_eq!(authorize_and_recheck(&base, None), Authorization::Allowed);
        assert_eq!(
            authorize_and_recheck(&base, Some("rev-1")),
            Authorization::Allowed
        );

        // Missing claim -> Refused pre-approval, Superseded pre-send
        let no_claim = AuthorizationCheck {
            claim: None,
            ..base
        };
        assert_eq!(
            authorize_and_recheck(&no_claim, None),
            Authorization::Refused(ActionDenial::ClaimInactive)
        );
        assert_eq!(
            authorize_and_recheck(&no_claim, Some("rev-1")),
            Authorization::Superseded(ActionDenial::ClaimInactive)
        );

        // Expired claim -> ClaimInactive
        let expired_claim = sample_claim("bot", ActorRole::Agent, "org/repo", 100);
        let check_expired_claim = AuthorizationCheck {
            claim: Some(&expired_claim),
            ..base
        };
        assert_eq!(
            authorize_and_recheck(&check_expired_claim, Some("rev-1")),
            Authorization::Superseded(ActionDenial::ClaimInactive)
        );

        // Taken-over claim (human owner) -> ClaimInactive
        let taken_over = sample_claim("person", ActorRole::Human, "org/repo", 200);
        let check_taken_over = AuthorizationCheck {
            claim: Some(&taken_over),
            ..base
        };
        assert_eq!(
            authorize_and_recheck(&check_taken_over, Some("rev-1")),
            Authorization::Superseded(ActionDenial::ClaimInactive)
        );

        // Expired delegation -> DelegationExpired
        let expired_del = sample_delegation("bot", "org/repo", 100, delegation.limits);
        let check_expired_del = AuthorizationCheck {
            delegation: Some(&expired_del),
            ..base
        };
        assert_eq!(
            authorize_and_recheck(&check_expired_del, None),
            Authorization::Refused(ActionDenial::DelegationExpired)
        );
        assert_eq!(
            authorize_and_recheck(&check_expired_del, Some("rev-1")),
            Authorization::Superseded(ActionDenial::DelegationExpired)
        );

        // Exceeded delegation budget -> DelegationBudgetExceeded
        let over_budget = AuthorizationCheck {
            delegation_usage: Some(Usage {
                money: 100,
                minutes: 0,
            }),
            ..base
        };
        assert_eq!(
            authorize_and_recheck(&over_budget, None),
            Authorization::Refused(ActionDenial::DelegationBudgetExceeded)
        );
        assert_eq!(
            authorize_and_recheck(&over_budget, Some("rev-1")),
            Authorization::Superseded(ActionDenial::DelegationBudgetExceeded)
        );
    }

    #[test]
    fn human_and_a0_actions_do_not_require_claim_or_delegation() {
        let a1_preview = sample_preview(ActionKind::AddLabel, "org/repo");
        let human_actors = ActionActors {
            initiator: "person".into(),
            agent: None,
            executor: "local".into(),
            account: "acct".into(),
        };
        let human_grant = sample_grant("person", "org/repo", ActionKind::AddLabel);
        let human_check = AuthorizationCheck {
            automation_stopped: false,
            preview: &a1_preview,
            actors: &human_actors,
            grant: Some(&human_grant),
            approval: None,
            claim: None,
            delegation: None,
            delegation_usage: None,
            now_ms: 100,
            recent_grant_actions: 0,
            permission_allowed: true,
            policy_allowed: true,
        };
        assert_eq!(
            authorize_and_recheck(&human_check, Some("rev-1")),
            Authorization::Allowed
        );

        let a0_preview = sample_preview(ActionKind::Read, "org/repo");
        let agent_actors = ActionActors {
            initiator: "person".into(),
            agent: Some("bot".into()),
            executor: "local".into(),
            account: "acct".into(),
        };
        let a0_check = AuthorizationCheck {
            automation_stopped: false,
            preview: &a0_preview,
            actors: &agent_actors,
            grant: None,
            approval: None,
            claim: None,
            delegation: None,
            delegation_usage: None,
            now_ms: 100,
            recent_grant_actions: 0,
            permission_allowed: true,
            policy_allowed: true,
        };
        assert_eq!(
            authorize_and_recheck(&a0_check, None),
            Authorization::Allowed
        );
    }
}
