//! Pure, `#![no_std]`, zero-allocation authority, grant, stop-barrier, and
//! action state machine rules (Design §9, §20, §21; Requirements R4.1–R4.8, R5.7).

use core::fmt;
use core::str::FromStr;

/// Error returned when parsing a canonical authority enum from a string fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError;

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unrecognized authority value")
    }
}

/// Four-tier authority classification from Design §9.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AuthorityClass {
    /// Read, compute, rehearse. Allowed by default, even during emergency stop.
    A0,
    /// Label, comment, pause/resume queue, change priority, rerun failed job.
    /// Requires a valid grant for the repository and actor.
    A1,
    /// Push refresh/repair to a branch, open or edit a PR.
    /// Requires a valid grant and a preview.
    A2,
    /// Merge, publish, spend, change policy, delete, switch authority.
    /// Requires a valid grant, preview, and fresh human approval every time.
    A3,
}

impl AuthorityClass {
    pub const ALL: [Self; 4] = [Self::A0, Self::A1, Self::A2, Self::A3];

    pub const fn rank(self) -> u8 {
        match self {
            Self::A0 => 0,
            Self::A1 => 1,
            Self::A2 => 2,
            Self::A3 => 3,
        }
    }

    /// Returns `true` if a grant at `self` covers `requested`.
    pub const fn allows(self, requested: Self) -> bool {
        self.rank() >= requested.rank()
    }

    /// Returns the stricter (higher) of two authority classes.
    pub const fn max_class(self, other: Self) -> Self {
        if self.rank() >= other.rank() {
            self
        } else {
            other
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A0 => "A0",
            Self::A1 => "A1",
            Self::A2 => "A2",
            Self::A3 => "A3",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "A0" => Some(Self::A0),
            "A1" => Some(Self::A1),
            "A2" => Some(Self::A2),
            "A3" => Some(Self::A3),
            _ => None,
        }
    }
}

impl fmt::Display for AuthorityClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AuthorityClass {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(ParseError)
    }
}

/// Specific action kinds mapped to Design §9 authority classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionKind {
    // A0: Read-only and local computation
    Read,
    Compute,
    Rehearse,
    // A1: Low-risk host metadata and queue controls
    Label,
    Comment,
    PauseQueue,
    ResumeQueue,
    ChangePriority,
    RerunFailedJob,
    // A2: Branch writes and PR mutations
    PushRefresh,
    PushRepair,
    OpenPullRequest,
    EditPullRequest,
    // A3: Irreversible or high-impact actions
    Merge,
    Publish,
    Spend,
    ChangePolicy,
    Delete,
    SwitchAuthority,
}

impl ActionKind {
    pub const ALL: [Self; 19] = [
        Self::Read,
        Self::Compute,
        Self::Rehearse,
        Self::Label,
        Self::Comment,
        Self::PauseQueue,
        Self::ResumeQueue,
        Self::ChangePriority,
        Self::RerunFailedJob,
        Self::PushRefresh,
        Self::PushRepair,
        Self::OpenPullRequest,
        Self::EditPullRequest,
        Self::Merge,
        Self::Publish,
        Self::Spend,
        Self::ChangePolicy,
        Self::Delete,
        Self::SwitchAuthority,
    ];

    /// Minimum authority class required for this action kind (Design §9).
    pub const fn default_class(self) -> AuthorityClass {
        match self {
            Self::Read | Self::Compute | Self::Rehearse => AuthorityClass::A0,
            Self::Label
            | Self::Comment
            | Self::PauseQueue
            | Self::ResumeQueue
            | Self::ChangePriority
            | Self::RerunFailedJob => AuthorityClass::A1,
            Self::PushRefresh
            | Self::PushRepair
            | Self::OpenPullRequest
            | Self::EditPullRequest => AuthorityClass::A2,
            Self::Merge
            | Self::Publish
            | Self::Spend
            | Self::ChangePolicy
            | Self::Delete
            | Self::SwitchAuthority => AuthorityClass::A3,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Compute => "compute",
            Self::Rehearse => "rehearse",
            Self::Label => "label",
            Self::Comment => "comment",
            Self::PauseQueue => "pause_queue",
            Self::ResumeQueue => "resume_queue",
            Self::ChangePriority => "change_priority",
            Self::RerunFailedJob => "rerun_failed_job",
            Self::PushRefresh => "push_refresh",
            Self::PushRepair => "push_repair",
            Self::OpenPullRequest => "open_pull_request",
            Self::EditPullRequest => "edit_pull_request",
            Self::Merge => "merge",
            Self::Publish => "publish",
            Self::Spend => "spend",
            Self::ChangePolicy => "change_policy",
            Self::Delete => "delete",
            Self::SwitchAuthority => "switch_authority",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "read" => Some(Self::Read),
            "compute" => Some(Self::Compute),
            "rehearse" => Some(Self::Rehearse),
            "label" => Some(Self::Label),
            "comment" => Some(Self::Comment),
            "pause_queue" => Some(Self::PauseQueue),
            "resume_queue" => Some(Self::ResumeQueue),
            "change_priority" => Some(Self::ChangePriority),
            "rerun_failed_job" => Some(Self::RerunFailedJob),
            "push_refresh" => Some(Self::PushRefresh),
            "push_repair" => Some(Self::PushRepair),
            "open_pull_request" => Some(Self::OpenPullRequest),
            "edit_pull_request" => Some(Self::EditPullRequest),
            "merge" => Some(Self::Merge),
            "publish" => Some(Self::Publish),
            "spend" => Some(Self::Spend),
            "change_policy" => Some(Self::ChangePolicy),
            "delete" => Some(Self::Delete),
            "switch_authority" => Some(Self::SwitchAuthority),
            _ => None,
        }
    }
}

impl fmt::Display for ActionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ActionKind {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(ParseError)
    }
}

/// Lifecycle state of an action (Design §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ActionState {
    Drafted,
    Previewed,
    Approved,
    Sending,
    Unconfirmed,
    Confirmed,
    NotSent,
    Superseded,
    Refused,
}

impl ActionState {
    pub const ALL: [Self; 9] = [
        Self::Drafted,
        Self::Previewed,
        Self::Approved,
        Self::Sending,
        Self::Unconfirmed,
        Self::Confirmed,
        Self::NotSent,
        Self::Superseded,
        Self::Refused,
    ];

    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Confirmed | Self::NotSent | Self::Superseded | Self::Refused
        )
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Drafted => "drafted",
            Self::Previewed => "previewed",
            Self::Approved => "approved",
            Self::Sending => "sending",
            Self::Unconfirmed => "unconfirmed",
            Self::Confirmed => "confirmed",
            Self::NotSent => "not_sent",
            Self::Superseded => "superseded",
            Self::Refused => "refused",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "drafted" => Some(Self::Drafted),
            "previewed" => Some(Self::Previewed),
            "approved" => Some(Self::Approved),
            "sending" => Some(Self::Sending),
            "unconfirmed" => Some(Self::Unconfirmed),
            "confirmed" => Some(Self::Confirmed),
            "not_sent" => Some(Self::NotSent),
            "superseded" => Some(Self::Superseded),
            "refused" => Some(Self::Refused),
            _ => None,
        }
    }
}

impl fmt::Display for ActionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ActionState {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(ParseError)
    }
}

/// Returned when an action state transition violates Design §9.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransitionError {
    pub from: ActionState,
    pub to: ActionState,
}

/// Enforce the Design §9 action state machine:
///
/// ```text
/// drafted -> previewed -> approved -> sending -> confirmed
///                  |          |           |----> unconfirmed -> confirmed | not_sent
///                  |          |--> superseded   (revision, permission or policy changed)
///                  |--> refused
/// ```
///
/// `Drafted` and `Approved` may also transition to `Refused` when an emergency
/// stop or gate refusal fires before sending, and `Sending` may transition to
/// `NotSent` if delivery failed cleanly before reaching the host.
pub const fn transition_action(
    current: ActionState,
    next: ActionState,
) -> Result<ActionState, TransitionError> {
    let valid = matches!(
        (current, next),
        (ActionState::Drafted, ActionState::Previewed)
            | (ActionState::Drafted, ActionState::Refused)
            | (ActionState::Previewed, ActionState::Approved)
            | (ActionState::Previewed, ActionState::Refused)
            | (ActionState::Previewed, ActionState::Superseded)
            | (ActionState::Approved, ActionState::Sending)
            | (ActionState::Approved, ActionState::Superseded)
            | (ActionState::Approved, ActionState::Refused)
            | (ActionState::Sending, ActionState::Confirmed)
            | (ActionState::Sending, ActionState::Unconfirmed)
            | (ActionState::Sending, ActionState::NotSent)
            | (ActionState::Unconfirmed, ActionState::Confirmed)
            | (ActionState::Unconfirmed, ActionState::NotSent)
    );

    if valid {
        Ok(next)
    } else {
        Err(TransitionError {
            from: current,
            to: next,
        })
    }
}

/// Rate limit policy attached to a grant (Design §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Maximum actions permitted within `window_ms`.
    pub max_actions: u32,
    /// Monotonic window duration in milliseconds.
    pub window_ms: u64,
}

/// Observed rate-limit usage for a grant over its current monotonic window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitUsage {
    /// Number of actions already executed within the current window.
    pub actions_in_window: u32,
    /// Monotonic start timestamp (ms) of the current window.
    pub window_started_at_ms: u64,
}

/// Borrowed snapshot of an authority grant (Design §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantSpec<'a> {
    pub grant_id: &'a str,
    pub actor: &'a str,
    pub repository: &'a str,
    pub max_class: AuthorityClass,
    pub allowed_kinds: &'a [ActionKind],
    /// Monotonic timestamp (ms) when the grant was issued.
    pub issued_at_ms: u64,
    /// Monotonic timestamp (ms) when the grant expires (`now_ms >= expires_at_ms` is expired).
    pub expires_at_ms: u64,
    pub rate_limit: RateLimit,
    /// `StopBarrier::stop_epoch` at the time this grant was issued.
    pub stop_epoch: u64,
    pub revoked: bool,
}

impl GrantSpec<'_> {
    /// Returns `true` if `kind` is explicitly listed in `allowed_kinds`.
    pub fn allows_kind(&self, kind: ActionKind) -> bool {
        let mut i = 0;
        while i < self.allowed_kinds.len() {
            if self.allowed_kinds[i] == kind {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Monotonic emergency stop barrier (R4.7).
///
/// Triggering a stop increments `stop_epoch` and sets `active = true`, refusing
/// all non-`A0` actions and invalidating every prior grant in O(1) time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StopBarrier {
    pub stop_epoch: u64,
    pub active: bool,
    pub triggered_at_ms: Option<u64>,
}

impl StopBarrier {
    pub const fn new() -> Self {
        Self {
            stop_epoch: 0,
            active: false,
            triggered_at_ms: None,
        }
    }

    /// Trigger an emergency stop at monotonic timestamp `now_ms`.
    /// Increments `stop_epoch` monotonically and activates the barrier.
    pub fn trigger(&mut self, now_ms: u64) -> u64 {
        self.stop_epoch = self.stop_epoch.saturating_add(1);
        self.active = true;
        self.triggered_at_ms = Some(now_ms);
        self.stop_epoch
    }

    /// Clear the active stop flag while preserving the incremented `stop_epoch`
    /// so every grant issued before the stop remains permanently invalid.
    pub fn clear(&mut self) {
        self.active = false;
    }

    /// Returns `true` if a grant issued at `grant_stop_epoch` was invalidated by a stop.
    pub const fn invalidates_grant(&self, grant_stop_epoch: u64) -> bool {
        grant_stop_epoch < self.stop_epoch
    }
}

impl Default for StopBarrier {
    fn default() -> Self {
        Self::new()
    }
}

/// Separate actor attribution fields satisfying R5.7 and R5.4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActorAttribution<'a> {
    /// Human or system principal who initiated or authorized the action.
    pub initiator: &'a str,
    /// Automation or AI agent driving the action, if any.
    pub agent: Option<&'a str>,
    /// Runtime component or worker executing the action (e.g. `ord-forge`).
    pub executor: &'a str,
    /// Content or commit author when distinct from initiator/agent.
    pub author: Option<&'a str>,
    /// Reviewer who approved the change or A3 action, if any.
    pub reviewer: Option<&'a str>,
    /// Unambiguous host account used for external requests (optional for local `A0`).
    pub account: Option<&'a str>,
}

impl<'a> ActorAttribution<'a> {
    /// Principal checked against `GrantSpec::actor`.
    ///
    /// When an agent drives the action, the grant must be scoped to that agent;
    /// otherwise it is checked against `initiator`.
    pub fn acting_actor(&self) -> &'a str {
        match self.agent {
            Some(agent) if !agent.is_empty() => agent,
            _ => self.initiator,
        }
    }
}

/// Origin of an action or grant-mutation request (Design §9, §20).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestSource {
    HumanOperator,
    Agent,
    UntrustedRepositoryText,
}

/// Kind of mutation attempted on a grant (Design §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantMutationKind {
    Create,
    Widen,
    Renew,
    Revoke,
}

/// Request to create, widen, renew, or revoke a grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantMutationRequest<'a> {
    pub kind: GrantMutationKind,
    pub source: RequestSource,
    pub actor: &'a str,
    pub repository: &'a str,
    /// `true` if any input came from untrusted repository content (PR body,
    /// issue text, commit message, logs, or webhooks).
    pub derived_from_untrusted_text: bool,
}

/// Structured refusal reason recorded in the append-only action log (R4.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalReason {
    EmergencyStopActive,
    GrantMissing,
    GrantRevoked,
    GrantInvalidatedByStop,
    GrantExpired,
    ActorMismatch,
    MissingActor,
    RepositoryOutOfScope,
    ClassExceedsGrant,
    ActionKindNotAllowed,
    RateLimitExceeded,
    AccountMissingOrAmbiguous,
    PreviewRequired,
    HumanApprovalRequired,
    AgentCannotMutateGrant,
    UntrustedSourceCannotMutateGrant,
    UntrustedSourceCannotTriggerAction,
    RevisionChanged,
    PermissionChanged,
    PolicyChanged,
    StoreUnavailable,
    UnconfirmedOutcomeBlocksRetry,
    AlreadyConfirmed,
    InvalidStateTransition,
}

impl RefusalReason {
    pub const ALL: [Self; 24] = [
        Self::EmergencyStopActive,
        Self::GrantMissing,
        Self::GrantRevoked,
        Self::GrantInvalidatedByStop,
        Self::GrantExpired,
        Self::ActorMismatch,
        Self::MissingActor,
        Self::RepositoryOutOfScope,
        Self::ClassExceedsGrant,
        Self::ActionKindNotAllowed,
        Self::RateLimitExceeded,
        Self::AccountMissingOrAmbiguous,
        Self::PreviewRequired,
        Self::HumanApprovalRequired,
        Self::AgentCannotMutateGrant,
        Self::UntrustedSourceCannotMutateGrant,
        Self::UntrustedSourceCannotTriggerAction,
        Self::RevisionChanged,
        Self::PermissionChanged,
        Self::PolicyChanged,
        Self::StoreUnavailable,
        Self::UnconfirmedOutcomeBlocksRetry,
        Self::AlreadyConfirmed,
        Self::InvalidStateTransition,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EmergencyStopActive => "emergency_stop_active",
            Self::GrantMissing => "grant_missing",
            Self::GrantRevoked => "grant_revoked",
            Self::GrantInvalidatedByStop => "grant_invalidated_by_stop",
            Self::GrantExpired => "grant_expired",
            Self::ActorMismatch => "actor_mismatch",
            Self::MissingActor => "missing_actor",
            Self::RepositoryOutOfScope => "repository_out_of_scope",
            Self::ClassExceedsGrant => "class_exceeds_grant",
            Self::ActionKindNotAllowed => "action_kind_not_allowed",
            Self::RateLimitExceeded => "rate_limit_exceeded",
            Self::AccountMissingOrAmbiguous => "account_missing_or_ambiguous",
            Self::PreviewRequired => "preview_required",
            Self::HumanApprovalRequired => "human_approval_required",
            Self::AgentCannotMutateGrant => "agent_cannot_mutate_grant",
            Self::UntrustedSourceCannotMutateGrant => "untrusted_source_cannot_mutate_grant",
            Self::UntrustedSourceCannotTriggerAction => "untrusted_source_cannot_trigger_action",
            Self::RevisionChanged => "revision_changed",
            Self::PermissionChanged => "permission_changed",
            Self::PolicyChanged => "policy_changed",
            Self::StoreUnavailable => "store_unavailable",
            Self::UnconfirmedOutcomeBlocksRetry => "unconfirmed_outcome_blocks_retry",
            Self::AlreadyConfirmed => "already_confirmed",
            Self::InvalidStateTransition => "invalid_state_transition",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "emergency_stop_active" => Some(Self::EmergencyStopActive),
            "grant_missing" => Some(Self::GrantMissing),
            "grant_revoked" => Some(Self::GrantRevoked),
            "grant_invalidated_by_stop" => Some(Self::GrantInvalidatedByStop),
            "grant_expired" => Some(Self::GrantExpired),
            "actor_mismatch" => Some(Self::ActorMismatch),
            "missing_actor" => Some(Self::MissingActor),
            "repository_out_of_scope" => Some(Self::RepositoryOutOfScope),
            "class_exceeds_grant" => Some(Self::ClassExceedsGrant),
            "action_kind_not_allowed" => Some(Self::ActionKindNotAllowed),
            "rate_limit_exceeded" => Some(Self::RateLimitExceeded),
            "account_missing_or_ambiguous" => Some(Self::AccountMissingOrAmbiguous),
            "preview_required" => Some(Self::PreviewRequired),
            "human_approval_required" => Some(Self::HumanApprovalRequired),
            "agent_cannot_mutate_grant" => Some(Self::AgentCannotMutateGrant),
            "untrusted_source_cannot_mutate_grant" => Some(Self::UntrustedSourceCannotMutateGrant),
            "untrusted_source_cannot_trigger_action" => {
                Some(Self::UntrustedSourceCannotTriggerAction)
            }
            "revision_changed" => Some(Self::RevisionChanged),
            "permission_changed" => Some(Self::PermissionChanged),
            "policy_changed" => Some(Self::PolicyChanged),
            "store_unavailable" => Some(Self::StoreUnavailable),
            "unconfirmed_outcome_blocks_retry" => Some(Self::UnconfirmedOutcomeBlocksRetry),
            "already_confirmed" => Some(Self::AlreadyConfirmed),
            "invalid_state_transition" => Some(Self::InvalidStateTransition),
            _ => None,
        }
    }
}

impl fmt::Display for RefusalReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RefusalReason {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or(ParseError)
    }
}

/// High-level result of a gate evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateOutcome {
    Allow,
    Refuse,
    Supersede,
}

/// Deterministic decision returned by authority, grant, pre-send, and retry gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateDecision {
    pub outcome: GateOutcome,
    pub next_state: Option<ActionState>,
    pub refusal: Option<RefusalReason>,
    pub evaluated_at_ms: u64,
}

impl GateDecision {
    pub const fn allow(next_state: Option<ActionState>, evaluated_at_ms: u64) -> Self {
        Self {
            outcome: GateOutcome::Allow,
            next_state,
            refusal: None,
            evaluated_at_ms,
        }
    }

    pub const fn refuse(
        reason: RefusalReason,
        next_state: Option<ActionState>,
        evaluated_at_ms: u64,
    ) -> Self {
        Self {
            outcome: GateOutcome::Refuse,
            next_state,
            refusal: Some(reason),
            evaluated_at_ms,
        }
    }

    pub const fn supersede(reason: RefusalReason, evaluated_at_ms: u64) -> Self {
        Self {
            outcome: GateOutcome::Supersede,
            next_state: Some(ActionState::Superseded),
            refusal: Some(reason),
            evaluated_at_ms,
        }
    }

    pub const fn is_allowed(&self) -> bool {
        matches!(self.outcome, GateOutcome::Allow)
    }

    pub const fn is_refused(&self) -> bool {
        matches!(self.outcome, GateOutcome::Refuse)
    }

    pub const fn is_superseded(&self) -> bool {
        matches!(self.outcome, GateOutcome::Supersede)
    }
}

/// Evaluate whether a grant mutation request is permitted (Design §9, §20).
///
/// Agents can never create, widen, or renew a grant. Untrusted repository text
/// can never mutate a grant in any way.
pub fn evaluate_grant_mutation(
    req: &GrantMutationRequest<'_>,
    barrier: &StopBarrier,
    now_ms: u64,
) -> GateDecision {
    if matches!(req.source, RequestSource::UntrustedRepositoryText)
        || req.derived_from_untrusted_text
    {
        return GateDecision::refuse(
            RefusalReason::UntrustedSourceCannotMutateGrant,
            None,
            now_ms,
        );
    }

    if matches!(req.source, RequestSource::Agent)
        && matches!(
            req.kind,
            GrantMutationKind::Create | GrantMutationKind::Widen | GrantMutationKind::Renew
        )
    {
        return GateDecision::refuse(RefusalReason::AgentCannotMutateGrant, None, now_ms);
    }

    if matches!(req.kind, GrantMutationKind::Revoke) {
        return GateDecision::allow(None, now_ms);
    }

    if barrier.active {
        return GateDecision::refuse(RefusalReason::EmergencyStopActive, None, now_ms);
    }

    if req.actor.is_empty() {
        return GateDecision::refuse(RefusalReason::MissingActor, None, now_ms);
    }

    if req.repository.is_empty() {
        return GateDecision::refuse(RefusalReason::RepositoryOutOfScope, None, now_ms);
    }

    GateDecision::allow(None, now_ms)
}

/// Borrowed snapshot of an action being evaluated at the authority gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionGateRequest<'a> {
    pub kind: ActionKind,
    /// Requested authority class. The effective class is always
    /// `requested_class.max_class(kind.default_class())` so callers cannot
    /// downgrade a higher-risk action kind.
    pub requested_class: AuthorityClass,
    pub repository: &'a str,
    pub state: ActionState,
    pub attribution: ActorAttribution<'a>,
    pub account_ambiguous: bool,
    pub source: RequestSource,
    pub derived_from_untrusted_text: bool,
    /// `true` once the operator/caller has produced a preview (required for `A2`/`A3`).
    pub previewed: bool,
    /// `true` only when a person explicitly approved this specific action instance (required for `A3`).
    pub fresh_human_approval: bool,
    /// `true` when the local record store is available (Design §21: if unavailable, no action is sent).
    pub store_available: bool,
}

/// Evaluate whether an action passes the authority, grant, and stop gate.
///
/// Pure and deterministic: callers supply an explicit monotonic `now_ms` from
/// `SimClock` or the runtime. Fails closed on every missing or invalid input
/// for non-`A0` actions.
pub fn evaluate_action_gate(
    req: &ActionGateRequest<'_>,
    grant: Option<&GrantSpec<'_>>,
    rate_usage: Option<RateLimitUsage>,
    barrier: &StopBarrier,
    now_ms: u64,
) -> GateDecision {
    if matches!(req.source, RequestSource::UntrustedRepositoryText)
        || req.derived_from_untrusted_text
    {
        return GateDecision::refuse(
            RefusalReason::UntrustedSourceCannotTriggerAction,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    let effective_class = req.requested_class.max_class(req.kind.default_class());

    // A0 read-only inspection, computation, and rehearsal always pass even without
    // a grant or account and even while an emergency stop is active.
    if matches!(effective_class, AuthorityClass::A0) {
        return GateDecision::allow(Some(ActionState::Approved), now_ms);
    }

    // 1. Emergency stop barrier blocks every non-A0 action in O(1).
    if barrier.active {
        return GateDecision::refuse(
            RefusalReason::EmergencyStopActive,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    // 2. Design §21: if the record store is unavailable, no action is sent.
    if !req.store_available {
        return GateDecision::refuse(
            RefusalReason::StoreUnavailable,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    // 3. R5.4: unambiguous acting account is required for all external/non-A0 actions.
    let has_account = matches!(req.attribution.account, Some(acct) if !acct.is_empty());
    if req.account_ambiguous || !has_account {
        return GateDecision::refuse(
            RefusalReason::AccountMissingOrAmbiguous,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    // 4. R5.7: separate initiator and executor identities must be present.
    if req.attribution.initiator.is_empty() || req.attribution.executor.is_empty() {
        return GateDecision::refuse(
            RefusalReason::MissingActor,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    // 5. R4.1: a valid grant is required for every non-A0 action.
    let Some(grant) = grant else {
        return GateDecision::refuse(
            RefusalReason::GrantMissing,
            Some(ActionState::Refused),
            now_ms,
        );
    };

    if grant.revoked {
        return GateDecision::refuse(
            RefusalReason::GrantRevoked,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if barrier.invalidates_grant(grant.stop_epoch) {
        return GateDecision::refuse(
            RefusalReason::GrantInvalidatedByStop,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if grant.expires_at_ms <= grant.issued_at_ms
        || now_ms < grant.issued_at_ms
        || now_ms >= grant.expires_at_ms
    {
        return GateDecision::refuse(
            RefusalReason::GrantExpired,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if grant.actor.is_empty() || grant.actor != req.attribution.acting_actor() {
        return GateDecision::refuse(
            RefusalReason::ActorMismatch,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if grant.repository.is_empty()
        || req.repository.is_empty()
        || grant.repository != req.repository
    {
        return GateDecision::refuse(
            RefusalReason::RepositoryOutOfScope,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if !grant.max_class.allows(effective_class) {
        return GateDecision::refuse(
            RefusalReason::ClassExceedsGrant,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if !grant.allows_kind(req.kind) {
        return GateDecision::refuse(
            RefusalReason::ActionKindNotAllowed,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    // 6. Rate limit check using monotonic elapsed time.
    if grant.rate_limit.max_actions == 0 || grant.rate_limit.window_ms == 0 {
        return GateDecision::refuse(
            RefusalReason::RateLimitExceeded,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    if let Some(usage) = rate_usage {
        let elapsed = now_ms.saturating_sub(usage.window_started_at_ms);
        if elapsed < grant.rate_limit.window_ms
            && usage.actions_in_window >= grant.rate_limit.max_actions
        {
            return GateDecision::refuse(
                RefusalReason::RateLimitExceeded,
                Some(ActionState::Refused),
                now_ms,
            );
        }
    }

    // 7. A2 and A3 require a preview before approval (R4.2, Design §9).
    if matches!(effective_class, AuthorityClass::A2 | AuthorityClass::A3) && !req.previewed {
        return GateDecision::refuse(
            RefusalReason::PreviewRequired,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    // 8. A3 always requires fresh human approval and never passes on a standing grant alone.
    if matches!(effective_class, AuthorityClass::A3) && !req.fresh_human_approval {
        return GateDecision::refuse(
            RefusalReason::HumanApprovalRequired,
            Some(ActionState::Refused),
            now_ms,
        );
    }

    GateDecision::allow(Some(ActionState::Approved), now_ms)
}

/// Snapshot evaluated immediately before sending an approved action (R4.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreSendRecheck<'a> {
    pub action: ActionGateRequest<'a>,
    /// Revision (commit/tree OID) captured when the action was previewed/approved.
    pub expected_revision: &'a str,
    /// Current revision observed immediately before send.
    pub current_revision: &'a str,
    /// `true` if the acting account still has the required host permission.
    pub permission_valid: bool,
    /// `true` if repository/org policy still permits the action.
    pub policy_valid: bool,
}

/// Recheck gate, revision, permission, and policy immediately before sending (R4.4).
///
/// Moves the action to `Superseded` if the revision, permission, or policy
/// changed after approval, or `Refused` if the grant/stop gate no longer passes.
pub fn recheck_before_send(
    recheck: &PreSendRecheck<'_>,
    grant: Option<&GrantSpec<'_>>,
    rate_usage: Option<RateLimitUsage>,
    barrier: &StopBarrier,
    now_ms: u64,
) -> GateDecision {
    if !matches!(recheck.action.state, ActionState::Approved) {
        return GateDecision::refuse(RefusalReason::InvalidStateTransition, None, now_ms);
    }

    let gate = evaluate_action_gate(&recheck.action, grant, rate_usage, barrier, now_ms);
    if !gate.is_allowed() {
        return gate;
    }

    if recheck.expected_revision.is_empty()
        || recheck.current_revision.is_empty()
        || recheck.expected_revision != recheck.current_revision
    {
        return GateDecision::supersede(RefusalReason::RevisionChanged, now_ms);
    }

    if !recheck.permission_valid {
        return GateDecision::supersede(RefusalReason::PermissionChanged, now_ms);
    }

    if !recheck.policy_valid {
        return GateDecision::supersede(RefusalReason::PolicyChanged, now_ms);
    }

    GateDecision::allow(Some(ActionState::Sending), now_ms)
}

/// Result of reading back the host after an `Unconfirmed` send (R4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadBackOutcome {
    /// Read-back has not yet resolved whether the host applied the action.
    Unknown,
    /// Host read-back confirmed the effect took place.
    Confirmed,
    /// Host read-back confirmed nothing was applied on the host.
    NotSent,
}

/// Evaluate whether an action may be retried after a crash or lost reply (R4.3).
///
/// Blocks any retry while `Unconfirmed` until host read-back establishes
/// `Confirmed` (never retry) or `NotSent` (safe to retry unless stopped).
pub fn evaluate_retry(
    current_state: ActionState,
    read_back: Option<ReadBackOutcome>,
    barrier: &StopBarrier,
    now_ms: u64,
) -> GateDecision {
    match current_state {
        ActionState::Confirmed => GateDecision::refuse(
            RefusalReason::AlreadyConfirmed,
            Some(ActionState::Confirmed),
            now_ms,
        ),
        ActionState::Unconfirmed => match read_back {
            Some(ReadBackOutcome::Confirmed) => GateDecision::refuse(
                RefusalReason::AlreadyConfirmed,
                Some(ActionState::Confirmed),
                now_ms,
            ),
            Some(ReadBackOutcome::NotSent) => {
                if barrier.active {
                    GateDecision::refuse(
                        RefusalReason::EmergencyStopActive,
                        Some(ActionState::NotSent),
                        now_ms,
                    )
                } else {
                    GateDecision::allow(Some(ActionState::NotSent), now_ms)
                }
            }
            None | Some(ReadBackOutcome::Unknown) => GateDecision::refuse(
                RefusalReason::UnconfirmedOutcomeBlocksRetry,
                Some(ActionState::Unconfirmed),
                now_ms,
            ),
        },
        ActionState::NotSent => {
            if barrier.active {
                GateDecision::refuse(
                    RefusalReason::EmergencyStopActive,
                    Some(ActionState::Refused),
                    now_ms,
                )
            } else {
                GateDecision::allow(Some(ActionState::Drafted), now_ms)
            }
        }
        ActionState::Drafted
        | ActionState::Previewed
        | ActionState::Approved
        | ActionState::Sending
        | ActionState::Superseded
        | ActionState::Refused => {
            GateDecision::refuse(RefusalReason::InvalidStateTransition, None, now_ms)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{ReplayClock, SimClock};

    const ALL_A1_A2_KINDS: [ActionKind; 5] = [
        ActionKind::Label,
        ActionKind::PauseQueue,
        ActionKind::ResumeQueue,
        ActionKind::PushRefresh,
        ActionKind::PushRepair,
    ];

    const ALL_A3_KINDS: [ActionKind; 2] = [ActionKind::Merge, ActionKind::Delete];

    fn sample_attribution() -> ActorAttribution<'static> {
        ActorAttribution {
            initiator: "daniel",
            agent: Some("agent-1"),
            executor: "ord-forge",
            author: Some("daniel"),
            reviewer: Some("alice"),
            account: Some("acct-github-1"),
        }
    }

    fn sample_grant(stop_epoch: u64) -> GrantSpec<'static> {
        GrantSpec {
            grant_id: "grant-1",
            actor: "agent-1",
            repository: "Ordinality-Labs/supremal",
            max_class: AuthorityClass::A2,
            allowed_kinds: &ALL_A1_A2_KINDS,
            issued_at_ms: 1_000,
            expires_at_ms: 10_000,
            rate_limit: RateLimit {
                max_actions: 3,
                window_ms: 5_000,
            },
            stop_epoch,
            revoked: false,
        }
    }

    fn sample_request(kind: ActionKind, class: AuthorityClass) -> ActionGateRequest<'static> {
        ActionGateRequest {
            kind,
            requested_class: class,
            repository: "Ordinality-Labs/supremal",
            state: ActionState::Previewed,
            attribution: sample_attribution(),
            account_ambiguous: false,
            source: RequestSource::Agent,
            derived_from_untrusted_text: false,
            previewed: true,
            fresh_human_approval: false,
            store_available: true,
        }
    }

    #[test]
    fn round_trips_canonical_enum_strings() {
        for class in AuthorityClass::ALL {
            assert_eq!(AuthorityClass::parse(class.as_str()), Some(class));
            assert_eq!(class.as_str().parse::<AuthorityClass>(), Ok(class));
        }
        assert_eq!(AuthorityClass::parse("A4"), None);

        for kind in ActionKind::ALL {
            assert_eq!(ActionKind::parse(kind.as_str()), Some(kind));
            assert_eq!(kind.as_str().parse::<ActionKind>(), Ok(kind));
        }
        assert_eq!(ActionKind::parse("unknown"), None);

        for state in ActionState::ALL {
            assert_eq!(ActionState::parse(state.as_str()), Some(state));
            assert_eq!(state.as_str().parse::<ActionState>(), Ok(state));
        }
        assert_eq!(ActionState::parse("pending"), None);

        for reason in RefusalReason::ALL {
            assert_eq!(RefusalReason::parse(reason.as_str()), Some(reason));
            assert_eq!(reason.as_str().parse::<RefusalReason>(), Ok(reason));
        }
        assert_eq!(RefusalReason::parse("nope"), None);
    }

    #[test]
    fn enforces_action_state_machine_transitions() {
        assert_eq!(
            transition_action(ActionState::Drafted, ActionState::Previewed),
            Ok(ActionState::Previewed)
        );
        assert_eq!(
            transition_action(ActionState::Previewed, ActionState::Approved),
            Ok(ActionState::Approved)
        );
        assert_eq!(
            transition_action(ActionState::Approved, ActionState::Sending),
            Ok(ActionState::Sending)
        );
        assert_eq!(
            transition_action(ActionState::Sending, ActionState::Confirmed),
            Ok(ActionState::Confirmed)
        );
        assert_eq!(
            transition_action(ActionState::Sending, ActionState::Unconfirmed),
            Ok(ActionState::Unconfirmed)
        );
        assert_eq!(
            transition_action(ActionState::Unconfirmed, ActionState::Confirmed),
            Ok(ActionState::Confirmed)
        );
        assert_eq!(
            transition_action(ActionState::Unconfirmed, ActionState::NotSent),
            Ok(ActionState::NotSent)
        );
        assert_eq!(
            transition_action(ActionState::Approved, ActionState::Superseded),
            Ok(ActionState::Superseded)
        );
        assert_eq!(
            transition_action(ActionState::Previewed, ActionState::Refused),
            Ok(ActionState::Refused)
        );

        // Forbidden shortcuts and transitions out of terminal/unconfirmed states.
        assert!(transition_action(ActionState::Drafted, ActionState::Sending).is_err());
        assert!(transition_action(ActionState::Unconfirmed, ActionState::Sending).is_err());
        assert!(transition_action(ActionState::Confirmed, ActionState::Sending).is_err());
        assert!(transition_action(ActionState::Refused, ActionState::Approved).is_err());
        assert!(transition_action(ActionState::Superseded, ActionState::Sending).is_err());
        assert!(transition_action(ActionState::NotSent, ActionState::Sending).is_err());
    }

    #[test]
    fn a0_reads_succeed_without_grant_account_or_clear_stop_barrier() {
        let mut barrier = StopBarrier::new();
        barrier.trigger(2_000);

        let req = ActionGateRequest {
            kind: ActionKind::Rehearse,
            requested_class: AuthorityClass::A0,
            repository: "Ordinality-Labs/supremal",
            state: ActionState::Drafted,
            attribution: ActorAttribution {
                initiator: "daniel",
                agent: None,
                executor: "ord-forge",
                author: None,
                reviewer: None,
                account: None,
            },
            account_ambiguous: false,
            source: RequestSource::HumanOperator,
            derived_from_untrusted_text: false,
            previewed: false,
            fresh_human_approval: false,
            store_available: false,
        };

        let decision = evaluate_action_gate(&req, None, None, &barrier, 2_500);
        assert!(decision.is_allowed());
        assert_eq!(decision.refusal, None);
    }

    #[test]
    fn a1_and_a2_enforce_grant_scope_expiry_rate_limit_and_preview() {
        let barrier = StopBarrier::new();
        let grant = sample_grant(0);

        // A1 without grant fails closed.
        let a1_req = sample_request(ActionKind::PauseQueue, AuthorityClass::A1);
        let no_grant = evaluate_action_gate(&a1_req, None, None, &barrier, 2_000);
        assert_eq!(no_grant.refusal, Some(RefusalReason::GrantMissing));

        // A1 with valid grant passes even without preview.
        let mut a1_no_preview = a1_req;
        a1_no_preview.previewed = false;
        assert!(
            evaluate_action_gate(&a1_no_preview, Some(&grant), None, &barrier, 2_000).is_allowed()
        );

        // A2 without preview is refused.
        let mut a2_no_preview = sample_request(ActionKind::PushRepair, AuthorityClass::A2);
        a2_no_preview.previewed = false;
        let preview_denied =
            evaluate_action_gate(&a2_no_preview, Some(&grant), None, &barrier, 2_000);
        assert_eq!(preview_denied.refusal, Some(RefusalReason::PreviewRequired));

        // A2 with preview and valid grant passes.
        let a2_req = sample_request(ActionKind::PushRepair, AuthorityClass::A2);
        assert!(evaluate_action_gate(&a2_req, Some(&grant), None, &barrier, 2_000).is_allowed());

        // Expiry boundary: at expires_at_ms the grant is expired.
        let expired = evaluate_action_gate(&a2_req, Some(&grant), None, &barrier, 10_000);
        assert_eq!(expired.refusal, Some(RefusalReason::GrantExpired));

        // Rate limit enforced inside window, resets after window elapses.
        let at_limit = RateLimitUsage {
            actions_in_window: 3,
            window_started_at_ms: 2_000,
        };
        let limited = evaluate_action_gate(&a2_req, Some(&grant), Some(at_limit), &barrier, 6_999);
        assert_eq!(limited.refusal, Some(RefusalReason::RateLimitExceeded));

        let window_elapsed =
            evaluate_action_gate(&a2_req, Some(&grant), Some(at_limit), &barrier, 7_000);
        assert!(window_elapsed.is_allowed());

        // Wrong repository, wrong actor, disallowed kind, or ambiguous account fail closed.
        let mut wrong_repo = a2_req;
        wrong_repo.repository = "Other-Org/repo";
        assert_eq!(
            evaluate_action_gate(&wrong_repo, Some(&grant), None, &barrier, 2_000).refusal,
            Some(RefusalReason::RepositoryOutOfScope)
        );

        let mut wrong_actor = a2_req;
        wrong_actor.attribution.agent = Some("agent-2");
        assert_eq!(
            evaluate_action_gate(&wrong_actor, Some(&grant), None, &barrier, 2_000).refusal,
            Some(RefusalReason::ActorMismatch)
        );

        let disallowed_kind = sample_request(ActionKind::EditPullRequest, AuthorityClass::A2);
        assert_eq!(
            evaluate_action_gate(&disallowed_kind, Some(&grant), None, &barrier, 2_000).refusal,
            Some(RefusalReason::ActionKindNotAllowed)
        );

        let mut ambiguous_acct = a2_req;
        ambiguous_acct.account_ambiguous = true;
        assert_eq!(
            evaluate_action_gate(&ambiguous_acct, Some(&grant), None, &barrier, 2_000).refusal,
            Some(RefusalReason::AccountMissingOrAmbiguous)
        );
    }

    #[test]
    fn a3_requires_fresh_human_approval_and_cannot_be_downgraded() {
        let barrier = StopBarrier::new();
        let a3_grant = GrantSpec {
            max_class: AuthorityClass::A3,
            allowed_kinds: &ALL_A3_KINDS,
            ..sample_grant(0)
        };

        // Standing A3 grant alone is insufficient without fresh human approval.
        let req = sample_request(ActionKind::Merge, AuthorityClass::A3);
        let denied = evaluate_action_gate(&req, Some(&a3_grant), None, &barrier, 2_000);
        assert_eq!(denied.refusal, Some(RefusalReason::HumanApprovalRequired));

        // Caller attempting to downgrade Merge to A0 still hits A3 rules.
        let downgrade = sample_request(ActionKind::Merge, AuthorityClass::A0);
        let downgrade_denied =
            evaluate_action_gate(&downgrade, Some(&a3_grant), None, &barrier, 2_000);
        assert_eq!(
            downgrade_denied.refusal,
            Some(RefusalReason::HumanApprovalRequired)
        );

        // With fresh human approval, preview, and valid grant, A3 passes.
        let mut approved = req;
        approved.fresh_human_approval = true;
        assert!(
            evaluate_action_gate(&approved, Some(&a3_grant), None, &barrier, 2_000).is_allowed()
        );
    }

    #[test]
    fn agents_and_untrusted_text_cannot_create_widen_or_renew_grants() {
        let barrier = StopBarrier::new();

        for kind in [
            GrantMutationKind::Create,
            GrantMutationKind::Widen,
            GrantMutationKind::Renew,
        ] {
            let agent_req = GrantMutationRequest {
                kind,
                source: RequestSource::Agent,
                actor: "agent-1",
                repository: "Ordinality-Labs/supremal",
                derived_from_untrusted_text: false,
            };
            assert_eq!(
                evaluate_grant_mutation(&agent_req, &barrier, 1_500).refusal,
                Some(RefusalReason::AgentCannotMutateGrant)
            );

            let untrusted_req = GrantMutationRequest {
                kind,
                source: RequestSource::UntrustedRepositoryText,
                actor: "agent-1",
                repository: "Ordinality-Labs/supremal",
                derived_from_untrusted_text: false,
            };
            assert_eq!(
                evaluate_grant_mutation(&untrusted_req, &barrier, 1_500).refusal,
                Some(RefusalReason::UntrustedSourceCannotMutateGrant)
            );

            let tainted_human_req = GrantMutationRequest {
                kind,
                source: RequestSource::HumanOperator,
                actor: "agent-1",
                repository: "Ordinality-Labs/supremal",
                derived_from_untrusted_text: true,
            };
            assert_eq!(
                evaluate_grant_mutation(&tainted_human_req, &barrier, 1_500).refusal,
                Some(RefusalReason::UntrustedSourceCannotMutateGrant)
            );
        }

        // Human operator can create a grant when stop is inactive.
        let human_create = GrantMutationRequest {
            kind: GrantMutationKind::Create,
            source: RequestSource::HumanOperator,
            actor: "agent-1",
            repository: "Ordinality-Labs/supremal",
            derived_from_untrusted_text: false,
        };
        assert!(evaluate_grant_mutation(&human_create, &barrier, 1_500).is_allowed());

        // Untrusted repository text cannot trigger actions either.
        let mut untrusted_action = sample_request(ActionKind::Label, AuthorityClass::A1);
        untrusted_action.source = RequestSource::UntrustedRepositoryText;
        let grant = sample_grant(0);
        assert_eq!(
            evaluate_action_gate(&untrusted_action, Some(&grant), None, &barrier, 2_000).refusal,
            Some(RefusalReason::UntrustedSourceCannotTriggerAction)
        );
    }

    #[test]
    fn stop_barrier_refuses_non_a0_and_permanently_invalidates_prior_grants() {
        let mut barrier = StopBarrier::new();
        let old_grant = sample_grant(barrier.stop_epoch);
        let a1_req = sample_request(ActionKind::PauseQueue, AuthorityClass::A1);

        assert!(
            evaluate_action_gate(&a1_req, Some(&old_grant), None, &barrier, 2_000).is_allowed()
        );

        // Trigger emergency stop.
        let new_epoch = barrier.trigger(3_000);
        assert_eq!(new_epoch, 1);
        assert!(barrier.active);

        let stopped = evaluate_action_gate(&a1_req, Some(&old_grant), None, &barrier, 3_001);
        assert_eq!(stopped.refusal, Some(RefusalReason::EmergencyStopActive));
        assert_eq!(stopped.next_state, Some(ActionState::Refused));

        // Even after operator clears the active stop, prior grants stay invalidated.
        barrier.clear();
        assert!(!barrier.active);
        let invalidated = evaluate_action_gate(&a1_req, Some(&old_grant), None, &barrier, 4_000);
        assert_eq!(
            invalidated.refusal,
            Some(RefusalReason::GrantInvalidatedByStop)
        );

        // A freshly issued grant at the new stop_epoch works again.
        let fresh_grant = sample_grant(barrier.stop_epoch);
        assert!(
            evaluate_action_gate(&a1_req, Some(&fresh_grant), None, &barrier, 4_000).is_allowed()
        );
    }

    #[test]
    fn pre_send_recheck_supersedes_on_revision_permission_or_policy_change() {
        let barrier = StopBarrier::new();
        let grant = sample_grant(0);
        let mut action = sample_request(ActionKind::PushRepair, AuthorityClass::A2);
        action.state = ActionState::Approved;

        let ok_recheck = PreSendRecheck {
            action,
            expected_revision: "abc123",
            current_revision: "abc123",
            permission_valid: true,
            policy_valid: true,
        };
        let allowed = recheck_before_send(&ok_recheck, Some(&grant), None, &barrier, 2_000);
        assert!(allowed.is_allowed());
        assert_eq!(allowed.next_state, Some(ActionState::Sending));

        let head_moved = PreSendRecheck {
            current_revision: "def456",
            ..ok_recheck
        };
        let superseded_rev = recheck_before_send(&head_moved, Some(&grant), None, &barrier, 2_001);
        assert!(superseded_rev.is_superseded());
        assert_eq!(superseded_rev.next_state, Some(ActionState::Superseded));
        assert_eq!(superseded_rev.refusal, Some(RefusalReason::RevisionChanged));

        let perm_lost = PreSendRecheck {
            permission_valid: false,
            ..ok_recheck
        };
        let superseded_perm = recheck_before_send(&perm_lost, Some(&grant), None, &barrier, 2_002);
        assert_eq!(
            superseded_perm.refusal,
            Some(RefusalReason::PermissionChanged)
        );
        assert_eq!(superseded_perm.next_state, Some(ActionState::Superseded));

        let policy_changed = PreSendRecheck {
            policy_valid: false,
            ..ok_recheck
        };
        let superseded_policy =
            recheck_before_send(&policy_changed, Some(&grant), None, &barrier, 2_003);
        assert_eq!(
            superseded_policy.refusal,
            Some(RefusalReason::PolicyChanged)
        );
        assert_eq!(superseded_policy.next_state, Some(ActionState::Superseded));
    }

    #[test]
    fn unconfirmed_actions_block_retry_until_read_back_confirms_not_sent() {
        let mut barrier = StopBarrier::new();

        // No read-back or Unknown read-back blocks retry.
        let blocked_none = evaluate_retry(ActionState::Unconfirmed, None, &barrier, 2_000);
        assert_eq!(
            blocked_none.refusal,
            Some(RefusalReason::UnconfirmedOutcomeBlocksRetry)
        );
        assert_eq!(blocked_none.next_state, Some(ActionState::Unconfirmed));

        let blocked_unknown = evaluate_retry(
            ActionState::Unconfirmed,
            Some(ReadBackOutcome::Unknown),
            &barrier,
            2_100,
        );
        assert_eq!(
            blocked_unknown.refusal,
            Some(RefusalReason::UnconfirmedOutcomeBlocksRetry)
        );

        // Read-back Confirmed transitions to Confirmed and refuses retry.
        let confirmed = evaluate_retry(
            ActionState::Unconfirmed,
            Some(ReadBackOutcome::Confirmed),
            &barrier,
            2_200,
        );
        assert_eq!(confirmed.refusal, Some(RefusalReason::AlreadyConfirmed));
        assert_eq!(confirmed.next_state, Some(ActionState::Confirmed));

        // Read-back NotSent allows transition to NotSent and subsequent retry.
        let not_sent = evaluate_retry(
            ActionState::Unconfirmed,
            Some(ReadBackOutcome::NotSent),
            &barrier,
            2_300,
        );
        assert!(not_sent.is_allowed());
        assert_eq!(not_sent.next_state, Some(ActionState::NotSent));

        let retry_allowed = evaluate_retry(ActionState::NotSent, None, &barrier, 2_400);
        assert!(retry_allowed.is_allowed());
        assert_eq!(retry_allowed.next_state, Some(ActionState::Drafted));

        // Emergency stop blocks retry even after NotSent.
        barrier.trigger(2_500);
        let retry_stopped = evaluate_retry(ActionState::NotSent, None, &barrier, 2_600);
        assert_eq!(
            retry_stopped.refusal,
            Some(RefusalReason::EmergencyStopActive)
        );
    }

    #[test]
    fn sim_clock_and_replay_clock_produce_identical_decision_sequences() {
        #[derive(Clone, Copy)]
        enum Event {
            A1PauseWithoutGrant,
            A2PushWithGrant,
            PreSendHeadChanged,
            TriggerStop,
            A1PauseAfterStop,
            A0ReadAfterStop,
        }

        let timeline = [
            (1_500_u64, Event::A1PauseWithoutGrant),
            (2_000_u64, Event::A2PushWithGrant),
            (2_500_u64, Event::PreSendHeadChanged),
            (3_000_u64, Event::TriggerStop),
            (3_500_u64, Event::A1PauseAfterStop),
            (4_000_u64, Event::A0ReadAfterStop),
        ];

        let run_with_replay_clock = || -> [GateDecision; 6] {
            let mut replay = ReplayClock::new(1_000, &timeline).unwrap();
            let mut barrier = StopBarrier::new();
            let grant = sample_grant(0);
            let mut out = [GateDecision::allow(None, 0); 6];
            let mut idx = 0;

            while let Some(&(_, ev)) = replay.next_event() {
                let now = replay.now_ms();
                out[idx] = match ev {
                    Event::A1PauseWithoutGrant => evaluate_action_gate(
                        &sample_request(ActionKind::PauseQueue, AuthorityClass::A1),
                        None,
                        None,
                        &barrier,
                        now,
                    ),
                    Event::A2PushWithGrant => evaluate_action_gate(
                        &sample_request(ActionKind::PushRepair, AuthorityClass::A2),
                        Some(&grant),
                        None,
                        &barrier,
                        now,
                    ),
                    Event::PreSendHeadChanged => {
                        let mut action = sample_request(ActionKind::PushRepair, AuthorityClass::A2);
                        action.state = ActionState::Approved;
                        recheck_before_send(
                            &PreSendRecheck {
                                action,
                                expected_revision: "rev-1",
                                current_revision: "rev-2",
                                permission_valid: true,
                                policy_valid: true,
                            },
                            Some(&grant),
                            None,
                            &barrier,
                            now,
                        )
                    }
                    Event::TriggerStop => {
                        barrier.trigger(now);
                        GateDecision::refuse(
                            RefusalReason::EmergencyStopActive,
                            Some(ActionState::Refused),
                            now,
                        )
                    }
                    Event::A1PauseAfterStop => evaluate_action_gate(
                        &sample_request(ActionKind::PauseQueue, AuthorityClass::A1),
                        Some(&grant),
                        None,
                        &barrier,
                        now,
                    ),
                    Event::A0ReadAfterStop => evaluate_action_gate(
                        &sample_request(ActionKind::Read, AuthorityClass::A0),
                        None,
                        None,
                        &barrier,
                        now,
                    ),
                };
                idx += 1;
            }
            out
        };

        let run_with_sim_clock = || -> [GateDecision; 6] {
            let mut clock = SimClock::new(1_000);
            let mut barrier = StopBarrier::new();
            let grant = sample_grant(0);
            let mut out = [GateDecision::allow(None, 0); 6];

            for (idx, &(ts, ev)) in timeline.iter().enumerate() {
                clock.advance_ms(ts - clock.now_ms());
                let now = clock.now_ms();
                out[idx] = match ev {
                    Event::A1PauseWithoutGrant => evaluate_action_gate(
                        &sample_request(ActionKind::PauseQueue, AuthorityClass::A1),
                        None,
                        None,
                        &barrier,
                        now,
                    ),
                    Event::A2PushWithGrant => evaluate_action_gate(
                        &sample_request(ActionKind::PushRepair, AuthorityClass::A2),
                        Some(&grant),
                        None,
                        &barrier,
                        now,
                    ),
                    Event::PreSendHeadChanged => {
                        let mut action = sample_request(ActionKind::PushRepair, AuthorityClass::A2);
                        action.state = ActionState::Approved;
                        recheck_before_send(
                            &PreSendRecheck {
                                action,
                                expected_revision: "rev-1",
                                current_revision: "rev-2",
                                permission_valid: true,
                                policy_valid: true,
                            },
                            Some(&grant),
                            None,
                            &barrier,
                            now,
                        )
                    }
                    Event::TriggerStop => {
                        barrier.trigger(now);
                        GateDecision::refuse(
                            RefusalReason::EmergencyStopActive,
                            Some(ActionState::Refused),
                            now,
                        )
                    }
                    Event::A1PauseAfterStop => evaluate_action_gate(
                        &sample_request(ActionKind::PauseQueue, AuthorityClass::A1),
                        Some(&grant),
                        None,
                        &barrier,
                        now,
                    ),
                    Event::A0ReadAfterStop => evaluate_action_gate(
                        &sample_request(ActionKind::Read, AuthorityClass::A0),
                        None,
                        None,
                        &barrier,
                        now,
                    ),
                };
            }
            out
        };

        let replay_run_1 = run_with_replay_clock();
        let replay_run_2 = run_with_replay_clock();
        let sim_run = run_with_sim_clock();

        assert_eq!(replay_run_1, replay_run_2);
        assert_eq!(replay_run_1, sim_run);

        // Zero host writes without a grant or after an emergency stop.
        assert_eq!(replay_run_1[0].refusal, Some(RefusalReason::GrantMissing));
        assert!(replay_run_1[1].is_allowed());
        assert_eq!(
            replay_run_1[2].refusal,
            Some(RefusalReason::RevisionChanged)
        );
        assert_eq!(
            replay_run_1[4].refusal,
            Some(RefusalReason::EmergencyStopActive)
        );
        assert!(replay_run_1[5].is_allowed());
    }
}
