//! Eligibility, imminence evaluation, and accounting for conflict-driven branch refreshes.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshContext {
    pub near_landing: bool,
    pub incident_open: bool,
}

impl RefreshContext {
    /// Derive a [`RefreshContext`] from an [`ImminenceVerdict`] and incident state.
    pub const fn from_imminence(verdict: ImminenceVerdict, incident_open: bool) -> Self {
        Self {
            near_landing: verdict.near_landing,
            incident_open,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshAvoided {
    IncidentOpen,
    NotNearLanding,
    CleanTextMerge,
    ConflictNotEstablished,
}

impl RefreshAvoided {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::IncidentOpen => "incident_open",
            Self::NotNearLanding => "not_near_landing",
            Self::CleanTextMerge => "clean_text_merge",
            Self::ConflictNotEstablished => "conflict_not_established",
        }
    }
}

pub const fn refresh_eligibility(
    context: RefreshContext,
    conflict: Option<bool>,
) -> Result<(), RefreshAvoided> {
    if context.incident_open {
        Err(RefreshAvoided::IncidentOpen)
    } else if !context.near_landing {
        Err(RefreshAvoided::NotNearLanding)
    } else {
        match conflict {
            Some(true) => Ok(()),
            Some(false) => Err(RefreshAvoided::CleanTextMerge),
            None => Err(RefreshAvoided::ConflictNotEstablished),
        }
    }
}

/// Host-agnostic pull request readiness and merge-queue inputs for imminence evaluation.
///
/// Raw provider enum strings are preserved verbatim alongside Supremal's derived verdict.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImminenceInput {
    /// Whether the pull request is a draft (`None` when missing/unknown).
    pub is_draft: Option<bool>,
    /// Raw review decision string (e.g. `"APPROVED"`, `"CHANGES_REQUESTED"`, `"REVIEW_REQUIRED"`).
    pub review_decision: Option<String>,
    /// Raw merge state status string (e.g. `"CLEAN"`, `"BEHIND"`, `"DIRTY"`, `"BLOCKED"`).
    pub merge_state_status: Option<String>,
    /// Raw mergeable status string (e.g. `"MERGEABLE"`, `"CONFLICTING"`, `"UNKNOWN"`).
    pub mergeable: Option<String>,
    /// Labels observed on the pull request.
    pub labels: Vec<String>,
    /// Whether `labels` is known to be complete (`false` when truncated or missing).
    pub labels_complete: bool,
    /// Whether the pull request is currently in an active merge-queue batch.
    pub in_active_batch: bool,
    /// 1-based waiting queue position outside active batches (e.g. Mergify waiting queue).
    pub waiting_queue_position: Option<u32>,
    /// Raw status string of the waiting queue entry, preserved verbatim.
    pub waiting_queue_status: Option<String>,
    /// Whether the merge queue is paused (`Some(true)` = paused, `Some(false)` = running, `None` = unknown).
    pub queue_paused: Option<bool>,
    /// 1-based position in a native host merge queue (e.g. GitHub `mergeQueueEntry.position`).
    pub host_merge_queue_position: Option<u32>,
    /// Raw state of the native host merge queue entry, preserved verbatim.
    pub host_merge_queue_state: Option<String>,
    /// Whether host auto-merge is enabled on the pull request.
    pub auto_merge_enabled: bool,
}

/// Policy controlling when an open pull request is considered close to landing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImminencePolicy {
    /// Maximum 1-based waiting queue position considered near landing (inclusive).
    pub max_waiting_position: u32,
    /// Maximum 1-based native host merge queue position considered near landing (inclusive).
    pub max_host_queue_position: u32,
    /// Case-insensitive label names that exclude a pull request from being near landing.
    pub hold_labels: Vec<String>,
    /// When `true` and `hold_labels` is non-empty, truncated or missing labels conservatively
    /// return `near_landing = false`.
    pub require_complete_labels: bool,
    /// When `true`, a paused merge queue blocks `near_landing = true`.
    pub block_when_queue_paused: bool,
    /// When `true`, an approved non-draft pull request with auto-merge enabled is near landing.
    pub allow_auto_merge: bool,
    /// When `true`, an approved non-draft pull request in a ready/refreshable merge state is near landing.
    pub allow_approved_ready: bool,
}

impl Default for ImminencePolicy {
    fn default() -> Self {
        Self {
            max_waiting_position: 3,
            max_host_queue_position: 3,
            hold_labels: vec![
                "do-not-merge".to_string(),
                "hold".to_string(),
                "wip".to_string(),
            ],
            require_complete_labels: true,
            block_when_queue_paused: true,
            allow_auto_merge: true,
            allow_approved_ready: true,
        }
    }
}

/// Deciding signal source for an [`ImminenceVerdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImminenceSource {
    PullRequestMetadata,
    PullRequestLabels,
    MergeQueue,
    HostMergeQueue,
    AutoMerge,
    None,
}

impl ImminenceSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PullRequestMetadata => "pull_request_metadata",
            Self::PullRequestLabels => "pull_request_labels",
            Self::MergeQueue => "merge_queue",
            Self::HostMergeQueue => "host_merge_queue",
            Self::AutoMerge => "auto_merge",
            Self::None => "none",
        }
    }
}

/// Stable reason code explaining an [`ImminenceVerdict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImminenceReason {
    ActiveBatchMember,
    WaitingQueueFront,
    HostMergeQueueFront,
    AutoMergeApproved,
    ApprovedReady,
    DraftPr,
    HoldLabel,
    IncompleteLabels,
    QueuePaused,
    WaitingQueueTooFar,
    HostMergeQueueTooFar,
    UnknownQueueState,
    NotApproved,
    NotReadyToMerge,
    MissingMetadata,
}

impl ImminenceReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ActiveBatchMember => "active_batch_member",
            Self::WaitingQueueFront => "waiting_queue_front",
            Self::HostMergeQueueFront => "host_merge_queue_front",
            Self::AutoMergeApproved => "auto_merge_approved",
            Self::ApprovedReady => "approved_ready",
            Self::DraftPr => "draft_pr",
            Self::HoldLabel => "hold_label",
            Self::IncompleteLabels => "incomplete_labels",
            Self::QueuePaused => "queue_paused",
            Self::WaitingQueueTooFar => "waiting_queue_too_far",
            Self::HostMergeQueueTooFar => "host_merge_queue_too_far",
            Self::UnknownQueueState => "unknown_queue_state",
            Self::NotApproved => "not_approved",
            Self::NotReadyToMerge => "not_ready_to_merge",
            Self::MissingMetadata => "missing_metadata",
        }
    }
}

/// Result of evaluating whether an open pull request is close to landing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImminenceVerdict {
    pub near_landing: bool,
    pub reason: ImminenceReason,
    pub source: ImminenceSource,
}

impl ImminenceVerdict {
    const fn near(reason: ImminenceReason, source: ImminenceSource) -> Self {
        Self {
            near_landing: true,
            reason,
            source,
        }
    }

    const fn not_near(reason: ImminenceReason, source: ImminenceSource) -> Self {
        Self {
            near_landing: false,
            reason,
            source,
        }
    }
}

/// Evaluate whether an open pull request is close to landing.
///
/// Missing, partial, or unknown readiness metadata conservatively yields `near_landing = false`.
pub fn evaluate_imminence(input: &ImminenceInput, policy: &ImminencePolicy) -> ImminenceVerdict {
    // 1. Draft pull requests are never near landing.
    if input.is_draft == Some(true) || input.merge_state_status.as_deref() == Some("DRAFT") {
        return ImminenceVerdict::not_near(
            ImminenceReason::DraftPr,
            ImminenceSource::PullRequestMetadata,
        );
    }

    // 2. Explicit hold labels always exclude a pull request.
    if has_hold_label(&input.labels, &policy.hold_labels) {
        return ImminenceVerdict::not_near(
            ImminenceReason::HoldLabel,
            ImminenceSource::PullRequestLabels,
        );
    }

    // 3. Truncated or missing labels conservatively block when hold labels are enforced.
    if !input.labels_complete && policy.require_complete_labels && !policy.hold_labels.is_empty() {
        return ImminenceVerdict::not_near(
            ImminenceReason::IncompleteLabels,
            ImminenceSource::PullRequestLabels,
        );
    }

    // 4. A paused merge queue blocks imminence when configured.
    if input.queue_paused == Some(true) && policy.block_when_queue_paused {
        return ImminenceVerdict::not_near(
            ImminenceReason::QueuePaused,
            ImminenceSource::MergeQueue,
        );
    }

    // 5. Missing draft status is incomplete metadata and cannot authorize near_landing = true.
    if input.is_draft != Some(false) {
        return ImminenceVerdict::not_near(
            ImminenceReason::MissingMetadata,
            ImminenceSource::PullRequestMetadata,
        );
    }

    // 6. Active merge-queue batch membership (e.g. Mergify).
    if input.in_active_batch {
        return ImminenceVerdict::near(
            ImminenceReason::ActiveBatchMember,
            ImminenceSource::MergeQueue,
        );
    }

    // 7. Waiting merge-queue position outside active batches.
    if let Some(position) = input.waiting_queue_position {
        return if position >= 1 && position <= policy.max_waiting_position {
            ImminenceVerdict::near(
                ImminenceReason::WaitingQueueFront,
                ImminenceSource::MergeQueue,
            )
        } else {
            ImminenceVerdict::not_near(
                ImminenceReason::WaitingQueueTooFar,
                ImminenceSource::MergeQueue,
            )
        };
    }

    // 8. Native host merge queue entry (e.g. GitHub mergeQueueEntry).
    if input.host_merge_queue_position.is_some() || input.host_merge_queue_state.is_some() {
        return evaluate_host_merge_queue(
            input.host_merge_queue_position,
            input.host_merge_queue_state.as_deref(),
            policy.max_host_queue_position,
        );
    }

    // 9. Approved pull request with host auto-merge enabled.
    if input.auto_merge_enabled && policy.allow_auto_merge {
        return match input.review_decision.as_deref() {
            Some("APPROVED") => ImminenceVerdict::near(
                ImminenceReason::AutoMergeApproved,
                ImminenceSource::AutoMerge,
            ),
            Some("CHANGES_REQUESTED" | "REVIEW_REQUIRED") => {
                ImminenceVerdict::not_near(ImminenceReason::NotApproved, ImminenceSource::AutoMerge)
            }
            _ => ImminenceVerdict::not_near(
                ImminenceReason::MissingMetadata,
                ImminenceSource::AutoMerge,
            ),
        };
    }

    // 10. Approved non-draft pull request in a ready or refreshable merge state.
    if policy.allow_approved_ready {
        return match input.review_decision.as_deref() {
            Some("APPROVED") => match input.merge_state_status.as_deref() {
                Some("CLEAN" | "BEHIND" | "DIRTY" | "HAS_HOOKS") => ImminenceVerdict::near(
                    ImminenceReason::ApprovedReady,
                    ImminenceSource::PullRequestMetadata,
                ),
                Some("BLOCKED" | "UNSTABLE") => ImminenceVerdict::not_near(
                    ImminenceReason::NotReadyToMerge,
                    ImminenceSource::PullRequestMetadata,
                ),
                _ => ImminenceVerdict::not_near(
                    ImminenceReason::MissingMetadata,
                    ImminenceSource::PullRequestMetadata,
                ),
            },
            Some("CHANGES_REQUESTED" | "REVIEW_REQUIRED") => ImminenceVerdict::not_near(
                ImminenceReason::NotApproved,
                ImminenceSource::PullRequestMetadata,
            ),
            _ => ImminenceVerdict::not_near(
                ImminenceReason::MissingMetadata,
                ImminenceSource::PullRequestMetadata,
            ),
        };
    }

    ImminenceVerdict::not_near(ImminenceReason::MissingMetadata, ImminenceSource::None)
}

fn evaluate_host_merge_queue(
    position: Option<u32>,
    state: Option<&str>,
    max_position: u32,
) -> ImminenceVerdict {
    match state {
        Some("QUEUED" | "AWAITING_CHECKS" | "MERGEABLE" | "LOCKED") => match position {
            Some(pos) if pos >= 1 && pos <= max_position => ImminenceVerdict::near(
                ImminenceReason::HostMergeQueueFront,
                ImminenceSource::HostMergeQueue,
            ),
            Some(_) => ImminenceVerdict::not_near(
                ImminenceReason::HostMergeQueueTooFar,
                ImminenceSource::HostMergeQueue,
            ),
            None => ImminenceVerdict::not_near(
                ImminenceReason::MissingMetadata,
                ImminenceSource::HostMergeQueue,
            ),
        },
        Some("UNMERGEABLE") => ImminenceVerdict::not_near(
            ImminenceReason::NotReadyToMerge,
            ImminenceSource::HostMergeQueue,
        ),
        Some(_) => ImminenceVerdict::not_near(
            ImminenceReason::UnknownQueueState,
            ImminenceSource::HostMergeQueue,
        ),
        None => ImminenceVerdict::not_near(
            ImminenceReason::MissingMetadata,
            ImminenceSource::HostMergeQueue,
        ),
    }
}

fn has_hold_label(labels: &[String], hold_labels: &[String]) -> bool {
    labels.iter().any(|label| {
        hold_labels
            .iter()
            .any(|hold| label.eq_ignore_ascii_case(hold))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_ready_input() -> ImminenceInput {
        ImminenceInput {
            is_draft: Some(false),
            labels_complete: true,
            ..ImminenceInput::default()
        }
    }

    #[test]
    fn draft_pr_is_never_near_landing() {
        let mut input = base_ready_input();
        input.is_draft = Some(true);
        input.in_active_batch = true;
        input.auto_merge_enabled = true;
        input.review_decision = Some("APPROVED".to_string());

        let verdict = evaluate_imminence(&input, &ImminencePolicy::default());
        assert!(!verdict.near_landing);
        assert_eq!(verdict.reason, ImminenceReason::DraftPr);
        assert_eq!(verdict.source, ImminenceSource::PullRequestMetadata);
        assert_eq!(verdict.reason.as_str(), "draft_pr");
        assert_eq!(verdict.source.as_str(), "pull_request_metadata");
    }

    #[test]
    fn active_batch_member_is_near_landing() {
        let mut input = base_ready_input();
        input.in_active_batch = true;

        let verdict = evaluate_imminence(&input, &ImminencePolicy::default());
        assert!(verdict.near_landing);
        assert_eq!(verdict.reason, ImminenceReason::ActiveBatchMember);
        assert_eq!(verdict.source, ImminenceSource::MergeQueue);

        let context = RefreshContext::from_imminence(verdict, false);
        assert!(context.near_landing);
        assert!(!context.incident_open);
        assert_eq!(refresh_eligibility(context, Some(true)), Ok(()));
    }

    #[test]
    fn waiting_queue_positions_inside_and_outside_threshold() {
        let policy = ImminencePolicy::default();

        let mut front = base_ready_input();
        front.waiting_queue_position = Some(3);
        let front_verdict = evaluate_imminence(&front, &policy);
        assert!(front_verdict.near_landing);
        assert_eq!(front_verdict.reason, ImminenceReason::WaitingQueueFront);
        assert_eq!(front_verdict.source, ImminenceSource::MergeQueue);

        let mut far = base_ready_input();
        far.waiting_queue_position = Some(4);
        far.review_decision = Some("APPROVED".to_string());
        far.merge_state_status = Some("DIRTY".to_string());
        let far_verdict = evaluate_imminence(&far, &policy);
        assert!(!far_verdict.near_landing);
        assert_eq!(far_verdict.reason, ImminenceReason::WaitingQueueTooFar);
        assert_eq!(far_verdict.source, ImminenceSource::MergeQueue);

        let mut zero = base_ready_input();
        zero.waiting_queue_position = Some(0);
        assert!(!evaluate_imminence(&zero, &policy).near_landing);
    }

    #[test]
    fn github_merge_queue_entries_respect_position_and_state() {
        let policy = ImminencePolicy::default();

        let mut front = base_ready_input();
        front.host_merge_queue_position = Some(2);
        front.host_merge_queue_state = Some("AWAITING_CHECKS".to_string());
        let verdict = evaluate_imminence(&front, &policy);
        assert!(verdict.near_landing);
        assert_eq!(verdict.reason, ImminenceReason::HostMergeQueueFront);
        assert_eq!(verdict.source, ImminenceSource::HostMergeQueue);

        let mut far = base_ready_input();
        far.host_merge_queue_position = Some(5);
        far.host_merge_queue_state = Some("QUEUED".to_string());
        let far_verdict = evaluate_imminence(&far, &policy);
        assert!(!far_verdict.near_landing);
        assert_eq!(far_verdict.reason, ImminenceReason::HostMergeQueueTooFar);

        let mut unmergeable = base_ready_input();
        unmergeable.host_merge_queue_position = Some(1);
        unmergeable.host_merge_queue_state = Some("UNMERGEABLE".to_string());
        let unmergeable_verdict = evaluate_imminence(&unmergeable, &policy);
        assert!(!unmergeable_verdict.near_landing);
        assert_eq!(unmergeable_verdict.reason, ImminenceReason::NotReadyToMerge);

        let mut unknown = base_ready_input();
        unknown.host_merge_queue_position = Some(1);
        unknown.host_merge_queue_state = Some("FUTURE_GITHUB_QUEUE_STATE".to_string());
        let unknown_verdict = evaluate_imminence(&unknown, &policy);
        assert!(!unknown_verdict.near_landing);
        assert_eq!(unknown_verdict.reason, ImminenceReason::UnknownQueueState);
        assert_eq!(unknown_verdict.source, ImminenceSource::HostMergeQueue);

        let mut missing_pos = base_ready_input();
        missing_pos.host_merge_queue_state = Some("QUEUED".to_string());
        let missing_verdict = evaluate_imminence(&missing_pos, &policy);
        assert!(!missing_verdict.near_landing);
        assert_eq!(missing_verdict.reason, ImminenceReason::MissingMetadata);
    }

    #[test]
    fn auto_merge_requires_approval() {
        let policy = ImminencePolicy::default();

        let mut approved = base_ready_input();
        approved.auto_merge_enabled = true;
        approved.review_decision = Some("APPROVED".to_string());
        let verdict = evaluate_imminence(&approved, &policy);
        assert!(verdict.near_landing);
        assert_eq!(verdict.reason, ImminenceReason::AutoMergeApproved);
        assert_eq!(verdict.source, ImminenceSource::AutoMerge);

        let mut unapproved = base_ready_input();
        unapproved.auto_merge_enabled = true;
        unapproved.review_decision = Some("REVIEW_REQUIRED".to_string());
        let unapproved_verdict = evaluate_imminence(&unapproved, &policy);
        assert!(!unapproved_verdict.near_landing);
        assert_eq!(unapproved_verdict.reason, ImminenceReason::NotApproved);
        assert_eq!(unapproved_verdict.source, ImminenceSource::AutoMerge);

        let mut missing_review = base_ready_input();
        missing_review.auto_merge_enabled = true;
        let missing_verdict = evaluate_imminence(&missing_review, &policy);
        assert!(!missing_verdict.near_landing);
        assert_eq!(missing_verdict.reason, ImminenceReason::MissingMetadata);
    }

    #[test]
    fn approved_ready_prs_and_blocked_or_unknown_states() {
        let policy = ImminencePolicy::default();

        for state in ["CLEAN", "BEHIND", "DIRTY", "HAS_HOOKS"] {
            let mut input = base_ready_input();
            input.review_decision = Some("APPROVED".to_string());
            input.merge_state_status = Some(state.to_string());
            let verdict = evaluate_imminence(&input, &policy);
            assert!(verdict.near_landing, "expected {state} to be near landing");
            assert_eq!(verdict.reason, ImminenceReason::ApprovedReady);
            assert_eq!(verdict.source, ImminenceSource::PullRequestMetadata);
        }

        for state in ["BLOCKED", "UNSTABLE"] {
            let mut input = base_ready_input();
            input.review_decision = Some("APPROVED".to_string());
            input.merge_state_status = Some(state.to_string());
            let verdict = evaluate_imminence(&input, &policy);
            assert!(!verdict.near_landing);
            assert_eq!(verdict.reason, ImminenceReason::NotReadyToMerge);
        }

        for state in ["UNKNOWN", "FUTURE_STATE"] {
            let mut input = base_ready_input();
            input.review_decision = Some("APPROVED".to_string());
            input.merge_state_status = Some(state.to_string());
            let verdict = evaluate_imminence(&input, &policy);
            assert!(!verdict.near_landing);
            assert_eq!(verdict.reason, ImminenceReason::MissingMetadata);
        }
    }

    #[test]
    fn hold_labels_and_incomplete_labels_exclude_pr() {
        let policy = ImminencePolicy::default();

        let mut held = base_ready_input();
        held.in_active_batch = true;
        held.labels = vec!["CI".to_string(), "Do-Not-Merge".to_string()];
        let held_verdict = evaluate_imminence(&held, &policy);
        assert!(!held_verdict.near_landing);
        assert_eq!(held_verdict.reason, ImminenceReason::HoldLabel);
        assert_eq!(held_verdict.source, ImminenceSource::PullRequestLabels);

        let mut truncated = base_ready_input();
        truncated.in_active_batch = true;
        truncated.labels_complete = false;
        let truncated_verdict = evaluate_imminence(&truncated, &policy);
        assert!(!truncated_verdict.near_landing);
        assert_eq!(truncated_verdict.reason, ImminenceReason::IncompleteLabels);
        assert_eq!(truncated_verdict.source, ImminenceSource::PullRequestLabels);

        let permissive_policy = ImminencePolicy {
            require_complete_labels: false,
            ..ImminencePolicy::default()
        };
        assert!(evaluate_imminence(&truncated, &permissive_policy).near_landing);
    }

    #[test]
    fn paused_queue_blocks_when_configured() {
        let mut input = base_ready_input();
        input.in_active_batch = true;
        input.queue_paused = Some(true);

        let default_verdict = evaluate_imminence(&input, &ImminencePolicy::default());
        assert!(!default_verdict.near_landing);
        assert_eq!(default_verdict.reason, ImminenceReason::QueuePaused);
        assert_eq!(default_verdict.source, ImminenceSource::MergeQueue);

        let allow_paused = ImminencePolicy {
            block_when_queue_paused: false,
            ..ImminencePolicy::default()
        };
        let allowed_verdict = evaluate_imminence(&input, &allow_paused);
        assert!(allowed_verdict.near_landing);
        assert_eq!(allowed_verdict.reason, ImminenceReason::ActiveBatchMember);
    }

    #[test]
    fn missing_metadata_conservatively_returns_false() {
        let policy = ImminencePolicy::default();

        let empty = ImminenceInput::default();
        let verdict = evaluate_imminence(&empty, &policy);
        assert!(!verdict.near_landing);
        assert_eq!(verdict.reason, ImminenceReason::IncompleteLabels);

        let missing_draft = ImminenceInput {
            is_draft: None,
            labels_complete: true,
            in_active_batch: true,
            ..ImminenceInput::default()
        };
        let missing_draft_verdict = evaluate_imminence(&missing_draft, &policy);
        assert!(!missing_draft_verdict.near_landing);
        assert_eq!(
            missing_draft_verdict.reason,
            ImminenceReason::MissingMetadata
        );
        assert_eq!(
            missing_draft_verdict.source,
            ImminenceSource::PullRequestMetadata
        );

        let no_signals = base_ready_input();
        let no_signals_verdict = evaluate_imminence(&no_signals, &policy);
        assert!(!no_signals_verdict.near_landing);
        assert_eq!(no_signals_verdict.reason, ImminenceReason::MissingMetadata);
    }
}
