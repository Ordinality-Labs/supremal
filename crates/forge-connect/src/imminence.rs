//! Mapping between connector records and `forge-core` refresh imminence inputs.

use forge_core::refresh::{
    ImminenceInput, ImminencePolicy, ImminenceVerdict, RefreshContext, evaluate_imminence,
};

use crate::mergify::LiveQueueStatus;
use crate::model::ProposalRecord;

/// Map a [`ProposalRecord`] and optional Mergify [`LiveQueueStatus`] into a host-agnostic
/// [`ImminenceInput`] for `forge-core` evaluation.
pub fn imminence_input_from_proposal(
    proposal: &ProposalRecord,
    live_queue: Option<&LiveQueueStatus>,
) -> ImminenceInput {
    let in_active_batch = live_queue.is_some_and(|queue| {
        queue
            .batches
            .iter()
            .any(|batch| batch.members.contains(&proposal.number))
    });
    let waiting_entry = live_queue.and_then(|queue| {
        queue
            .waiting_pull_requests
            .iter()
            .find(|entry| entry.pr_number == proposal.number)
    });

    ImminenceInput {
        is_draft: proposal.is_draft,
        review_decision: proposal.review_decision.clone(),
        merge_state_status: proposal.merge_state_status.clone(),
        mergeable: proposal.mergeable.clone(),
        labels: proposal.labels.clone(),
        labels_complete: proposal.labels_complete,
        in_active_batch,
        waiting_queue_position: waiting_entry.map(|entry| entry.position),
        waiting_queue_status: waiting_entry.map(|entry| entry.status.clone()),
        queue_paused: live_queue.map(|queue| queue.paused),
        host_merge_queue_position: proposal
            .merge_queue_entry
            .as_ref()
            .and_then(|entry| entry.position),
        host_merge_queue_state: proposal
            .merge_queue_entry
            .as_ref()
            .and_then(|entry| entry.state.clone()),
        auto_merge_enabled: proposal.auto_merge_enabled_at.is_some(),
    }
}

/// Evaluate pull request imminence directly from a [`ProposalRecord`] and optional
/// [`LiveQueueStatus`].
pub fn evaluate_proposal_imminence(
    proposal: &ProposalRecord,
    live_queue: Option<&LiveQueueStatus>,
    policy: &ImminencePolicy,
) -> ImminenceVerdict {
    let input = imminence_input_from_proposal(proposal, live_queue);
    evaluate_imminence(&input, policy)
}

/// Derive a [`RefreshContext`] and its explaining [`ImminenceVerdict`] from connector state.
pub fn refresh_context_from_proposal(
    proposal: &ProposalRecord,
    live_queue: Option<&LiveQueueStatus>,
    policy: &ImminencePolicy,
    incident_open: bool,
) -> (RefreshContext, ImminenceVerdict) {
    let verdict = evaluate_proposal_imminence(proposal, live_queue, policy);
    (
        RefreshContext::from_imminence(verdict, incident_open),
        verdict,
    )
}
