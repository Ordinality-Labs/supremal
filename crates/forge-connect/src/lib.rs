//! External forge and service integrations.

pub mod action;
mod credentials;
pub mod github;
pub mod mergify;
pub mod model;
pub mod queue_control;
pub mod stop;

pub use github::{GhCliTransport, GitHubConnector, stale_from_cache, with_offline_fallback};
pub use mergify::{
    BatchOutcome, DEFAULT_MERGIFY_API_VERSION, LiveQueueStatus, MERGIFY_CHECK_NAME,
    MergifyConnector, MergifyHttpTransport, QueueAttemptRecord, QueueBatchRecord, QueueSnapshot,
    classify_batch_jobs, parse_attempt_from_check, parse_batch_members_and_stack,
    parse_live_status_json, summarize_dequeue_reasons,
};
pub use model::{
    CheckEntry, DEFAULT_BACKGROUND_REMOTE_FLOOR, DEFAULT_FOREGROUND_REMOTE_FLOOR,
    DEFAULT_HOURLY_BUDGET, FetchOutcome, GraphQlTransport, OPEN_CHANGES_POLL_INTERVAL_MS,
    ProposalRecord, RateBudget, RateBudgetKey, RateBudgetState, RateBudgetStore, RateLimitSnapshot,
    RequestPriority, RevisionRecord, TRUNK_POLL_INTERVAL_MS, TransportError, TrunkTip,
    merge_revisions, parse_rfc3339_ms,
};
