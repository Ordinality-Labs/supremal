//! External forge and service integrations.

pub mod github;
pub mod model;

pub use github::{GhCliTransport, GitHubConnector, stale_from_cache, with_offline_fallback};
pub use model::{
    CheckEntry, DEFAULT_HOURLY_BUDGET, FetchOutcome, GraphQlTransport,
    OPEN_CHANGES_POLL_INTERVAL_MS, ProposalRecord, RateBudget, RateLimitSnapshot, RevisionRecord,
    TRUNK_POLL_INTERVAL_MS, TransportError, TrunkTip, merge_revisions,
};
