//! External forge and service integrations.

pub mod action;
pub mod auth;
pub mod azure_devops;
pub mod ci_evidence;
pub mod contract;
mod credentials;
pub use credentials::SystemSecretStore;
pub mod exposure;
pub mod fixture;
pub mod forgejo;
pub mod github;
pub mod github_actions;
pub mod gitlab;
pub mod mergify;
pub mod model;
pub mod queue_control;
pub mod review;
pub mod runner_report;
pub mod stop;

pub use azure_devops::AzureDevOpsConnector;
pub use contract::{
    ActionResult, CapabilityDenial, CapabilityEntry as ConnectorCapabilityEntry, CapabilityKind,
    CapabilityReport, CapabilitySupport as ConnectorCapabilitySupport, ChangedPage, Connector,
    ConnectorAction, ConnectorError, ConnectorIdentity, ConnectorRecord, ConnectorRegistry,
    ConnectorScope, ListChangedRequest, RecordRef,
};
pub use fixture::HttpFixtureEnvelope;
pub use forgejo::{
    CapabilityEntry, CapabilitySupport, CommentRecord, CommentSide, CurlForgejoTransport,
    ForgeFlavor, ForgejoConnector, ForgejoHttpResponse, ForgejoHttpTransport, HostCapabilities,
    HostIdentity, RepositoryRecord, ReviewRecord, UnsupportedActionError, detect_flavor,
};
pub use github::{
    DEFAULT_GITHUB_HOST, GhCliAccountConfig, GhCliConfigTransport, GhCliTransport, GitHubConnector,
    GitHubDiagnosticFetcher, GitHubViewerIdentity, SCRUBBED_GH_ENV_VARS, stale_from_cache,
    with_offline_fallback,
};
pub use gitlab::{
    CurlGitLabTransport, GitLabConnector, GitLabHttpResponse, GitLabHttpTransport,
    GitLabMergeRequest, GitLabPipeline, GitLabTrainAttempt,
};
pub use mergify::{
    BatchOutcome, DEFAULT_MERGIFY_API_VERSION, LiveQueueStatus, MERGIFY_CHECK_NAME,
    MergifyConnector, MergifyHttpTransport, QueueAttemptRecord, QueueBatchRecord, QueueSnapshot,
    classify_batch_jobs, parse_attempt_from_check, parse_batch_members_and_stack,
    parse_live_status_json, summarize_dequeue_reasons,
};
pub use model::{
    CheckAnnotation, CheckDiagnostics, CheckEntry, DEFAULT_BACKGROUND_REMOTE_FLOOR,
    DEFAULT_FOREGROUND_REMOTE_FLOOR, DEFAULT_FOREGROUND_RESERVE_PCT, DEFAULT_HISTORY_FLOOR_PCT,
    DEFAULT_HOURLY_BUDGET, FetchOutcome, GraphQlTransport, MAX_CHECK_ANNOTATIONS,
    MAX_CHECK_SUMMARY_BYTES, MAX_CHECK_TEXT_BYTES, MAX_HYDRATED_FAILING_JOBS,
    MAX_JOB_LOG_EXCERPT_BYTES, OPEN_CHANGES_POLL_INTERVAL_MS, ProposalRecord, REMOTE_LOW_THRESHOLD,
    RateBudget, RateBudgetKey, RateBudgetState, RateBudgetStore, RateLimitSnapshot,
    RequestPriority, RevisionRecord, TRUNK_POLL_INTERVAL_MS, TransportError, TrunkTip,
    is_failing_conclusion, merge_revisions, parse_check_annotations_json, parse_rfc3339_ms,
    sanitize_job_log_excerpt, strip_ansi_escapes, strip_github_actions_timestamp,
    truncate_utf8_prefix, truncate_utf8_suffix,
};
