//! Connector record types, outcome taxonomy, and polling budget.

use std::fmt;

use forge_core::account::AccountId;

/// Default hourly GraphQL point budget (20% of GitHub's 5,000 pts/hr).
pub const DEFAULT_HOURLY_BUDGET: u32 = 1_000;
/// Default percentage of `hourly_limit` reserved for `Foreground` requests (200 pts of 1,000).
pub const DEFAULT_FOREGROUND_RESERVE_PCT: u32 = 20;
/// Default percentage of `hourly_limit` below which `History` requests stop (350 pts of 1,000).
pub const DEFAULT_HISTORY_FLOOR_PCT: u32 = 35;
/// GitHub remote remaining quota threshold below which non-foreground requests are blocked
/// and polling slows down.
pub const REMOTE_LOW_THRESHOLD: u32 = 500;
/// Trunk tip poll interval: 30 seconds.
pub const TRUNK_POLL_INTERVAL_MS: u64 = 30_000;
/// Open changes and latest checks poll interval: 60 seconds.
pub const OPEN_CHANGES_POLL_INTERVAL_MS: u64 = 60_000;

/// Priority tier for connector API requests, ordered from highest to lowest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestPriority {
    /// Interactive developer commands that retain dedicated API headroom.
    Foreground,
    /// Steady-state background polling (trunk tip and open changes).
    Background,
    /// On-demand closed/merged history backfills.
    History,
}

/// Outcome returned by every connector read. Never conflates missing, denied,
/// deleted, partial, rate-limited, or stale data with an empty or clean result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchOutcome<T> {
    Complete {
        value: T,
        fetched_at_ms: i64,
    },
    Empty {
        fetched_at_ms: i64,
    },
    Partial {
        value: T,
        reason: String,
        fetched_at_ms: i64,
    },
    Denied {
        message: String,
        fetched_at_ms: i64,
    },
    Deleted {
        target: String,
        message: String,
        fetched_at_ms: i64,
    },
    RateLimited {
        remaining: u32,
        reset_at: Option<String>,
        message: String,
        fetched_at_ms: i64,
    },
    Stale {
        value: T,
        age_ms: i64,
        reason: String,
    },
}

impl<T> FetchOutcome<T> {
    /// Stable lowercase outcome label for JSON and UI output.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Complete { .. } => "complete",
            Self::Empty { .. } => "empty",
            Self::Partial { .. } => "partial",
            Self::Denied { .. } => "denied",
            Self::Deleted { .. } => "deleted",
            Self::RateLimited { .. } => "rate_limited",
            Self::Stale { .. } => "stale",
        }
    }

    pub const fn is_complete(&self) -> bool {
        matches!(self, Self::Complete { .. })
    }
}

/// GitHub GraphQL `rateLimit` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitSnapshot {
    pub cost: u32,
    pub remaining: u32,
    pub limit: u32,
    pub reset_at: Option<String>,
}

/// Enforces Supremal's default 1,000 points/hour polling budget with priority reserve floors.
#[derive(Debug, Clone)]
pub struct RateBudget {
    hourly_limit: u32,
    foreground_reserve: u32,
    history_floor: u32,
    window_start_ms: i64,
    spent: u32,
    last_remaining: Option<u32>,
}

const fn pct_of(limit: u32, pct: u32) -> u32 {
    ((limit as u64 * pct as u64) / 100) as u32
}

impl RateBudget {
    pub const fn new(hourly_limit: u32, window_start_ms: i64) -> Self {
        Self::with_reserves(
            hourly_limit,
            window_start_ms,
            pct_of(hourly_limit, DEFAULT_FOREGROUND_RESERVE_PCT),
            pct_of(hourly_limit, DEFAULT_HISTORY_FLOOR_PCT),
        )
    }

    /// Construct a `RateBudget` with explicit reserve floors for `Background` (`foreground_reserve`)
    /// and `History` (`history_floor`). Invalid thresholds are clamped safely into
    /// `0 <= foreground_reserve <= history_floor <= hourly_limit`.
    pub const fn with_reserves(
        hourly_limit: u32,
        window_start_ms: i64,
        foreground_reserve: u32,
        history_floor: u32,
    ) -> Self {
        let clamped_fg = if foreground_reserve > hourly_limit {
            hourly_limit
        } else {
            foreground_reserve
        };
        let clamped_history = if history_floor > hourly_limit {
            hourly_limit
        } else {
            history_floor
        };
        let history_floor = if clamped_history < clamped_fg {
            clamped_fg
        } else {
            clamped_history
        };
        Self {
            hourly_limit,
            foreground_reserve: clamped_fg,
            history_floor,
            window_start_ms,
            spent: 0,
            last_remaining: None,
        }
    }

    pub const fn default_at(now_ms: i64) -> Self {
        Self::new(DEFAULT_HOURLY_BUDGET, now_ms)
    }

    pub fn spent(&self) -> u32 {
        self.spent
    }

    pub fn hourly_limit(&self) -> u32 {
        self.hourly_limit
    }

    pub const fn foreground_reserve(&self) -> u32 {
        self.foreground_reserve
    }

    pub const fn history_floor(&self) -> u32 {
        self.history_floor
    }

    pub const fn reserve_floor(&self, priority: RequestPriority) -> u32 {
        match priority {
            RequestPriority::Foreground => 0,
            RequestPriority::Background => self.foreground_reserve,
            RequestPriority::History => self.history_floor,
        }
    }

    pub fn remaining_budget(&self) -> u32 {
        self.hourly_limit.saturating_sub(self.spent)
    }

    pub fn last_remaining(&self) -> Option<u32> {
        self.last_remaining
    }

    /// Returns true when GitHub's last reported remaining quota is below `REMOTE_LOW_THRESHOLD`.
    pub fn is_remote_low(&self) -> bool {
        self.last_remaining
            .is_some_and(|rem| rem < REMOTE_LOW_THRESHOLD)
    }

    fn maybe_reset_window(&mut self, now_ms: i64) {
        if now_ms.saturating_sub(self.window_start_ms) >= 3_600_000 {
            self.window_start_ms = now_ms;
            self.spent = 0;
        }
    }

    pub fn can_spend(&mut self, cost: u32, now_ms: i64) -> bool {
        self.can_spend_for(cost, RequestPriority::Foreground, now_ms)
    }

    pub fn can_spend_for(&mut self, cost: u32, priority: RequestPriority, now_ms: i64) -> bool {
        self.maybe_reset_window(now_ms);
        if priority != RequestPriority::Foreground && self.is_remote_low() {
            return false;
        }
        let max_spend = self
            .hourly_limit
            .saturating_sub(self.reserve_floor(priority));
        self.spent
            .checked_add(cost)
            .is_some_and(|next| next <= max_spend)
    }

    pub fn record(&mut self, snapshot: &RateLimitSnapshot, now_ms: i64) {
        self.maybe_reset_window(now_ms);
        self.spent = self.spent.saturating_add(snapshot.cost);
        self.last_remaining = Some(snapshot.remaining);
    }

    /// Backoff multiplier applied as budget or GitHub remaining points drop.
    pub fn slowdown_factor(&self) -> u32 {
        let budget_pct = self
            .remaining_budget()
            .saturating_mul(100)
            .checked_div(self.hourly_limit)
            .unwrap_or(0);
        let remote_low = self.is_remote_low();
        if budget_pct <= 10 || remote_low {
            4
        } else if budget_pct <= 25 {
            2
        } else {
            1
        }
    }

    pub fn next_trunk_poll_ms(&self) -> u64 {
        TRUNK_POLL_INTERVAL_MS.saturating_mul(u64::from(self.slowdown_factor()))
    }

    pub fn next_open_changes_poll_ms(&self) -> u64 {
        OPEN_CHANGES_POLL_INTERVAL_MS.saturating_mul(u64::from(self.slowdown_factor()))
    }
}

/// Raw-preserving check run or status context from GitHub.
///
/// Unfamiliar `status` and `conclusion` strings are kept verbatim so future
/// GitHub statuses are stored and displayed without dropping or guessing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckEntry {
    pub name: String,
    pub title: Option<String>,
    pub status: Option<String>,
    pub conclusion: Option<String>,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
}

/// A single revision (commit) of a proposal. Replaced revisions are kept with
/// their checks after a force-push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevisionRecord {
    pub oid: String,
    pub committed_at: Option<String>,
    pub replaced_by: Option<String>,
    pub checks: Vec<CheckEntry>,
    pub checks_complete: bool,
}

/// Merge a newly observed head revision into an existing revision list without
/// dropping previously observed revisions that were replaced by a force-push.
pub fn merge_revisions(existing: &mut Vec<RevisionRecord>, incoming: RevisionRecord) {
    if let Some(found) = existing.iter_mut().find(|r| r.oid == incoming.oid) {
        found.committed_at = incoming.committed_at.or_else(|| found.committed_at.clone());
        found.checks = incoming.checks;
        found.checks_complete = incoming.checks_complete;
        return;
    }

    if let Some(prev) = existing.iter_mut().rev().find(|r| r.replaced_by.is_none()) {
        prev.replaced_by = Some(incoming.oid.clone());
    }
    existing.push(incoming);
}

/// Raw-preserving GitHub pull request / change proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposalRecord {
    pub account: Option<AccountId>,
    pub provider_id: String,
    pub number: u64,
    pub title: String,
    pub state: String,
    pub url: String,
    pub head_oid: Option<String>,
    pub base_ref: String,
    pub updated_at: String,
    pub checks: Vec<CheckEntry>,
    pub checks_complete: bool,
    pub revisions: Vec<RevisionRecord>,
}

/// Trunk tip snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrunkTip {
    pub account: Option<AccountId>,
    pub branch: String,
    pub oid: String,
    pub committed_at: Option<String>,
    pub checks: Vec<CheckEntry>,
    pub checks_complete: bool,
}

/// Error returned by a GraphQL transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Network or DNS failure while contacting GitHub.
    Offline(String),
    /// Non-zero CLI exit or protocol error.
    Failed(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Offline(msg) => write!(f, "network unavailable: {msg}"),
            Self::Failed(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Executes a GitHub GraphQL query string and returns raw JSON.
pub trait GraphQlTransport {
    fn account_id(&self) -> Option<&AccountId> {
        None
    }

    fn authorize_repository(&self, _owner: &str, _repo: &str) -> Result<(), TransportError> {
        Ok(())
    }

    fn execute(&mut self, query: &str) -> Result<String, TransportError>;

    /// A transport configured for a single host may use its bound endpoint.
    fn execute_for_host(&mut self, _host: &str, query: &str) -> Result<String, TransportError> {
        self.execute(query)
    }
}
