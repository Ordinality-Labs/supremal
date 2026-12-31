//! Connector record types, outcome taxonomy, and polling budget.

use std::fmt;

use forge_core::account::{AccountId, AccountIdError, ResolvedAccount};

/// Validated owned acting account identity carried on connector requests and records.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ActingAccount {
    account: AccountId,
}

impl ActingAccount {
    /// Construct a validated [`ActingAccount`] using `forge-core` rules.
    pub fn new(
        provider: impl AsRef<str>,
        instance: impl AsRef<str>,
        permanent_user_id: impl AsRef<str>,
    ) -> Result<Self, AccountIdError> {
        let account = AccountId::try_new(
            provider.as_ref(),
            instance.as_ref(),
            permanent_user_id.as_ref(),
        )?;
        Ok(Self { account })
    }

    /// Parse a canonical `<provider>:<instance>:<permanent_user_id>` or
    /// `<provider>/<instance>/<permanent_user_id>` string.
    pub fn parse(canonical: &str) -> Result<Self, AccountIdError> {
        let account = AccountId::parse_canonical(canonical)?;
        Ok(Self { account })
    }

    /// Convert a validated [`AccountId`] into an [`ActingAccount`].
    pub fn from_account_id(account: AccountId) -> Self {
        Self { account }
    }

    /// Convert a [`ResolvedAccount`] into an [`ActingAccount`].
    pub fn from_resolved(resolved: ResolvedAccount) -> Self {
        Self {
            account: resolved.account,
        }
    }

    /// Borrow this acting account as a `forge-core` [`AccountId`].
    pub fn as_account_id(&self) -> &AccountId {
        &self.account
    }

    pub fn provider(&self) -> &str {
        self.account.provider()
    }

    pub fn instance(&self) -> &str {
        self.account.instance()
    }

    pub fn permanent_user_id(&self) -> &str {
        self.account.permanent_user_id()
    }
}

impl fmt::Display for ActingAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.account)
    }
}

/// Default hourly GraphQL point budget (20% of GitHub's 5,000 pts/hr).
pub const DEFAULT_HOURLY_BUDGET: u32 = 1_000;
/// Trunk tip poll interval: 30 seconds.
pub const TRUNK_POLL_INTERVAL_MS: u64 = 30_000;
/// Open changes and latest checks poll interval: 60 seconds.
pub const OPEN_CHANGES_POLL_INTERVAL_MS: u64 = 60_000;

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

/// Enforces Supremal's default 1,000 points/hour polling budget.
#[derive(Debug, Clone)]
pub struct RateBudget {
    hourly_limit: u32,
    window_start_ms: i64,
    spent: u32,
    last_remaining: Option<u32>,
}

impl RateBudget {
    pub const fn new(hourly_limit: u32, window_start_ms: i64) -> Self {
        Self {
            hourly_limit,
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

    pub fn remaining_budget(&self) -> u32 {
        self.hourly_limit.saturating_sub(self.spent)
    }

    pub fn last_remaining(&self) -> Option<u32> {
        self.last_remaining
    }

    fn maybe_reset_window(&mut self, now_ms: i64) {
        if now_ms.saturating_sub(self.window_start_ms) >= 3_600_000 {
            self.window_start_ms = now_ms;
            self.spent = 0;
        }
    }

    pub fn can_spend(&mut self, cost: u32, now_ms: i64) -> bool {
        self.maybe_reset_window(now_ms);
        self.spent.saturating_add(cost) <= self.hourly_limit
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
        let remote_low = self.last_remaining.is_some_and(|rem| rem < 500);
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
    pub acting_account: Option<ActingAccount>,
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
    pub acting_account: Option<ActingAccount>,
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
