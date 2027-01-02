//! Connector record types, outcome taxonomy, and polling budget.

use std::fmt;

use forge_core::account::AccountId;

/// Default hourly GraphQL point budget (20% of GitHub's 5,000 pts/hr).
pub const DEFAULT_HOURLY_BUDGET: u32 = 1_000;
/// Default percentage of `hourly_limit` reserved for `Foreground` requests (200 pts of 1,000).
pub const DEFAULT_FOREGROUND_RESERVE_PCT: u32 = 20;
/// Default percentage of `hourly_limit` below which `History` requests stop (350 pts of 1,000).
pub const DEFAULT_HISTORY_FLOOR_PCT: u32 = 35;
/// GitHub remote remaining quota threshold at or below which non-foreground requests are blocked
/// and polling slows down.
pub const REMOTE_LOW_THRESHOLD: u32 = 500;
/// Default remote remaining safety floor for background polling (points).
///
/// Blocks background polling before a shared GitHub login runs low, leaving
/// headroom for foreground requests and other agents on the same account.
pub const DEFAULT_BACKGROUND_REMOTE_FLOOR: u32 = REMOTE_LOW_THRESHOLD;
/// Default remote remaining safety floor for foreground requests (points).
///
/// Lower than [`DEFAULT_BACKGROUND_REMOTE_FLOOR`] so interactive foreground
/// requests keep priority when remote quota is low, while still preventing
/// the shared login from hitting zero.
pub const DEFAULT_FOREGROUND_REMOTE_FLOOR: u32 = 100;
/// Fallback local budget window length (1 hour in milliseconds).
const LOCAL_WINDOW_MS: i64 = 3_600_000;
/// Trunk tip poll interval: 30 seconds.
pub const TRUNK_POLL_INTERVAL_MS: u64 = 30_000;
/// Open changes and latest checks poll interval: 60 seconds.
pub const OPEN_CHANGES_POLL_INTERVAL_MS: u64 = 60_000;

/// Maximum bytes retained for a check run `summary` field (16 KiB).
pub const MAX_CHECK_SUMMARY_BYTES: usize = 16 * 1024;
/// Maximum bytes retained for a check run `text` field (16 KiB).
pub const MAX_CHECK_TEXT_BYTES: usize = 16 * 1024;
/// Maximum number of annotations retained per check run.
pub const MAX_CHECK_ANNOTATIONS: usize = 50;
/// Maximum bytes retained for a single job log excerpt (64 KiB).
pub const MAX_JOB_LOG_EXCERPT_BYTES: usize = 64 * 1024;
/// Maximum number of failing jobs hydrated per poll or workflow run.
pub const MAX_HYDRATED_FAILING_JOBS: usize = 5;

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

/// Account identity key for persisting per-account rate-budget state.
///
/// Keyed only by permanent `(provider, instance, account)` identity; never
/// contains tokens or secrets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RateBudgetKey {
    pub provider: String,
    pub instance: String,
    pub account: String,
}

impl RateBudgetKey {
    pub fn new(
        provider: impl Into<String>,
        instance: impl Into<String>,
        account: impl Into<String>,
    ) -> Self {
        Self {
            provider: provider.into(),
            instance: instance.into(),
            account: account.into(),
        }
    }
}

/// Portable snapshot of [`RateBudget`] state for persistence across restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateBudgetState {
    pub hourly_limit: u32,
    pub window_start_ms: i64,
    pub spent: u32,
    pub last_remaining: Option<u32>,
    pub remote_limit: Option<u32>,
    pub reset_at_ms: Option<i64>,
    pub reset_at_raw: Option<String>,
}

/// Storage contract for persisting [`RateBudgetState`] without coupling
/// `forge-connect` to SQLite or any specific backend.
pub trait RateBudgetStore {
    type Error;

    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, Self::Error>;

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), Self::Error>;
}

/// Parse an RFC 3339 timestamp (e.g. `"2026-12-31T04:00:00Z"` or with fractional
/// seconds / numeric UTC offset) into Unix epoch milliseconds.
pub fn parse_rfc3339_ms(input: &str) -> Option<i64> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }

    let year = parse_u32_digits(&bytes[0..4])? as i64;
    let month = parse_u32_digits(&bytes[5..7])?;
    let day = parse_u32_digits(&bytes[8..10])?;
    let hour = parse_u32_digits(&bytes[11..13])?;
    let minute = parse_u32_digits(&bytes[14..16])?;
    let second = parse_u32_digits(&bytes[17..19])?;

    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let mut idx = 19;
    let mut millis: i64 = 0;
    if idx < bytes.len() && bytes[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        let mut scale: i64 = 100;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            if scale > 0 {
                millis += i64::from(bytes[idx] - b'0') * scale;
                scale /= 10;
            }
            idx += 1;
        }
        if idx == frac_start {
            return None;
        }
    }

    let offset_ms: i64 = match *bytes.get(idx)? {
        b'Z' | b'z' => {
            idx += 1;
            0
        }
        sign @ (b'+' | b'-') => {
            if bytes.len() < idx + 6 || bytes[idx + 3] != b':' {
                return None;
            }
            let off_hour = parse_u32_digits(&bytes[idx + 1..idx + 3])?;
            let off_min = parse_u32_digits(&bytes[idx + 4..idx + 6])?;
            if off_hour > 23 || off_min > 59 {
                return None;
            }
            idx += 6;
            let total_ms = (i64::from(off_hour) * 3_600 + i64::from(off_min) * 60) * 1_000;
            if sign == b'+' { total_ms } else { -total_ms }
        }
        _ => return None,
    };

    if idx != bytes.len() {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let secs_in_day = i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second.min(59));
    let total_secs = days.checked_mul(86_400)?.checked_add(secs_in_day)?;
    let utc_ms = total_secs
        .checked_mul(1_000)?
        .checked_add(millis)?
        .checked_sub(offset_ms)?;
    Some(utc_ms)
}

fn parse_u32_digits(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() {
        return None;
    }
    let mut val: u32 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0) && (year % 100 != 0 || year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Enforces Supremal's default 1,000 points/hour polling budget with priority
/// reserve floors and protects shared GitHub accounts from rate-limit exhaustion.
#[derive(Debug, Clone)]
pub struct RateBudget {
    hourly_limit: u32,
    foreground_reserve: u32,
    history_floor: u32,
    window_start_ms: i64,
    spent: u32,
    last_remaining: Option<u32>,
    remote_limit: Option<u32>,
    reset_at_ms: Option<i64>,
    reset_at_raw: Option<String>,
    background_remote_floor: u32,
    foreground_remote_floor: u32,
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
            remote_limit: None,
            reset_at_ms: None,
            reset_at_raw: None,
            background_remote_floor: DEFAULT_BACKGROUND_REMOTE_FLOOR,
            foreground_remote_floor: DEFAULT_FOREGROUND_REMOTE_FLOOR,
        }
    }

    pub const fn default_at(now_ms: i64) -> Self {
        Self::new(DEFAULT_HOURLY_BUDGET, now_ms)
    }

    /// Configure separate remote remaining safety floors for background polling
    /// and foreground requests.
    pub const fn with_remote_floors(
        mut self,
        background_floor: u32,
        foreground_floor: u32,
    ) -> Self {
        self.background_remote_floor = background_floor;
        self.foreground_remote_floor = foreground_floor;
        self
    }

    /// Configure the remote remaining safety floor for background polling,
    /// clamping the foreground floor so it never exceeds the background floor.
    pub const fn with_remote_safety_floor(mut self, floor: u32) -> Self {
        self.background_remote_floor = floor;
        if self.foreground_remote_floor > floor {
            self.foreground_remote_floor = floor;
        }
        self
    }

    /// Restore a [`RateBudget`] from persisted [`RateBudgetState`].
    pub fn from_state(state: RateBudgetState) -> Self {
        let reset_at_ms = state
            .reset_at_ms
            .or_else(|| state.reset_at_raw.as_deref().and_then(parse_rfc3339_ms));
        Self {
            hourly_limit: state.hourly_limit,
            foreground_reserve: pct_of(state.hourly_limit, DEFAULT_FOREGROUND_RESERVE_PCT),
            history_floor: pct_of(state.hourly_limit, DEFAULT_HISTORY_FLOOR_PCT),
            window_start_ms: state.window_start_ms,
            spent: state.spent,
            last_remaining: state.last_remaining,
            remote_limit: state.remote_limit,
            reset_at_ms,
            reset_at_raw: state.reset_at_raw,
            background_remote_floor: DEFAULT_BACKGROUND_REMOTE_FLOOR,
            foreground_remote_floor: DEFAULT_FOREGROUND_REMOTE_FLOOR,
        }
    }

    /// Snapshot the persistable budget state for storage.
    pub fn to_state(&self) -> RateBudgetState {
        RateBudgetState {
            hourly_limit: self.hourly_limit,
            window_start_ms: self.window_start_ms,
            spent: self.spent,
            last_remaining: self.last_remaining,
            remote_limit: self.remote_limit,
            reset_at_ms: self.reset_at_ms,
            reset_at_raw: self.reset_at_raw.clone(),
        }
    }

    /// Load persisted budget state for `key`, or initialize a fresh default
    /// budget at `now_ms` if no record exists yet.
    pub fn load_or_default<S: RateBudgetStore>(
        store: &S,
        key: &RateBudgetKey,
        now_ms: i64,
    ) -> Result<Self, S::Error> {
        let mut budget = match store.load_budget(key)? {
            Some(state) => Self::from_state(state),
            None => Self::default_at(now_ms),
        };
        budget.maybe_reset_window(now_ms);
        Ok(budget)
    }

    /// Persist the current budget state for `key` into `store`.
    pub fn persist<S: RateBudgetStore>(
        &self,
        store: &mut S,
        key: &RateBudgetKey,
        updated_at_ms: i64,
    ) -> Result<(), S::Error> {
        store.save_budget(key, &self.to_state(), updated_at_ms)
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

    pub fn window_start_ms(&self) -> i64 {
        self.window_start_ms
    }

    pub fn remaining_budget(&self) -> u32 {
        self.hourly_limit.saturating_sub(self.spent)
    }

    pub fn last_remaining(&self) -> Option<u32> {
        self.last_remaining
    }

    /// Returns true when GitHub's last reported remaining quota is at or below
    /// `background_remote_floor` (default `500`, matching `REMOTE_LOW_THRESHOLD`).
    pub fn is_remote_low(&self) -> bool {
        self.last_remaining
            .is_some_and(|rem| rem <= self.background_remote_floor)
    }

    /// Returns true when spending `cost` at `priority` would violate the
    /// configured remote remaining safety floor.
    pub fn is_remote_gated(&self, cost: u32, priority: RequestPriority) -> bool {
        self.last_remaining.is_some_and(|remaining| {
            let floor = self.remote_floor_for(priority);
            remaining <= floor || remaining.saturating_sub(cost) < floor
        })
    }

    pub fn remote_limit(&self) -> Option<u32> {
        self.remote_limit
    }

    pub fn reset_at_ms(&self) -> Option<i64> {
        self.reset_at_ms
    }

    pub fn reset_at_raw(&self) -> Option<&str> {
        self.reset_at_raw.as_deref()
    }

    pub fn background_remote_floor(&self) -> u32 {
        self.background_remote_floor
    }

    pub fn foreground_remote_floor(&self) -> u32 {
        self.foreground_remote_floor
    }

    pub fn remote_floor_for(&self, priority: RequestPriority) -> u32 {
        match priority {
            RequestPriority::Foreground => self.foreground_remote_floor,
            RequestPriority::Background | RequestPriority::History => self.background_remote_floor,
        }
    }

    fn maybe_reset_window(&mut self, now_ms: i64) {
        let expired = match self.reset_at_ms {
            Some(reset_at_ms) => now_ms >= reset_at_ms,
            None => now_ms.saturating_sub(self.window_start_ms) >= LOCAL_WINDOW_MS,
        };
        if expired {
            self.window_start_ms = now_ms;
            self.spent = 0;
            self.last_remaining = None;
            self.reset_at_ms = None;
            self.reset_at_raw = None;
        }
    }

    /// Check whether a background polling request of `cost` points is allowed.
    pub fn can_spend(&mut self, cost: u32, now_ms: i64) -> bool {
        self.can_spend_for(cost, RequestPriority::Background, now_ms)
    }

    /// Check whether a request of `cost` points at `priority` is allowed under
    /// the local hourly cap, priority reserve floor, and remote safety floor.
    pub fn can_spend_for(&mut self, cost: u32, priority: RequestPriority, now_ms: i64) -> bool {
        self.maybe_reset_window(now_ms);
        let max_spend = self
            .hourly_limit
            .saturating_sub(self.reserve_floor(priority));
        if !self
            .spent
            .checked_add(cost)
            .is_some_and(|next| next <= max_spend)
        {
            return false;
        }
        !self.is_remote_gated(cost, priority)
    }

    pub fn record(&mut self, snapshot: &RateLimitSnapshot, now_ms: i64) {
        self.maybe_reset_window(now_ms);

        let parsed_reset_ms = snapshot.reset_at.as_deref().and_then(parse_rfc3339_ms);
        if let Some(reset_ms) = parsed_reset_ms {
            if self.reset_at_ms.is_some_and(|prev| reset_ms > prev) {
                self.spent = 0;
            }
            self.reset_at_ms = Some(reset_ms);
            self.window_start_ms = reset_ms.saturating_sub(LOCAL_WINDOW_MS);
        }
        if let Some(ref raw) = snapshot.reset_at {
            self.reset_at_raw = Some(raw.clone());
        }

        self.spent = self.spent.saturating_add(snapshot.cost);
        self.last_remaining = Some(snapshot.remaining);
        self.remote_limit = Some(snapshot.limit);
    }

    /// Record a terminal remote rate-limit response (when no full `rateLimit`
    /// cost payload was returned) so subsequent requests stay gated until
    /// `reset_at` passes.
    pub fn record_remote_exhausted(&mut self, remaining: u32, reset_at: Option<&str>, now_ms: i64) {
        self.maybe_reset_window(now_ms);
        if let Some(raw) = reset_at {
            self.reset_at_raw = Some(raw.to_owned());
            if let Some(reset_ms) = parse_rfc3339_ms(raw) {
                self.reset_at_ms = Some(reset_ms);
                self.window_start_ms = reset_ms.saturating_sub(LOCAL_WINDOW_MS);
            }
        }
        self.last_remaining = Some(remaining);
    }

    /// Account for a REST API call (such as on-demand diagnostic hydration)
    /// against both the local hourly budget and the last observed remote quota.
    pub fn record_rest_cost(&mut self, cost: u32, now_ms: i64) {
        self.maybe_reset_window(now_ms);
        self.spent = self.spent.saturating_add(cost);
        if let Some(rem) = self.last_remaining {
            self.last_remaining = Some(rem.saturating_sub(cost));
        }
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

/// Structured check-run annotation returned by GitHub's REST annotations API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckAnnotation {
    pub path: String,
    pub start_line: Option<u64>,
    pub level: Option<String>,
    pub message: String,
}

/// Bounded structured failure diagnostics hydrated for a check run or Actions job.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CheckDiagnostics {
    pub summary: Option<String>,
    pub text: Option<String>,
    pub annotations: Vec<CheckAnnotation>,
    pub log_excerpt: Option<String>,
}

impl CheckDiagnostics {
    /// Returns true if no diagnostic text or annotations are present.
    pub fn is_empty(&self) -> bool {
        self.summary.as_deref().is_none_or(|s| s.trim().is_empty())
            && self.text.as_deref().is_none_or(|s| s.trim().is_empty())
            && self.annotations.is_empty()
            && self
                .log_excerpt
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
    }

    /// Deterministically render annotations, summary, text, and log excerpt
    /// into plain multi-line text suitable for `parse_failure_signature` and
    /// `extract_failing_files`.
    pub fn format_diagnostic_text(&self) -> String {
        let mut lines: Vec<String> = Vec::new();

        for ann in &self.annotations {
            let path = ann.path.trim();
            let message = ann.message.trim();
            if !path.is_empty() {
                if let Some(line) = ann.start_line {
                    lines.push(format!("{path}:{line}: {message}"));
                    if !message.starts_with("ERROR: ") {
                        lines.push(format!("ERROR: {path}: {message}"));
                    }
                } else if message.starts_with("ERROR: ") {
                    lines.push(message.to_owned());
                } else {
                    lines.push(format!("ERROR: {path}: {message}"));
                }
            } else if !message.is_empty() {
                lines.push(message.to_owned());
            }
        }

        if let Some(summary) = self.summary.as_deref().map(str::trim)
            && !summary.is_empty()
        {
            lines.push(summary.to_owned());
        }

        if let Some(text) = self.text.as_deref().map(str::trim)
            && !text.is_empty()
        {
            lines.push(text.to_owned());
        }

        if let Some(log_excerpt) = self.log_excerpt.as_deref().map(str::trim)
            && !log_excerpt.is_empty()
        {
            lines.push(log_excerpt.to_owned());
        }

        lines.join("\n")
    }
}

/// Returns true if a check run or workflow job conclusion represents a failure
/// eligible for on-demand diagnostic hydration.
pub fn is_failing_conclusion(conclusion: Option<&str>) -> bool {
    conclusion.is_some_and(|c| {
        c.eq_ignore_ascii_case("FAILURE")
            || c.eq_ignore_ascii_case("TIMED_OUT")
            || c.eq_ignore_ascii_case("ACTION_REQUIRED")
            || c.eq_ignore_ascii_case("STARTUP_FAILURE")
    })
}

/// Truncate `value` to at most `max_bytes` from the start on a valid UTF-8 char boundary.
pub fn truncate_utf8_prefix(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

/// Truncate `value` to at most `max_bytes` from the end on a valid UTF-8 char boundary.
pub fn truncate_utf8_suffix(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_owned();
    }
    let mut start = value.len() - max_bytes;
    while start < value.len() && !value.is_char_boundary(start) {
        start += 1;
    }
    value[start..].to_owned()
}

/// Strip ANSI CSI, OSC, and 2-byte escape sequences as well as carriage returns.
pub fn strip_ansi_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                i += 1;
            }
            0x1b => {
                i += 1;
                if i >= bytes.len() {
                    break;
                }
                match bytes[i] {
                    b'[' => {
                        // CSI sequence: ESC [ ... <final byte in 0x40..=0x7E>
                        i += 1;
                        while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                            i += 1;
                        }
                        if i < bytes.len() {
                            i += 1;
                        }
                    }
                    b']' => {
                        // OSC sequence: ESC ] ... (BEL | ESC \)
                        i += 1;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                    }
                    0x40..=0x5F => {
                        i += 1;
                    }
                    _ => {}
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Strip a leading GitHub Actions UTC timestamp (e.g. `2026-04-12T18:23:45.1234567Z `)
/// and optional UTF-8 BOM from a log line.
pub fn strip_github_actions_timestamp(line: &str) -> &str {
    let line = line.strip_prefix('\u{feff}').unwrap_or(line);
    let b = line.as_bytes();
    // Minimum prefix: YYYY-MM-DDTHH:MM:SSZ (20 bytes)
    if b.len() < 20 {
        return line;
    }
    let digits = |range: std::ops::Range<usize>| b[range].iter().all(u8::is_ascii_digit);
    if !(digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && (b[10] == b'T' || b[10] == b't')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19))
    {
        return line;
    }
    let mut pos = 19;
    if pos < b.len() && b[pos] == b'.' {
        pos += 1;
        let frac_start = pos;
        while pos < b.len() && b[pos].is_ascii_digit() {
            pos += 1;
        }
        if pos == frac_start {
            return line;
        }
    }
    if pos >= b.len() || (b[pos] != b'Z' && b[pos] != b'z') {
        return line;
    }
    pos += 1;
    if pos < b.len() && (b[pos] == b' ' || b[pos] == b'\t') {
        pos += 1;
    }
    &line[pos..]
}

fn is_diagnostic_error_line(line: &str) -> bool {
    let trimmed = line.trim();
    trimmed.starts_with("ERROR:")
        || trimmed.starts_with("error[")
        || trimmed.starts_with("error:")
        || trimmed.starts_with("FAILED:")
        || trimmed.starts_with("FAIL [")
        || trimmed.starts_with("FAIL:")
        || trimmed.starts_with("##[error]")
        || trimmed.starts_with("--> ")
        || trimmed.starts_with("= note:")
        || trimmed.starts_with("-D clippy::")
        || trimmed.contains("clippy::")
        || trimmed.starts_with("Traceback (")
        || trimmed.starts_with("File \"")
        || trimmed.starts_with("AssertionError")
        || trimmed.contains("panicked at")
}

/// Sanitize a raw GitHub Actions job log by stripping ANSI escape sequences and
/// leading UTC timestamps, then retaining the most relevant diagnostic lines
/// (prioritizing error lines and the log tail) within `max_bytes` on valid UTF-8
/// boundaries.
pub fn sanitize_job_log_excerpt(raw: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || raw.is_empty() {
        return String::new();
    }

    let cleaned_lines: Vec<String> = raw
        .lines()
        .map(|line| {
            let no_ansi = strip_ansi_escapes(line);
            strip_github_actions_timestamp(&no_ansi).to_owned()
        })
        .collect();

    let total_bytes: usize = cleaned_lines.iter().map(String::len).sum::<usize>()
        + cleaned_lines.len().saturating_sub(1);
    if total_bytes <= max_bytes {
        return cleaned_lines.join("\n");
    }

    // Compute how many trailing lines fit in the full budget.
    let full_tail_start = tail_start_index(&cleaned_lines, max_bytes);

    // Check if there are diagnostic error lines before the full tail.
    let mut prior_error_indices: Vec<usize> = Vec::new();
    let mut i = 0;
    while i < full_tail_start {
        if is_diagnostic_error_line(&cleaned_lines[i]) {
            prior_error_indices.push(i);
            // Keep up to 2 immediate continuation lines (e.g., `--> path` or `= note:`).
            let mut extra = 1;
            while extra <= 2 && i + extra < full_tail_start {
                let next = cleaned_lines[i + extra].trim();
                if next.is_empty() {
                    break;
                }
                if !is_diagnostic_error_line(next) {
                    prior_error_indices.push(i + extra);
                } else {
                    break;
                }
                extra += 1;
            }
        }
        i += 1;
    }

    if prior_error_indices.is_empty() {
        return build_tail_excerpt(&cleaned_lines, max_bytes);
    }

    // Reserve at least half of `max_bytes` for the log tail, and up to the
    // remainder for earlier prioritized error lines.
    let tail_budget = (max_bytes / 2).max(1);
    let tail_excerpt = build_tail_excerpt(&cleaned_lines, tail_budget);
    let tail_start = tail_start_index(&cleaned_lines, tail_budget);

    let error_budget = max_bytes.saturating_sub(tail_excerpt.len() + 1);
    let mut error_block = String::new();
    for idx in prior_error_indices {
        if idx >= tail_start {
            break;
        }
        let line = &cleaned_lines[idx];
        let needed = if error_block.is_empty() {
            line.len()
        } else {
            line.len() + 1
        };
        if error_block.len() + needed <= error_budget {
            if !error_block.is_empty() {
                error_block.push('\n');
            }
            error_block.push_str(line);
        } else if error_block.is_empty() && error_budget > 0 {
            error_block.push_str(&truncate_utf8_prefix(line, error_budget));
            break;
        } else {
            break;
        }
    }

    if error_block.is_empty() {
        return build_tail_excerpt(&cleaned_lines, max_bytes);
    }
    if tail_excerpt.is_empty() {
        return truncate_utf8_prefix(&error_block, max_bytes);
    }

    let mut combined = String::with_capacity(error_block.len() + 1 + tail_excerpt.len());
    combined.push_str(&error_block);
    combined.push('\n');
    combined.push_str(&tail_excerpt);
    combined
}

fn tail_start_index(lines: &[String], max_bytes: usize) -> usize {
    let mut used = 0usize;
    let mut start = lines.len();
    for idx in (0..lines.len()).rev() {
        let line_len = lines[idx].len();
        let added = if start == lines.len() {
            line_len
        } else {
            line_len + 1
        };
        if used + added > max_bytes {
            break;
        }
        used += added;
        start = idx;
    }
    start
}

fn build_tail_excerpt(lines: &[String], max_bytes: usize) -> String {
    if max_bytes == 0 || lines.is_empty() {
        return String::new();
    }
    let start = tail_start_index(lines, max_bytes);
    if start < lines.len() {
        return lines[start..].join("\n");
    }
    // The single last line alone exceeds `max_bytes`; preserve its UTF-8 suffix.
    truncate_utf8_suffix(lines.last().map_or("", String::as_str), max_bytes)
}

/// Parse GitHub REST check-run annotations JSON into bounded [`CheckAnnotation`] items.
pub fn parse_check_annotations_json(value: &serde_json::Value) -> Vec<CheckAnnotation> {
    let Some(items) = value.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len().min(MAX_CHECK_ANNOTATIONS));
    for item in items.iter().take(MAX_CHECK_ANNOTATIONS) {
        let path = item
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim()
            .to_owned();
        let message = item
            .get("message")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .trim();
        let message = truncate_utf8_prefix(message, MAX_CHECK_TEXT_BYTES);
        if path.is_empty() && message.is_empty() {
            continue;
        }
        let start_line = item.get("start_line").and_then(serde_json::Value::as_u64);
        let level = item
            .get("annotation_level")
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        out.push(CheckAnnotation {
            path,
            start_line,
            level,
            message,
        });
    }
    out
}

/// Read a potentially large UTF-8/plain-text stream into a bounded buffer,
/// keeping the trailing `max_buffer_bytes` so huge job logs never exhaust memory.
pub(crate) fn read_bounded_log_stream(
    mut reader: impl std::io::Read,
    max_buffer_bytes: usize,
) -> std::io::Result<String> {
    let cap = max_buffer_bytes.max(MAX_JOB_LOG_EXCERPT_BYTES);
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if buf.len() + n <= cap {
            buf.extend_from_slice(&chunk[..n]);
        } else if n >= cap {
            buf.clear();
            buf.extend_from_slice(&chunk[n - cap..n]);
        } else {
            let overflow = buf.len() + n - cap;
            buf.drain(..overflow);
            buf.extend_from_slice(&chunk[..n]);
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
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
    pub external_id: Option<u64>,
    pub diagnostics: Option<CheckDiagnostics>,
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
