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

/// Backend-neutral spend delta and optional remote quota snapshot for
/// concurrent atomic rate-budget updates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateBudgetDelta {
    pub hourly_limit: u32,
    pub window_start_ms: i64,
    pub spent_delta: u32,
    pub last_remaining: Option<u32>,
    pub remote_limit: Option<u32>,
    pub reset_at_ms: Option<i64>,
    pub reset_at_raw: Option<String>,
    pub updated_at_ms: i64,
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

    /// Atomically apply a spend delta and optional remote quota snapshot,
    /// returning the merged persisted state.
    fn apply_budget_delta(
        &mut self,
        key: &RateBudgetKey,
        delta: &RateBudgetDelta,
    ) -> Result<RateBudgetState, Self::Error> {
        let existing = self.load_budget(key)?;
        let merged = merge_budget_delta(existing, delta);
        self.save_budget(key, &merged, delta.updated_at_ms)?;
        Ok(merged)
    }

    /// Atomically compare-and-swap the persisted state for `key`.
    /// When `expected` is `None`, succeeds only if no record exists yet.
    fn compare_and_swap_budget(
        &mut self,
        key: &RateBudgetKey,
        expected: Option<&RateBudgetState>,
        next: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<bool, Self::Error> {
        let current = self.load_budget(key)?;
        if current.as_ref() != expected {
            return Ok(false);
        }
        self.save_budget(key, next, updated_at_ms)?;
        Ok(true)
    }
}

fn merge_budget_delta(
    existing: Option<RateBudgetState>,
    delta: &RateBudgetDelta,
) -> RateBudgetState {
    let Some(existing) = existing else {
        return RateBudgetState {
            hourly_limit: delta.hourly_limit,
            window_start_ms: delta.window_start_ms,
            spent: delta.spent_delta,
            last_remaining: delta.last_remaining,
            remote_limit: delta.remote_limit,
            reset_at_ms: delta.reset_at_ms,
            reset_at_raw: delta.reset_at_raw.clone(),
        };
    };

    let newer_window = match (existing.reset_at_ms, delta.reset_at_ms) {
        (Some(old_r), Some(new_r)) => new_r > old_r,
        (Some(old_r), None) => delta.window_start_ms >= old_r,
        (None, None) => {
            delta
                .window_start_ms
                .saturating_sub(existing.window_start_ms)
                >= LOCAL_WINDOW_MS
        }
        (None, Some(_)) => false,
    };
    if newer_window {
        return RateBudgetState {
            hourly_limit: delta.hourly_limit,
            window_start_ms: delta.window_start_ms,
            spent: delta.spent_delta,
            last_remaining: delta.last_remaining,
            remote_limit: delta.remote_limit.or(existing.remote_limit),
            reset_at_ms: delta.reset_at_ms,
            reset_at_raw: delta.reset_at_raw.clone(),
        };
    }

    let older_window = match (existing.reset_at_ms, delta.reset_at_ms) {
        (Some(old_r), Some(new_r)) => new_r < old_r,
        (None, None) => {
            existing
                .window_start_ms
                .saturating_sub(delta.window_start_ms)
                >= LOCAL_WINDOW_MS
        }
        _ => false,
    };
    if older_window {
        return existing;
    }

    let adopt_remote = match (existing.last_remaining, delta.last_remaining) {
        (None, Some(_)) => true,
        (Some(old_rem), Some(new_rem)) => {
            (existing.reset_at_ms.is_none() && delta.reset_at_ms.is_some()) || new_rem < old_rem
        }
        _ => false,
    };

    RateBudgetState {
        hourly_limit: delta.hourly_limit,
        window_start_ms: if adopt_remote && delta.reset_at_ms.is_some() {
            delta.window_start_ms
        } else {
            existing.window_start_ms
        },
        spent: existing.spent.saturating_add(delta.spent_delta),
        last_remaining: if adopt_remote {
            delta.last_remaining
        } else {
            existing.last_remaining
        },
        remote_limit: if adopt_remote {
            delta.remote_limit.or(existing.remote_limit)
        } else {
            existing.remote_limit.or(delta.remote_limit)
        },
        reset_at_ms: if adopt_remote {
            delta.reset_at_ms.or(existing.reset_at_ms)
        } else {
            existing.reset_at_ms.or(delta.reset_at_ms)
        },
        reset_at_raw: if adopt_remote {
            delta.reset_at_raw.clone().or(existing.reset_at_raw)
        } else {
            existing.reset_at_raw.or_else(|| delta.reset_at_raw.clone())
        },
    }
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
    unflushed_spent: u32,
    last_remaining: Option<u32>,
    remote_limit: Option<u32>,
    reset_at_ms: Option<i64>,
    reset_at_raw: Option<String>,
    background_remote_floor: u32,
    foreground_remote_floor: u32,
    last_observed_ms: Option<i64>,
    monotonic_elapsed_ms: i64,
    remote_reset_remaining_ms: Option<i64>,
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
            unflushed_spent: 0,
            last_remaining: None,
            remote_limit: None,
            reset_at_ms: None,
            reset_at_raw: None,
            background_remote_floor: DEFAULT_BACKGROUND_REMOTE_FLOOR,
            foreground_remote_floor: DEFAULT_FOREGROUND_REMOTE_FLOOR,
            last_observed_ms: Some(window_start_ms),
            monotonic_elapsed_ms: 0,
            remote_reset_remaining_ms: None,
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
            unflushed_spent: 0,
            last_remaining: state.last_remaining,
            remote_limit: state.remote_limit,
            reset_at_ms,
            reset_at_raw: state.reset_at_raw,
            background_remote_floor: DEFAULT_BACKGROUND_REMOTE_FLOOR,
            foreground_remote_floor: DEFAULT_FOREGROUND_REMOTE_FLOOR,
            last_observed_ms: None,
            monotonic_elapsed_ms: 0,
            remote_reset_remaining_ms: None,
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

    /// Persist unflushed local spend and remote quota state atomically via
    /// [`RateBudgetStore::apply_budget_delta`], updating `self` with the merged
    /// persisted state and clearing the pending delta.
    pub fn persist_delta<S: RateBudgetStore>(
        &mut self,
        store: &mut S,
        key: &RateBudgetKey,
        updated_at_ms: i64,
    ) -> Result<(), S::Error> {
        let delta = RateBudgetDelta {
            hourly_limit: self.hourly_limit,
            window_start_ms: self.window_start_ms,
            spent_delta: self.unflushed_spent,
            last_remaining: self.last_remaining,
            remote_limit: self.remote_limit,
            reset_at_ms: self.reset_at_ms,
            reset_at_raw: self.reset_at_raw.clone(),
            updated_at_ms,
        };
        let merged = store.apply_budget_delta(key, &delta)?;
        self.hourly_limit = merged.hourly_limit;
        self.window_start_ms = merged.window_start_ms;
        self.spent = merged.spent;
        self.unflushed_spent = 0;
        self.last_remaining = merged.last_remaining;
        self.remote_limit = merged.remote_limit;
        self.reset_at_ms = merged.reset_at_ms;
        self.reset_at_raw = merged.reset_at_raw;
        Ok(())
    }

    /// Persist the current budget state via [`RateBudgetStore::compare_and_swap_budget`].
    pub fn persist_cas<S: RateBudgetStore>(
        &mut self,
        store: &mut S,
        key: &RateBudgetKey,
        expected: Option<&RateBudgetState>,
        updated_at_ms: i64,
    ) -> Result<bool, S::Error> {
        let swapped =
            store.compare_and_swap_budget(key, expected, &self.to_state(), updated_at_ms)?;
        if swapped {
            self.unflushed_spent = 0;
        }
        Ok(swapped)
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
        let expired = match self.last_observed_ms {
            None => {
                // Freshly restored from persisted state without an in-process
                // clock anchor yet.
                self.last_observed_ms = Some(now_ms);
                match self.reset_at_ms {
                    Some(reset_at_ms) => {
                        if now_ms >= reset_at_ms {
                            true
                        } else {
                            self.remote_reset_remaining_ms =
                                Some(reset_at_ms.saturating_sub(now_ms));
                            false
                        }
                    }
                    None => {
                        if now_ms < self.window_start_ms {
                            // Backward jump while offline: start monotonic window
                            // accounting from `now_ms` so the window does not freeze.
                            self.monotonic_elapsed_ms = 0;
                            false
                        } else {
                            let elapsed = now_ms.saturating_sub(self.window_start_ms);
                            self.monotonic_elapsed_ms = elapsed;
                            elapsed >= LOCAL_WINDOW_MS
                        }
                    }
                }
            }
            Some(prev_ms) => {
                let wall_delta = now_ms.saturating_sub(prev_ms);
                self.last_observed_ms = Some(now_ms);
                if wall_delta < 0 {
                    // Backward wall-clock jump: preserve monotonic progress and
                    // re-anchor so local windows continue advancing and do not freeze.
                    false
                } else if wall_delta > LOCAL_WINDOW_MS {
                    // Anomalous forward wall-clock jump without remote confirmation:
                    // re-anchor without clearing active remote limits or spend early.
                    false
                } else {
                    self.monotonic_elapsed_ms =
                        self.monotonic_elapsed_ms.saturating_add(wall_delta);
                    if let Some(remaining) = self.remote_reset_remaining_ms {
                        let next_remaining = remaining.saturating_sub(wall_delta);
                        self.remote_reset_remaining_ms = Some(next_remaining);
                        next_remaining == 0
                    } else if let Some(reset_at_ms) = self.reset_at_ms {
                        now_ms >= reset_at_ms
                    } else {
                        self.monotonic_elapsed_ms >= LOCAL_WINDOW_MS
                    }
                }
            }
        };
        if expired {
            self.window_start_ms = now_ms;
            self.spent = 0;
            self.unflushed_spent = 0;
            self.last_remaining = None;
            self.reset_at_ms = None;
            self.reset_at_raw = None;
            self.monotonic_elapsed_ms = 0;
            self.remote_reset_remaining_ms = None;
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
                self.unflushed_spent = 0;
                self.monotonic_elapsed_ms = 0;
            }
            self.reset_at_ms = Some(reset_ms);
            self.window_start_ms = reset_ms.saturating_sub(LOCAL_WINDOW_MS);
            self.remote_reset_remaining_ms = Some(reset_ms.saturating_sub(now_ms).max(0));
        }
        if let Some(ref raw) = snapshot.reset_at {
            self.reset_at_raw = Some(raw.clone());
        }

        self.last_observed_ms = Some(now_ms);
        self.spent = self.spent.saturating_add(snapshot.cost);
        self.unflushed_spent = self.unflushed_spent.saturating_add(snapshot.cost);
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
                self.remote_reset_remaining_ms = Some(reset_ms.saturating_sub(now_ms).max(0));
            }
        }
        self.last_observed_ms = Some(now_ms);
        self.last_remaining = Some(remaining);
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
