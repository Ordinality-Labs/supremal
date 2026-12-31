//! Injected clock abstraction and deterministic data-age labels (R6.8).
//!
//! `forge-query` never reads wall-clock time directly; callers inject a [`Clock`]
//! (such as [`FixedClock`] or [`SimClockSource`]).

use std::sync::Mutex;

use forge_core::sim::SimClock;
use serde::{Deserialize, Serialize};

/// Default threshold after which cached observations are considered stale (15 minutes).
pub const DEFAULT_STALE_THRESHOLD_MS: u64 = 15 * 60 * 1_000;

/// Injected millisecond clock for computing offline observation age.
pub trait Clock: Send + Sync {
    fn now_ms(&self) -> u64;
}

/// Deterministic fixed-timestamp clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FixedClock {
    now_ms: u64,
}

impl FixedClock {
    pub const fn new(now_ms: u64) -> Self {
        Self { now_ms }
    }
}

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.now_ms
    }
}

/// Thread-safe adapter around [`forge_core::sim::SimClock`].
pub struct SimClockSource {
    inner: Mutex<SimClock>,
}

impl SimClockSource {
    pub const fn new(start_ms: u64) -> Self {
        Self {
            inner: Mutex::new(SimClock::new(start_ms)),
        }
    }

    pub fn advance_ms(&self, delta: u64) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.advance_ms(delta);
        }
    }
}

impl Clock for SimClockSource {
    fn now_ms(&self) -> u64 {
        self.inner.lock().map_or(0, |guard| guard.now_ms())
    }
}

/// Explicit freshness metadata attached to every offline response (R6.8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataAge {
    pub observed_at_ms: Option<u64>,
    pub now_ms: u64,
    pub age_ms: Option<u64>,
    pub age_label: String,
    pub stale: bool,
    pub offline: bool,
}

impl DataAge {
    /// Compute [`DataAge`] from an optional observation timestamp and injected `now_ms`.
    pub fn compute(observed_at_ms: Option<u64>, now_ms: u64, stale_threshold_ms: u64) -> Self {
        match observed_at_ms {
            Some(obs) => {
                let age_ms = now_ms.saturating_sub(obs);
                Self {
                    observed_at_ms: Some(obs),
                    now_ms,
                    age_ms: Some(age_ms),
                    age_label: format_age_label(Some(age_ms)),
                    stale: age_ms > stale_threshold_ms,
                    offline: true,
                }
            }
            None => Self {
                observed_at_ms: None,
                now_ms: 0,
                age_ms: None,
                age_label: "no observations".to_owned(),
                stale: true,
                offline: true,
            },
        }
    }
}

/// Format an age in milliseconds into a concise human-readable label.
pub fn format_age_label(age_ms: Option<u64>) -> String {
    let Some(ms) = age_ms else {
        return "no observations".to_owned();
    };
    let secs = ms / 1_000;
    if secs < 5 {
        return "just now".to_owned();
    }
    if secs < 60 {
        return format!("{secs}s ago");
    }
    let mins = secs / 60;
    let rem_secs = secs % 60;
    if mins < 60 {
        if rem_secs == 0 {
            return format!("{mins}m ago");
        }
        return format!("{mins}m {rem_secs}s ago");
    }
    let hours = mins / 60;
    let rem_mins = mins % 60;
    if hours < 24 {
        if rem_mins == 0 {
            return format!("{hours}h ago");
        }
        return format!("{hours}h {rem_mins}m ago");
    }
    let days = hours / 24;
    let rem_hours = hours % 24;
    if rem_hours == 0 {
        format!("{days}d ago")
    } else {
        format!("{days}d {rem_hours}h ago")
    }
}
