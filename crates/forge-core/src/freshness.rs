//! Pure, `#![no_std]` data freshness and staleness metadata (Requirements R2.4, R6.4, R6.8).

use core::fmt;

/// Default staleness threshold in milliseconds (Design §19: 90s host-to-visible target).
pub const DEFAULT_FRESHNESS_THRESHOLD_MS: u64 = 90_000;

/// Outcome of the sync that produced an observation, aligned with
/// `forge_connect::model::FetchOutcome::kind()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    Complete,
    Empty,
    Partial,
    Denied,
    Deleted,
    RateLimited,
    Stale,
}

impl SyncOutcome {
    /// Stable lowercase outcome label matching `FetchOutcome::kind()`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Empty => "empty",
            Self::Partial => "partial",
            Self::Denied => "denied",
            Self::Deleted => "deleted",
            Self::RateLimited => "rate_limited",
            Self::Stale => "stale",
        }
    }
}

/// Closed enum of staleness reasons for `freshness.staleness_reason`.
///
/// Aligned with `FetchOutcome::kind()` plus `"no_observations"` and `"offline"`.
/// Because this is a closed enum of static strings, untrusted repository text
/// can never appear inside `freshness.staleness_reason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StalenessReason {
    NoObservations,
    Offline,
    Empty,
    Partial,
    Denied,
    Deleted,
    RateLimited,
    Stale,
}

impl StalenessReason {
    /// Stable lowercase string value serialized into `ordinality.forge.v1` JSON.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoObservations => "no_observations",
            Self::Offline => "offline",
            Self::Empty => "empty",
            Self::Partial => "partial",
            Self::Denied => "denied",
            Self::Deleted => "deleted",
            Self::RateLimited => "rate_limited",
            Self::Stale => "stale",
        }
    }
}

/// Top-level `freshness` object included in every `ordinality.forge.v1` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Freshness {
    pub observed_at_ms: Option<u64>,
    pub age_ms: Option<u64>,
    pub stale: bool,
    pub staleness_reason: Option<StalenessReason>,
    pub offline: bool,
}

impl Freshness {
    /// Compute freshness metadata from an optional observation timestamp,
    /// current response timestamp, staleness threshold, offline flag, and sync outcome.
    ///
    /// Uses saturating subtraction so backward clock jumps yield `age_ms = 0`
    /// without negative values or panics. Never reports `stale: false` when
    /// `observed_at_ms` is `None`, `offline` is `true`, or `outcome` is degraded.
    pub const fn evaluate(
        observed_at_ms: Option<u64>,
        now_ms: u64,
        max_age_ms: u64,
        offline: bool,
        outcome: SyncOutcome,
    ) -> Self {
        let outcome_reason = match outcome {
            SyncOutcome::Complete => None,
            SyncOutcome::Empty => Some(StalenessReason::Empty),
            SyncOutcome::Partial => Some(StalenessReason::Partial),
            SyncOutcome::Denied => Some(StalenessReason::Denied),
            SyncOutcome::Deleted => Some(StalenessReason::Deleted),
            SyncOutcome::RateLimited => Some(StalenessReason::RateLimited),
            SyncOutcome::Stale => Some(StalenessReason::Stale),
        };

        let Some(obs_ms) = observed_at_ms else {
            let reason = match outcome_reason {
                Some(r) => r,
                None => StalenessReason::NoObservations,
            };
            return Self {
                observed_at_ms: None,
                age_ms: None,
                stale: true,
                staleness_reason: Some(reason),
                offline,
            };
        };

        let age_ms = now_ms.saturating_sub(obs_ms);

        let (stale, staleness_reason) = if let Some(reason) = outcome_reason {
            (true, Some(reason))
        } else if offline {
            (true, Some(StalenessReason::Offline))
        } else if age_ms > max_age_ms {
            (true, Some(StalenessReason::Stale))
        } else {
            (false, None)
        };

        Self {
            observed_at_ms: Some(obs_ms),
            age_ms: Some(age_ms),
            stale,
            staleness_reason,
            offline,
        }
    }

    /// Convenience constructor for an empty local store with no observations yet.
    pub const fn no_observations(offline: bool) -> Self {
        Self {
            observed_at_ms: None,
            age_ms: None,
            stale: true,
            staleness_reason: Some(StalenessReason::NoObservations),
            offline,
        }
    }

    /// Concise human-readable age and staleness label for CLI text output.
    pub const fn human_label(self) -> FreshnessLabel {
        FreshnessLabel(self)
    }
}

/// Formats a [`Freshness`] value as a canonical JSON object matching `freshness.schema.json`.
impl fmt::Display for Freshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(r#"{"observed_at_ms":"#)?;
        match self.observed_at_ms {
            Some(ts) => write!(f, "{ts}")?,
            None => f.write_str("null")?,
        }
        f.write_str(r#","age_ms":"#)?;
        match self.age_ms {
            Some(age) => write!(f, "{age}")?,
            None => f.write_str("null")?,
        }
        write!(f, r#","stale":{},"staleness_reason":"#, self.stale)?;
        match self.staleness_reason {
            Some(reason) => write!(f, r#""{}""#, reason.as_str())?,
            None => f.write_str("null")?,
        }
        write!(f, r#","offline":{}}}"#, self.offline)
    }
}

/// Wrapper that formats [`Freshness`] as a concise human-readable age/staleness label.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreshnessLabel(Freshness);

impl fmt::Display for FreshnessLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fr = self.0;
        f.write_str("[age: ")?;
        match fr.age_ms {
            Some(ms) => format_duration_ms(f, ms)?,
            None => f.write_str("unknown")?,
        }
        if let Some(reason) = fr.staleness_reason {
            write!(f, ", stale: {}", reason.as_str())?;
        }
        if fr.offline && !matches!(fr.staleness_reason, Some(StalenessReason::Offline)) {
            f.write_str(", offline")?;
        }
        f.write_str("]")
    }
}

fn format_duration_ms(f: &mut fmt::Formatter<'_>, ms: u64) -> fmt::Result {
    if ms < 1_000 {
        return write!(f, "{ms}ms");
    }
    let secs = ms / 1_000;
    if secs < 60 {
        return write!(f, "{secs}s");
    }
    let mins = secs / 60;
    let rem_secs = secs % 60;
    if mins < 60 {
        if rem_secs == 0 {
            return write!(f, "{mins}m");
        }
        return write!(f, "{mins}m {rem_secs}s");
    }
    let hours = mins / 60;
    let rem_mins = mins % 60;
    if rem_mins == 0 {
        write!(f, "{hours}h")
    } else {
        write!(f, "{hours}h {rem_mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_observation_is_not_stale() {
        let f = Freshness::evaluate(
            Some(1_000_000),
            1_030_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            false,
            SyncOutcome::Complete,
        );
        assert_eq!(f.observed_at_ms, Some(1_000_000));
        assert_eq!(f.age_ms, Some(30_000));
        assert!(!f.stale);
        assert_eq!(f.staleness_reason, None);
        assert!(!f.offline);
    }

    #[test]
    fn stale_cached_observation_past_threshold_is_stale() {
        let f = Freshness::evaluate(
            Some(1_000_000),
            1_120_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            false,
            SyncOutcome::Complete,
        );
        assert_eq!(f.observed_at_ms, Some(1_000_000));
        assert_eq!(f.age_ms, Some(120_000));
        assert!(f.stale);
        assert_eq!(f.staleness_reason, Some(StalenessReason::Stale));
        assert!(!f.offline);
    }

    #[test]
    fn offline_cached_observation_sets_offline_and_stale() {
        let f = Freshness::evaluate(
            Some(1_000_000),
            1_015_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            true,
            SyncOutcome::Complete,
        );
        assert_eq!(f.observed_at_ms, Some(1_000_000));
        assert_eq!(f.age_ms, Some(15_000));
        assert!(f.stale);
        assert_eq!(f.staleness_reason, Some(StalenessReason::Offline));
        assert!(f.offline);
    }

    #[test]
    fn rate_limited_and_degraded_outcomes_are_never_fresh() {
        let cases = [
            (SyncOutcome::Empty, StalenessReason::Empty),
            (SyncOutcome::Partial, StalenessReason::Partial),
            (SyncOutcome::Denied, StalenessReason::Denied),
            (SyncOutcome::Deleted, StalenessReason::Deleted),
            (SyncOutcome::RateLimited, StalenessReason::RateLimited),
            (SyncOutcome::Stale, StalenessReason::Stale),
        ];

        for (outcome, expected_reason) in cases {
            let f = Freshness::evaluate(
                Some(1_000_000),
                1_001_000,
                DEFAULT_FRESHNESS_THRESHOLD_MS,
                false,
                outcome,
            );
            assert!(f.stale, "outcome {outcome:?} must be stale");
            assert_eq!(f.staleness_reason, Some(expected_reason));
        }
    }

    #[test]
    fn missing_observations_always_stale_with_null_timestamps() {
        let f = Freshness::no_observations(true);
        assert_eq!(f.observed_at_ms, None);
        assert_eq!(f.age_ms, None);
        assert!(f.stale);
        assert_eq!(f.staleness_reason, Some(StalenessReason::NoObservations));
        assert!(f.offline);

        // Even online with Complete outcome, missing observation is stale.
        let online_missing = Freshness::evaluate(
            None,
            1_000_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            false,
            SyncOutcome::Complete,
        );
        assert!(online_missing.stale);
        assert_eq!(online_missing.age_ms, None);
        assert_eq!(
            online_missing.staleness_reason,
            Some(StalenessReason::NoObservations)
        );
    }

    #[test]
    fn backward_clock_jump_saturates_age_to_zero_without_panicking() {
        let f = Freshness::evaluate(
            Some(5_000_000),
            4_900_000,
            DEFAULT_FRESHNESS_THRESHOLD_MS,
            false,
            SyncOutcome::Complete,
        );
        assert_eq!(f.observed_at_ms, Some(5_000_000));
        assert_eq!(f.age_ms, Some(0));
        assert!(!f.stale);
        assert_eq!(f.staleness_reason, None);
    }
}
