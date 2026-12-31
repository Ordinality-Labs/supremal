//! Pure, `#![no_std]` time-to-verified-landing report calculations (R2.6).

/// Explicit disclosure ensuring concurrent waiting is never framed as working
/// hours or proven savings.
pub const CONCURRENT_WAIT_CAVEAT: &str = "Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.";

/// Explicit disclosure of signals the data cannot show.
pub const DEFAULT_DATA_LIMITS: [&str; 3] = [
    "Does not show when an agent started working before first publication.",
    "Commit timestamps stand in for push times when push events are absent.",
    "Review timing is unmeasured when review events are absent.",
];

/// Primary waiting categories matching the ORD-7 baseline split.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitCause {
    BrokenTrunk,
    Queue,
    Ci,
    Repair,
    Review,
    None,
}

impl WaitCause {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BrokenTrunk => "broken_trunk",
            Self::Queue => "queue",
            Self::Ci => "ci",
            Self::Repair => "repair",
            Self::Review => "review",
            Self::None => "none",
        }
    }
}

/// Aggregated waiting durations (in seconds) across the five baseline buckets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WaitingBreakdown {
    pub broken_trunk_secs: u64,
    pub queue_secs: u64,
    pub ci_secs: u64,
    pub repair_secs: u64,
    pub review_secs: u64,
}

/// Name the single largest cause of waiting in the period.
pub const fn largest_wait_cause(b: &WaitingBreakdown) -> WaitCause {
    let mut best = (WaitCause::BrokenTrunk, b.broken_trunk_secs);
    if b.queue_secs > best.1 {
        best = (WaitCause::Queue, b.queue_secs);
    }
    if b.ci_secs > best.1 {
        best = (WaitCause::Ci, b.ci_secs);
    }
    if b.repair_secs > best.1 {
        best = (WaitCause::Repair, b.repair_secs);
    }
    if b.review_secs > best.1 {
        best = (WaitCause::Review, b.review_secs);
    }
    if best.1 == 0 { WaitCause::None } else { best.0 }
}

/// Summary statistics (median, p90, volume) for one PR group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupSummary {
    pub count: usize,
    pub median_secs: Option<u64>,
    pub p90_secs: Option<u64>,
}

/// Compute volume, median, and p90 from a **sorted** slice of durations in seconds.
pub const fn summarize_sorted(sorted_secs: &[u64]) -> GroupSummary {
    let n = sorted_secs.len();
    if n == 0 {
        return GroupSummary {
            count: 0,
            median_secs: None,
            p90_secs: None,
        };
    }
    let median = if n % 2 == 1 {
        sorted_secs[n / 2]
    } else {
        sorted_secs[n / 2 - 1] + (sorted_secs[n / 2] - sorted_secs[n / 2 - 1]) / 2
    };
    let p90_idx = (9 * n).div_ceil(10) - 1;
    GroupSummary {
        count: n,
        median_secs: Some(median),
        p90_secs: Some(sorted_secs[p90_idx]),
    }
}

/// Complete landing report covering merged, open, and abandoned changes separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandingReport<'a> {
    pub merged: GroupSummary,
    pub open: GroupSummary,
    pub abandoned: GroupSummary,
    pub breakdown: WaitingBreakdown,
    pub largest_cause: WaitCause,
    pub caveat: &'a str,
}

/// Construct a [`LandingReport`] with its largest waiting cause and non-causal caveat.
pub const fn build_landing_report(
    merged: GroupSummary,
    open: GroupSummary,
    abandoned: GroupSummary,
    breakdown: WaitingBreakdown,
) -> LandingReport<'static> {
    LandingReport {
        merged,
        open,
        abandoned,
        breakdown,
        largest_cause: largest_wait_cause(&breakdown),
        caveat: CONCURRENT_WAIT_CAVEAT,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_broken_trunk_as_largest_cause_for_newest_100_profile() {
        let breakdown = WaitingBreakdown {
            broken_trunk_secs: 75_000,
            queue_secs: 16_000,
            ci_secs: 14_000,
            repair_secs: 23_000,
            review_secs: 0,
        };
        let report = build_landing_report(
            summarize_sorted(&[12_186]), // 203.1m
            summarize_sorted(&[]),
            summarize_sorted(&[]),
            breakdown,
        );
        assert_eq!(report.largest_cause, WaitCause::BrokenTrunk);
        assert_eq!(report.largest_cause.as_str(), "broken_trunk");
        assert!(report.caveat.contains("must not be read as working hours"));
        assert!(report.caveat.contains("proven savings"));
    }

    #[test]
    fn summarizes_sorted_durations_and_empty_groups() {
        let empty = summarize_sorted(&[]);
        assert_eq!(empty.count, 0);
        assert_eq!(empty.median_secs, None);
        assert_eq!(empty.p90_secs, None);

        let ten = summarize_sorted(&[10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
        assert_eq!(ten.count, 10);
        assert_eq!(ten.median_secs, Some(55));
        assert_eq!(ten.p90_secs, Some(90));
    }

    #[test]
    fn returns_none_when_all_wait_buckets_are_zero() {
        let zero = WaitingBreakdown {
            broken_trunk_secs: 0,
            queue_secs: 0,
            ci_secs: 0,
            repair_secs: 0,
            review_secs: 0,
        };
        assert_eq!(largest_wait_cause(&zero), WaitCause::None);
    }
}
