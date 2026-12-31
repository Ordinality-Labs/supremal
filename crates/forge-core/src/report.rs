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

/// D2 target: median first-green-to-merge strictly under 60.0 minutes (3,600s).
pub const D2_TARGET_MEDIAN_MINUTES: u64 = 60;
/// D2 target median in tenths of a minute (60.0m -> 600).
pub const D2_TARGET_MEDIAN_TENTHS: u64 = D2_TARGET_MEDIAN_MINUTES * 10;
/// D2 target throughput: at least 80.0 landings per day (800 tenths).
pub const D2_TARGET_LANDINGS_PER_DAY_TENTHS: u64 = 800;

/// Round `numer / denom` to the nearest integer using round-half-to-even
/// (banker's rounding) to match Python's `round()` deterministically without
/// floating-point drift.
pub const fn div_round_half_even(numer: u128, denom: u128) -> u64 {
    if denom == 0 {
        return 0;
    }
    let q = numer / denom;
    let r = numer % denom;
    let twice_r = r.saturating_mul(2);
    let rounded = if twice_r > denom || (twice_r == denom && q % 2 == 1) {
        q + 1
    } else {
        q
    };
    rounded as u64
}

/// Convert exact integer seconds into rounded tenths of a minute (e.g. `12_186` -> `2031` for `203.1m`).
pub const fn secs_to_tenths_of_minute(secs: u64) -> u64 {
    div_round_half_even(secs as u128, 6)
}

/// Split a value in tenths into `(whole, tenth_digit)` for deterministic formatting.
pub const fn tenths_parts(tenths: u64) -> (u64, u8) {
    (tenths / 10, (tenths % 10) as u8)
}

/// Split a value in hundredths into `(whole, hundredth_digits)` for deterministic formatting.
pub const fn hundredths_parts(hundredths: u64) -> (u64, u8) {
    (hundredths / 100, (hundredths % 100) as u8)
}

/// Compute `round((count / (span_secs / 86400)) * 10)` in integer tenths of landings/day.
pub const fn rate_per_day_tenths(count: usize, span_secs: u64) -> u64 {
    if count == 0 || span_secs == 0 {
        return 0;
    }
    let numer = (count as u128) * 86_400 * 10;
    div_round_half_even(numer, span_secs as u128)
}

/// Convert a duration in seconds to rounded hundredths of a day (e.g. `1.79` days -> `179`).
pub const fn days_hundredths(span_secs: u64) -> u64 {
    div_round_half_even((span_secs as u128) * 100, 86_400)
}

/// Convert a duration in seconds to rounded tenths of an hour (e.g. `42.7` hours -> `427`).
pub const fn hours_tenths(span_secs: u64) -> u64 {
    div_round_half_even((span_secs as u128) * 10, 3_600)
}

/// Compute `round(100 * part / total)` with round-half-to-even, returning `None` when `total == 0`.
pub const fn percent_rounded(part: u64, total: u64) -> Option<u64> {
    if total == 0 {
        return None;
    }
    Some(div_round_half_even((part as u128) * 100, total as u128))
}

/// Summary statistics (median, p90, max, volume) for one PR group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupSummary {
    pub count: usize,
    pub median_secs: Option<u64>,
    pub p90_secs: Option<u64>,
    pub max_secs: Option<u64>,
}

impl GroupSummary {
    pub const EMPTY: Self = Self {
        count: 0,
        median_secs: None,
        p90_secs: None,
        max_secs: None,
    };

    pub const fn median_tenths_of_minute(self) -> Option<u64> {
        match self.median_secs {
            Some(secs) => Some(secs_to_tenths_of_minute(secs)),
            None => None,
        }
    }

    pub const fn p90_tenths_of_minute(self) -> Option<u64> {
        match self.p90_secs {
            Some(secs) => Some(secs_to_tenths_of_minute(secs)),
            None => None,
        }
    }

    pub const fn max_tenths_of_minute(self) -> Option<u64> {
        match self.max_secs {
            Some(secs) => Some(secs_to_tenths_of_minute(secs)),
            None => None,
        }
    }
}

/// Compute volume, median, p90, and max from a **sorted** slice of durations in seconds.
pub const fn summarize_sorted(sorted_secs: &[u64]) -> GroupSummary {
    let n = sorted_secs.len();
    if n == 0 {
        return GroupSummary::EMPTY;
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
        max_secs: Some(sorted_secs[n - 1]),
    }
}

/// Sort `durations_secs` in-place (zero heap allocation) and compute its [`GroupSummary`].
pub fn summarize_unsorted(durations_secs: &mut [u64]) -> GroupSummary {
    durations_secs.sort_unstable();
    summarize_sorted(durations_secs)
}

/// Half-open or closed interval `[start_secs, end_secs]` in epoch seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSpan {
    pub start_secs: u64,
    pub end_secs: u64,
}

impl TimeSpan {
    pub const fn new(start_secs: u64, end_secs: u64) -> Self {
        let clamped_end = if end_secs < start_secs {
            start_secs
        } else {
            end_secs
        };
        Self {
            start_secs,
            end_secs: clamped_end,
        }
    }

    pub const fn len_secs(self) -> u64 {
        self.end_secs.saturating_sub(self.start_secs)
    }
}

/// Sort and coalesce overlapping or adjacent spans in-place without heap allocation.
/// Returns the number of merged disjoint spans at the prefix of `spans`.
pub fn merge_spans(spans: &mut [TimeSpan]) -> usize {
    if spans.is_empty() {
        return 0;
    }
    for span in spans.iter_mut() {
        if span.end_secs < span.start_secs {
            span.end_secs = span.start_secs;
        }
    }
    spans.sort_unstable_by_key(|s| (s.start_secs, s.end_secs));
    let mut write = 0;
    for read in 1..spans.len() {
        let next = spans[read];
        if next.start_secs <= spans[write].end_secs {
            if next.end_secs > spans[write].end_secs {
                spans[write].end_secs = next.end_secs;
            }
        } else {
            write += 1;
            spans[write] = next;
        }
    }
    write + 1
}

/// Sum the total duration (in seconds) of `spans`.
pub const fn total_span_secs(spans: &[TimeSpan]) -> u64 {
    let mut total = 0_u64;
    let mut i = 0;
    while i < spans.len() {
        total = total.saturating_add(spans[i].len_secs());
        i += 1;
    }
    total
}

/// Sum the overlap (in seconds) between `spans` and `[low_secs, high_secs]`.
pub const fn span_overlap_secs(spans: &[TimeSpan], low_secs: u64, high_secs: u64) -> u64 {
    if high_secs <= low_secs {
        return 0;
    }
    let mut total = 0_u64;
    let mut i = 0;
    while i < spans.len() {
        let a = if spans[i].start_secs > low_secs {
            spans[i].start_secs
        } else {
            low_secs
        };
        let b = if spans[i].end_secs < high_secs {
            spans[i].end_secs
        } else {
            high_secs
        };
        if b > a {
            total = total.saturating_add(b - a);
        }
        i += 1;
    }
    total
}

/// Inclusive UTC epoch-second window for `--from` and `--to` filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DateWindow {
    pub from_secs: Option<u64>,
    pub to_secs: Option<u64>,
}

impl DateWindow {
    pub const UNBOUNDED: Self = Self {
        from_secs: None,
        to_secs: None,
    };

    pub const fn contains(self, ts_secs: u64) -> bool {
        if let Some(from) = self.from_secs
            && ts_secs < from
        {
            return false;
        }
        if let Some(to) = self.to_secs
            && ts_secs > to
        {
            return false;
        }
        true
    }
}

/// Normalized landed PR observation projected from a store or fixture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LandingRecord {
    pub opened_at_secs: u64,
    pub first_green_at_secs: Option<u64>,
    pub landed_at_secs: u64,
    pub ratchet_verified_at_secs: Option<u64>,
    pub strict_verified_at_secs: Option<u64>,
    pub queue_wall_secs: u64,
    pub batch_ci_wall_secs: u64,
    pub batch_ci_job_secs: u64,
    pub repair_secs: u64,
}

/// State of an unmerged change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmergedChangeKind {
    Open,
    Abandoned,
}

/// Normalized unmerged (open or closed-unmerged/abandoned) change record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnmergedChangeRecord {
    pub kind: UnmergedChangeKind,
    pub opened_at_secs: u64,
    pub closed_at_secs: Option<u64>,
}

/// Copy landings whose `landed_at_secs` falls within `window` into caller-provided `out`.
pub fn filter_landings<'a>(
    records: &[LandingRecord],
    window: DateWindow,
    out: &'a mut [LandingRecord],
) -> &'a [LandingRecord] {
    let mut written = 0;
    for &rec in records {
        if window.contains(rec.landed_at_secs) && written < out.len() {
            out[written] = rec;
            written += 1;
        }
    }
    &out[..written]
}

/// Copy unmerged changes matching `window` into caller-provided `out`.
///
/// - Abandoned changes are included when their `closed_at_secs` (falling back to
///   `opened_at_secs`) is inside `window`.
/// - Open changes are included when `opened_at_secs <= window.to_secs` (if bounded).
pub fn filter_unmerged<'a>(
    records: &[UnmergedChangeRecord],
    window: DateWindow,
    out: &'a mut [UnmergedChangeRecord],
) -> &'a [UnmergedChangeRecord] {
    let mut written = 0;
    for &rec in records {
        let keep = match rec.kind {
            UnmergedChangeKind::Abandoned => {
                window.contains(rec.closed_at_secs.unwrap_or(rec.opened_at_secs))
            }
            UnmergedChangeKind::Open => window
                .to_secs
                .is_none_or(|to_secs| rec.opened_at_secs <= to_secs),
        };
        if keep && written < out.len() {
            out[written] = rec;
            written += 1;
        }
    }
    &out[..written]
}

/// Time-to-verified-landing summaries and unverified counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedLandingMetrics {
    pub publication_to_merge: GroupSummary,
    pub publication_to_ratchet_verified: GroupSummary,
    pub publication_to_strict_verified: GroupSummary,
    pub first_green_to_merge: GroupSummary,
    pub first_green_to_ratchet_verified: GroupSummary,
    pub unverified_at_end_ratchet: usize,
    pub unverified_at_end_strict: usize,
}

/// Compute all time-to-verified-landing metrics using caller-provided `scratch`
/// (which should have length `>= landings.len()`).
pub fn compute_verified_landing_metrics(
    landings: &[LandingRecord],
    scratch: &mut [u64],
) -> VerifiedLandingMetrics {
    let mut n = 0;
    for r in landings {
        if n < scratch.len() {
            scratch[n] = r.landed_at_secs.saturating_sub(r.opened_at_secs);
            n += 1;
        }
    }
    let publication_to_merge = summarize_unsorted(&mut scratch[..n]);

    let mut unverified_ratchet = 0_usize;
    n = 0;
    for r in landings {
        if let Some(verified) = r.ratchet_verified_at_secs {
            if n < scratch.len() {
                scratch[n] = verified.saturating_sub(r.opened_at_secs);
                n += 1;
            }
        } else {
            unverified_ratchet += 1;
        }
    }
    let publication_to_ratchet_verified = summarize_unsorted(&mut scratch[..n]);

    let mut unverified_strict = 0_usize;
    n = 0;
    for r in landings {
        if let Some(verified) = r.strict_verified_at_secs {
            if n < scratch.len() {
                scratch[n] = verified.saturating_sub(r.opened_at_secs);
                n += 1;
            }
        } else {
            unverified_strict += 1;
        }
    }
    let publication_to_strict_verified = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        if let Some(green) = r.first_green_at_secs
            && n < scratch.len()
        {
            scratch[n] = r.landed_at_secs.saturating_sub(green);
            n += 1;
        }
    }
    let first_green_to_merge = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        if let (Some(green), Some(verified)) = (r.first_green_at_secs, r.ratchet_verified_at_secs)
            && n < scratch.len()
        {
            scratch[n] = verified.saturating_sub(green);
            n += 1;
        }
    }
    let first_green_to_ratchet_verified = summarize_unsorted(&mut scratch[..n]);

    VerifiedLandingMetrics {
        publication_to_merge,
        publication_to_ratchet_verified,
        publication_to_strict_verified,
        first_green_to_merge,
        first_green_to_ratchet_verified,
        unverified_at_end_ratchet: unverified_ratchet,
        unverified_at_end_strict: unverified_strict,
    }
}

/// Broken-trunk overlap summaries and queue/CI/repair distributions across landed PRs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetailedBreakdown {
    pub broken_trunk_ratchet_total: GroupSummary,
    pub broken_trunk_either_total: GroupSummary,
    pub broken_trunk_ratchet_after_green: GroupSummary,
    pub broken_trunk_either_after_green: GroupSummary,
    pub broken_trunk_ratchet_share_of_green_to_merge_percent: Option<u64>,
    pub broken_trunk_either_share_of_green_to_merge_percent: Option<u64>,
    pub queue_wall_time: GroupSummary,
    pub batch_ci_wall_time: GroupSummary,
    pub batch_ci_job_time: GroupSummary,
    pub repair_post_anchor: GroupSummary,
}

/// Compute per-PR broken-trunk overlap and queue/CI/repair breakdowns using `scratch`.
pub fn compute_detailed_breakdown(
    landings: &[LandingRecord],
    ratchet_spans: &[TimeSpan],
    either_spans: &[TimeSpan],
    scratch: &mut [u64],
) -> DetailedBreakdown {
    let mut n = 0;
    for r in landings {
        let end = r.ratchet_verified_at_secs.unwrap_or(r.landed_at_secs);
        if n < scratch.len() {
            scratch[n] = span_overlap_secs(ratchet_spans, r.opened_at_secs, end);
            n += 1;
        }
    }
    let broken_trunk_ratchet_total = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        let end = r.ratchet_verified_at_secs.unwrap_or(r.landed_at_secs);
        if n < scratch.len() {
            scratch[n] = span_overlap_secs(either_spans, r.opened_at_secs, end);
            n += 1;
        }
    }
    let broken_trunk_either_total = summarize_unsorted(&mut scratch[..n]);

    let mut total_green_to_merge = 0_u64;
    let mut total_ratchet_after_green = 0_u64;
    n = 0;
    for r in landings {
        if let Some(green) = r.first_green_at_secs {
            total_green_to_merge =
                total_green_to_merge.saturating_add(r.landed_at_secs.saturating_sub(green));
            let overlap = span_overlap_secs(ratchet_spans, green, r.landed_at_secs);
            total_ratchet_after_green = total_ratchet_after_green.saturating_add(overlap);
            if n < scratch.len() {
                scratch[n] = overlap;
                n += 1;
            }
        }
    }
    let broken_trunk_ratchet_after_green = summarize_unsorted(&mut scratch[..n]);

    let mut total_either_after_green = 0_u64;
    n = 0;
    for r in landings {
        if let Some(green) = r.first_green_at_secs {
            let overlap = span_overlap_secs(either_spans, green, r.landed_at_secs);
            total_either_after_green = total_either_after_green.saturating_add(overlap);
            if n < scratch.len() {
                scratch[n] = overlap;
                n += 1;
            }
        }
    }
    let broken_trunk_either_after_green = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        if n < scratch.len() {
            scratch[n] = r.queue_wall_secs;
            n += 1;
        }
    }
    let queue_wall_time = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        if n < scratch.len() {
            scratch[n] = r.batch_ci_wall_secs;
            n += 1;
        }
    }
    let batch_ci_wall_time = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        if n < scratch.len() {
            scratch[n] = r.batch_ci_job_secs;
            n += 1;
        }
    }
    let batch_ci_job_time = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in landings {
        if n < scratch.len() {
            scratch[n] = r.repair_secs;
            n += 1;
        }
    }
    let repair_post_anchor = summarize_unsorted(&mut scratch[..n]);

    DetailedBreakdown {
        broken_trunk_ratchet_total,
        broken_trunk_either_total,
        broken_trunk_ratchet_after_green,
        broken_trunk_either_after_green,
        broken_trunk_ratchet_share_of_green_to_merge_percent: percent_rounded(
            total_ratchet_after_green,
            total_green_to_merge,
        ),
        broken_trunk_either_share_of_green_to_merge_percent: percent_rounded(
            total_either_after_green,
            total_green_to_merge,
        ),
        queue_wall_time,
        batch_ci_wall_time,
        batch_ci_job_time,
        repair_post_anchor,
    }
}

/// Aggregate total waiting seconds across the five R2.6 buckets for `largest_wait_cause`.
pub const fn compute_waiting_breakdown(
    landings: &[LandingRecord],
    either_spans: &[TimeSpan],
) -> WaitingBreakdown {
    let mut broken_trunk_secs = 0_u64;
    let mut queue_secs = 0_u64;
    let mut ci_secs = 0_u64;
    let mut repair_secs = 0_u64;
    let mut i = 0;
    while i < landings.len() {
        let r = landings[i];
        let broken = match r.first_green_at_secs {
            Some(green) => span_overlap_secs(either_spans, green, r.landed_at_secs),
            None => span_overlap_secs(
                either_spans,
                r.opened_at_secs,
                match r.ratchet_verified_at_secs {
                    Some(v) => v,
                    None => r.landed_at_secs,
                },
            ),
        };
        broken_trunk_secs = broken_trunk_secs.saturating_add(broken);
        queue_secs = queue_secs.saturating_add(r.queue_wall_secs);
        ci_secs = ci_secs.saturating_add(r.batch_ci_wall_secs);
        repair_secs = repair_secs.saturating_add(r.repair_secs);
        i += 1;
    }
    WaitingBreakdown {
        broken_trunk_secs,
        queue_secs,
        ci_secs,
        repair_secs,
        review_secs: 0,
    }
}

/// Compute `(open_summary, abandoned_summary)` ages in seconds using caller-provided `scratch`.
pub fn compute_unmerged_summaries(
    unmerged: &[UnmergedChangeRecord],
    effective_end_secs: u64,
    scratch: &mut [u64],
) -> (GroupSummary, GroupSummary) {
    let mut n = 0;
    for r in unmerged {
        if r.kind == UnmergedChangeKind::Open && n < scratch.len() {
            scratch[n] = effective_end_secs.saturating_sub(r.opened_at_secs);
            n += 1;
        }
    }
    let open = summarize_unsorted(&mut scratch[..n]);

    n = 0;
    for r in unmerged {
        if r.kind == UnmergedChangeKind::Abandoned && n < scratch.len() {
            let closed = r.closed_at_secs.unwrap_or(effective_end_secs);
            scratch[n] = closed.saturating_sub(r.opened_at_secs);
            n += 1;
        }
    }
    let abandoned = summarize_unsorted(&mut scratch[..n]);
    (open, abandoned)
}

/// Trunk health percentages and broken-while-not-red duration across `[main_start, main_end]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrunkMetrics {
    pub ratchet_broken_secs: u64,
    pub linux_gate_red_secs: u64,
    pub either_broken_secs: u64,
    pub main_span_secs: u64,
    pub ratchet_broken_percent: Option<u64>,
    pub linux_gate_red_percent: Option<u64>,
    pub either_broken_percent: Option<u64>,
    pub broken_but_not_red_hours_tenths: u64,
}

/// Compute trunk brokenness percentages over `[main_start_secs, main_end_secs]`.
pub const fn compute_trunk_metrics(
    ratchet_spans: &[TimeSpan],
    red_spans: &[TimeSpan],
    either_spans: &[TimeSpan],
    main_start_secs: u64,
    main_end_secs: u64,
) -> TrunkMetrics {
    let raw_span = main_end_secs.saturating_sub(main_start_secs);
    if raw_span == 0 {
        return TrunkMetrics {
            ratchet_broken_secs: 0,
            linux_gate_red_secs: 0,
            either_broken_secs: 0,
            main_span_secs: 0,
            ratchet_broken_percent: None,
            linux_gate_red_percent: None,
            either_broken_percent: None,
            broken_but_not_red_hours_tenths: 0,
        };
    }
    let ratchet_broken_secs = span_overlap_secs(ratchet_spans, main_start_secs, main_end_secs);
    let linux_gate_red_secs = span_overlap_secs(red_spans, main_start_secs, main_end_secs);
    let either_broken_secs = span_overlap_secs(either_spans, main_start_secs, main_end_secs);
    let hidden_secs = either_broken_secs.saturating_sub(linux_gate_red_secs);
    TrunkMetrics {
        ratchet_broken_secs,
        linux_gate_red_secs,
        either_broken_secs,
        main_span_secs: raw_span,
        ratchet_broken_percent: percent_rounded(ratchet_broken_secs, raw_span),
        linux_gate_red_percent: percent_rounded(linux_gate_red_secs, raw_span),
        either_broken_percent: percent_rounded(either_broken_secs, raw_span),
        broken_but_not_red_hours_tenths: hours_tenths(hidden_secs),
    }
}

/// Landing volume and queue batch throughput metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VolumeMetrics {
    pub landed_prs: usize,
    pub landings_per_day_window_tenths: u64,
    pub landings_per_day_active_span_tenths: u64,
    pub active_landing_span_days_hundredths: u64,
    pub queue_batches: usize,
    pub failed_queue_batches: usize,
    pub failed_batch_percent: Option<u64>,
}

/// Compute landing throughput (window and active landing span) and queue batch failure rate.
pub const fn compute_volume_metrics(
    landings: &[LandingRecord],
    window_span_secs: u64,
    queue_batches: usize,
    failed_queue_batches: usize,
) -> VolumeMetrics {
    let landed_prs = landings.len();
    let effective_window_secs = if window_span_secs == 0 && landed_prs > 0 {
        1
    } else {
        window_span_secs
    };
    let active_span_secs = if landed_prs >= 2 {
        let mut min_ts = landings[0].landed_at_secs;
        let mut max_ts = landings[0].landed_at_secs;
        let mut i = 1;
        while i < landings.len() {
            let ts = landings[i].landed_at_secs;
            if ts < min_ts {
                min_ts = ts;
            }
            if ts > max_ts {
                max_ts = ts;
            }
            i += 1;
        }
        let diff = max_ts.saturating_sub(min_ts);
        if diff == 0 { 1 } else { diff }
    } else {
        effective_window_secs
    };
    VolumeMetrics {
        landed_prs,
        landings_per_day_window_tenths: rate_per_day_tenths(landed_prs, effective_window_secs),
        landings_per_day_active_span_tenths: rate_per_day_tenths(landed_prs, active_span_secs),
        active_landing_span_days_hundredths: days_hundredths(active_span_secs),
        queue_batches,
        failed_queue_batches,
        failed_batch_percent: percent_rounded(failed_queue_batches as u64, queue_batches as u64),
    }
}

/// Decision D2 pass/fail evaluation (`<60.0m` median green->merge at `>=80.0` landings/day).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct D2Evaluation {
    pub target_median_green_to_merge_tenths: u64,
    pub target_landings_per_day_tenths: u64,
    pub measured_median_green_to_merge_tenths: Option<u64>,
    pub measured_landings_per_day_window_tenths: u64,
    pub meets_time_target: bool,
    pub meets_volume_target: bool,
    pub meets_d2: bool,
}

/// Evaluate D2 target compliance from `first_green_to_merge` and `landings_per_day_window_tenths`.
pub const fn evaluate_d2(
    first_green_to_merge: GroupSummary,
    landings_per_day_window_tenths: u64,
) -> D2Evaluation {
    let measured_median_tenths = first_green_to_merge.median_tenths_of_minute();
    let meets_time_target = match measured_median_tenths {
        Some(tenths) => tenths < D2_TARGET_MEDIAN_TENTHS,
        None => false,
    };
    let meets_volume_target = landings_per_day_window_tenths >= D2_TARGET_LANDINGS_PER_DAY_TENTHS;
    D2Evaluation {
        target_median_green_to_merge_tenths: D2_TARGET_MEDIAN_TENTHS,
        target_landings_per_day_tenths: D2_TARGET_LANDINGS_PER_DAY_TENTHS,
        measured_median_green_to_merge_tenths: measured_median_tenths,
        measured_landings_per_day_window_tenths: landings_per_day_window_tenths,
        meets_time_target,
        meets_volume_target,
        meets_d2: meets_time_target && meets_volume_target,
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
        assert_eq!(empty.max_secs, None);

        let ten = summarize_sorted(&[10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
        assert_eq!(ten.count, 10);
        assert_eq!(ten.median_secs, Some(55));
        assert_eq!(ten.p90_secs, Some(90));
        assert_eq!(ten.max_secs, Some(100));

        let mut unsorted = [90, 10, 100, 30, 50, 20, 70, 40, 80, 60];
        assert_eq!(summarize_unsorted(&mut unsorted), ten);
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

    #[test]
    fn converts_seconds_and_rates_with_deterministic_rounding() {
        assert_eq!(secs_to_tenths_of_minute(0), 0);
        assert_eq!(secs_to_tenths_of_minute(12_186), 2_031); // 203.1m
        assert_eq!(tenths_parts(2_031), (203, 1));
        assert_eq!(secs_to_tenths_of_minute(36_000), 6_000); // 600.0m
        // Round-half-to-even: 3s = 0.5 tenths -> 0; 9s = 1.5 tenths -> 2
        assert_eq!(secs_to_tenths_of_minute(3), 0);
        assert_eq!(secs_to_tenths_of_minute(9), 2);
        // 200 landings over 155,055s (~1.7946 days) -> 111.4 landings/day
        assert_eq!(rate_per_day_tenths(200, 155_055), 1_114);
        assert_eq!(days_hundredths(155_055), 179);
        assert_eq!(hundredths_parts(179), (1, 79));
        assert_eq!(hours_tenths(153_720), 427); // 42.7h
        assert_eq!(percent_rounded(659, 941), Some(70));
        assert_eq!(percent_rounded(0, 0), None);
    }

    #[test]
    fn merges_and_computes_broken_trunk_span_overlaps() {
        let mut spans = [
            TimeSpan::new(100, 200),
            TimeSpan::new(150, 260),
            TimeSpan::new(260, 300),
            TimeSpan::new(400, 450),
        ];
        let count = merge_spans(&mut spans);
        assert_eq!(count, 2);
        let merged = &spans[..count];
        assert_eq!(merged[0], TimeSpan::new(100, 300));
        assert_eq!(merged[1], TimeSpan::new(400, 450));
        assert_eq!(total_span_secs(merged), 250);
        assert_eq!(span_overlap_secs(merged, 250, 420), 70);
        assert_eq!(span_overlap_secs(merged, 310, 390), 0);
    }

    #[test]
    fn filters_landings_and_unmerged_changes_by_date_window() {
        let landings = [
            LandingRecord {
                opened_at_secs: 100,
                first_green_at_secs: Some(200),
                landed_at_secs: 500,
                ratchet_verified_at_secs: Some(600),
                strict_verified_at_secs: Some(700),
                queue_wall_secs: 60,
                batch_ci_wall_secs: 40,
                batch_ci_job_secs: 120,
                repair_secs: 0,
            },
            LandingRecord {
                opened_at_secs: 1_000,
                first_green_at_secs: Some(1_100),
                landed_at_secs: 1_500,
                ratchet_verified_at_secs: None,
                strict_verified_at_secs: None,
                queue_wall_secs: 120,
                batch_ci_wall_secs: 90,
                batch_ci_job_secs: 180,
                repair_secs: 30,
            },
        ];
        let window = DateWindow {
            from_secs: Some(1_000),
            to_secs: Some(2_000),
        };
        let mut filtered_buf = [landings[0]; 2];
        let filtered = filter_landings(&landings, window, &mut filtered_buf);
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].landed_at_secs, 1_500);

        let mut scratch = [0_u64; 2];
        let verified = compute_verified_landing_metrics(filtered, &mut scratch);
        assert_eq!(verified.publication_to_merge.count, 1);
        assert_eq!(verified.publication_to_merge.median_secs, Some(500));
        assert_eq!(verified.publication_to_merge.max_secs, Some(500));
        assert_eq!(verified.first_green_to_merge.median_secs, Some(400));
        assert_eq!(verified.unverified_at_end_ratchet, 1);
        assert_eq!(verified.unverified_at_end_strict, 1);

        let unmerged = [
            UnmergedChangeRecord {
                kind: UnmergedChangeKind::Open,
                opened_at_secs: 800,
                closed_at_secs: None,
            },
            UnmergedChangeRecord {
                kind: UnmergedChangeKind::Open,
                opened_at_secs: 2_500,
                closed_at_secs: None,
            },
            UnmergedChangeRecord {
                kind: UnmergedChangeKind::Abandoned,
                opened_at_secs: 900,
                closed_at_secs: Some(1_200),
            },
            UnmergedChangeRecord {
                kind: UnmergedChangeKind::Abandoned,
                opened_at_secs: 100,
                closed_at_secs: Some(400),
            },
        ];
        let mut unmerged_buf = [unmerged[0]; 4];
        let kept_unmerged = filter_unmerged(&unmerged, window, &mut unmerged_buf);
        assert_eq!(kept_unmerged.len(), 2);
        let mut u_scratch = [0_u64; 4];
        let (open_sum, abandoned_sum) =
            compute_unmerged_summaries(kept_unmerged, 2_000, &mut u_scratch);
        assert_eq!(open_sum.count, 1);
        assert_eq!(open_sum.median_secs, Some(1_200));
        assert_eq!(abandoned_sum.count, 1);
        assert_eq!(abandoned_sum.median_secs, Some(300));
    }

    #[test]
    fn evaluates_d2_target_boundaries() {
        // Strictly under 60.0m and >= 80.0 landings/day passes.
        let fast = summarize_sorted(&[3_594]); // 59.9m
        let pass = evaluate_d2(fast, 800);
        assert!(pass.meets_time_target);
        assert!(pass.meets_volume_target);
        assert!(pass.meets_d2);

        // Exactly 60.0m fails time target.
        let boundary = summarize_sorted(&[3_600]); // 60.0m
        let fail_time = evaluate_d2(boundary, 1_000);
        assert!(!fail_time.meets_time_target);
        assert!(fail_time.meets_volume_target);
        assert!(!fail_time.meets_d2);

        // Under 80.0 landings/day fails volume target.
        let fail_vol = evaluate_d2(fast, 799);
        assert!(fail_vol.meets_time_target);
        assert!(!fail_vol.meets_volume_target);
        assert!(!fail_vol.meets_d2);

        // Empty fails both.
        let empty = evaluate_d2(GroupSummary::EMPTY, 0);
        assert!(!empty.meets_time_target);
        assert!(!empty.meets_volume_target);
        assert!(!empty.meets_d2);
    }

    #[test]
    fn computes_trunk_and_volume_metrics() {
        let ratchet = [TimeSpan::new(0, 3_600)];
        let red = [TimeSpan::new(1_800, 5_400)];
        let either = [TimeSpan::new(0, 5_400)];
        let trunk = compute_trunk_metrics(&ratchet, &red, &either, 0, 10_800);
        assert_eq!(trunk.ratchet_broken_percent, Some(33));
        assert_eq!(trunk.linux_gate_red_percent, Some(33));
        assert_eq!(trunk.either_broken_percent, Some(50));
        assert_eq!(trunk.broken_but_not_red_hours_tenths, 5); // 1800s = 0.5h

        let landings = [
            LandingRecord {
                opened_at_secs: 0,
                first_green_at_secs: Some(600),
                landed_at_secs: 1_000,
                ratchet_verified_at_secs: Some(1_000),
                strict_verified_at_secs: Some(1_000),
                queue_wall_secs: 0,
                batch_ci_wall_secs: 0,
                batch_ci_job_secs: 0,
                repair_secs: 0,
            },
            LandingRecord {
                opened_at_secs: 0,
                first_green_at_secs: Some(40_000),
                landed_at_secs: 44_200,
                ratchet_verified_at_secs: Some(44_200),
                strict_verified_at_secs: Some(44_200),
                queue_wall_secs: 0,
                batch_ci_wall_secs: 0,
                batch_ci_job_secs: 0,
                repair_secs: 0,
            },
        ];
        let vol = compute_volume_metrics(&landings, 86_400, 10, 3);
        assert_eq!(vol.landed_prs, 2);
        assert_eq!(vol.landings_per_day_window_tenths, 20); // 2.0/day
        assert_eq!(vol.landings_per_day_active_span_tenths, 40); // 4.0/day over 0.5d
        assert_eq!(vol.active_landing_span_days_hundredths, 50); // 0.50d
        assert_eq!(vol.failed_batch_percent, Some(30));
    }
}
