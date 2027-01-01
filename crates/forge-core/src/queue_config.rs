//! Pure `#![no_std]` queue partition, priority tier, freeze schedule, and ETA logic.

use alloc::string::String;
use alloc::vec::Vec;

use crate::queue_control::TRUNK_FIX_LABEL;

/// Default maximum age for historical batch samples used in ETA estimation (7 days).
pub const DEFAULT_MAX_ETA_SAMPLE_AGE_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// Milliseconds in one UTC day.
const MS_PER_DAY: i64 = 86_400_000;
/// Milliseconds in one UTC minute.
const MS_PER_MINUTE: i64 = 60_000;
/// Minutes in one UTC day.
pub const MINUTES_PER_DAY: u16 = 1_440;

/// UTC day of the week used by recurring freeze schedules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WeekdayUtc {
    Mon = 0,
    Tue = 1,
    Wed = 2,
    Thu = 3,
    Fri = 4,
    Sat = 5,
    Sun = 6,
}

impl WeekdayUtc {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mon => "mon",
            Self::Tue => "tue",
            Self::Wed => "wed",
            Self::Thu => "thu",
            Self::Fri => "fri",
            Self::Sat => "sat",
            Self::Sun => "sun",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let lower = raw.trim().to_ascii_lowercase();
        match lower.as_str() {
            "mon" | "monday" => Some(Self::Mon),
            "tue" | "tuesday" => Some(Self::Tue),
            "wed" | "wednesday" => Some(Self::Wed),
            "thu" | "thursday" => Some(Self::Thu),
            "fri" | "friday" => Some(Self::Fri),
            "sat" | "saturday" => Some(Self::Sat),
            "sun" | "sunday" => Some(Self::Sun),
            _ => None,
        }
    }

    pub const fn from_index(index: i64) -> Self {
        match index.rem_euclid(7) {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }

    pub const fn previous(self) -> Self {
        Self::from_index(self as i64 - 1)
    }

    pub const fn next(self) -> Self {
        Self::from_index(self as i64 + 1)
    }
}

/// Path-scoped queue partition rule from trusted-trunk `.supremal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuePartitionRule {
    pub name: String,
    pub paths: Vec<String>,
    pub queue_rule: Option<String>,
    pub batch_size: Option<u32>,
}

/// Named priority tier mapped to a mutually exclusive host label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityTier {
    pub name: String,
    pub label: String,
    pub rank: i32,
    pub is_repair_tier: bool,
}

/// Recurring UTC freeze window with optional exempt priority tiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreezeWindow {
    pub id: String,
    pub reason: String,
    pub days_utc: Vec<WeekdayUtc>,
    /// Start minute of the UTC day (`0..1440`).
    pub start_minute_utc: u16,
    /// End minute of the UTC day (`1..=1440`). When `start_minute_utc > end_minute_utc`,
    /// the window wraps across midnight UTC into the following day.
    pub end_minute_utc: u16,
    pub exempt_tiers: Vec<String>,
}

/// Trusted-trunk queue configuration parsed from `.supremal.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueConfig {
    pub default_partition: String,
    pub partitions: Vec<QueuePartitionRule>,
    pub priority_tiers: Vec<PriorityTier>,
    pub freeze_windows: Vec<FreezeWindow>,
}

impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            default_partition: String::from("default"),
            partitions: Vec::new(),
            priority_tiers: Vec::new(),
            freeze_windows: Vec::new(),
        }
    }
}

/// Exact label swap required to move a pull request to a target priority tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityLabelSwap<'a> {
    pub target_tier: &'a str,
    pub target_label: &'a str,
    pub remove_labels: Vec<&'a str>,
}

impl QueueConfig {
    /// Return the first partition whose path globs match any changed path, or `default_partition`.
    pub fn partition_for_paths(&self, changed_paths: &[&str]) -> &str {
        for rule in &self.partitions {
            if changed_paths
                .iter()
                .any(|path| rule.paths.iter().any(|glob| glob_matches(glob, path)))
            {
                return rule.name.as_str();
            }
        }
        self.default_partition.as_str()
    }

    pub fn tier_by_name(&self, name: &str) -> Option<&PriorityTier> {
        self.priority_tiers
            .iter()
            .find(|tier| tier.name.eq_ignore_ascii_case(name))
    }

    pub fn tier_by_label(&self, label: &str) -> Option<&PriorityTier> {
        self.priority_tiers
            .iter()
            .find(|tier| tier.label.eq_ignore_ascii_case(label))
    }

    /// Return the configured trunk-incident repair label, defaulting to [`TRUNK_FIX_LABEL`].
    pub fn repair_label(&self) -> &str {
        self.priority_tiers
            .iter()
            .find(|tier| tier.is_repair_tier)
            .or_else(|| self.tier_by_name(TRUNK_FIX_LABEL))
            .map_or(TRUNK_FIX_LABEL, |tier| tier.label.as_str())
    }

    /// Compute the mutually exclusive label swap needed to assign `target_tier`.
    ///
    /// Returns `None` if `target_tier` is not defined in `priority_tiers`.
    pub fn labels_to_swap<'a>(
        &'a self,
        current_labels: &[&str],
        target_tier: &str,
    ) -> Option<PriorityLabelSwap<'a>> {
        let target = self.tier_by_name(target_tier)?;
        let remove_labels = self
            .priority_tiers
            .iter()
            .filter(|tier| !tier.label.eq_ignore_ascii_case(&target.label))
            .filter(|tier| {
                current_labels
                    .iter()
                    .any(|existing| existing.eq_ignore_ascii_case(&tier.label))
            })
            .map(|tier| tier.label.as_str())
            .collect();
        Some(PriorityLabelSwap {
            target_tier: target.name.as_str(),
            target_label: target.label.as_str(),
            remove_labels,
        })
    }

    /// Return the first recurring UTC freeze window active at `now_ms`, if any.
    pub fn active_freeze(&self, now_ms: i64) -> Option<&FreezeWindow> {
        self.freeze_windows
            .iter()
            .find(|window| window.is_active_at(now_ms))
    }
}

impl FreezeWindow {
    /// Deterministic pure-integer UTC check for whether this freeze window is open at `now_ms`.
    pub fn is_active_at(&self, now_ms: i64) -> bool {
        let (weekday, minute) = utc_weekday_and_minute(now_ms);
        if self.start_minute_utc < self.end_minute_utc {
            self.days_utc.contains(&weekday)
                && minute >= self.start_minute_utc
                && minute < self.end_minute_utc
        } else if self.start_minute_utc > self.end_minute_utc {
            (self.days_utc.contains(&weekday) && minute >= self.start_minute_utc)
                || (self.days_utc.contains(&weekday.previous()) && minute < self.end_minute_utc)
        } else {
            false
        }
    }

    /// Return the UTC timestamp in milliseconds when the currently active freeze window ends.
    pub fn ends_at_ms(&self, now_ms: i64) -> Option<i64> {
        if !self.is_active_at(now_ms) {
            return None;
        }
        let day_start_ms = now_ms.div_euclid(MS_PER_DAY).saturating_mul(MS_PER_DAY);
        let (_, minute) = utc_weekday_and_minute(now_ms);
        let end_ms = if self.start_minute_utc < self.end_minute_utc {
            day_start_ms.saturating_add(i64::from(self.end_minute_utc) * MS_PER_MINUTE)
        } else if minute >= self.start_minute_utc {
            day_start_ms
                .saturating_add(MS_PER_DAY)
                .saturating_add(i64::from(self.end_minute_utc) * MS_PER_MINUTE)
        } else {
            day_start_ms.saturating_add(i64::from(self.end_minute_utc) * MS_PER_MINUTE)
        };
        Some(end_ms)
    }

    /// Return true when `tier_name` is explicitly exempt from this freeze window.
    pub fn is_tier_exempt(&self, tier_name: &str) -> bool {
        self.exempt_tiers
            .iter()
            .any(|exempt| exempt.eq_ignore_ascii_case(tier_name))
    }
}

/// Convert Unix epoch milliseconds to `(WeekdayUtc, minute_of_day_utc)`.
///
/// 1970-01-01 was a Thursday (`WeekdayUtc::Thu == 3`).
pub fn utc_weekday_and_minute(now_ms: i64) -> (WeekdayUtc, u16) {
    let days_since_epoch = now_ms.div_euclid(MS_PER_DAY);
    let ms_in_day = now_ms.rem_euclid(MS_PER_DAY);
    let weekday = WeekdayUtc::from_index(days_since_epoch + 3);
    let minute = (ms_in_day / MS_PER_MINUTE) as u16;
    (weekday, minute)
}

/// Validate a repository-relative path glob pattern from trusted-trunk `.supremal.json`.
pub fn validate_glob(pattern: &str) -> Result<(), &'static str> {
    if pattern.is_empty() {
        return Err("glob pattern must not be empty");
    }
    if pattern.starts_with('/') || pattern.ends_with('/') {
        return Err("glob pattern must be relative without leading or trailing slash");
    }
    if pattern.contains(['\\', ':', '\0', '\r', '\n', '[', ']', '{', '}']) {
        return Err("glob pattern contains unsupported or unsafe character");
    }
    for segment in pattern.split('/') {
        if segment.is_empty() {
            return Err("glob pattern must not contain empty path segments");
        }
        if segment == "." || segment == ".." || segment.eq_ignore_ascii_case(".git") {
            return Err("glob pattern contains untrusted path segment");
        }
        if segment.contains("***") {
            return Err("glob pattern contains invalid wildcard sequence");
        }
        if segment.contains("**") && segment != "**" {
            return Err("double-star wildcard must occupy an entire path segment");
        }
    }
    if pattern.eq_ignore_ascii_case(".supremal.json") {
        return Err("glob pattern must not target .supremal.json");
    }
    Ok(())
}

/// Match a repository-relative file path against a validated glob pattern.
///
/// Supports `*` (any characters within one path segment), `?` (one non-`/` char),
/// and `**` (zero or more path segments).
pub fn glob_matches(pattern: &str, path: &str) -> bool {
    if validate_glob(pattern).is_err() || path.is_empty() || path.starts_with('/') {
        return false;
    }
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = path.split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => {
            // `**` matches zero segments OR consumes one segment and stays on `**`.
            match_segments(&pat[1..], path) || (!path.is_empty() && match_segments(pat, &path[1..]))
        }
        (Some(p), Some(s)) => segment_matches(p, s) && match_segments(&pat[1..], &path[1..]),
        _ => false,
    }
}

fn segment_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0_usize, 0_usize);
    let (mut star_p, mut star_t) = (None, 0_usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Completed batch timing sample used for local per-partition ETA calculation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchDurationSample<'a> {
    pub partition: &'a str,
    pub started_at_ms: i64,
    pub ended_at_ms: i64,
}

/// Explicit reason why a queue ETA could not be estimated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtaUnknownReason {
    MissingHistory,
    StaleHistory,
    InvalidPosition,
}

impl EtaUnknownReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MissingHistory => "missing_history",
            Self::StaleHistory => "stale_history",
            Self::InvalidPosition => "invalid_position",
        }
    }
}

/// Result of local per-partition queue ETA estimation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueEta {
    Estimated {
        estimated_wait_ms: u64,
        per_batch_normal_ms: u64,
        sample_count: u32,
        newest_sample_age_ms: u64,
    },
    Unknown {
        reason: EtaUnknownReason,
        sample_count: u32,
        newest_sample_age_ms: Option<u64>,
    },
}

impl QueueEta {
    pub const fn estimated_wait_ms(self) -> Option<u64> {
        match self {
            Self::Estimated {
                estimated_wait_ms, ..
            } => Some(estimated_wait_ms),
            Self::Unknown { .. } => None,
        }
    }
}

/// Estimate normal wait duration in milliseconds for `partition` at 1-based `position_1_based`
/// using completed local batch history.
///
/// Never returns a zero-millisecond ETA when history is missing or stale.
pub fn estimate_partition_eta(
    samples: &[BatchDurationSample<'_>],
    partition: &str,
    position_1_based: u32,
    now_ms: i64,
    max_sample_age_ms: i64,
) -> QueueEta {
    if position_1_based == 0 {
        return QueueEta::Unknown {
            reason: EtaUnknownReason::InvalidPosition,
            sample_count: 0,
            newest_sample_age_ms: None,
        };
    }

    let mut fresh_durations: Vec<u64> = Vec::new();
    let mut newest_age_all: Option<u64> = None;
    let mut newest_age_fresh: Option<u64> = None;
    let mut matching_total: u32 = 0;

    for sample in samples {
        if !sample.partition.eq_ignore_ascii_case(partition) {
            continue;
        }
        if sample.ended_at_ms <= sample.started_at_ms || sample.ended_at_ms > now_ms {
            continue;
        }
        let duration_ms = match u64::try_from(sample.ended_at_ms - sample.started_at_ms) {
            Ok(d) if d > 0 => d,
            _ => continue,
        };
        let age_i64 = now_ms - sample.ended_at_ms;
        let age_u64 = u64::try_from(age_i64).unwrap_or(u64::MAX);
        matching_total = matching_total.saturating_add(1);
        newest_age_all = Some(newest_age_all.map_or(age_u64, |best| best.min(age_u64)));
        if max_sample_age_ms > 0 && age_i64 <= max_sample_age_ms {
            fresh_durations.push(duration_ms);
            newest_age_fresh = Some(newest_age_fresh.map_or(age_u64, |best| best.min(age_u64)));
        }
    }

    if fresh_durations.is_empty() {
        return QueueEta::Unknown {
            reason: if matching_total == 0 {
                EtaUnknownReason::MissingHistory
            } else {
                EtaUnknownReason::StaleHistory
            },
            sample_count: 0,
            newest_sample_age_ms: newest_age_all,
        };
    }

    fresh_durations.sort_unstable();
    let mid = fresh_durations.len() / 2;
    let per_batch_normal_ms = if fresh_durations.len().is_multiple_of(2) {
        fresh_durations[mid - 1].saturating_add(fresh_durations[mid]) / 2
    } else {
        fresh_durations[mid]
    };
    let estimated_wait_ms = per_batch_normal_ms.saturating_mul(u64::from(position_1_based));
    QueueEta::Estimated {
        estimated_wait_ms,
        per_batch_normal_ms,
        sample_count: u32::try_from(fresh_durations.len()).unwrap_or(u32::MAX),
        newest_sample_age_ms: newest_age_fresh.unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn glob_validation_rejects_untrusted_and_malformed_patterns() {
        for bad in [
            "",
            "/etc/passwd",
            "crates/",
            "crates//lib.rs",
            "../outside",
            "crates/../secret",
            ".git/config",
            ".supremal.json",
            "crates\\win",
            "crates/***/*.rs",
            "crates/**foo/*.rs",
            "crates/[a-z].rs",
        ] {
            assert!(validate_glob(bad).is_err(), "expected error for {bad:?}");
        }
        for good in [
            "crates/kernel/**",
            "Cargo.toml",
            "crates/*/src/*.rs",
            "docs/?.md",
            "**",
        ] {
            assert!(validate_glob(good).is_ok(), "expected ok for {good:?}");
        }
    }

    #[test]
    fn glob_matching_selects_expected_partition() {
        let config = QueueConfig {
            default_partition: String::from("default"),
            partitions: vec![
                QueuePartitionRule {
                    name: String::from("core-solo"),
                    paths: vec![
                        String::from("crates/kernel/**"),
                        String::from("crates/keystore/**"),
                    ],
                    queue_rule: Some(String::from("core-solo")),
                    batch_size: Some(1),
                },
                QueuePartitionRule {
                    name: String::from("docs"),
                    paths: vec![String::from("docs/*.md")],
                    queue_rule: Some(String::from("docs")),
                    batch_size: Some(4),
                },
            ],
            priority_tiers: Vec::new(),
            freeze_windows: Vec::new(),
        };

        assert_eq!(
            config.partition_for_paths(&["crates/kernel/src/lib.rs"]),
            "core-solo"
        );
        assert_eq!(config.partition_for_paths(&["docs/design.md"]), "docs");
        assert_eq!(
            config.partition_for_paths(&["crates/cli/src/main.rs"]),
            "default"
        );
    }

    #[test]
    fn priority_swap_removes_stale_tier_labels_and_keeps_unrelated_labels() {
        let config = QueueConfig {
            priority_tiers: vec![
                PriorityTier {
                    name: String::from("urgent"),
                    label: String::from("trunk-fix"),
                    rank: 3000,
                    is_repair_tier: true,
                },
                PriorityTier {
                    name: String::from("high"),
                    label: String::from("priority:high"),
                    rank: 2000,
                    is_repair_tier: false,
                },
                PriorityTier {
                    name: String::from("normal"),
                    label: String::from("priority:normal"),
                    rank: 1000,
                    is_repair_tier: false,
                },
            ],
            ..QueueConfig::default()
        };

        let swap = config
            .labels_to_swap(&["priority:normal", "bug", "trunk-fix"], "high")
            .unwrap();
        assert_eq!(swap.target_tier, "high");
        assert_eq!(swap.target_label, "priority:high");
        assert_eq!(swap.remove_labels, vec!["trunk-fix", "priority:normal"]);
        assert_eq!(config.repair_label(), "trunk-fix");
    }

    #[test]
    fn utc_freeze_windows_handle_same_day_full_day_and_overnight() {
        // 2027-01-01T00:00:00Z is Friday (days since epoch = 20819).
        let fri_00_00 = 20_819 * MS_PER_DAY;
        assert_eq!(utc_weekday_and_minute(fri_00_00), (WeekdayUtc::Fri, 0));

        let overnight = FreezeWindow {
            id: String::from("fri-night"),
            reason: String::from("Release freeze"),
            days_utc: vec![WeekdayUtc::Fri],
            start_minute_utc: 22 * 60,
            end_minute_utc: 6 * 60,
            exempt_tiers: vec![String::from("urgent")],
        };
        let fri_21_59 = fri_00_00 + (21 * 60 + 59) * MS_PER_MINUTE;
        let fri_22_00 = fri_00_00 + 22 * 60 * MS_PER_MINUTE;
        let sat_05_30 = fri_00_00 + MS_PER_DAY + (5 * 60 + 30) * MS_PER_MINUTE;
        let sat_06_00 = fri_00_00 + MS_PER_DAY + 6 * 60 * MS_PER_MINUTE;

        assert!(!overnight.is_active_at(fri_21_59));
        assert!(overnight.is_active_at(fri_22_00));
        assert_eq!(overnight.ends_at_ms(fri_22_00), Some(sat_06_00));
        assert!(overnight.is_active_at(sat_05_30));
        assert_eq!(overnight.ends_at_ms(sat_05_30), Some(sat_06_00));
        assert!(!overnight.is_active_at(sat_06_00));
        assert!(overnight.is_tier_exempt("urgent"));
        assert!(!overnight.is_tier_exempt("normal"));
    }

    #[test]
    fn eta_computes_median_per_partition_and_reports_missing_or_stale_explicitly() {
        let now_ms = 1_000_000;
        let samples = [
            BatchDurationSample {
                partition: "core-solo",
                started_at_ms: 800_000,
                ended_at_ms: 920_000, // 120s
            },
            BatchDurationSample {
                partition: "core-solo",
                started_at_ms: 700_000,
                ended_at_ms: 880_000, // 180s
            },
            BatchDurationSample {
                partition: "core-solo",
                started_at_ms: 600_000,
                ended_at_ms: 900_000, // 300s
            },
            BatchDurationSample {
                partition: "default",
                started_at_ms: 100_000,
                ended_at_ms: 160_000, // 60s, stale (age 840_000 > 500_000)
            },
        ];

        assert_eq!(
            estimate_partition_eta(&samples, "core-solo", 2, now_ms, 500_000),
            QueueEta::Estimated {
                estimated_wait_ms: 360_000,
                per_batch_normal_ms: 180_000,
                sample_count: 3,
                newest_sample_age_ms: 80_000,
            }
        );

        assert_eq!(
            estimate_partition_eta(&samples, "default", 1, now_ms, 500_000),
            QueueEta::Unknown {
                reason: EtaUnknownReason::StaleHistory,
                sample_count: 0,
                newest_sample_age_ms: Some(840_000),
            }
        );

        assert_eq!(
            estimate_partition_eta(&samples, "docs", 1, now_ms, 500_000),
            QueueEta::Unknown {
                reason: EtaUnknownReason::MissingHistory,
                sample_count: 0,
                newest_sample_age_ms: None,
            }
        );
    }
}
