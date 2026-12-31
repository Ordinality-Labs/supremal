//! Pure, `#![no_std]` culprit search, repair selection, and exposure rules (Design §4).

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::trunk::CheckVerdict;

/// Past this many commits between the last pass and current tip, switch from
/// linear walk-back to binary search (bisection by halves).
pub const BISECT_THRESHOLD: usize = 16;

/// Maximum number of open changes tested when searching for a trunk repair.
pub const MAX_REPAIR_CANDIDATES: usize = 20;

/// Strategy chosen when searching for the first failing trunk commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchStrategy {
    Linear,
    Bisect,
}

/// Result of locating the first failing commit along first-parent history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CulpritSearchResult {
    /// Index of the first failing commit in `0..len` (0 is oldest, `len-1` newest).
    pub first_bad_index: Option<usize>,
    pub strategy: SearchStrategy,
    pub probes: usize,
}

/// Find the first failing commit index in `0..len` assuming `0` is the last
/// known passing commit (or possibly failing) and `len - 1` is currently failing.
///
/// Uses linear walk-back for `<= 16` commits and binary search past 16 commits.
/// `is_bad(i)` returns `Some(true)` for fail, `Some(false)` for pass, or `None`
/// for unevaluated.
pub fn find_first_bad<F>(len: usize, mut is_bad: F) -> CulpritSearchResult
where
    F: FnMut(usize) -> Option<bool>,
{
    if len == 0 {
        return CulpritSearchResult {
            first_bad_index: None,
            strategy: SearchStrategy::Linear,
            probes: 0,
        };
    }

    let mut probes = 0_usize;
    if len <= BISECT_THRESHOLD {
        let mut first_bad: Option<usize> = None;
        let mut idx = len;
        while idx > 0 {
            idx -= 1;
            probes += 1;
            match is_bad(idx) {
                Some(true) => first_bad = Some(idx),
                Some(false) => break,
                None => {}
            }
        }
        return CulpritSearchResult {
            first_bad_index: first_bad,
            strategy: SearchStrategy::Linear,
            probes,
        };
    }

    // Bisect by halves over [low, high].
    let mut low = 0_usize;
    let mut high = len - 1;
    let mut first_bad: Option<usize> = None;
    while low <= high {
        let mid = low + (high - low) / 2;
        probes += 1;
        match is_bad(mid) {
            Some(true) => {
                first_bad = Some(mid);
                if mid == 0 {
                    break;
                }
                high = mid - 1;
            }
            Some(false) => {
                low = mid + 1;
            }
            None => {
                // Step toward the newer half conservatively when unevaluated.
                if mid == high {
                    break;
                }
                low = mid + 1;
            }
        }
    }

    CulpritSearchResult {
        first_bad_index: first_bad,
        strategy: SearchStrategy::Bisect,
        probes,
    }
}

/// Summary of the landing that broke the trunk and whether its batch ran the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakageReport {
    pub landing_pr: u64,
    pub batch_number: Option<u64>,
    pub check_ran_in_batch: bool,
    pub skipped_check_jobs: usize,
}

/// An open change revision considered as a possible repair for a broken trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepairCandidate<R: Copy> {
    pub pr_number: u64,
    pub revision: R,
    pub touches_failing_file: bool,
}

/// Outcome of testing open changes against the broken trunk tip.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome<R: Copy> {
    /// A candidate whose merged tree passed the failing check.
    Found { pr_number: u64, revision: R },
    /// No candidate repaired the trunk. Never offers a guess.
    NoneFound { tested: usize },
}

/// Test up to [`MAX_REPAIR_CANDIDATES`] open changes that touch a failing file.
/// Candidates must be supplied newest-first by the caller.
/// Only an explicit [`CheckVerdict::Pass`] marks a change as the repair.
pub fn find_repair<R: Copy, F>(
    candidates: &[RepairCandidate<R>],
    mut check_merged_tree: F,
) -> RepairOutcome<R>
where
    F: FnMut(&RepairCandidate<R>) -> CheckVerdict,
{
    let mut tested = 0_usize;
    for candidate in candidates {
        if !candidate.touches_failing_file {
            continue;
        }
        if tested >= MAX_REPAIR_CANDIDATES {
            break;
        }
        tested += 1;
        if check_merged_tree(candidate) == CheckVerdict::Pass {
            return RepairOutcome::Found {
                pr_number: candidate.pr_number,
                revision: candidate.revision,
            };
        }
    }
    RepairOutcome::NoneFound { tested }
}

/// Normalize a repository-relative path so path comparisons are consistent
/// across Git output, Windows separators, and `./` prefixes while preserving
/// spaces and special characters inside path segments.
pub fn normalize_repo_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split(['/', '\\']) {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|p| *p != "..") {
                    parts.pop();
                } else {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

/// Returns true if any normalized path in `changed_paths` matches any
/// non-empty normalized path in `failing_files`.
pub fn touches_failing_file<S1, S2>(changed_paths: &[S1], failing_files: &[S2]) -> bool
where
    S1: AsRef<str>,
    S2: AsRef<str>,
{
    let normalized_failing: Vec<String> = failing_files
        .iter()
        .map(|p| normalize_repo_path(p.as_ref()))
        .filter(|p| !p.is_empty())
        .collect();
    if normalized_failing.is_empty() {
        return false;
    }

    changed_paths.iter().any(|changed| {
        let norm = normalize_repo_path(changed.as_ref());
        !norm.is_empty() && normalized_failing.iter().any(|f| f == &norm)
    })
}

/// Sort key for ordering open change revisions newest-first by revision commit
/// timestamp, falling back to proposal update timestamp only when commit
/// timestamp is absent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RevisionTimeKey<'a> {
    pub committed_at: Option<&'a str>,
    pub updated_at: Option<&'a str>,
    pub pr_number: u64,
}

impl<'a> RevisionTimeKey<'a> {
    fn effective_timestamp(&self) -> Option<&'a str> {
        self.committed_at
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.updated_at.map(str::trim).filter(|s| !s.is_empty()))
    }
}

/// Compare two open change revisions for newest-first ordering.
///
/// Uses `committed_at` whenever present (ignoring newer `updated_at` values
/// caused by comments or label edits), falls back to `updated_at` only when
/// `committed_at` is absent, and breaks ties by higher `pr_number` first.
pub fn compare_revision_newest_first(a: &RevisionTimeKey<'_>, b: &RevisionTimeKey<'_>) -> Ordering {
    let ts_ord = match (a.effective_timestamp(), b.effective_timestamp()) {
        (Some(ta), Some(tb)) => compare_timestamps_desc(ta, tb),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };
    ts_ord.then_with(|| b.pr_number.cmp(&a.pr_number))
}

fn compare_timestamps_desc(a: &str, b: &str) -> Ordering {
    match (parse_rfc3339_utc(a), parse_rfc3339_utc(b)) {
        (Some(pa), Some(pb)) => pb.cmp(&pa),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => b.cmp(a),
    }
}

/// Parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.fff](Z|+HH:MM|-HH:MM)`)
/// into `(unix_seconds_utc, nanoseconds)`.
fn parse_rfc3339_utc(input: &str) -> Option<(i64, u32)> {
    let bytes = input.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    let year = i64::from(parse_digits(bytes.get(0..4)?)?);
    if *bytes.get(4)? != b'-' {
        return None;
    }
    let month = parse_digits(bytes.get(5..7)?)?;
    if *bytes.get(7)? != b'-' {
        return None;
    }
    let day = parse_digits(bytes.get(8..10)?)?;
    let sep = *bytes.get(10)?;
    if sep != b'T' && sep != b't' && sep != b' ' {
        return None;
    }
    let hour = parse_digits(bytes.get(11..13)?)?;
    if *bytes.get(13)? != b':' {
        return None;
    }
    let minute = parse_digits(bytes.get(14..16)?)?;
    if *bytes.get(16)? != b':' {
        return None;
    }
    let second = parse_digits(bytes.get(17..19)?)?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }

    let mut pos = 19;
    let mut nanos = 0_u32;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let mut scale = 100_000_000_u32;
        while let Some(&b) = bytes.get(pos) {
            if !b.is_ascii_digit() {
                break;
            }
            if scale > 0 {
                nanos += u32::from(b - b'0') * scale;
                scale /= 10;
            }
            pos += 1;
        }
        if pos == frac_start {
            return None;
        }
    }

    let tz_offset_secs: i64 = match *bytes.get(pos)? {
        b'Z' | b'z' => {
            if pos + 1 != bytes.len() {
                return None;
            }
            0
        }
        sign @ (b'+' | b'-') => {
            if pos + 6 != bytes.len() || *bytes.get(pos + 3)? != b':' {
                return None;
            }
            let off_h = parse_digits(bytes.get(pos + 1..pos + 3)?)? as i64;
            let off_m = parse_digits(bytes.get(pos + 4..pos + 6)?)? as i64;
            if off_h > 23 || off_m > 59 {
                return None;
            }
            let total = off_h * 3600 + off_m * 60;
            if sign == b'+' { total } else { -total }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let local_secs =
        days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    Some((local_secs - tz_offset_secs, nanos))
}

fn parse_digits(slice: &[u8]) -> Option<u32> {
    if slice.is_empty() {
        return None;
    }
    let mut value = 0_u32;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(value)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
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

/// Days since 1970-01-01 (Howard Hinnant's civil-to-days algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

/// Result of local changed-file discovery for an open change revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangedFilesStatus {
    /// Changed repository-relative paths were computed from the merge base
    /// against trunk.
    Known(Vec<String>),
    /// Changed paths could not be computed (for example, the commit is missing
    /// from the mirror or fetching the PR ref failed). Never treated as
    /// "touches no files".
    Unavailable { reason: String },
}

/// Unsorted open change revision input to [`prepare_repair_candidates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenChangeRevision<R: Copy> {
    pub pr_number: u64,
    pub revision: R,
    /// Revision commit timestamp (preferred for newest-first ordering).
    pub committed_at: Option<String>,
    /// Proposal update timestamp (fallback only when `committed_at` is absent).
    pub updated_at: Option<String>,
    pub changed_files: ChangedFilesStatus,
}

/// A candidate whose changed files could not be computed, recorded explicitly
/// so callers know coverage is incomplete and never emit a false negative.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnevaluatedCandidate<R: Copy> {
    pub pr_number: u64,
    pub revision: R,
    pub reason: String,
}

/// Prepared repair candidates ready for [`find_repair`], along with explicit
/// incomplete-coverage tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedRepairCandidates<R: Copy> {
    /// Evaluated candidates ordered newest-first by revision commit timestamp,
    /// stopping once [`MAX_REPAIR_CANDIDATES`] matching candidates have been
    /// collected.
    pub candidates: Vec<RepairCandidate<R>>,
    /// Candidates whose changed files were unavailable before the 20-match cap
    /// was reached. Non-empty means coverage is incomplete.
    pub unevaluated: Vec<UnevaluatedCandidate<R>>,
    /// Number of matching (`touches_failing_file == true`) candidates included
    /// in `candidates` (at most [`MAX_REPAIR_CANDIDATES`]).
    pub matching_count: usize,
    /// True only when no candidate encountered before the cap had unavailable
    /// changed files.
    pub complete: bool,
}

/// Order open change revisions newest-first by revision commit timestamp
/// (falling back to proposal update time only when commit time is absent),
/// evaluate `touches_failing_file` against normalized repository-relative
/// paths, and stop after [`MAX_REPAIR_CANDIDATES`] (20) matching candidates.
///
/// Revisions with [`ChangedFilesStatus::Unavailable`] are recorded in
/// [`PreparedRepairCandidates::unevaluated`] and mark `complete = false`; they
/// are never treated as `touches_failing_file: false`.
pub fn prepare_repair_candidates<R: Copy, S: AsRef<str>>(
    revisions: &[OpenChangeRevision<R>],
    failing_files: &[S],
) -> PreparedRepairCandidates<R> {
    let mut ordered: Vec<&OpenChangeRevision<R>> = revisions.iter().collect();
    ordered.sort_by(|a, b| {
        let ka = RevisionTimeKey {
            committed_at: a.committed_at.as_deref(),
            updated_at: a.updated_at.as_deref(),
            pr_number: a.pr_number,
        };
        let kb = RevisionTimeKey {
            committed_at: b.committed_at.as_deref(),
            updated_at: b.updated_at.as_deref(),
            pr_number: b.pr_number,
        };
        compare_revision_newest_first(&ka, &kb)
    });

    let mut candidates = Vec::new();
    let mut unevaluated = Vec::new();
    let mut matching_count = 0_usize;

    for rev in ordered {
        if matching_count >= MAX_REPAIR_CANDIDATES {
            break;
        }
        match &rev.changed_files {
            ChangedFilesStatus::Known(paths) => {
                let touches = touches_failing_file(paths, failing_files);
                if touches {
                    matching_count += 1;
                }
                candidates.push(RepairCandidate {
                    pr_number: rev.pr_number,
                    revision: rev.revision,
                    touches_failing_file: touches,
                });
            }
            ChangedFilesStatus::Unavailable { reason } => {
                unevaluated.push(UnevaluatedCandidate {
                    pr_number: rev.pr_number,
                    revision: rev.revision,
                    reason: reason.to_string(),
                });
            }
        }
    }

    let complete = unevaluated.is_empty();
    PreparedRepairCandidates {
        candidates,
        unevaluated,
        matching_count,
        complete,
    }
}

/// Declares whether a landing batch can skip a check that can still fail on trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckSkipRule<'a> {
    pub check_name: &'a str,
    pub skippable_by_batch: bool,
    pub can_fail_on_trunk: bool,
    pub skip_paths: &'a [&'a str],
}

/// Returns true when a landing batch can skip this check while a trunk commit
/// can still fail it.
pub const fn is_check_exposed(rule: &CheckSkipRule<'_>) -> bool {
    rule.skippable_by_batch && rule.can_fail_on_trunk && !rule.skip_paths.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linear_walk_back_for_up_to_16_commits() {
        let len = 10;
        let culprit = 6;
        let res = find_first_bad(len, |i| Some(i >= culprit));
        assert_eq!(res.strategy, SearchStrategy::Linear);
        assert_eq!(res.first_bad_index, Some(culprit));
        assert_eq!(res.probes, 5); // probes 9, 8, 7, 6, 5
    }

    #[test]
    fn bisects_by_halves_past_16_commits() {
        let len = 454;
        let culprit = 312;
        let res = find_first_bad(len, |i| Some(i >= culprit));
        assert_eq!(res.strategy, SearchStrategy::Bisect);
        assert_eq!(res.first_bad_index, Some(culprit));
        assert!(
            res.probes <= 10,
            "expected logarithmic probes, got {}",
            res.probes
        );
    }

    #[test]
    fn picks_5092_1741_revision_and_rejects_1738_revision() {
        let candidates = [
            RepairCandidate {
                pr_number: 5092,
                revision: "17:41",
                touches_failing_file: true,
            },
            RepairCandidate {
                pr_number: 5092,
                revision: "17:38",
                touches_failing_file: true,
            },
            RepairCandidate {
                pr_number: 9999,
                revision: "unrelated",
                touches_failing_file: false,
            },
        ];

        // Only 17:41 passes on the merged tree; 17:38 fails.
        let found = find_repair(&candidates, |c| {
            if c.pr_number == 5092 && c.revision == "17:41" {
                CheckVerdict::Pass
            } else {
                CheckVerdict::Fail
            }
        });
        assert_eq!(
            found,
            RepairOutcome::Found {
                pr_number: 5092,
                revision: "17:41"
            }
        );

        // When only 17:38 is present, it is NOT picked as a repair.
        let only_old = find_repair(&candidates[1..], |_| CheckVerdict::Fail);
        assert_eq!(only_old, RepairOutcome::NoneFound { tested: 1 });
    }

    #[test]
    fn caps_repair_search_at_20_and_never_guesses_on_not_evaluated() {
        let candidates = [RepairCandidate {
            pr_number: 1,
            revision: "r1",
            touches_failing_file: true,
        }; 30];

        let outcome = find_repair(&candidates, |_| CheckVerdict::NotEvaluated);
        assert_eq!(
            outcome,
            RepairOutcome::NoneFound {
                tested: MAX_REPAIR_CANDIDATES
            }
        );
    }

    #[test]
    fn exposure_report_flags_file_size_ratchet() {
        let ratchet = CheckSkipRule {
            check_name: "file-size-ratchet",
            skippable_by_batch: true,
            can_fail_on_trunk: true,
            skip_paths: &["docs/prototypes/", "scripts/experiment-2/"],
        };
        let always_on = CheckSkipRule {
            check_name: "privacy-hygiene-guard",
            skippable_by_batch: false,
            can_fail_on_trunk: true,
            skip_paths: &[],
        };

        assert!(is_check_exposed(&ratchet));
        assert!(!is_check_exposed(&always_on));
    }

    #[test]
    fn breakage_reports_recorded_window_skips() {
        let reports = [
            BreakageReport {
                landing_pr: 4568,
                batch_number: Some(4631),
                check_ran_in_batch: false,
                skipped_check_jobs: 2,
            },
            BreakageReport {
                landing_pr: 4884,
                batch_number: Some(5011),
                check_ran_in_batch: false,
                skipped_check_jobs: 2,
            },
            BreakageReport {
                landing_pr: 4851,
                batch_number: Some(5178),
                check_ran_in_batch: false,
                skipped_check_jobs: 2,
            },
        ];
        let prs: [u64; 3] = [
            reports[0].landing_pr,
            reports[1].landing_pr,
            reports[2].landing_pr,
        ];
        assert_eq!(prs, [4568, 4884, 4851]);
        assert!(
            reports
                .iter()
                .all(|r| !r.check_ran_in_batch && r.skipped_check_jobs == 2)
        );
    }

    #[test]
    fn orders_by_revision_commit_time_even_when_older_pr_has_newer_updated_at() {
        let revisions = [
            OpenChangeRevision {
                pr_number: 101,
                revision: "old-commit-new-comment",
                committed_at: Some(String::from("2025-12-30T17:38:00Z")),
                updated_at: Some(String::from("2025-12-30T19:00:00Z")),
                changed_files: ChangedFilesStatus::Known(alloc::vec![String::from(
                    "docs/prototypes/app.js"
                )]),
            },
            OpenChangeRevision {
                pr_number: 5092,
                revision: "newer-commit",
                committed_at: Some(String::from("2025-12-30T17:41:00Z")),
                updated_at: Some(String::from("2025-12-30T17:41:00Z")),
                changed_files: ChangedFilesStatus::Known(alloc::vec![String::from(
                    "./docs\\prototypes\\app.js"
                )]),
            },
            OpenChangeRevision {
                pr_number: 200,
                revision: "tz-offset-older",
                // 18:30+02:00 == 16:30Z, which is older than 17:38Z.
                committed_at: Some(String::from("2025-12-30T18:30:00+02:00")),
                updated_at: Some(String::from("2025-12-30T20:00:00Z")),
                changed_files: ChangedFilesStatus::Known(alloc::vec![String::from("README.md")]),
            },
            OpenChangeRevision {
                pr_number: 300,
                revision: "fallback-updated-at",
                committed_at: None,
                updated_at: Some(String::from("2025-12-30T17:39:00Z")),
                changed_files: ChangedFilesStatus::Known(alloc::vec![String::from(
                    "docs/prototypes/app.js"
                )]),
            },
        ];

        let prepared = prepare_repair_candidates(&revisions, &["docs/prototypes/app.js"]);
        assert!(prepared.complete);
        assert!(prepared.unevaluated.is_empty());
        assert_eq!(prepared.matching_count, 3);

        let order: Vec<(u64, &str, bool)> = prepared
            .candidates
            .iter()
            .map(|c| (c.pr_number, c.revision, c.touches_failing_file))
            .collect();
        assert_eq!(
            order,
            alloc::vec![
                (5092, "newer-commit", true),
                (300, "fallback-updated-at", true),
                (101, "old-commit-new-comment", true),
                (200, "tz-offset-older", false),
            ]
        );
    }

    #[test]
    fn normalizes_paths_and_preserves_spaces() {
        assert_eq!(
            normalize_repo_path("./docs\\my folder//sub/./file name.txt"),
            "docs/my folder/sub/file name.txt"
        );
        assert_eq!(normalize_repo_path("a/b/../c.rs"), "a/c.rs");
        assert!(touches_failing_file(
            &["./docs/my folder/file name.txt"],
            &["docs\\my folder\\file name.txt"]
        ));
        assert!(!touches_failing_file(
            &["docs/other.txt"],
            &["docs/my folder/file name.txt"]
        ));
    }

    #[test]
    fn reports_unavailable_changed_files_as_incomplete_never_false_negative() {
        let revisions = [
            OpenChangeRevision {
                pr_number: 10,
                revision: "missing-oid",
                committed_at: Some(String::from("2025-12-30T18:00:00Z")),
                updated_at: None,
                changed_files: ChangedFilesStatus::Unavailable {
                    reason: String::from("commit not in mirror"),
                },
            },
            OpenChangeRevision {
                pr_number: 11,
                revision: "known-oid",
                committed_at: Some(String::from("2025-12-30T17:00:00Z")),
                updated_at: None,
                changed_files: ChangedFilesStatus::Known(alloc::vec![String::from("src/lib.rs")]),
            },
        ];

        let prepared = prepare_repair_candidates(&revisions, &["src/lib.rs"]);
        assert!(!prepared.complete);
        assert_eq!(prepared.unevaluated.len(), 1);
        assert_eq!(prepared.unevaluated[0].pr_number, 10);
        assert_eq!(prepared.candidates.len(), 1);
        assert_eq!(prepared.candidates[0].pr_number, 11);
        assert!(prepared.candidates[0].touches_failing_file);
    }

    #[test]
    fn prepare_caps_matching_candidates_at_20() {
        let mut revisions = Vec::new();
        for idx in 0..25_u64 {
            revisions.push(OpenChangeRevision {
                pr_number: 100 + idx,
                revision: idx,
                committed_at: Some(alloc::format!("2025-12-30T17:{:02}:00Z", idx)),
                updated_at: None,
                changed_files: ChangedFilesStatus::Known(alloc::vec![String::from("src/lib.rs")]),
            });
        }

        let prepared = prepare_repair_candidates(&revisions, &["src/lib.rs"]);
        assert!(prepared.complete);
        assert_eq!(prepared.matching_count, MAX_REPAIR_CANDIDATES);
        assert_eq!(prepared.candidates.len(), MAX_REPAIR_CANDIDATES);
        // Newest (idx 24 -> pr 124) should be first.
        assert_eq!(prepared.candidates[0].pr_number, 124);
        assert_eq!(prepared.candidates[19].pr_number, 105);
    }
}
