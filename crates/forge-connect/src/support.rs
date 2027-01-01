//! Shared internal helpers for bounded stale caching, HTTP rate-limit header
//! parsing, and account/repository scope verification across connectors.

use std::collections::VecDeque;

use forge_core::account::AccountId;

use crate::model::{FetchOutcome, parse_rfc3339_ms};

/// Default maximum number of cached snapshots per cache instance.
pub(crate) const DEFAULT_CACHE_CAPACITY: usize = 256;

/// Threshold separating delta-seconds from Unix epoch seconds in `RateLimit-Reset`.
const EPOCH_SECONDS_THRESHOLD: u64 = 1_000_000_000;

/// Bounded multi-entry LRU cache storing complete snapshots and their fetch timestamps.
pub(crate) struct BoundedCache<K, V> {
    max_entries: usize,
    entries: VecDeque<(K, V, i64)>,
}

impl<K: Eq, V> Default for BoundedCache<K, V> {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_CAPACITY)
    }
}

impl<K: Eq, V> BoundedCache<K, V> {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: VecDeque::new(),
        }
    }

    pub(crate) fn get(&self, key: &K) -> Option<(&V, i64)> {
        self.entries
            .iter()
            .rev()
            .find(|(stored, _, _)| stored == key)
            .map(|(_, value, fetched_at_ms)| (value, *fetched_at_ms))
    }

    pub(crate) fn insert(&mut self, key: K, value: V, fetched_at_ms: i64) {
        if self.max_entries == 0 {
            return;
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(stored, _, _)| *stored == key)
        {
            self.entries.remove(pos);
        } else if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back((key, value, fetched_at_ms));
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<(V, i64)> {
        let pos = self
            .entries
            .iter()
            .position(|(stored, _, _)| stored == key)?;
        self.entries
            .remove(pos)
            .map(|(_, value, fetched_at_ms)| (value, fetched_at_ms))
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }
}

impl<K: Eq, V: Clone> BoundedCache<K, V> {
    pub(crate) fn stale_outcome(
        &self,
        key: &K,
        reason: String,
        now_ms: i64,
    ) -> Option<FetchOutcome<V>> {
        let (value, fetched_at_ms) = self.get(key)?;
        Some(FetchOutcome::Stale {
            value: value.clone(),
            age_ms: now_ms.saturating_sub(fetched_at_ms).max(0),
            reason,
        })
    }
}

/// Parsed HTTP rate-limit metadata extracted from response headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RateLimitHeaders {
    pub(crate) retry_after_seconds: Option<u64>,
    pub(crate) reset_at: Option<String>,
    pub(crate) remaining: Option<u32>,
}

impl RateLimitHeaders {
    pub(crate) fn from_parts(
        retry_after_seconds: Option<u64>,
        reset_at: Option<String>,
        remaining: Option<u32>,
    ) -> Self {
        Self {
            retry_after_seconds,
            reset_at,
            remaining,
        }
    }

    /// Resolve a normalized RFC 3339 UTC `reset_at` timestamp, preferring an
    /// explicit parsed timestamp and falling back to `now_ms + retry_after_seconds`.
    pub(crate) fn resolve_reset_at(&self, now_ms: i64) -> Option<String> {
        if let Some(reset_at) = &self.reset_at {
            return Some(reset_at.clone());
        }
        let seconds = self.retry_after_seconds?;
        let delta_ms = i64::try_from(seconds).ok()?.checked_mul(1_000)?;
        let target_ms = now_ms.checked_add(delta_ms)?;
        format_rfc3339_utc_ms(target_ms)
    }
}

/// Parse `Retry-After` (delta seconds or HTTP-date), `RateLimit-Reset` /
/// `X-RateLimit-Reset` (Unix epoch seconds, delta seconds, or RFC 3339), and
/// `RateLimit-Remaining` / `X-RateLimit-Remaining` case-insensitively.
pub(crate) fn parse_rate_limit_headers<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> RateLimitHeaders {
    let mut retry_after_seconds = None;
    let mut retry_after_reset_at = None;
    let mut header_reset_seconds = None;
    let mut header_reset_at = None;
    let mut remaining = None;

    for (raw_name, raw_value) in headers {
        let name = raw_name.trim();
        let value = raw_value.trim();
        if value.is_empty() {
            continue;
        }
        if name.eq_ignore_ascii_case("retry-after") {
            if let Ok(seconds) = value.parse::<u64>() {
                retry_after_seconds = Some(seconds);
            } else if let Some(reset) = parse_http_date_rfc3339(value)
                .or_else(|| parse_rfc3339_ms(value).and_then(format_rfc3339_utc_ms))
            {
                retry_after_reset_at = Some(reset);
            }
        } else if name.eq_ignore_ascii_case("ratelimit-reset")
            || name.eq_ignore_ascii_case("x-ratelimit-reset")
        {
            if let Ok(num) = value.parse::<u64>() {
                if num >= EPOCH_SECONDS_THRESHOLD {
                    if let Ok(epoch_secs) = i64::try_from(num)
                        && let Some(formatted) = format_rfc3339_utc_secs(epoch_secs)
                    {
                        header_reset_at = Some(formatted);
                    }
                } else {
                    header_reset_seconds = Some(num);
                }
            } else if let Some(reset) = parse_rfc3339_ms(value)
                .and_then(format_rfc3339_utc_ms)
                .or_else(|| parse_http_date_rfc3339(value))
            {
                header_reset_at = Some(reset);
            }
        } else if (name.eq_ignore_ascii_case("ratelimit-remaining")
            || name.eq_ignore_ascii_case("x-ratelimit-remaining"))
            && let Ok(rem) = value.parse::<u32>()
        {
            remaining = Some(rem);
        }
    }

    RateLimitHeaders {
        retry_after_seconds: retry_after_seconds.or(header_reset_seconds),
        reset_at: retry_after_reset_at.or(header_reset_at),
        remaining,
    }
}

/// Extract the hostname from a URL or host/authority string (stripping scheme,
/// path, and optional `:port`).
pub(crate) fn extract_host(url_or_host: &str) -> Option<&str> {
    let trimmed = url_or_host.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed.split_once("://").map_or(trimmed, |(_, rest)| rest);
    let authority = without_scheme.split('/').next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        authority.split_once(':').map_or(authority, |(h, _)| h)
    };
    (!host.is_empty()).then_some(host)
}

/// Verify an observed provider user ID against an optional bound account scope.
///
/// Accepts both structured [`AccountId`] values (`provider:instance:user_id`),
/// validating provider, instance host, and user ID, and raw provider user IDs.
pub(crate) fn verify_bound_account(
    bound: Option<&str>,
    expected_provider: &str,
    expected_hosts: &[&str],
    observed_user_id: &str,
) -> bool {
    let Some(bound) = bound else {
        return true;
    };
    if let Some(account) = AccountId::parse(bound) {
        account.provider().eq_ignore_ascii_case(expected_provider)
            && expected_hosts
                .iter()
                .any(|host| account.instance().eq_ignore_ascii_case(host))
            && account.user_id() == observed_user_id
    } else {
        bound == observed_user_id
    }
}

/// Classification of a repository's canonical locator relative to the requested scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepositoryMove {
    pub(crate) repository: String,
    pub(crate) renamed_from: Option<String>,
    pub(crate) transferred_from: Option<String>,
}

/// Classify whether a repository was unchanged, renamed within the same
/// namespace, or transferred across namespaces.
pub(crate) fn classify_repository_move(selected: &str, canonical: &str) -> RepositoryMove {
    if !selected.contains('/') || selected.eq_ignore_ascii_case(canonical) {
        return RepositoryMove {
            repository: canonical.to_owned(),
            renamed_from: None,
            transferred_from: None,
        };
    }
    let transferred = match (selected.rsplit_once('/'), canonical.rsplit_once('/')) {
        (Some((old_ns, _)), Some((new_ns, _))) => !old_ns.eq_ignore_ascii_case(new_ns),
        _ => true,
    };
    RepositoryMove {
        repository: canonical.to_owned(),
        renamed_from: (!transferred).then(|| selected.to_owned()),
        transferred_from: transferred.then(|| selected.to_owned()),
    }
}

/// Format Unix epoch milliseconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_rfc3339_utc_ms(epoch_ms: i64) -> Option<String> {
    let secs = epoch_ms.div_euclid(1_000);
    format_rfc3339_utc_secs(secs)
}

/// Format Unix epoch seconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn format_rfc3339_utc_secs(epoch_secs: i64) -> Option<String> {
    let days = epoch_secs.div_euclid(86_400);
    let secs_of_day = epoch_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Parse an HTTP-date (`IMF-fixdate`, `RFC 850`, or `asctime`) into an RFC 3339 UTC string.
fn parse_http_date_rfc3339(input: &str) -> Option<String> {
    let trimmed = input.trim();
    // IMF-fixdate: "Wed, 21 Oct 2015 07:28:00 GMT"
    if let Some((_, rest)) = trimmed.split_once(',') {
        let parts: Vec<&str> = rest.split_ascii_whitespace().collect();
        if parts.len() == 5 && parts[4].eq_ignore_ascii_case("GMT") {
            let day: u32 = parts[0].parse().ok()?;
            let month = parse_month(parts[1])?;
            let year: i64 = parts[2].parse().ok()?;
            let (hour, minute, second) = parse_hms(parts[3])?;
            return build_rfc3339(year, month, day, hour, minute, second);
        }
        // RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
        if parts.len() == 3 && parts[2].eq_ignore_ascii_case("GMT") {
            let mut date_parts = parts[0].split('-');
            let day: u32 = date_parts.next()?.parse().ok()?;
            let month = parse_month(date_parts.next()?)?;
            let year_2: i64 = date_parts.next()?.parse().ok()?;
            if date_parts.next().is_some() || !(0..=99).contains(&year_2) {
                return None;
            }
            let year = if year_2 >= 70 {
                1900 + year_2
            } else {
                2000 + year_2
            };
            let (hour, minute, second) = parse_hms(parts[1])?;
            return build_rfc3339(year, month, day, hour, minute, second);
        }
        return None;
    }

    // ANSI C asctime: "Sun Nov  6 08:49:37 1994"
    let parts: Vec<&str> = trimmed.split_ascii_whitespace().collect();
    if parts.len() == 5 {
        let month = parse_month(parts[1])?;
        let day: u32 = parts[2].parse().ok()?;
        let (hour, minute, second) = parse_hms(parts[3])?;
        let year: i64 = parts[4].parse().ok()?;
        return build_rfc3339(year, month, day, hour, minute, second);
    }
    None
}

fn parse_month(name: &str) -> Option<u32> {
    if name.eq_ignore_ascii_case("jan") {
        Some(1)
    } else if name.eq_ignore_ascii_case("feb") {
        Some(2)
    } else if name.eq_ignore_ascii_case("mar") {
        Some(3)
    } else if name.eq_ignore_ascii_case("apr") {
        Some(4)
    } else if name.eq_ignore_ascii_case("may") {
        Some(5)
    } else if name.eq_ignore_ascii_case("jun") {
        Some(6)
    } else if name.eq_ignore_ascii_case("jul") {
        Some(7)
    } else if name.eq_ignore_ascii_case("aug") {
        Some(8)
    } else if name.eq_ignore_ascii_case("sep") {
        Some(9)
    } else if name.eq_ignore_ascii_case("oct") {
        Some(10)
    } else if name.eq_ignore_ascii_case("nov") {
        Some(11)
    } else if name.eq_ignore_ascii_case("dec") {
        Some(12)
    } else {
        None
    }
}

fn parse_hms(value: &str) -> Option<(u32, u32, u32)> {
    let mut parts = value.split(':');
    let hour: u32 = parts.next()?.parse().ok()?;
    let minute: u32 = parts.next()?.parse().ok()?;
    let second: u32 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((hour, minute, second.min(59)))
}

fn build_rfc3339(
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
) -> Option<String> {
    if !(0..=9999).contains(&year) || !(1..=12).contains(&month) || day == 0 {
        return None;
    }
    let formatted = format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z");
    // Validate calendar day (including leap years) via existing RFC 3339 parser.
    parse_rfc3339_ms(&formatted)?;
    Some(formatted)
}

/// Howard Hinnant's civil-from-days algorithm (inverse of `days_from_civil`).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_cache_retains_multiple_entries_evicts_lru_and_removes_single_key() {
        let mut cache = BoundedCache::new(2);
        cache.insert("pr-10", "ten", 1_000);
        cache.insert("pr-20", "twenty", 2_000);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&"pr-10"), Some((&"ten", 1_000)));
        assert_eq!(cache.get(&"pr-20"), Some((&"twenty", 2_000)));

        // Updating pr-10 refreshes its recency, so inserting pr-30 evicts pr-20.
        cache.insert("pr-10", "ten-v2", 2_500);
        cache.insert("pr-30", "thirty", 3_000);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(&"pr-10"), Some((&"ten-v2", 2_500)));
        assert_eq!(cache.get(&"pr-20"), None);
        assert_eq!(cache.get(&"pr-30"), Some((&"thirty", 3_000)));

        // Removing one key leaves the other intact.
        assert_eq!(cache.remove(&"pr-10"), Some(("ten-v2", 2_500)));
        assert_eq!(cache.get(&"pr-10"), None);
        assert_eq!(
            cache.stale_outcome(&"pr-30", "offline".to_owned(), 3_450),
            Some(FetchOutcome::Stale {
                value: "thirty",
                age_ms: 450,
                reason: "offline".to_owned(),
            })
        );
    }

    #[test]
    fn parses_rate_limit_headers_case_insensitively() {
        let delta = parse_rate_limit_headers([("retry-after", "17"), ("RateLimit-Remaining", "4")]);
        assert_eq!(delta.retry_after_seconds, Some(17));
        assert_eq!(delta.remaining, Some(4));
        assert_eq!(
            delta.resolve_reset_at(1_000).as_deref(),
            Some("1970-01-01T00:00:18Z")
        );

        let http_date = parse_rate_limit_headers([
            ("RETRY-AFTER", "Wed, 21 Oct 2015 07:28:00 GMT"),
            ("x-ratelimit-remaining", "0"),
        ]);
        assert_eq!(
            http_date.resolve_reset_at(0).as_deref(),
            Some("2015-10-21T07:28:00Z")
        );
        assert_eq!(http_date.remaining, Some(0));

        let epoch = parse_rate_limit_headers([("RateLimit-Reset", "1767225600")]);
        assert_eq!(
            epoch.resolve_reset_at(0).as_deref(),
            Some("2026-01-01T00:00:00Z")
        );

        let reset_delta = parse_rate_limit_headers([("X-RateLimit-Reset", "60")]);
        assert_eq!(reset_delta.retry_after_seconds, Some(60));
        assert_eq!(
            reset_delta.resolve_reset_at(10_000).as_deref(),
            Some("1970-01-01T00:01:10Z")
        );
    }

    #[test]
    fn verifies_structured_account_ids_and_raw_user_ids() {
        assert_eq!(
            extract_host("http://git.internal:8080/gitlab"),
            Some("git.internal")
        );
        assert_eq!(
            extract_host("https://gitlab.example/"),
            Some("gitlab.example")
        );
        assert_eq!(extract_host("dev.azure.com/acme"), Some("dev.azure.com"));

        assert!(verify_bound_account(
            None,
            "gitlab",
            &["gitlab.example"],
            "87"
        ));
        assert!(verify_bound_account(
            Some("87"),
            "gitlab",
            &["gitlab.example"],
            "87"
        ));
        assert!(!verify_bound_account(
            Some("87"),
            "gitlab",
            &["gitlab.example"],
            "99"
        ));
        assert!(verify_bound_account(
            Some("gitlab:gitlab.example:87"),
            "gitlab",
            &["gitlab.example"],
            "87"
        ));
        assert!(!verify_bound_account(
            Some("gitlab:other.example:87"),
            "gitlab",
            &["gitlab.example"],
            "87"
        ));
        assert!(!verify_bound_account(
            Some("github:gitlab.example:87"),
            "gitlab",
            &["gitlab.example"],
            "87"
        ));
    }

    #[test]
    fn classifies_repository_renames_and_transfers() {
        assert_eq!(
            classify_repository_move("example/team/old", "Example/Team/Old"),
            RepositoryMove {
                repository: "Example/Team/Old".to_owned(),
                renamed_from: None,
                transferred_from: None,
            }
        );
        assert_eq!(
            classify_repository_move("example/team/old", "example/team/new"),
            RepositoryMove {
                repository: "example/team/new".to_owned(),
                renamed_from: Some("example/team/old".to_owned()),
                transferred_from: None,
            }
        );
        assert_eq!(
            classify_repository_move("example/team/old", "example/other/new"),
            RepositoryMove {
                repository: "example/other/new".to_owned(),
                renamed_from: None,
                transferred_from: Some("example/team/old".to_owned()),
            }
        );
    }
}
