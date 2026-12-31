//! Read-only Mergify merge-queue connector (live status + history parsing).
//!
//! Works without a Mergify API key by using draft PR / check history and
//! explicitly reporting that live queue state is missing.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::model::{CheckEntry, FetchOutcome, TransportError};

/// Pinned `Mergify-Version` header value sent on every live API request.
pub const DEFAULT_MERGIFY_API_VERSION: &str = "2026-11-16";
/// Required check name used by Mergify to record queue attempts on a PR head.
pub const MERGIFY_CHECK_NAME: &str = "Mergify Merge Queue";
/// Conclusions treated as batch failures.
const FAILURE_CONCLUSIONS: &[&str] = &["FAILURE", "TIMED_OUT", "ACTION_REQUIRED"];

/// Outcome of a single merge-queue batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchOutcome {
    Passed,
    Failed,
    Pending,
    Unknown(String),
}

impl BatchOutcome {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Pending => "pending",
            Self::Unknown(raw) => raw.as_str(),
        }
    }
}

/// Summary of one Mergify merge-queue batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueBatchRecord {
    pub number: Option<u64>,
    pub id: Option<String>,
    pub members: Vec<u64>,
    pub base_commit: Option<String>,
    pub stacked_on: Vec<u64>,
    pub parent_ids: Vec<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub outcome: BatchOutcome,
    pub jobs_ran: Vec<String>,
    pub jobs_failed: Vec<String>,
    pub jobs_skipped: Vec<String>,
}

/// One change's attempt through the merge queue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueAttemptRecord {
    pub pr_number: u64,
    pub entered_at: Option<String>,
    pub left_at: Option<String>,
    /// Mergify's stated reason, stored verbatim (including unknown reasons).
    pub reason_raw: String,
    pub batch_number: Option<u64>,
}

/// Live state returned by `GET /v1/repos/{owner}/{repo}/merge-queue/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveQueueStatus {
    pub paused: bool,
    pub api_version: String,
    pub batches: Vec<QueueBatchRecord>,
}

/// Combined live + history queue snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueSnapshot {
    pub live: Option<LiveQueueStatus>,
    pub live_missing_reason: Option<String>,
    pub is_stale: bool,
    pub live_age_ms: Option<i64>,
    pub history_batches: Vec<QueueBatchRecord>,
    pub attempts: Vec<QueueAttemptRecord>,
    pub fetched_at_ms: i64,
}

impl QueueSnapshot {
    /// Build a queue snapshot from a live status fetch outcome (including
    /// stale outcomes produced by `with_offline_fallback`) and history data.
    pub fn from_live_outcome(
        live_outcome: FetchOutcome<LiveQueueStatus>,
        history_batches: Vec<QueueBatchRecord>,
        attempts: Vec<QueueAttemptRecord>,
        now_ms: i64,
    ) -> Self {
        match live_outcome {
            FetchOutcome::Complete {
                value,
                fetched_at_ms,
            } => Self {
                live: Some(value),
                live_missing_reason: None,
                is_stale: false,
                live_age_ms: Some(now_ms.saturating_sub(fetched_at_ms).max(0)),
                history_batches,
                attempts,
                fetched_at_ms,
            },
            FetchOutcome::Stale {
                value,
                age_ms,
                reason,
            } => Self {
                live: Some(value),
                live_missing_reason: Some(reason),
                is_stale: true,
                live_age_ms: Some(age_ms.max(0)),
                history_batches,
                attempts,
                fetched_at_ms: now_ms,
            },
            FetchOutcome::Partial {
                value,
                reason,
                fetched_at_ms,
            } => Self {
                live: Some(value),
                live_missing_reason: Some(reason),
                is_stale: false,
                live_age_ms: Some(now_ms.saturating_sub(fetched_at_ms).max(0)),
                history_batches,
                attempts,
                fetched_at_ms,
            },
            FetchOutcome::Offline {
                message,
                fetched_at_ms,
            }
            | FetchOutcome::Denied {
                message,
                fetched_at_ms,
            }
            | FetchOutcome::Deleted {
                message,
                fetched_at_ms,
                ..
            }
            | FetchOutcome::RateLimited {
                message,
                fetched_at_ms,
                ..
            } => Self {
                live: None,
                live_missing_reason: Some(message),
                is_stale: false,
                live_age_ms: None,
                history_batches,
                attempts,
                fetched_at_ms,
            },
            FetchOutcome::Empty { fetched_at_ms } => Self {
                live: None,
                live_missing_reason: Some("live queue status is empty".to_owned()),
                is_stale: false,
                live_age_ms: None,
                history_batches,
                attempts,
                fetched_at_ms,
            },
        }
    }
}

/// Minimal read-only HTTP transport for Mergify API calls.
///
/// The implementation injects a key scoped to `merge_queue: read` and passes
/// the pinned `Mergify-Version` header. Supremal never logs or stores the key.
pub trait MergifyHttpTransport {
    fn get(&mut self, url: &str, mergify_version: &str) -> Result<String, TransportError>;
}

/// Read-only Mergify connector.
pub struct MergifyConnector<T: MergifyHttpTransport> {
    transport: Option<T>,
    api_version: String,
}

impl<T: MergifyHttpTransport> MergifyConnector<T> {
    /// Construct a connector with an HTTP transport (key scoped to `merge_queue: read`).
    pub fn with_transport(transport: T) -> Self {
        Self {
            transport: Some(transport),
            api_version: DEFAULT_MERGIFY_API_VERSION.to_owned(),
        }
    }

    /// Construct a history-only connector with no Mergify API key.
    pub fn history_only() -> Self {
        Self {
            transport: None,
            api_version: DEFAULT_MERGIFY_API_VERSION.to_owned(),
        }
    }

    pub fn api_version(&self) -> &str {
        &self.api_version
    }

    /// Fetch live queue state from `GET /v1/repos/{owner}/{repo}/merge-queue/status`.
    pub fn fetch_live_status(
        &mut self,
        owner: &str,
        repo: &str,
        now_ms: i64,
    ) -> FetchOutcome<LiveQueueStatus> {
        let Some(ref mut transport) = self.transport else {
            return FetchOutcome::Denied {
                message: "live state is missing: no Mergify API key configured (merge_queue: read)"
                    .to_owned(),
                fetched_at_ms: now_ms,
            };
        };

        let url = format!("https://api.mergify.com/v1/repos/{owner}/{repo}/merge-queue/status");
        let raw = match transport.get(&url, &self.api_version) {
            Ok(raw) => raw,
            Err(TransportError::Offline(msg)) => {
                return FetchOutcome::Offline {
                    message: msg,
                    fetched_at_ms: now_ms,
                };
            }
            Err(TransportError::Failed(msg)) => {
                return FetchOutcome::Denied {
                    message: msg,
                    fetched_at_ms: now_ms,
                };
            }
        };

        match parse_live_status_json(&raw, &self.api_version) {
            Ok(status) => FetchOutcome::Complete {
                value: status,
                fetched_at_ms: now_ms,
            },
            Err(reason) => FetchOutcome::Denied {
                message: reason,
                fetched_at_ms: now_ms,
            },
        }
    }

    /// Build a snapshot from history alone when no Mergify key is configured.
    pub fn snapshot_from_history(
        &self,
        history_batches: Vec<QueueBatchRecord>,
        attempts: Vec<QueueAttemptRecord>,
        now_ms: i64,
    ) -> QueueSnapshot {
        QueueSnapshot {
            live: None,
            live_missing_reason: Some(
                "live state is missing: no Mergify API key configured".to_owned(),
            ),
            is_stale: false,
            live_age_ms: None,
            history_batches,
            attempts,
            fetched_at_ms: now_ms,
        }
    }
}

/// Parse member PR numbers and stacked-on batch/PR numbers from a Mergify draft
/// PR title (e.g. `"merge queue: embarking #4568, #4493 stacked on #4600"`).
pub fn parse_batch_members_and_stack(title: &str) -> (Vec<u64>, Vec<u64>) {
    let lower = title.to_ascii_lowercase();
    let (members_part, stack_part) = match lower.find("stacked") {
        Some(idx) => (&title[..idx], Some(&title[idx..])),
        None => (title, None),
    };
    let after_colon = members_part
        .split_once(':')
        .map_or(members_part, |(_, rest)| rest);
    let members = extract_pr_numbers(after_colon);
    let stacked = stack_part.map_or_else(Vec::new, extract_pr_numbers);
    (members, stacked)
}

fn extract_pr_numbers(text: &str) -> Vec<u64> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#' {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i > start
                && let Ok(num) = text[start..i].parse::<u64>()
            {
                out.push(num);
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Classify a batch's check runs into ran, failed, skipped, and overall outcome.
pub fn classify_batch_jobs(
    checks: &[CheckEntry],
) -> (Vec<String>, Vec<String>, Vec<String>, BatchOutcome) {
    let mut ran = Vec::new();
    let mut failed = Vec::new();
    let mut skipped = Vec::new();
    let mut has_pending = false;

    for check in checks {
        if check.name.starts_with("Mergify") {
            continue;
        }
        match check.conclusion.as_deref() {
            Some("SKIPPED") => skipped.push(check.name.clone()),
            Some("SUCCESS") | Some("NEUTRAL") => ran.push(check.name.clone()),
            Some(c) if FAILURE_CONCLUSIONS.contains(&c) => {
                ran.push(check.name.clone());
                failed.push(check.name.clone());
            }
            None => has_pending = true,
            Some(_) => ran.push(check.name.clone()),
        }
    }

    let outcome = if !failed.is_empty() {
        BatchOutcome::Failed
    } else if has_pending || (ran.is_empty() && skipped.is_empty()) {
        BatchOutcome::Pending
    } else {
        BatchOutcome::Passed
    };
    (ran, failed, skipped, outcome)
}

/// Extract a queue attempt record from a `Mergify Merge Queue` check entry,
/// preserving Mergify's stated reason verbatim (including unknown reasons).
pub fn parse_attempt_from_check(
    pr_number: u64,
    check: &CheckEntry,
    batch_number: Option<u64>,
) -> Option<QueueAttemptRecord> {
    if check.name != MERGIFY_CHECK_NAME {
        return None;
    }
    let reason_raw = check
        .title
        .as_deref()
        .or(check.conclusion.as_deref())
        .unwrap_or("unknown")
        .to_owned();
    Some(QueueAttemptRecord {
        pr_number,
        entered_at: check.started_at.clone(),
        left_at: check.completed_at.clone(),
        reason_raw,
        batch_number,
    })
}

/// Count dequeue reasons verbatim, preserving unfamiliar reasons as their own key.
pub fn summarize_dequeue_reasons(attempts: &[QueueAttemptRecord]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for attempt in attempts {
        *counts.entry(attempt.reason_raw.clone()).or_insert(0) += 1;
    }
    counts
}

/// Parse Mergify's `/v1/repos/{owner}/{repo}/merge-queue/status` JSON payload.
pub fn parse_live_status_json(raw: &str, api_version: &str) -> Result<LiveQueueStatus, String> {
    let root: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Mergify status JSON: {e}"))?;
    let paused = root
        .get("pause")
        .and_then(|p| p.get("paused"))
        .and_then(Value::as_bool)
        .or_else(|| root.get("paused").and_then(Value::as_bool))
        .unwrap_or(false);

    let mut batches = Vec::new();
    if let Some(items) = root.get("batches").and_then(Value::as_array) {
        for item in items {
            let number = item
                .get("id")
                .and_then(Value::as_u64)
                .or_else(|| item.get("number").and_then(Value::as_u64));
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let parents = item["parent_ids"].as_array().into_iter().flatten();
            let stacked_on = parents.clone().filter_map(Value::as_u64).collect();
            let parent_ids = parents
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect();
            let members = item
                .get("pull_requests")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|p| p.get("number").and_then(Value::as_u64))
                        .collect()
                })
                .unwrap_or_default();
            let base_commit = item
                .get("base_sha")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let status = &item["status"];
            let status_raw = status
                .as_str()
                .or_else(|| status["code"].as_str())
                .unwrap_or("pending");
            let outcome = match status_raw {
                "passed" | "merged" | "success" => BatchOutcome::Passed,
                "failed" | "failure" => BatchOutcome::Failed,
                "pending" | "queued" | "running" => BatchOutcome::Pending,
                other => BatchOutcome::Unknown(other.to_owned()),
            };
            batches.push(QueueBatchRecord {
                number,
                id,
                members,
                base_commit,
                stacked_on,
                parent_ids,
                started_at: item
                    .get("started_at")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                ended_at: item
                    .get("ended_at")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                outcome,
                jobs_ran: Vec::new(),
                jobs_failed: Vec::new(),
                jobs_skipped: Vec::new(),
            });
        }
    }

    Ok(LiveQueueStatus {
        paused,
        api_version: api_version.to_owned(),
        batches,
    })
}
