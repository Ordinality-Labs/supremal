//! Mergify merge-queue connector (live status, history, and scoped pause writes).
//!
//! Works without a Mergify API key by using draft PR / check history and
//! explicitly reporting that live queue state is missing.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use forge_core::action::ActionKind;
use serde_json::Value;

use crate::action::Dispatch;
use crate::ci_evidence::{CommitObject, TestedCandidate, is_oid};
use crate::contract::{
    ActionResult, CapabilityEntry, CapabilityKind, CapabilityReport, CapabilitySupport,
    ChangedPage, Connector, ConnectorAction, ConnectorIdentity, ConnectorRecord, ConnectorScope,
    ListChangedRequest, RecordRef, denied_read, repository_parts, unsupported_action,
    valid_identifier,
};
use crate::model::{CheckEntry, FetchOutcome, TransportError};

/// Pinned `Mergify-Version` header value sent on every live API request.
pub const DEFAULT_MERGIFY_API_VERSION: &str = "2026-11-16";
/// Required check name used by Mergify to record queue attempts on a PR head.
pub const MERGIFY_CHECK_NAME: &str = "Mergify Merge Queue";
/// Conclusions treated as batch failures.
const FAILURE_CONCLUSIONS: &[&str] = &["FAILURE", "TIMED_OUT", "ACTION_REQUIRED"];

/// Resolve a job on Mergify's batch draft or GitHub's test merge of that draft.
/// The draft SHA and base must come from the batch snapshot for this run.
pub fn resolve_batch_candidate(
    batch_draft_sha: Option<&str>,
    batch_base_sha: Option<&str>,
    checkout_sha: &str,
    object: Option<&CommitObject>,
) -> TestedCandidate {
    let batch_draft_sha = batch_draft_sha.filter(|oid| is_oid(oid));
    if batch_draft_sha == Some(checkout_sha) {
        return TestedCandidate::resolve(batch_draft_sha, batch_base_sha, object);
    }
    let Some(object) = object.filter(|object| object.oid == checkout_sha) else {
        return TestedCandidate::default();
    };
    match object.parents.as_slice() {
        [base, draft]
            if Some(draft.as_str()) == batch_draft_sha
                && batch_base_sha.is_none_or(|expected| expected == base) =>
        {
            TestedCandidate::resolve(Some(checkout_sha), Some(base), Some(object))
        }
        _ => TestedCandidate::default(),
    }
}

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
    pub history_batches: Vec<QueueBatchRecord>,
    pub attempts: Vec<QueueAttemptRecord>,
    pub fetched_at_ms: i64,
}

/// Structured HTTP response from a Mergify read endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergifyHttpResponse {
    pub status: u16,
    pub body: String,
    pub headers: BTreeMap<String, String>,
    pub retry_after_seconds: Option<u64>,
}

impl MergifyHttpResponse {
    /// Construct a 200 OK response with no extra headers.
    pub fn ok(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            body: body.into(),
            headers: BTreeMap::new(),
            retry_after_seconds: None,
        }
    }

    pub(crate) fn retry_after(&self) -> Option<u64> {
        self.retry_after_seconds.or_else(|| {
            self.headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
                .and_then(|(_, v)| v.trim().parse().ok())
        })
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Minimal read-only HTTP transport for Mergify API calls.
///
/// The implementation injects a key scoped to `merge_queue: read` and passes
/// the pinned `Mergify-Version` header. Supremal never logs or stores the key.
pub trait MergifyHttpTransport {
    fn get(
        &mut self,
        url: &str,
        mergify_version: &str,
    ) -> Result<MergifyHttpResponse, TransportError>;
}

pub const QUEUE_PAUSE_API_VERSION: &str = "2026-11-20";

/// Separate write transport, using an application key with only `merge_queue_pause: write`.
pub trait MergifyQueuePauseTransport {
    fn put_pause(
        &mut self,
        url: &str,
        version: &str,
        body: &Value,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError>;
    fn delete_pause(
        &mut self,
        url: &str,
        version: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError>;
}

pub struct CurlMergifyQueuePauseTransport {
    application_key: String,
}

impl CurlMergifyQueuePauseTransport {
    pub fn new(application_key: String) -> Result<Self, TransportError> {
        if !valid_application_key(&application_key) {
            return Err(TransportError::Failed(
                "invalid Mergify application key".to_owned(),
            ));
        }
        Ok(Self { application_key })
    }

    fn send(
        &self,
        method: &str,
        url: &str,
        version: &str,
        body: Option<&Value>,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let child = dispatch.start(|| {
            start_queue_request(method, url, version, body, &self.application_key, "30")
        })?;
        let (status, stdout) = dispatch.wait_for_child(child)?;
        queue_response(method, status, stdout)
    }
}

fn valid_application_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
}

/// Allowlist of non-secret HTTP response headers preserved when recording
/// or reading Mergify status responses.
const SAFE_MERGIFY_HEADERS: &[&str] = &[
    "content-type",
    "date",
    "mergify-version",
    "retry-after",
    "x-ratelimit-limit",
    "x-ratelimit-remaining",
    "x-ratelimit-reset",
];

pub(crate) fn record_live_status(
    key: &str,
    owner: &str,
    repo: &str,
) -> Result<MergifyHttpResponse, TransportError> {
    if !valid_application_key(key) {
        return Err(TransportError::Failed(
            "invalid Mergify application key".to_owned(),
        ));
    }
    let output = start_status_request(
        &live_status_url(owner, repo),
        DEFAULT_MERGIFY_API_VERSION,
        key,
        "30",
    )?
    .wait_with_output()
    .map_err(|_| TransportError::Offline("Mergify status read unavailable".to_owned()))?;
    if !output.status.success() {
        return Err(match output.status.code() {
            Some(5 | 6 | 7 | 28 | 52 | 55 | 56) => {
                TransportError::Offline("Mergify could not be reached".to_owned())
            }
            _ => TransportError::Failed("Mergify status request failed".to_owned()),
        });
    }
    parse_mergify_http_response(&output.stdout)
}

fn start_status_request(
    url: &str,
    version: &str,
    key: &str,
    timeout: &str,
) -> Result<std::process::Child, TransportError> {
    let mut command = Command::new("curl");
    command
        .args([
            "--disable",
            "--silent",
            "--globoff",
            "--connect-timeout",
            "5",
            "--max-time",
            timeout,
            "--proto",
            "=https",
            "--include",
            "--suppress-connect-headers",
            "--request",
            "GET",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let config = format!(
        "url = {}\nheader = {}\nheader = {}\n",
        serde_json::json!(url),
        serde_json::json!(format!("Authorization: Bearer {key}")),
        serde_json::json!(format!("Mergify-Version: {version}")),
    );
    let mut child = command
        .spawn()
        .map_err(|_| TransportError::Offline("could not invoke curl for Mergify".to_owned()))?;
    if child
        .stdin
        .take()
        .expect("piped curl stdin")
        .write_all(config.as_bytes())
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(TransportError::Failed(
            "could not configure Mergify status request".to_owned(),
        ));
    }
    Ok(child)
}

pub(crate) fn parse_mergify_http_response(
    bytes: &[u8],
) -> Result<MergifyHttpResponse, TransportError> {
    let mut response = std::str::from_utf8(bytes)
        .map_err(|_| TransportError::Failed("Mergify status response was not UTF-8".to_owned()))?;
    while let Some((header_block, body)) = response.split_once("\r\n\r\n") {
        let mut lines = header_block.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| {
                let mut parts = line.split_ascii_whitespace();
                parts.next()?.starts_with("HTTP/").then_some(())?;
                parts
                    .next()?
                    .parse::<u16>()
                    .ok()
                    .filter(|code| (100..600).contains(code))
            })
            .ok_or_else(|| {
                TransportError::Failed("Mergify status response missing HTTP status".to_owned())
            })?;
        if status < 200 {
            response = body;
            continue;
        }
        let mut headers = BTreeMap::new();
        let mut retry_after_seconds = None;
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            let lower = name.trim().to_ascii_lowercase();
            let trimmed = value.trim();
            if SAFE_MERGIFY_HEADERS.contains(&lower.as_str()) {
                if lower == "retry-after" {
                    retry_after_seconds = trimmed.parse::<u64>().ok();
                }
                headers.insert(lower, trimmed.to_owned());
            }
        }
        return Ok(MergifyHttpResponse {
            status,
            body: body.to_owned(),
            headers,
            retry_after_seconds,
        });
    }
    Err(TransportError::Failed(
        "Mergify status response missing HTTP headers".to_owned(),
    ))
}

pub(crate) fn read_configured_queue_pause(repository: &str) -> Result<HostPause, TransportError> {
    let key = std::env::var("SUP_MERGIFY_READ_KEY")
        .map_err(|_| TransportError::Offline("Mergify read key not configured".to_owned()))?;
    let credential = CurlMergifyQueuePauseTransport::new(key)?;
    let url = format!("https://api.mergify.com/v1/repos/{repository}/merge-queue/pause");
    let response = start_queue_request(
        "GET",
        &url,
        QUEUE_PAUSE_API_VERSION,
        None,
        &credential.application_key,
        "2",
    )?
    .wait_with_output()
    .map_err(|_| TransportError::Offline("Mergify pause read unavailable".to_owned()))?;
    parse_queue_pause(&queue_response("GET", response.status, response.stdout)?)
}

fn start_queue_request(
    method: &str,
    url: &str,
    version: &str,
    body: Option<&Value>,
    key: &str,
    timeout: &str,
) -> Result<std::process::Child, TransportError> {
    let mut command = Command::new("curl");
    command
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--max-time",
            timeout,
            "--proto",
            "=https",
            "--request",
            method,
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut config = format!(
        "url = {}\nheader = {}\nheader = {}\n",
        serde_json::json!(url),
        serde_json::json!(format!("Authorization: Bearer {key}")),
        serde_json::json!(format!("Mergify-Version: {version}")),
    );
    if let Some(body) = body {
        config.push_str(&format!(
            "header = \"Content-Type: application/json\"\ndata-binary = {}\n",
            serde_json::json!(body.to_string()),
        ));
    }
    let mut child = command
        .spawn()
        .map_err(|_| TransportError::Offline("could not invoke curl for Mergify".to_owned()))?;
    if child
        .stdin
        .take()
        .expect("piped curl stdin")
        .write_all(config.as_bytes())
        .is_err()
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err(queue_response_unconfirmed(method));
    }
    Ok(child)
}

fn queue_response(
    method: &str,
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
) -> Result<String, TransportError> {
    if !status.success() {
        return Err(queue_response_unconfirmed(method));
    }
    String::from_utf8(stdout).map_err(|_| queue_response_unconfirmed(method))
}

fn queue_response_unconfirmed(method: &str) -> TransportError {
    TransportError::Failed(format!("Mergify {method} pause response unconfirmed"))
}

impl MergifyQueuePauseTransport for CurlMergifyQueuePauseTransport {
    fn put_pause(
        &mut self,
        url: &str,
        version: &str,
        body: &Value,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.send("PUT", url, version, Some(body), dispatch)
    }

    fn delete_pause(
        &mut self,
        url: &str,
        version: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        self.send("DELETE", url, version, None, dispatch)
            .map(|_| ())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HostPause {
    Open,
    Paused {
        reason: Option<String>,
        paused_at: Option<String>,
    },
}

pub(crate) fn parse_queue_pause(raw: &str) -> Result<HostPause, TransportError> {
    let invalid = || TransportError::Failed("invalid Mergify pause response".to_owned());
    let value: Value = serde_json::from_str(raw).map_err(|_| invalid())?;
    match value.get("paused").and_then(Value::as_bool) {
        Some(false) => Ok(HostPause::Open),
        Some(true) => Ok(HostPause::Paused {
            reason: value
                .get("reason")
                .and_then(Value::as_str)
                .map(str::to_owned),
            paused_at: value
                .get("paused_at")
                .and_then(Value::as_str)
                .filter(|at| !at.is_empty())
                .map(str::to_owned),
        }),
        None => Err(invalid()),
    }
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
        let target = format!("{owner}/{repo}");
        let root = match self.read_status_json(owner, repo, &target, now_ms) {
            Ok(root) => root,
            Err(outcome) => return outcome,
        };
        let (status, complete) = parse_live_status_value(&root, &self.api_version);
        if !complete {
            return FetchOutcome::Partial {
                value: status,
                reason: "Mergify snapshot is missing valid batch data".to_owned(),
                fetched_at_ms: now_ms,
            };
        }
        if status.batches.is_empty() && !status.paused {
            return FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            };
        }
        FetchOutcome::Complete {
            value: status,
            fetched_at_ms: now_ms,
        }
    }

    fn get_live_status(&mut self, owner: &str, repo: &str) -> Result<MergifyHttpResponse, String> {
        let Some(ref mut transport) = self.transport else {
            return Err(
                "live state is missing: no Mergify API key configured (merge_queue: read)"
                    .to_owned(),
            );
        };
        let url = live_status_url(owner, repo);
        transport
            .get(&url, &self.api_version)
            .map_err(|error| match error {
                TransportError::Offline(message) => format!("offline: {message}"),
                TransportError::Failed(message) => message,
            })
    }

    fn read_status_json<R>(
        &mut self,
        owner: &str,
        repo: &str,
        target: &str,
        now_ms: i64,
    ) -> Result<Value, FetchOutcome<R>> {
        let response = self
            .get_live_status(owner, repo)
            .map_err(|reason| denied_read(reason, now_ms))?;
        let parsed = serde_json::from_str::<Value>(&response.body);
        let body_message = parsed
            .as_ref()
            .ok()
            .and_then(|value| {
                value
                    .get("message")
                    .or_else(|| value.get("detail"))
                    .and_then(Value::as_str)
            })
            .map(ToOwned::to_owned);
        match response.status {
            200..=299 => {
                let root = parsed.map_err(|error| {
                    denied_read(format!("invalid Mergify status JSON: {error}"), now_ms)
                })?;
                if !root.is_object() {
                    return Err(denied_read(
                        "invalid Mergify status response: expected an object",
                        now_ms,
                    ));
                }
                if root["batches"].is_null()
                    && let Some(message) = root["message"].as_str()
                {
                    return Err(denied_read(message, now_ms));
                }
                Ok(root)
            }
            401 | 403 => Err(denied_read(
                body_message
                    .unwrap_or_else(|| format!("Mergify API returned HTTP {}", response.status)),
                now_ms,
            )),
            404 => Err(FetchOutcome::Deleted {
                target: target.to_owned(),
                message: body_message
                    .unwrap_or_else(|| "Mergify repository or merge queue not found".to_owned()),
                fetched_at_ms: now_ms,
            }),
            429 => {
                let remaining = response
                    .header("x-ratelimit-remaining")
                    .and_then(|v| v.parse::<u32>().ok())
                    .unwrap_or(0);
                let reset_at = response
                    .header("x-ratelimit-reset")
                    .map(ToOwned::to_owned)
                    .or_else(|| {
                        parsed
                            .as_ref()
                            .ok()
                            .and_then(|value| value.get("reset_at"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                    });
                let message = match (body_message, response.retry_after()) {
                    (Some(msg), Some(seconds)) => format!("{msg} (retry after {seconds}s)"),
                    (Some(msg), None) => msg,
                    (None, Some(seconds)) => {
                        format!("Mergify rate limited the request; retry after {seconds}s")
                    }
                    (None, None) => "Mergify rate limited the request".to_owned(),
                };
                Err(FetchOutcome::RateLimited {
                    remaining,
                    reset_at,
                    message,
                    fetched_at_ms: now_ms,
                })
            }
            status => Err(denied_read(
                body_message.unwrap_or_else(|| format!("Mergify API returned HTTP {status}")),
                now_ms,
            )),
        }
    }

    fn contract_status<R>(
        &mut self,
        scope: &ConnectorScope,
        now_ms: i64,
    ) -> Result<Value, FetchOutcome<R>> {
        let Some((owner, repo)) = mergify_repository(scope) else {
            return Err(denied_read(
                "Mergify requires an api.mergify.com owner/repository scope",
                now_ms,
            ));
        };
        let target = scope
            .repository
            .clone()
            .unwrap_or_else(|| format!("{owner}/{repo}"));
        self.read_status_json(owner, repo, &target, now_ms)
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
            history_batches,
            attempts,
            fetched_at_ms: now_ms,
        }
    }
}

pub(crate) fn live_status_url(owner: &str, repo: &str) -> String {
    format!("https://api.mergify.com/v1/repos/{owner}/{repo}/merge-queue/status")
}

pub(crate) fn mergify_repository(scope: &ConnectorScope) -> Option<(&str, &str)> {
    if scope.host.eq_ignore_ascii_case("api.mergify.com") {
        repository_parts(scope)
    } else {
        None
    }
}

impl<T: MergifyHttpTransport> Connector for MergifyConnector<T> {
    fn id(&self) -> &str {
        "mergify"
    }

    fn identify(&mut self, scope: &ConnectorScope, now_ms: i64) -> FetchOutcome<ConnectorIdentity> {
        let raw_provider = match self.contract_status(scope, now_ms) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        };
        if !raw_provider["batches"].is_array() {
            return denied_read("Mergify did not return a live queue snapshot", now_ms);
        }
        // The status endpoint identifies a repository queue, not the key holder.
        let repository = scope.repository.clone().unwrap_or_default();
        FetchOutcome::Complete {
            value: ConnectorIdentity {
                provider_id: repository.clone(),
                name: Some(repository),
                raw_provider,
            },
            fetched_at_ms: now_ms,
        }
    }

    fn list_changed(
        &mut self,
        scope: &ConnectorScope,
        request: &ListChangedRequest,
        now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        if request.cursor.is_some() {
            return denied_read(
                "the Mergify live queue endpoint does not accept a page cursor",
                now_ms,
            );
        }
        let root = match self.contract_status(scope, now_ms) {
            Ok(value) => value,
            Err(outcome) => return outcome,
        };
        let nodes = root["batches"].as_array();
        let records: Vec<_> = nodes
            .into_iter()
            .flatten()
            .filter_map(|item| contract_batch(item, scope))
            .collect();
        let complete = nodes.is_some_and(|items| records.len() == items.len());
        let value = ChangedPage {
            records,
            complete,
            next_cursor: None,
        };
        if complete {
            FetchOutcome::Complete {
                value,
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Partial {
                value,
                reason: "Mergify snapshot is missing valid batch data".to_owned(),
                fetched_at_ms: now_ms,
            }
        }
    }

    fn read_one(
        &mut self,
        scope: &ConnectorScope,
        target: &RecordRef,
        now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        if !valid_identifier(&target.provider_id) {
            return denied_read("invalid Mergify batch ID", now_ms);
        }
        match self.list_changed(scope, &ListChangedRequest::default(), now_ms) {
            FetchOutcome::Complete {
                value,
                fetched_at_ms,
            } => value
                .records
                .into_iter()
                .find(|record| record.provider_id == target.provider_id)
                .map_or(FetchOutcome::Empty { fetched_at_ms }, |value| {
                    FetchOutcome::Complete {
                        value,
                        fetched_at_ms,
                    }
                }),
            FetchOutcome::Partial {
                value,
                reason,
                fetched_at_ms,
            } => {
                match value
                    .records
                    .into_iter()
                    .find(|record| record.provider_id == target.provider_id)
                {
                    Some(value) => FetchOutcome::Partial {
                        value,
                        reason,
                        fetched_at_ms,
                    },
                    None => denied_read(reason, fetched_at_ms),
                }
            }
            FetchOutcome::Denied {
                message,
                fetched_at_ms,
            } => denied_read(message, fetched_at_ms),
            FetchOutcome::Deleted {
                target,
                message,
                fetched_at_ms,
            } => FetchOutcome::Deleted {
                target,
                message,
                fetched_at_ms,
            },
            FetchOutcome::RateLimited {
                remaining,
                reset_at,
                message,
                fetched_at_ms,
            } => FetchOutcome::RateLimited {
                remaining,
                reset_at,
                message,
                fetched_at_ms,
            },
            _ => denied_read("Mergify live queue snapshot unavailable", now_ms),
        }
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        use CapabilityKind::{
            Act, Checks, DiffAndEdit, InlineComments, MergeQueue, ReadChanges, Reviews,
        };
        use CapabilitySupport::{Delegated, Native, Unsupported};
        let scoped = mergify_repository(scope).is_some();
        let live = scoped && self.transport.is_some();
        let read_support = if live { Native } else { Unsupported };
        let read_reason = if !scoped {
            "an api.mergify.com owner/repository scope is required"
        } else if live {
            "live merge queue status via the Mergify API"
        } else {
            "live queue state is unavailable without a Mergify API key"
        };
        let reads: &[_] = if scoped && !live {
            &["merge_queue: read"]
        } else {
            &[]
        };
        let writes: &[_] = if scoped {
            &["merge_queue_pause: write"]
        } else {
            &[]
        };
        CapabilityReport {
            scope: scope.clone(),
            entries: [
                (ReadChanges, read_support, read_reason, reads),
                (MergeQueue, read_support, read_reason, reads),
                (
                    Checks,
                    Delegated,
                    "merge queue check history comes from the GitHub connector",
                    &[],
                ),
                (
                    Reviews,
                    Unsupported,
                    "Mergify does not provide reviews",
                    &[],
                ),
                (
                    InlineComments,
                    Unsupported,
                    "Mergify does not provide inline comments",
                    &[],
                ),
                (
                    DiffAndEdit,
                    Unsupported,
                    "Mergify does not provide diff or edit access",
                    &[],
                ),
                (
                    Act(ActionKind::PauseQueue),
                    Unsupported,
                    "pausing requires a separate queue write transport",
                    writes,
                ),
                (
                    Act(ActionKind::ResumeQueue),
                    Unsupported,
                    "resuming requires a separate queue write transport",
                    writes,
                ),
            ]
            .into_iter()
            .map(|(capability, support, reason, missing)| CapabilityEntry {
                capability,
                support: if scoped { support } else { Unsupported },
                reason: if scoped { reason } else { read_reason }.to_owned(),
                missing_permissions: missing
                    .iter()
                    .map(|permission| (*permission).to_owned())
                    .collect(),
            })
            .collect(),
        }
    }

    fn act(&mut self, scope: &ConnectorScope, action: &ConnectorAction) -> ActionResult {
        unsupported_action(&self.capabilities(scope), action)
    }
}

fn contract_batch(item: &Value, scope: &ConnectorScope) -> Option<ConnectorRecord> {
    let id = &item["id"];
    let number = id.as_u64().or_else(|| item["number"].as_u64());
    let provider_id = match id.as_str() {
        Some(id) if valid_identifier(id) => id.to_owned(),
        Some(_) => return None,
        None if id.is_number() || id.is_null() => number?.to_string(),
        None => return None,
    };
    let state = item["status"]
        .as_str()
        .or_else(|| item["status"]["code"].as_str());
    Some(ConnectorRecord {
        provider_id,
        kind: "queue_batch".to_owned(),
        number,
        title: item["title"].as_str().map(ToOwned::to_owned),
        state: state.map(ToOwned::to_owned),
        url: item["url"].as_str().map(ToOwned::to_owned),
        updated_at: item["updated_at"].as_str().map(ToOwned::to_owned),
        repository: scope.repository.clone(),
        renamed_from: None,
        transferred_from: None,
        raw_provider: item.clone(),
    })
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
    let (status, _) = parse_live_status_value(&root, api_version);
    Ok(status)
}

fn parse_live_status_value(root: &Value, api_version: &str) -> (LiveQueueStatus, bool) {
    let paused = root
        .get("pause")
        .and_then(|p| p.get("paused"))
        .and_then(Value::as_bool)
        .or_else(|| root.get("paused").and_then(Value::as_bool))
        .unwrap_or(false);

    let mut batches = Vec::new();
    let mut complete = false;
    if let Some(items) = root.get("batches").and_then(Value::as_array) {
        complete = true;
        for item in items {
            if !item.is_object() {
                complete = false;
                continue;
            }
            let number = item
                .get("id")
                .and_then(Value::as_u64)
                .or_else(|| item.get("number").and_then(Value::as_u64));
            let id = item
                .get("id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            if number.is_none() && id.is_none() {
                complete = false;
            }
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

    (
        LiveQueueStatus {
            paused,
            api_version: api_version.to_owned(),
            batches,
        },
        complete,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mergify_http_responses_including_4xx_and_strips_sensitive_headers() {
        let raw = concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 429\r\n",
            "Content-Type: application/json\r\n",
            "Retry-After: 45\r\n",
            "X-RateLimit-Remaining: 0\r\n",
            "X-RateLimit-Reset: 2026-12-31T04:00:00Z\r\n",
            "Set-Cookie: session=opaque\r\n",
            "Authorization: Bearer opaque\r\n",
            "X-API-Key: opaque\r\n",
            "\r\n",
            r#"{"message":"API rate limit exceeded"}"#
        );
        let response = parse_mergify_http_response(raw.as_bytes()).unwrap();
        assert_eq!(response.status, 429);
        assert_eq!(response.retry_after_seconds, Some(45));
        assert_eq!(response.header("retry-after"), Some("45"));
        assert_eq!(response.header("x-ratelimit-remaining"), Some("0"));
        assert_eq!(
            response.header("x-ratelimit-reset"),
            Some("2026-12-31T04:00:00Z")
        );
        assert_eq!(response.header("set-cookie"), None);
        assert_eq!(response.header("authorization"), None);
        assert_eq!(response.header("x-api-key"), None);
        assert_eq!(response.body, r#"{"message":"API rate limit exceeded"}"#);

        for (code, body) in [
            (401, r#"{"message":"Unauthorized"}"#),
            (403, r#"{"message":"Forbidden"}"#),
            (404, r#"{"message":"Not Found"}"#),
            (500, r#"{"message":"Internal Server Error"}"#),
        ] {
            let framed = format!("HTTP/2 {code}\r\nContent-Type: application/json\r\n\r\n{body}");
            let parsed = parse_mergify_http_response(framed.as_bytes()).unwrap();
            assert_eq!(parsed.status, code);
            assert_eq!(parsed.body, body);
        }

        assert!(parse_mergify_http_response(b"unframed body").is_err());
    }
}
