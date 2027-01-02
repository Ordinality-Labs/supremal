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
const FAILURE_CONCLUSIONS: &[&str] =
    &["FAILURE", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE"];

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

/// Structured HTTP response returned by [`MergifyHttpTransport::get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergifyHttpResponse {
    pub status: u16,
    pub body: String,
    pub retry_after_seconds: Option<u64>,
    pub rate_limit_remaining: Option<u32>,
    pub rate_limit_reset: Option<String>,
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
        queue_response(method, status, stdout, &self.application_key)
    }
}

fn valid_application_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
}

pub(crate) fn record_live_status(
    key: &str,
    owner: &str,
    repo: &str,
) -> Result<String, TransportError> {
    if !valid_application_key(key) {
        return Err(TransportError::Failed(
            "invalid Mergify application key".to_owned(),
        ));
    }
    let output = start_queue_request(
        "GET",
        &live_status_url(owner, repo),
        DEFAULT_MERGIFY_API_VERSION,
        None,
        key,
        "30",
    )?
    .wait_with_output()
    .map_err(|_| TransportError::Offline("Mergify status read unavailable".to_owned()))?;
    let response = parse_curl_http_response(
        output.status,
        &output.stdout,
        key,
        "Mergify status request failed",
    )?;
    if !(200..300).contains(&response.status) {
        return Err(TransportError::Failed(format!(
            "Mergify status request returned HTTP {}",
            response.status
        )));
    }
    Ok(response.body)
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
    parse_queue_pause(&queue_response(
        "GET",
        response.status,
        response.stdout,
        &credential.application_key,
    )?)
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
            "--max-time",
            timeout,
            "--proto",
            "=https",
            "--include",
            "--suppress-connect-headers",
            "--request",
            method,
            "--config",
            "-",
        ])
        .env_remove("SSLKEYLOGFILE")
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

fn classify_curl_exit(
    status: std::process::ExitStatus,
    fallback: impl FnOnce() -> TransportError,
) -> Result<(), TransportError> {
    if status.success() {
        return Ok(());
    }
    Err(match status.code() {
        Some(5 | 6 | 7 | 28 | 52 | 55 | 56) => {
            TransportError::Offline("Mergify could not be reached".to_owned())
        }
        _ => fallback(),
    })
}

fn parse_http_response(bytes: &[u8]) -> Result<MergifyHttpResponse, TransportError> {
    let failed = |msg: &str| TransportError::Failed(msg.to_owned());
    let mut response = std::str::from_utf8(bytes).map_err(|_| failed("invalid HTTP response"))?;
    while let Some((headers, body)) = response.split_once("\r\n\r\n") {
        let mut lines = headers.lines();
        let status: u16 = lines
            .next()
            .filter(|line| line.starts_with("HTTP/"))
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| failed("invalid HTTP status"))?;
        if (100..200).contains(&status) {
            response = body;
            continue;
        }
        let mut retry_after_seconds = None;
        let mut rate_limit_remaining = None;
        let mut rate_limit_reset = None;
        for (name, value) in lines.filter_map(|line| line.split_once(':')) {
            if name.eq_ignore_ascii_case("Retry-After") {
                retry_after_seconds = value.trim().parse().ok();
            } else if name.eq_ignore_ascii_case("X-RateLimit-Remaining") {
                rate_limit_remaining = value.trim().parse().ok();
            } else if name.eq_ignore_ascii_case("X-RateLimit-Reset") {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    rate_limit_reset = Some(trimmed.to_owned());
                }
            }
        }
        return Ok(MergifyHttpResponse {
            status,
            body: body.to_owned(),
            retry_after_seconds,
            rate_limit_remaining,
            rate_limit_reset,
        });
    }
    Err(failed("missing HTTP response headers"))
}

fn scrub_credential(
    response: MergifyHttpResponse,
    key: &str,
) -> Result<MergifyHttpResponse, TransportError> {
    if !key.is_empty()
        && (response.body.contains(key)
            || response
                .rate_limit_reset
                .as_ref()
                .is_some_and(|reset| reset.contains(key)))
    {
        return Err(TransportError::Failed(
            "Mergify response contained the request credential".to_owned(),
        ));
    }
    Ok(response)
}

fn parse_curl_http_response(
    status: std::process::ExitStatus,
    stdout: &[u8],
    key: &str,
    fallback_message: &str,
) -> Result<MergifyHttpResponse, TransportError> {
    classify_curl_exit(status, || {
        TransportError::Failed(fallback_message.to_owned())
    })?;
    let response = parse_http_response(stdout)?;
    scrub_credential(response, key)
}

fn queue_response(
    method: &str,
    status: std::process::ExitStatus,
    stdout: Vec<u8>,
    key: &str,
) -> Result<String, TransportError> {
    classify_curl_exit(status, || queue_response_unconfirmed(method))?;
    let response = parse_http_response(&stdout).map_err(|_| queue_response_unconfirmed(method))?;
    let response = scrub_credential(response, key)?;
    if !(200..300).contains(&response.status) {
        return Err(queue_response_unconfirmed(method));
    }
    Ok(response.body)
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

struct Cache<K, V>(Option<(K, V, i64)>);

impl<K: Eq, V: Clone> Cache<K, V> {
    fn get(&self, key: &K) -> Option<(&V, i64)> {
        self.0
            .as_ref()
            .filter(|(stored, _, _)| stored == key)
            .map(|(_, value, fetched)| (value, *fetched))
    }

    fn store(&mut self, key: K, value: V, fetched_at_ms: i64) {
        self.0 = Some((key, value, fetched_at_ms));
    }

    fn evict_if(&mut self, predicate: impl FnOnce(&K) -> bool) {
        if self
            .0
            .as_ref()
            .is_some_and(|(stored, _, _)| predicate(stored))
        {
            self.0 = None;
        }
    }
}

enum MergifyReadError {
    MissingKey,
    Denied(String),
    Deleted {
        target: String,
        message: String,
    },
    RateLimited {
        remaining: u32,
        reset_at: Option<String>,
        message: String,
    },
    Offline(String),
    ServerError(u16, Option<String>),
    Invalid(String),
    Failed(String),
}

impl MergifyReadError {
    fn message(&self) -> String {
        match self {
            Self::MissingKey => {
                "live state is missing: no Mergify API key configured (merge_queue: read)"
                    .to_owned()
            }
            Self::Denied(msg) | Self::Invalid(msg) | Self::Failed(msg) => msg.clone(),
            Self::Deleted { message, .. } | Self::RateLimited { message, .. } => message.clone(),
            Self::Offline(msg) => format!("offline: {msg}"),
            Self::ServerError(status, Some(detail)) => {
                format!("Mergify API returned HTTP {status}: {detail}")
            }
            Self::ServerError(status, None) => format!("Mergify API returned HTTP {status}"),
        }
    }

    fn is_transient(&self) -> bool {
        matches!(self, Self::Offline(_) | Self::ServerError(_, _))
    }
}

fn deleted_target(owner: &str, repo: &str) -> String {
    let candidate = format!("{owner}/{repo}");
    if valid_identifier(&candidate) {
        candidate
    } else {
        "merge-queue".to_owned()
    }
}

fn body_error_detail(body: &str) -> Option<String> {
    serde_json::from_str::<Value>(body)
        .ok()
        .as_ref()
        .and_then(extract_error_detail)
}

fn extract_error_detail(root: &Value) -> Option<String> {
    root.get("message")
        .and_then(Value::as_str)
        .or_else(|| root.get("detail").and_then(Value::as_str))
        .map(str::trim)
        .filter(|msg| !msg.is_empty())
        .map(ToOwned::to_owned)
}

fn format_http_error(status: u16, detail: Option<String>) -> String {
    match detail {
        Some(detail) => format!("Mergify API returned HTTP {status}: {detail}"),
        None => format!("Mergify API returned HTTP {status}"),
    }
}

fn classify_http_response(
    response: MergifyHttpResponse,
    owner: &str,
    repo: &str,
) -> Result<String, MergifyReadError> {
    let detail = body_error_detail(&response.body);
    match response.status {
        200..=299 => Ok(response.body),
        401 | 403 => Err(MergifyReadError::Denied(format_http_error(
            response.status,
            detail,
        ))),
        404 | 410 => Err(MergifyReadError::Deleted {
            target: deleted_target(owner, repo),
            message: format_http_error(response.status, detail),
        }),
        429 => {
            let mut message = match response.retry_after_seconds {
                Some(seconds) => {
                    format!("Mergify API rate limited the request; retry after {seconds}s")
                }
                None => "Mergify API rate limited the request".to_owned(),
            };
            if let Some(detail) = detail {
                message.push_str(": ");
                message.push_str(&detail);
            }
            Err(MergifyReadError::RateLimited {
                remaining: response.rate_limit_remaining.unwrap_or(0),
                reset_at: response.rate_limit_reset,
                message,
            })
        }
        500..=599 => Err(MergifyReadError::ServerError(response.status, detail)),
        status => Err(MergifyReadError::Failed(format_http_error(status, detail))),
    }
}

fn classify_read_error<K: Eq, V: Clone>(
    cache: &Cache<K, V>,
    key: &K,
    error: MergifyReadError,
    now_ms: i64,
) -> FetchOutcome<V> {
    if error.is_transient()
        && let Some((cached, fetched)) = cache.get(key)
    {
        return FetchOutcome::Stale {
            value: cached.clone(),
            age_ms: now_ms.saturating_sub(fetched).max(0),
            reason: error.message(),
        };
    }
    match error {
        MergifyReadError::Deleted { target, message } => FetchOutcome::Deleted {
            target,
            message,
            fetched_at_ms: now_ms,
        },
        MergifyReadError::RateLimited {
            remaining,
            reset_at,
            message,
        } => FetchOutcome::RateLimited {
            remaining,
            reset_at,
            message,
            fetched_at_ms: now_ms,
        },
        other => denied_read(other.message(), now_ms),
    }
}

/// Read-only Mergify connector.
pub struct MergifyConnector<T: MergifyHttpTransport> {
    transport: Option<T>,
    api_version: String,
    live_status: Cache<(String, String), LiveQueueStatus>,
    identity: Cache<ConnectorScope, ConnectorIdentity>,
    changes: Cache<ConnectorScope, ChangedPage>,
    record: Cache<(ConnectorScope, String), ConnectorRecord>,
}

impl<T: MergifyHttpTransport> MergifyConnector<T> {
    /// Construct a connector with an HTTP transport (key scoped to `merge_queue: read`).
    pub fn with_transport(transport: T) -> Self {
        Self {
            transport: Some(transport),
            api_version: DEFAULT_MERGIFY_API_VERSION.to_owned(),
            live_status: Cache(None),
            identity: Cache(None),
            changes: Cache(None),
            record: Cache(None),
        }
    }

    /// Construct a history-only connector with no Mergify API key.
    pub fn history_only() -> Self {
        Self {
            transport: None,
            api_version: DEFAULT_MERGIFY_API_VERSION.to_owned(),
            live_status: Cache(None),
            identity: Cache(None),
            changes: Cache(None),
            record: Cache(None),
        }
    }

    pub fn api_version(&self) -> &str {
        &self.api_version
    }

    fn evict_repository_caches(&mut self, owner: &str, repo: &str) {
        self.live_status
            .evict_if(|(stored_owner, stored_repo)| stored_owner == owner && stored_repo == repo);
        self.identity
            .evict_if(|scope| mergify_repository(scope) == Some((owner, repo)));
        self.changes
            .evict_if(|scope| mergify_repository(scope) == Some((owner, repo)));
        self.record
            .evict_if(|(scope, _)| mergify_repository(scope) == Some((owner, repo)));
    }

    /// Fetch live queue state from `GET /v1/repos/{owner}/{repo}/merge-queue/status`.
    pub fn fetch_live_status(
        &mut self,
        owner: &str,
        repo: &str,
        now_ms: i64,
    ) -> FetchOutcome<LiveQueueStatus> {
        let key = (owner.to_owned(), repo.to_owned());
        let result = self.get_live_status(owner, repo).and_then(|raw| {
            parse_live_status_json(&raw, &self.api_version).map_err(MergifyReadError::Invalid)
        });
        match result {
            Ok(status) => {
                self.live_status.store(key, status.clone(), now_ms);
                FetchOutcome::Complete {
                    value: status,
                    fetched_at_ms: now_ms,
                }
            }
            Err(error) => {
                if matches!(error, MergifyReadError::Deleted { .. }) {
                    self.evict_repository_caches(owner, repo);
                }
                classify_read_error(&self.live_status, &key, error, now_ms)
            }
        }
    }

    fn get_live_status(&mut self, owner: &str, repo: &str) -> Result<String, MergifyReadError> {
        let Some(ref mut transport) = self.transport else {
            return Err(MergifyReadError::MissingKey);
        };
        let url = live_status_url(owner, repo);
        let response = transport
            .get(&url, &self.api_version)
            .map_err(|error| match error {
                TransportError::Offline(message) => MergifyReadError::Offline(message),
                TransportError::Failed(message) => MergifyReadError::Failed(message),
            })?;
        classify_http_response(response, owner, repo)
    }

    fn fetch_status_root(&mut self, owner: &str, repo: &str) -> Result<Value, MergifyReadError> {
        let raw = self.get_live_status(owner, repo)?;
        parse_status_object(&raw).map_err(MergifyReadError::Invalid)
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
        let Some((owner, repo)) = mergify_repository(scope) else {
            return denied_read(
                "Mergify requires an api.mergify.com owner/repository scope",
                now_ms,
            );
        };
        let (owner, repo) = (owner.to_owned(), repo.to_owned());
        match self.fetch_status_root(&owner, &repo) {
            Ok(raw_provider) => {
                // The status endpoint identifies a repository queue, not the key holder.
                let repository = scope.repository.clone().unwrap_or_default();
                let value = ConnectorIdentity {
                    provider_id: repository.clone(),
                    name: Some(repository),
                    raw_provider,
                };
                self.identity.store(scope.clone(), value.clone(), now_ms);
                FetchOutcome::Complete {
                    value,
                    fetched_at_ms: now_ms,
                }
            }
            Err(error) => {
                if matches!(error, MergifyReadError::Deleted { .. }) {
                    self.evict_repository_caches(&owner, &repo);
                }
                classify_read_error(&self.identity, scope, error, now_ms)
            }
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
        let Some((owner, repo)) = mergify_repository(scope) else {
            return denied_read(
                "Mergify requires an api.mergify.com owner/repository scope",
                now_ms,
            );
        };
        let (owner, repo) = (owner.to_owned(), repo.to_owned());
        let root = match self.fetch_status_root(&owner, &repo) {
            Ok(value) => value,
            Err(error) => {
                if matches!(error, MergifyReadError::Deleted { .. }) {
                    self.evict_repository_caches(&owner, &repo);
                }
                return classify_read_error(&self.changes, scope, error, now_ms);
            }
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
            self.changes.store(scope.clone(), value.clone(), now_ms);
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
        let record_key = (scope.clone(), target.provider_id.clone());
        match self.list_changed(scope, &ListChangedRequest::default(), now_ms) {
            FetchOutcome::Complete {
                value,
                fetched_at_ms,
            } => match value
                .records
                .into_iter()
                .find(|record| record.provider_id == target.provider_id)
            {
                Some(value) => {
                    self.record.store(record_key, value.clone(), fetched_at_ms);
                    FetchOutcome::Complete {
                        value,
                        fetched_at_ms,
                    }
                }
                None => {
                    self.record.evict_if(|stored| stored == &record_key);
                    FetchOutcome::Empty { fetched_at_ms }
                }
            },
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
            FetchOutcome::Deleted {
                target: deleted_target,
                message,
                fetched_at_ms,
            } => {
                self.record
                    .evict_if(|(stored_scope, _)| stored_scope == scope);
                FetchOutcome::Deleted {
                    target: deleted_target,
                    message,
                    fetched_at_ms,
                }
            }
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
            FetchOutcome::Stale {
                value,
                age_ms,
                reason,
            } => match value
                .records
                .into_iter()
                .find(|record| record.provider_id == target.provider_id)
            {
                Some(record) => FetchOutcome::Stale {
                    value: record,
                    age_ms,
                    reason,
                },
                None => match self.record.get(&record_key) {
                    Some((cached, fetched)) => FetchOutcome::Stale {
                        value: cached.clone(),
                        age_ms: now_ms.saturating_sub(fetched).max(0),
                        reason,
                    },
                    None => denied_read(reason, now_ms),
                },
            },
            FetchOutcome::Denied {
                message,
                fetched_at_ms,
            } => denied_read(message, fetched_at_ms),
            FetchOutcome::Empty { fetched_at_ms } => FetchOutcome::Empty { fetched_at_ms },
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
    let mut non_pass: Option<String> = None;

    for check in checks {
        if check.name.starts_with("Mergify") {
            continue;
        }
        match check.conclusion.as_deref() {
            Some("SKIPPED") => skipped.push(check.name.clone()),
            Some("SUCCESS") => ran.push(check.name.clone()),
            Some(c) if FAILURE_CONCLUSIONS.contains(&c) => {
                ran.push(check.name.clone());
                failed.push(check.name.clone());
            }
            None => has_pending = true,
            Some(other) => {
                non_pass.get_or_insert_with(|| other.to_owned());
            }
        }
    }

    let outcome = if !failed.is_empty() {
        BatchOutcome::Failed
    } else if has_pending {
        BatchOutcome::Pending
    } else if let Some(conclusion) = non_pass {
        BatchOutcome::Unknown(conclusion)
    } else if ran.is_empty() {
        if skipped.is_empty() {
            BatchOutcome::Pending
        } else {
            BatchOutcome::Unknown("SKIPPED".to_owned())
        }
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

fn parse_status_object(raw: &str) -> Result<Value, String> {
    let root: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid Mergify status JSON: {e}"))?;
    if !root.is_object() {
        return Err("invalid Mergify status response: expected a JSON object".to_owned());
    }
    match root.get("batches") {
        Some(Value::Array(_)) => Ok(root),
        None | Some(Value::Null) => {
            if let Some(message) = extract_error_detail(&root) {
                Err(message)
            } else {
                Err("invalid Mergify status response: missing batches array".to_owned())
            }
        }
        Some(_) => Err("invalid Mergify status response: batches must be an array".to_owned()),
    }
}

/// Parse Mergify's `/v1/repos/{owner}/{repo}/merge-queue/status` JSON payload.
pub fn parse_live_status_json(raw: &str, api_version: &str) -> Result<LiveQueueStatus, String> {
    let root = parse_status_object(raw)?;
    let paused = root
        .get("pause")
        .and_then(|p| p.get("paused"))
        .and_then(Value::as_bool)
        .or_else(|| root.get("paused").and_then(Value::as_bool))
        .unwrap_or(false);

    let mut batches = Vec::new();
    let items = root
        .get("batches")
        .and_then(Value::as_array)
        .expect("parse_status_object verified batches array");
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

    Ok(LiveQueueStatus {
        paused,
        api_version: api_version.to_owned(),
        batches,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_http_status_headers_and_skips_1xx_responses() {
        let raw = concat!(
            "HTTP/1.1 100 Continue\r\n\r\n",
            "HTTP/2 429 Too Many Requests\r\n",
            "Retry-After: 45\r\n",
            "x-ratelimit-remaining: 0\r\n",
            "X-RateLimit-Reset: 2027-01-01T00:05:00Z\r\n",
            "\r\n",
            "{\"message\":\"slow down\"}"
        );
        let parsed = parse_http_response(raw.as_bytes()).unwrap();
        assert_eq!(parsed.status, 429);
        assert_eq!(parsed.body, "{\"message\":\"slow down\"}");
        assert_eq!(parsed.retry_after_seconds, Some(45));
        assert_eq!(parsed.rate_limit_remaining, Some(0));
        assert_eq!(
            parsed.rate_limit_reset.as_deref(),
            Some("2027-01-01T00:05:00Z")
        );
    }

    #[test]
    fn rejects_responses_missing_headers_or_echoing_credentials() {
        assert!(parse_http_response(b"{\"batches\":[]}").is_err());

        let echoed =
            parse_http_response(b"HTTP/1.1 200 OK\r\n\r\n{\"echo\":\"secret-key-123\"}").unwrap();
        assert!(scrub_credential(echoed, "secret-key-123").is_err());

        let header_echo = parse_http_response(
            b"HTTP/1.1 429 Too Many Requests\r\nX-RateLimit-Reset: secret-key-123\r\n\r\n{}",
        )
        .unwrap();
        assert!(scrub_credential(header_echo, "secret-key-123").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn maps_curl_network_exit_codes_to_offline() {
        use std::os::unix::process::ExitStatusExt;

        for code in [5, 6, 7, 28, 52, 55, 56] {
            let status = std::process::ExitStatus::from_raw(code << 8);
            let err = classify_curl_exit(status, || TransportError::Failed("other".to_owned()))
                .unwrap_err();
            assert!(
                matches!(err, TransportError::Offline(_)),
                "expected Offline for curl exit code {code}, got {err:?}"
            );
        }

        let non_network = std::process::ExitStatus::from_raw(22 << 8);
        let err = classify_curl_exit(non_network, || TransportError::Failed("other".to_owned()))
            .unwrap_err();
        assert!(matches!(err, TransportError::Failed(msg) if msg == "other"));
    }
}
