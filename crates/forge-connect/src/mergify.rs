//! Mergify merge-queue connector (live status, history, and scoped pause writes).
//!
//! Works without a Mergify API key by using draft PR / check history and
//! explicitly reporting that live queue state is missing.

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use forge_core::action::ActionKind;
use forge_core::queue_config::{BatchDurationSample, QueueEta, estimate_partition_eta};
use serde_json::Value;

use crate::action::Dispatch;
use crate::ci_evidence::{CommitObject, TestedCandidate, is_oid};
use crate::contract::{
    ActionResult, CapabilityEntry, CapabilityKind, CapabilityReport, CapabilitySupport,
    ChangedPage, Connector, ConnectorAction, ConnectorIdentity, ConnectorRecord, ConnectorScope,
    ListChangedRequest, RecordRef, denied_read, repository_parts, unsupported_action,
    valid_identifier,
};
use crate::model::{CheckEntry, FetchOutcome, TransportError, parse_rfc3339_ms};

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
    pub partition: Option<String>,
    pub queue_rule: Option<String>,
    pub priority: Option<String>,
    pub priority_score: Option<i64>,
    pub members: Vec<u64>,
    pub base_commit: Option<String>,
    pub stacked_on: Vec<u64>,
    pub parent_ids: Vec<String>,
    pub queued_at: Option<String>,
    pub started_at: Option<String>,
    pub ended_at: Option<String>,
    pub outcome: BatchOutcome,
    pub jobs_ran: Vec<String>,
    pub jobs_failed: Vec<String>,
    pub jobs_skipped: Vec<String>,
}

/// Per-PR queue metadata extracted from Mergify live status payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedPullRequest {
    pub number: u64,
    pub partition: Option<String>,
    pub queue_rule: Option<String>,
    pub priority: Option<String>,
    pub priority_score: Option<i64>,
    pub queued_at: Option<String>,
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
    pub pause_reason: Option<String>,
    pub api_version: String,
    pub batches: Vec<QueueBatchRecord>,
    pub queued_pull_requests: Vec<QueuedPullRequest>,
}

/// Computed live queue placement and locally estimated ETA for one pull request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveQueuePlacement {
    pub pr_number: u64,
    pub partition: String,
    pub position: u32,
    pub queue_depth: u32,
    pub priority_tier: Option<String>,
    pub freeze_active: bool,
    pub freeze_window: Option<String>,
    pub eta: QueueEta,
    pub data_source: String,
    pub evidence_age_ms: u64,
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

/// Minimal read-only HTTP transport for Mergify API calls.
///
/// The implementation injects a key scoped to `merge_queue: read` and passes
/// the pinned `Mergify-Version` header. Supremal never logs or stores the key.
pub trait MergifyHttpTransport {
    fn get(&mut self, url: &str, mergify_version: &str) -> Result<String, TransportError>;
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
    if !output.status.success() {
        return Err(TransportError::Failed(
            "Mergify status request failed".to_owned(),
        ));
    }
    String::from_utf8(output.stdout)
        .map_err(|_| TransportError::Failed("Mergify status response was not UTF-8".to_owned()))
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
        let raw = match self.get_live_status(owner, repo) {
            Ok(raw) => raw,
            Err(reason) => return denied_read(reason, now_ms),
        };
        match parse_live_status_json(&raw, &self.api_version) {
            Ok(status) => FetchOutcome::Complete {
                value: status,
                fetched_at_ms: now_ms,
            },
            Err(reason) => denied_read(reason, now_ms),
        }
    }

    fn get_live_status(&mut self, owner: &str, repo: &str) -> Result<String, String> {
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
        let raw = self
            .get_live_status(owner, repo)
            .map_err(|reason| denied_read(reason, now_ms))?;
        let root: Value = serde_json::from_str(&raw).map_err(|error| {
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
    let paused = root
        .get("pause")
        .and_then(|p| p.get("paused"))
        .and_then(Value::as_bool)
        .or_else(|| root.get("paused").and_then(Value::as_bool))
        .unwrap_or(false);
    let pause_reason = root
        .get("pause")
        .and_then(|p| p.get("reason"))
        .and_then(Value::as_str)
        .or_else(|| root.get("pause_reason").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut batches = Vec::new();
    let mut queued_pull_requests = Vec::new();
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
            let partition = extract_named_field(item, &["partition", "scope", "queue_name"]);
            let queue_rule = extract_named_field(item, &["queue_rule", "rule", "rule_name"]);
            let (batch_priority, batch_priority_score) = extract_priority_fields(item);
            let parents = item["parent_ids"].as_array().into_iter().flatten();
            let stacked_on = parents.clone().filter_map(Value::as_u64).collect();
            let parent_ids = parents
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect();
            let mut members = Vec::new();
            if let Some(arr) = item.get("pull_requests").and_then(Value::as_array) {
                for pr in arr {
                    if let Some(pr_num) = pr.get("number").and_then(Value::as_u64) {
                        members.push(pr_num);
                        let (pr_priority, pr_priority_score) = extract_priority_fields(pr);
                        let pr_partition =
                            extract_named_field(pr, &["partition", "scope", "queue_name"])
                                .or_else(|| partition.clone());
                        let pr_rule = extract_named_field(pr, &["queue_rule", "rule", "rule_name"])
                            .or_else(|| queue_rule.clone());
                        let pr_queued_at = pr
                            .get("queued_at")
                            .or_else(|| pr.get("entered_at"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                        queued_pull_requests.push(QueuedPullRequest {
                            number: pr_num,
                            partition: pr_partition,
                            queue_rule: pr_rule,
                            priority: pr_priority.or_else(|| batch_priority.clone()),
                            priority_score: pr_priority_score.or(batch_priority_score),
                            queued_at: pr_queued_at,
                        });
                    }
                }
            }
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
                partition,
                queue_rule,
                priority: batch_priority,
                priority_score: batch_priority_score,
                members,
                base_commit,
                stacked_on,
                parent_ids,
                queued_at: item
                    .get("queued_at")
                    .or_else(|| item.get("created_at"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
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
        pause_reason,
        api_version: api_version.to_owned(),
        batches,
        queued_pull_requests,
    })
}

fn extract_named_field(obj: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        let Some(value) = obj.get(*key) else {
            continue;
        };
        if let Some(text) = value.as_str().filter(|s| !s.is_empty()) {
            return Some(text.to_owned());
        }
        if let Some(text) = value
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Some(text.to_owned());
        }
    }
    None
}

fn extract_priority_fields(obj: &Value) -> (Option<String>, Option<i64>) {
    let mut name = extract_named_field(
        obj,
        &[
            "priority_tier",
            "priority_rule",
            "priority_alias",
            "priority",
        ],
    );
    let mut score = obj
        .get("priority_score")
        .and_then(Value::as_i64)
        .or_else(|| obj.get("priority").and_then(Value::as_i64))
        .or_else(|| {
            obj.get("priority")
                .and_then(|p| p.get("score").or_else(|| p.get("value")))
                .and_then(Value::as_i64)
        });
    if name.is_none()
        && let Some(p) = obj.get("priority")
    {
        if let Some(alias) = p
            .get("alias")
            .or_else(|| p.get("tier"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            name = Some(alias.to_owned());
        } else if let Some(val) = p.as_i64() {
            score = Some(val);
            name = Some(val.to_string());
        }
    }
    (name, score)
}

/// Compute live queue placement (partition, 1-based position, queue depth, priority tier,
/// freeze state) and locally estimated per-partition ETA for `pr_number`.
///
/// Missing or stale batch history produces an explicit `QueueEta::Unknown` (never 0ms).
pub fn estimate_live_placement(
    live: &LiveQueueStatus,
    history_batches: &[QueueBatchRecord],
    pr_number: u64,
    now_ms: i64,
    fetched_at_ms: i64,
    max_history_age_ms: i64,
    active_freeze_window: Option<&str>,
) -> Option<LiveQueuePlacement> {
    let mut partition_prs: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut target_partition: Option<String> = None;

    for batch in &live.batches {
        if matches!(batch.outcome, BatchOutcome::Passed | BatchOutcome::Failed) {
            continue;
        }
        let partition = batch
            .partition
            .as_deref()
            .or(batch.queue_rule.as_deref())
            .unwrap_or("default")
            .to_owned();
        let entry = partition_prs.entry(partition.clone()).or_default();
        for &member in &batch.members {
            if !entry.contains(&member) {
                entry.push(member);
            }
            if member == pr_number && target_partition.is_none() {
                target_partition = Some(partition.clone());
            }
        }
    }

    let partition = target_partition?;
    let members = partition_prs.get(&partition)?;
    let position = u32::try_from(members.iter().position(|&n| n == pr_number)? + 1).ok()?;
    let queue_depth = u32::try_from(members.len()).ok()?;
    let priority_tier = live
        .queued_pull_requests
        .iter()
        .find(|pr| pr.number == pr_number)
        .and_then(|pr| pr.priority.clone());

    let owned_samples: Vec<(String, i64, i64)> = history_batches
        .iter()
        .filter(|batch| matches!(batch.outcome, BatchOutcome::Passed | BatchOutcome::Failed))
        .filter_map(|batch| {
            let started = batch.started_at.as_deref().and_then(parse_rfc3339_ms)?;
            let ended = batch.ended_at.as_deref().and_then(parse_rfc3339_ms)?;
            let part = batch
                .partition
                .as_deref()
                .or(batch.queue_rule.as_deref())
                .unwrap_or("default")
                .to_owned();
            Some((part, started, ended))
        })
        .collect();
    let samples: Vec<BatchDurationSample<'_>> = owned_samples
        .iter()
        .map(|(part, started, ended)| BatchDurationSample {
            partition: part.as_str(),
            started_at_ms: *started,
            ended_at_ms: *ended,
        })
        .collect();
    let eta = estimate_partition_eta(&samples, &partition, position, now_ms, max_history_age_ms);
    let data_source = match eta {
        QueueEta::Estimated { .. } => "mergify_live+local_history".to_owned(),
        QueueEta::Unknown { .. } => "mergify_live".to_owned(),
    };
    let evidence_age_ms = u64::try_from(now_ms.saturating_sub(fetched_at_ms).max(0)).unwrap_or(0);
    let freeze_window = active_freeze_window.map(str::to_owned).or_else(|| {
        live.pause_reason
            .as_deref()
            .and_then(forge_store::parse_freeze_window_id)
            .map(str::to_owned)
    });
    let freeze_active = active_freeze_window.is_some() || (live.paused && freeze_window.is_some());

    Some(LiveQueuePlacement {
        pr_number,
        partition,
        position,
        queue_depth,
        priority_tier,
        freeze_active,
        freeze_window,
        eta,
        data_source,
        evidence_age_ms,
    })
}
