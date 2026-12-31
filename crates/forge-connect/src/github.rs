//! GitHub GraphQL connector using the user's existing `gh` CLI login.
//!
//! Supremal never reads, stores, or logs GitHub tokens.

use std::collections::HashMap;
use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

use crate::model::{
    CheckEntry, FetchOutcome, GraphQlTransport, ProposalRecord, RateBudget, RateLimitSnapshot,
    RevisionRecord, TransportError, TrunkTip,
};

/// Executes GraphQL queries through the installed `gh` CLI.
///
/// The user's `gh` login owns authentication; Supremal never inspects tokens.
pub struct GhCliTransport;

/// Write access for the repair label is separate from the read connector.
pub trait GitHubPrLabelTransport {
    fn add_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
    ) -> Result<(), TransportError>;
}

impl GitHubPrLabelTransport for GhCliTransport {
    fn add_label(
        &mut self,
        repository: &str,
        pull_request: u64,
        label: &str,
    ) -> Result<(), TransportError> {
        let status = Command::new("gh")
            .args([
                "api",
                "--hostname",
                "github.com",
                "--method",
                "POST",
                &format!("repos/{repository}/issues/{pull_request}/labels"),
                "--raw-field",
                &format!("labels[]={label}"),
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| {
                TransportError::Offline("could not invoke gh for the repair label".to_owned())
            })?;
        if !status.success() {
            return Err(TransportError::Failed(
                "GitHub did not confirm the repair label".to_owned(),
            ));
        }
        Ok(())
    }
}

impl GraphQlTransport for GhCliTransport {
    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        let body = serde_json::json!({ "query": query }).to_string();
        let mut child = Command::new("gh")
            .args(["api", "graphql", "--input", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|err| TransportError::Offline(format!("could not invoke gh: {err}")))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(body.as_bytes())
                .map_err(|err| TransportError::Failed(format!("could not write query: {err}")))?;
        }

        let output = child
            .wait_with_output()
            .map_err(|err| TransportError::Failed(format!("could not wait for gh: {err}")))?;

        if output.stdout.is_empty() && !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            if is_offline_message(&stderr) {
                return Err(TransportError::Offline(stderr));
            }
            return Err(TransportError::Failed(stderr));
        }

        // `gh` prints GraphQL JSON (including `errors`) on stdout even when exiting non-zero.
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn is_offline_message(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("no such host")
        || lower.contains("failed to connect")
        || lower.contains("error connecting to api.github.com")
        || lower.contains("network is unreachable")
        || lower.contains("timed out")
        || lower.contains("temporary failure in name resolution")
}

/// Default maximum number of commit overflow check entries retained in memory.
pub const DEFAULT_CHECK_CACHE_CAPACITY: usize = 512;
/// Default revalidation window (10 minutes) for cached overflow check pages.
pub const DEFAULT_CHECK_CACHE_TTL_MS: i64 = 600_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CommitCacheKey {
    owner: String,
    repo: String,
    oid: String,
}

#[derive(Debug, Clone)]
struct CachedCommitChecks {
    overflow_checks: Vec<CheckEntry>,
    rollup_state: String,
    total_count: u64,
    checks_complete: bool,
    has_pending_overflow: bool,
    cached_at_ms: i64,
    last_used_seq: u64,
}

#[derive(Debug)]
struct CommitCheckCache {
    entries: HashMap<CommitCacheKey, CachedCommitChecks>,
    capacity: usize,
    ttl_ms: i64,
    next_seq: u64,
}

impl CommitCheckCache {
    fn new(capacity: usize, ttl_ms: i64) -> Self {
        Self {
            entries: HashMap::new(),
            capacity,
            ttl_ms,
            next_seq: 0,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn is_fresh(&self, cached_at_ms: i64, now_ms: i64) -> bool {
        if self.ttl_ms <= 0 || now_ms < cached_at_ms {
            return false;
        }
        now_ms.saturating_sub(cached_at_ms) < self.ttl_ms
    }

    fn next_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn get_reusable(
        &mut self,
        owner: &str,
        repo: &str,
        oid: &str,
        rollup_state: &str,
        total_count: u64,
        now_ms: i64,
    ) -> Option<Vec<CheckEntry>> {
        if self.capacity == 0 || self.ttl_ms <= 0 {
            return None;
        }
        let key = CommitCacheKey {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            oid: oid.to_owned(),
        };
        let is_reusable = self.entries.get(&key).is_some_and(|entry| {
            entry.checks_complete
                && !entry.has_pending_overflow
                && entry.rollup_state == rollup_state
                && entry.total_count == total_count
                && self.is_fresh(entry.cached_at_ms, now_ms)
        });
        if !is_reusable {
            return None;
        }
        let seq = self.next_seq();
        let entry = self.entries.get_mut(&key)?;
        entry.last_used_seq = seq;
        Some(entry.overflow_checks.clone())
    }

    fn insert(
        &mut self,
        owner: &str,
        repo: &str,
        oid: &str,
        mut entry: CachedCommitChecks,
        now_ms: i64,
    ) {
        let key = CommitCacheKey {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            oid: oid.to_owned(),
        };
        if self.capacity == 0 || !entry.checks_complete {
            self.entries.remove(&key);
            return;
        }
        if self.entries.len() >= self.capacity && !self.entries.contains_key(&key) {
            let ttl_ms = self.ttl_ms;
            self.entries.retain(|_, existing| {
                ttl_ms > 0
                    && now_ms >= existing.cached_at_ms
                    && now_ms.saturating_sub(existing.cached_at_ms) < ttl_ms
            });
            while self.entries.len() >= self.capacity {
                let oldest_key = self
                    .entries
                    .iter()
                    .min_by_key(|(_, existing)| existing.last_used_seq)
                    .map(|(k, _)| k.clone());
                let Some(oldest_key) = oldest_key else {
                    break;
                };
                self.entries.remove(&oldest_key);
            }
        }
        entry.last_used_seq = self.next_seq();
        self.entries.insert(key, entry);
    }

    fn remove(&mut self, owner: &str, repo: &str, oid: &str) {
        let key = CommitCacheKey {
            owner: owner.to_owned(),
            repo: repo.to_owned(),
            oid: oid.to_owned(),
        };
        self.entries.remove(&key);
    }
}

/// Read-only GitHub GraphQL connector with pagination, outcome classification,
/// raw status preservation, and rate-budget enforcement.
pub struct GitHubConnector<T: GraphQlTransport> {
    transport: T,
    pub budget: RateBudget,
    check_cache: CommitCheckCache,
}

impl<T: GraphQlTransport> GitHubConnector<T> {
    pub fn new(transport: T, budget: RateBudget) -> Self {
        Self {
            transport,
            budget,
            check_cache: CommitCheckCache::new(
                DEFAULT_CHECK_CACHE_CAPACITY,
                DEFAULT_CHECK_CACHE_TTL_MS,
            ),
        }
    }

    /// Override the bounded commit check cache capacity and revalidation TTL.
    pub fn with_check_cache_config(mut self, capacity: usize, ttl_ms: i64) -> Self {
        self.check_cache = CommitCheckCache::new(capacity, ttl_ms);
        self
    }

    /// Number of commit overflow check entries currently held in the cache.
    pub fn check_cache_len(&self) -> usize {
        self.check_cache.len()
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    /// Read the trunk branch tip commit and all its check runs.
    pub fn fetch_trunk_tip(
        &mut self,
        owner: &str,
        repo: &str,
        branch: &str,
        now_ms: i64,
    ) -> FetchOutcome<TrunkTip> {
        let mut cursor: Option<String> = None;
        let mut checks = Vec::new();
        let mut oid: Option<String> = None;
        let mut committed_at: Option<String> = None;
        let mut complete = true;
        let mut partial_reason: Option<String> = None;
        let mut rollup_meta: Option<(String, u64)> = None;
        let mut page1_check_count = 0usize;
        let mut had_overflow = false;
        let mut used_cache = false;
        let mut has_pending_overflow = false;

        loop {
            if !self.budget.can_spend(1, now_ms) {
                return if let Some(oid) = oid {
                    self.check_cache.remove(owner, repo, &oid);
                    FetchOutcome::Partial {
                        value: TrunkTip {
                            branch: branch.to_owned(),
                            oid,
                            committed_at,
                            checks,
                            checks_complete: false,
                        },
                        reason: "hourly API budget exhausted before finishing trunk check pages"
                            .to_owned(),
                        fetched_at_ms: now_ms,
                    }
                } else {
                    FetchOutcome::RateLimited {
                        remaining: self.budget.remaining_budget(),
                        reset_at: None,
                        message: "local hourly API budget exhausted".to_owned(),
                        fetched_at_ms: now_ms,
                    }
                };
            }

            let is_overflow_page = cursor.is_some();
            let query = match (oid.as_deref(), cursor.as_deref()) {
                (Some(oid), Some(cursor)) => checks_page_query(owner, repo, oid, cursor),
                _ => trunk_query(owner, repo, branch),
            };
            let envelope = match self.transport.execute(&query) {
                Ok(raw) => parse_envelope(&raw, &format!("{owner}/{repo}"), now_ms),
                Err(err) => ParsedEnvelope::Terminal(outcome_from_transport(err, now_ms)),
            };

            let (data, rate) = match envelope {
                ParsedEnvelope::Ok { data, rate } => (data, rate),
                ParsedEnvelope::PartialWithError { data, rate, reason } => {
                    complete = false;
                    partial_reason = Some(reason);
                    (data, rate)
                }
                ParsedEnvelope::Terminal(outcome) if oid.is_some() => {
                    complete = false;
                    partial_reason = Some(terminal_reason(outcome));
                    break;
                }
                ParsedEnvelope::Terminal(outcome) => return outcome,
            };

            if let Some(ref snapshot) = rate {
                self.budget.record(snapshot, now_ms);
            }

            let repo_val = &data["repository"];
            if is_overflow_page
                && repo_val["object"]["statusCheckRollup"]["contexts"]["nodes"].is_null()
            {
                complete = false;
                partial_reason.get_or_insert_with(|| "missing trunk check page".to_owned());
                break;
            }
            if repo_val.is_null() {
                return FetchOutcome::Deleted {
                    target: format!("{owner}/{repo}"),
                    message: "repository not found".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }

            let target = if is_overflow_page {
                &repo_val["object"]
            } else {
                &repo_val["ref"]["target"]
            };
            if target.is_null() {
                return FetchOutcome::Empty {
                    fetched_at_ms: now_ms,
                };
            }

            if oid.is_none() {
                oid = target["oid"].as_str().map(ToOwned::to_owned);
                committed_at = target["committedDate"].as_str().map(ToOwned::to_owned);
            }

            let rollup = &target["statusCheckRollup"];
            let contexts = &rollup["contexts"];
            if !contexts.is_null() {
                let page_has_pending = extend_checks(contexts, &mut checks);
                if is_overflow_page {
                    has_pending_overflow |= page_has_pending;
                } else {
                    page1_check_count = checks.len();
                    rollup_meta = extract_rollup_meta(rollup);
                }
                let has_next = contexts["pageInfo"]["hasNextPage"]
                    .as_bool()
                    .unwrap_or(false);
                if has_next {
                    cursor = contexts["pageInfo"]["endCursor"]
                        .as_str()
                        .map(ToOwned::to_owned);
                    if cursor.is_some() {
                        if !is_overflow_page {
                            had_overflow = true;
                            if complete
                                && let Some(ref commit_oid) = oid
                                && let Some((ref state, total_count)) = rollup_meta
                                && let Some(cached_overflow) = self.check_cache.get_reusable(
                                    owner,
                                    repo,
                                    commit_oid,
                                    state,
                                    total_count,
                                    now_ms,
                                )
                            {
                                checks.extend(cached_overflow);
                                used_cache = true;
                                break;
                            }
                        }
                        continue;
                    }
                    complete = false;
                    partial_reason = Some("missing endCursor for next check page".to_owned());
                }
            }
            break;
        }

        let Some(oid) = oid else {
            return FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            };
        };

        if had_overflow && !used_cache {
            if complete {
                if let Some((rollup_state, total_count)) = rollup_meta {
                    self.check_cache.insert(
                        owner,
                        repo,
                        &oid,
                        CachedCommitChecks {
                            overflow_checks: checks[page1_check_count..].to_vec(),
                            rollup_state,
                            total_count,
                            checks_complete: true,
                            has_pending_overflow,
                            cached_at_ms: now_ms,
                            last_used_seq: 0,
                        },
                        now_ms,
                    );
                }
            } else {
                self.check_cache.remove(owner, repo, &oid);
            }
        }

        let tip = TrunkTip {
            branch: branch.to_owned(),
            oid,
            committed_at,
            checks,
            checks_complete: complete,
        };
        if complete {
            FetchOutcome::Complete {
                value: tip,
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Partial {
                value: tip,
                reason: partial_reason.unwrap_or_else(|| "incomplete response".to_owned()),
                fetched_at_ms: now_ms,
            }
        }
    }

    /// Read open pull requests with all check pages (including >100 checks).
    pub fn fetch_open_changes(
        &mut self,
        owner: &str,
        repo: &str,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        self.fetch_changes_by_state(owner, repo, "OPEN", None, now_ms)
    }

    /// Read closed or merged pull requests on demand.
    pub fn fetch_closed_history(
        &mut self,
        owner: &str,
        repo: &str,
        max_items: usize,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        self.fetch_changes_by_state(owner, repo, "CLOSED, MERGED", Some(max_items), now_ms)
    }

    fn fetch_changes_by_state(
        &mut self,
        owner: &str,
        repo: &str,
        states: &str,
        max_items: Option<usize>,
        now_ms: i64,
    ) -> FetchOutcome<Vec<ProposalRecord>> {
        let mut cursor: Option<String> = None;
        let mut proposals = Vec::new();
        let mut partial_reasons = Vec::new();

        loop {
            if !self.budget.can_spend(1, now_ms) {
                return if proposals.is_empty() {
                    FetchOutcome::RateLimited {
                        remaining: self.budget.remaining_budget(),
                        reset_at: None,
                        message: "local hourly API budget exhausted".to_owned(),
                        fetched_at_ms: now_ms,
                    }
                } else {
                    FetchOutcome::Partial {
                        value: proposals,
                        reason: "hourly API budget exhausted before finishing PR pages".to_owned(),
                        fetched_at_ms: now_ms,
                    }
                };
            }

            let page_size = max_items
                .map(|limit| limit.saturating_sub(proposals.len()).clamp(1, 50))
                .unwrap_or(50);
            let query = prs_query(owner, repo, states, page_size, cursor.as_deref());
            let envelope = match self.transport.execute(&query) {
                Ok(raw) => parse_envelope(&raw, &format!("{owner}/{repo}"), now_ms),
                Err(err) => ParsedEnvelope::Terminal(outcome_from_transport(err, now_ms)),
            };

            let page_has_errors = matches!(&envelope, ParsedEnvelope::PartialWithError { .. });
            let (data, rate) = match envelope {
                ParsedEnvelope::Ok { data, rate } => (data, rate),
                ParsedEnvelope::PartialWithError { data, rate, reason } => {
                    partial_reasons.push(reason);
                    (data, rate)
                }
                ParsedEnvelope::Terminal(outcome) if !proposals.is_empty() => {
                    partial_reasons.push(terminal_reason(outcome));
                    break;
                }
                ParsedEnvelope::Terminal(outcome) => return outcome,
            };

            if let Some(ref snapshot) = rate {
                self.budget.record(snapshot, now_ms);
            }

            let repo_val = &data["repository"];
            let pr_conn = &repo_val["pullRequests"];
            if cursor.is_some() && pr_conn["nodes"].is_null() && !proposals.is_empty() {
                partial_reasons.push("missing pull request page".to_owned());
                break;
            }
            if repo_val.is_null() {
                return FetchOutcome::Deleted {
                    target: format!("{owner}/{repo}"),
                    message: "repository not found".to_owned(),
                    fetched_at_ms: now_ms,
                };
            }

            if let Some(nodes) = pr_conn["nodes"].as_array() {
                for node in nodes {
                    if let Some(mut pr) = parse_proposal(node, page_has_errors) {
                        // Follow remaining check pages when a commit has >100 checks.
                        if !pr.checks_complete
                            && let Some(ref head_oid) = pr.head_oid.clone()
                        {
                            let rollup =
                                &node["commits"]["nodes"][0]["commit"]["statusCheckRollup"];
                            let contexts = &rollup["contexts"];
                            let rollup_meta = extract_rollup_meta(rollup);
                            let (more, reason) = match contexts["pageInfo"]["endCursor"].as_str() {
                                Some(cursor) => {
                                    let cached = if !page_has_errors
                                        && let Some((ref state, total_count)) = rollup_meta
                                    {
                                        self.check_cache.get_reusable(
                                            owner,
                                            repo,
                                            head_oid,
                                            state,
                                            total_count,
                                            now_ms,
                                        )
                                    } else {
                                        None
                                    };
                                    if let Some(cached_overflow) = cached {
                                        (cached_overflow, None)
                                    } else {
                                        let (fetched, has_pending_overflow, err) = self
                                            .fetch_remaining_checks(
                                                owner,
                                                repo,
                                                head_oid,
                                                cursor.to_owned(),
                                                now_ms,
                                            );
                                        if !page_has_errors && err.is_none() {
                                            if let Some((rollup_state, total_count)) = rollup_meta {
                                                self.check_cache.insert(
                                                    owner,
                                                    repo,
                                                    head_oid,
                                                    CachedCommitChecks {
                                                        overflow_checks: fetched.clone(),
                                                        rollup_state,
                                                        total_count,
                                                        checks_complete: true,
                                                        has_pending_overflow,
                                                        cached_at_ms: now_ms,
                                                        last_used_seq: 0,
                                                    },
                                                    now_ms,
                                                );
                                            }
                                        } else {
                                            self.check_cache.remove(owner, repo, head_oid);
                                        }
                                        (fetched, err)
                                    }
                                }
                                None if contexts.is_null() => {
                                    (Vec::new(), Some("check rollup unavailable".to_owned()))
                                }
                                None => (
                                    Vec::new(),
                                    Some("missing endCursor for next check page".to_owned()),
                                ),
                            };
                            pr.checks.extend(more);
                            pr.checks_complete = !page_has_errors && reason.is_none();
                            if let Some(rev) = pr.revisions.iter_mut().find(|r| r.oid == *head_oid)
                            {
                                rev.checks = pr.checks.clone();
                                rev.checks_complete = pr.checks_complete;
                            }
                            if let Some(reason) = reason {
                                partial_reasons.push(format!("PR #{}: {reason}", pr.number));
                            }
                        }
                        proposals.push(pr);
                        if max_items.is_some_and(|limit| proposals.len() >= limit) {
                            break;
                        }
                    }
                }
            }

            if max_items.is_some_and(|limit| proposals.len() >= limit) {
                break;
            }
            let has_next = pr_conn["pageInfo"]["hasNextPage"]
                .as_bool()
                .unwrap_or(false);
            if has_next {
                cursor = pr_conn["pageInfo"]["endCursor"]
                    .as_str()
                    .map(ToOwned::to_owned);
                if cursor.is_some() {
                    continue;
                }
                partial_reasons.push("missing endCursor for next pull request page".to_owned());
            }
            break;
        }

        if proposals.is_empty() && partial_reasons.is_empty() {
            return FetchOutcome::Empty {
                fetched_at_ms: now_ms,
            };
        }
        if partial_reasons.is_empty() {
            FetchOutcome::Complete {
                value: proposals,
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Partial {
                value: proposals,
                reason: partial_reasons.join("; "),
                fetched_at_ms: now_ms,
            }
        }
    }

    fn fetch_remaining_checks(
        &mut self,
        owner: &str,
        repo: &str,
        oid: &str,
        cursor: String,
        now_ms: i64,
    ) -> (Vec<CheckEntry>, bool, Option<String>) {
        let mut collected = Vec::new();
        let mut has_pending = false;
        let mut cursor = Some(cursor);
        while let Some(cur) = cursor.take() {
            if !self.budget.can_spend(1, now_ms) {
                return (
                    collected,
                    has_pending,
                    Some("hourly API budget exhausted before finishing check pages".to_owned()),
                );
            }
            let query = checks_page_query(owner, repo, oid, &cur);
            let raw = match self.transport.execute(&query) {
                Ok(raw) => raw,
                Err(err) => return (collected, has_pending, Some(err.to_string())),
            };
            let (data, rate) = match parse_envelope::<()>(&raw, &format!("{owner}/{repo}"), now_ms)
            {
                ParsedEnvelope::Ok { data, rate } => (data, rate),
                ParsedEnvelope::PartialWithError { data, rate, reason } => {
                    if let Some(ref snap) = rate {
                        self.budget.record(snap, now_ms);
                    }
                    let contexts = &data["repository"]["object"]["statusCheckRollup"]["contexts"];
                    has_pending |= extend_checks(contexts, &mut collected);
                    return (collected, has_pending, Some(reason));
                }
                ParsedEnvelope::Terminal(outcome) => {
                    return (collected, has_pending, Some(terminal_reason(outcome)));
                }
            };
            if let Some(ref snap) = rate {
                self.budget.record(snap, now_ms);
            }
            let contexts = &data["repository"]["object"]["statusCheckRollup"]["contexts"];
            if contexts["nodes"].is_null() {
                return (
                    collected,
                    has_pending,
                    Some("missing pull request check page".to_owned()),
                );
            }
            has_pending |= extend_checks(contexts, &mut collected);
            let has_next = contexts["pageInfo"]["hasNextPage"]
                .as_bool()
                .unwrap_or(false);
            if has_next {
                cursor = contexts["pageInfo"]["endCursor"]
                    .as_str()
                    .map(ToOwned::to_owned);
                if cursor.is_none() {
                    return (
                        collected,
                        has_pending,
                        Some("missing endCursor for next check page".to_owned()),
                    );
                }
            }
        }
        (collected, has_pending, None)
    }
}

/// Convert a network failure into a `Stale` outcome carrying the cached value
/// and its age when cached data exists.
pub fn with_offline_fallback<T>(
    outcome: FetchOutcome<T>,
    cached: Option<(T, i64)>,
    now_ms: i64,
) -> FetchOutcome<T> {
    if let Some((value, cached_at_ms)) = cached {
        let reason = match &outcome {
            FetchOutcome::Stale { reason, .. } => Some(reason.as_str()),
            FetchOutcome::Denied { message, .. } if message.starts_with(OFFLINE_PREFIX) => {
                Some(message.as_str())
            }
            _ => None,
        };
        if let Some(reason) = reason {
            return stale_from_cache(value, cached_at_ms, now_ms, reason);
        }
    }
    outcome
}

/// Wrap cached data as `Stale` when the transport is offline.
pub fn stale_from_cache<T>(
    value: T,
    cached_at_ms: i64,
    now_ms: i64,
    reason: &str,
) -> FetchOutcome<T> {
    FetchOutcome::Stale {
        value,
        age_ms: now_ms.saturating_sub(cached_at_ms),
        reason: reason.to_owned(),
    }
}

enum ParsedEnvelope<T> {
    Ok {
        data: Value,
        rate: Option<RateLimitSnapshot>,
    },
    PartialWithError {
        data: Value,
        rate: Option<RateLimitSnapshot>,
        reason: String,
    },
    Terminal(FetchOutcome<T>),
}

fn parse_envelope<T>(raw: &str, target: &str, now_ms: i64) -> ParsedEnvelope<T> {
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return ParsedEnvelope::Terminal(FetchOutcome::Denied {
            message: "invalid JSON response from GitHub GraphQL".to_owned(),
            fetched_at_ms: now_ms,
        });
    };

    let data = root.get("data").cloned().unwrap_or(Value::Null);
    if data.is_null()
        && let Some(message) = root["message"].as_str()
        && root["errors"].as_array().is_none_or(Vec::is_empty)
    {
        let outcome = if message.to_ascii_lowercase().contains("rate limit") {
            FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: None,
                message: message.to_owned(),
                fetched_at_ms: now_ms,
            }
        } else {
            FetchOutcome::Denied {
                message: message.to_owned(),
                fetched_at_ms: now_ms,
            }
        };
        return ParsedEnvelope::Terminal(outcome);
    }
    let rate = data.get("rateLimit").and_then(|rl| {
        Some(RateLimitSnapshot {
            cost: u32::try_from(rl.get("cost")?.as_u64()?).ok()?,
            remaining: u32::try_from(rl.get("remaining")?.as_u64()?).ok()?,
            limit: u32::try_from(rl.get("limit")?.as_u64()?).ok()?,
            reset_at: rl
                .get("resetAt")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        })
    });

    if let Some(errors) = root.get("errors").and_then(Value::as_array)
        && !errors.is_empty()
    {
        let first_type = errors[0]
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let message = errors[0]
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("GraphQL error")
            .to_owned();
        let lower = message.to_ascii_lowercase();

        if first_type == "RATE_LIMITED" || lower.contains("rate limit") {
            return ParsedEnvelope::Terminal(FetchOutcome::RateLimited {
                remaining: rate.as_ref().map_or(0, |r| r.remaining),
                reset_at: rate.and_then(|r| r.reset_at),
                message,
                fetched_at_ms: now_ms,
            });
        }
        if first_type == "FORBIDDEN"
            || first_type == "INSUFFICIENT_SCOPES"
            || lower.contains("forbidden")
            || lower.contains("not accessible")
            || lower.contains("bad credentials")
        {
            return ParsedEnvelope::Terminal(FetchOutcome::Denied {
                message,
                fetched_at_ms: now_ms,
            });
        }
        if first_type == "NOT_FOUND" && data["repository"].is_null() {
            return ParsedEnvelope::Terminal(FetchOutcome::Deleted {
                target: target.to_owned(),
                message,
                fetched_at_ms: now_ms,
            });
        }
        if !data.is_null() && !data["repository"].is_null() {
            return ParsedEnvelope::PartialWithError {
                data,
                rate,
                reason: message,
            };
        }
        return ParsedEnvelope::Terminal(FetchOutcome::Denied {
            message,
            fetched_at_ms: now_ms,
        });
    }

    if let Some(ref r) = rate
        && r.remaining == 0
        && data["repository"].is_null()
    {
        return ParsedEnvelope::Terminal(FetchOutcome::RateLimited {
            remaining: 0,
            reset_at: r.reset_at.clone(),
            message: "GitHub API rate limit exhausted".to_owned(),
            fetched_at_ms: now_ms,
        });
    }

    ParsedEnvelope::Ok { data, rate }
}

const OFFLINE_PREFIX: &str = "offline: ";

fn terminal_reason<T>(outcome: FetchOutcome<T>) -> String {
    match outcome {
        FetchOutcome::Denied { message, .. }
        | FetchOutcome::Deleted { message, .. }
        | FetchOutcome::RateLimited { message, .. } => message,
        outcome => outcome.kind().to_owned(),
    }
}

fn outcome_from_transport<T>(err: TransportError, now_ms: i64) -> FetchOutcome<T> {
    match err {
        TransportError::Offline(msg) => FetchOutcome::Denied {
            message: format!("{OFFLINE_PREFIX}{msg}"),
            fetched_at_ms: now_ms,
        },
        TransportError::Failed(msg) => FetchOutcome::Denied {
            message: msg,
            fetched_at_ms: now_ms,
        },
    }
}

fn extract_rollup_meta(rollup: &Value) -> Option<(String, u64)> {
    let state = rollup.get("state").and_then(Value::as_str)?.to_owned();
    let total_count = rollup
        .get("contexts")
        .and_then(|contexts| contexts.get("totalCount"))
        .and_then(Value::as_u64)?;
    Some((state, total_count))
}

fn is_node_pending(node: &Value) -> bool {
    let typename = node.get("__typename").and_then(Value::as_str);
    let is_status_context = typename == Some("StatusContext")
        || (typename.is_none() && node.get("context").is_some() && node.get("name").is_none());
    if is_status_context {
        matches!(
            node.get("state").and_then(Value::as_str),
            Some("PENDING" | "EXPECTED") | None
        )
    } else {
        node.get("status").and_then(Value::as_str) != Some("COMPLETED")
    }
}

fn extend_checks(contexts: &Value, out: &mut Vec<CheckEntry>) -> bool {
    let Some(nodes) = contexts.get("nodes").and_then(Value::as_array) else {
        return false;
    };
    let mut has_pending = false;
    for node in nodes {
        // Support both CheckRun (`name`, `status`, `conclusion`) and StatusContext (`context`, `state`).
        let name = node
            .get("name")
            .or_else(|| node.get("context"))
            .and_then(Value::as_str);
        let Some(name) = name else {
            continue;
        };
        has_pending |= is_node_pending(node);
        let status = node
            .get("status")
            .or_else(|| node.get("state"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let conclusion = node
            .get("conclusion")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        out.push(CheckEntry {
            name: name.to_owned(),
            title: node
                .get("title")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            status,
            conclusion,
            started_at: node
                .get("startedAt")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
            completed_at: node
                .get("completedAt")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned),
        });
    }
    has_pending
}

fn parse_proposal(node: &Value, page_has_errors: bool) -> Option<ProposalRecord> {
    let number = node.get("number")?.as_u64()?;
    let provider_id = node
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let title = node
        .get("title")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let state = node
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let url = node
        .get("url")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let base_ref = node
        .get("baseRefName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let updated_at = node
        .get("updatedAt")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let commit = &node["commits"]["nodes"][0]["commit"];
    let head_oid = commit
        .get("oid")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let committed_at = commit
        .get("committedDate")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let contexts = &commit["statusCheckRollup"]["contexts"];
    let mut checks = Vec::new();
    let mut checks_complete = !(page_has_errors && contexts.is_null());
    if !contexts.is_null() {
        extend_checks(contexts, &mut checks);
        if contexts["pageInfo"]["hasNextPage"]
            .as_bool()
            .unwrap_or(false)
        {
            checks_complete = false;
        }
    }

    let revisions = head_oid
        .as_ref()
        .map(|oid| {
            vec![RevisionRecord {
                oid: oid.clone(),
                committed_at,
                replaced_by: None,
                checks: checks.clone(),
                checks_complete,
            }]
        })
        .unwrap_or_default();

    Some(ProposalRecord {
        provider_id,
        number,
        title,
        state,
        url,
        head_oid,
        base_ref,
        updated_at,
        checks,
        checks_complete,
        revisions,
    })
}

fn after_clause(cursor: Option<&str>) -> String {
    match cursor {
        Some(c) => format!(",after:\"{}\"", escape_gql(c)),
        None => String::new(),
    }
}

fn escape_gql(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

const CONTEXT_FIELDS: &str = "pageInfo{hasNextPage endCursor} nodes{__typename ... on CheckRun{name title status conclusion startedAt completedAt} ... on StatusContext{context state}}";

fn trunk_query(owner: &str, repo: &str, branch: &str) -> String {
    format!(
        "query{{rateLimit{{cost remaining limit resetAt}} repository(owner:\"{}\",name:\"{}\"){{ref(qualifiedName:\"refs/heads/{}\"){{target{{... on Commit{{oid committedDate statusCheckRollup{{state contexts(first:100){{totalCount {CONTEXT_FIELDS}}}}}}}}}}}}}}}",
        escape_gql(owner),
        escape_gql(repo),
        escape_gql(branch),
    )
}

fn prs_query(
    owner: &str,
    repo: &str,
    states: &str,
    page_size: usize,
    cursor: Option<&str>,
) -> String {
    format!(
        "query{{rateLimit{{cost remaining limit resetAt}} repository(owner:\"{}\",name:\"{}\"){{pullRequests(first:{page_size},states:[{states}],orderBy:{{field:UPDATED_AT,direction:DESC}}{}){{pageInfo{{hasNextPage endCursor}} nodes{{id number title state url baseRefName updatedAt commits(last:1){{nodes{{commit{{oid committedDate statusCheckRollup{{state contexts(first:100){{totalCount {CONTEXT_FIELDS}}}}}}}}}}}}}}}}}}}",
        escape_gql(owner),
        escape_gql(repo),
        after_clause(cursor),
    )
}

fn checks_page_query(owner: &str, repo: &str, oid: &str, cursor: &str) -> String {
    format!(
        "query{{rateLimit{{cost remaining limit resetAt}} repository(owner:\"{}\",name:\"{}\"){{object(expression:\"{}\"){{... on Commit{{statusCheckRollup{{contexts(first:100,after:\"{}\"){{{CONTEXT_FIELDS}}}}}}}}}}}}}",
        escape_gql(owner),
        escape_gql(repo),
        escape_gql(oid),
        escape_gql(cursor),
    )
}
