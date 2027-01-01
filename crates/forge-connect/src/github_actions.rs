//! GitHub Actions workflow dispatch through the action pipeline, run tracking,
//! CI evidence binding, hard-limit-preserving fallback, and superseded-run cancellation.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_core::ci_evidence::{CiResult, ReporterTrust};
use forge_core::routing::{
    DispatchRunState, EligibleRunner, JobRequirements, RejectedDestination, RequiredCheckAudit,
    RunnerDestination, TrackedDispatch, billable_usage_from_ms, plan_fallback_order,
    plan_superseded_cancellations, verify_required_checks_unchanged,
};
use forge_store::ci_evidence::CiScope;
use forge_store::dispatch::DispatchedRunRecord;
use forge_store::{ActionRecord, SqliteStore, StoreError};
use serde_json::{Value, json};

use crate::TransportError;
use crate::action::{
    ActionConditions, ActionError, ActionPipeline, ActionRequest, ActionTransport, Dispatch,
};
use crate::ci_evidence::{CommitObject, ReportedCheck, TestedCandidate};
use crate::github::GhCliTransport;
use crate::model::{
    RateBudget, RateBudgetKey, RateBudgetState, RateBudgetStore, RateLimitSnapshot,
    RequestPriority, format_unix_secs_rfc3339, parse_rfc3339_ms,
};

/// Default GitHub Actions reporter identity (GitHub Actions App ID 15368).
pub const GITHUB_ACTIONS_REPORTER: &str = "github-app:15368";
/// Default TTL for caching successful `verify_login` checks per account (60 seconds).
pub const DEFAULT_LOGIN_CACHE_TTL_MS: i64 = 60_000;
/// Default TTL for caching repository runner availability snapshots (30 seconds).
pub const DEFAULT_RUNNER_CACHE_TTL_MS: i64 = 30_000;
/// Default initial backoff interval between `follow_and_bind` polls (1 second).
pub const DEFAULT_POLL_INITIAL_BACKOFF_MS: u64 = 1_000;
/// Default maximum base backoff interval between `follow_and_bind` polls (30 seconds).
pub const DEFAULT_POLL_MAX_BACKOFF_MS: u64 = 30_000;
/// Default exponential backoff multiplier between `follow_and_bind` polls.
pub const DEFAULT_POLL_BACKOFF_MULTIPLIER: u32 = 2;

const RUNNER_PER_PAGE: usize = 100;
const RUNNER_MAX_PAGES_HEALTHY: usize = 10;
const RUNNER_MAX_PAGES_SLOWDOWN_2X: usize = 2;
const RUNNER_MAX_PAGES_SLOWDOWN_4X: usize = 1;

/// Configurable backoff and budget policy for [`GitHubActionsDispatcher::follow_and_bind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PollPolicy {
    pub initial_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub backoff_multiplier: u32,
    pub request_priority: RequestPriority,
}

impl Default for PollPolicy {
    fn default() -> Self {
        Self {
            initial_backoff_ms: DEFAULT_POLL_INITIAL_BACKOFF_MS,
            max_backoff_ms: DEFAULT_POLL_MAX_BACKOFF_MS,
            backoff_multiplier: DEFAULT_POLL_BACKOFF_MULTIPLIER,
            request_priority: RequestPriority::Background,
        }
    }
}

impl PollPolicy {
    /// Compute the bounded exponential backoff delay (in milliseconds) for
    /// `attempt` (0-indexed), scaled by [`RateBudget::slowdown_factor`].
    pub fn delay_ms(&self, attempt: usize, slowdown_factor: u32) -> u64 {
        let multiplier = u64::from(self.backoff_multiplier.max(1));
        let shift = u32::try_from(attempt).unwrap_or(u32::MAX).min(16);
        let exp = multiplier.saturating_pow(shift);
        let base = self
            .initial_backoff_ms
            .saturating_mul(exp)
            .min(self.max_backoff_ms);
        base.saturating_mul(u64::from(slowdown_factor.max(1)))
    }
}

/// Summary of a GitHub Actions workflow run returned by the REST API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRunSummary {
    pub id: u64,
    pub event: String,
    pub head_sha: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub run_attempt: u32,
    pub created_at_ms: i64,
    pub started_at_ms: Option<i64>,
    pub updated_at_ms: Option<i64>,
}

impl WorkflowRunSummary {
    pub fn is_terminal(&self) -> bool {
        self.status == "completed"
    }

    pub fn is_cancelled(&self) -> bool {
        self.status == "cancelling"
            || (self.status == "completed" && self.conclusion.as_deref() == Some("cancelled"))
    }
}

/// Summary of a single job inside a GitHub Actions workflow run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowJobSummary {
    pub id: u64,
    pub name: String,
    pub status: String,
    pub conclusion: Option<String>,
    pub runner_name: Option<String>,
    pub labels: Vec<String>,
    pub started_at_ms: Option<i64>,
    pub completed_at_ms: Option<i64>,
}

/// Transport abstraction for GitHub Actions dispatch, run monitoring, and cancellation.
pub trait GitHubActionsTransport {
    /// Permanent account identity string used in action previews.
    fn account(&self) -> &str;

    /// GitHub host instance (e.g. `github.com`).
    fn instance(&self) -> &str;

    /// Read the current commit SHA of `git_ref` (e.g. `refs/heads/feat` or `pull/42`).
    fn read_ref_sha(&self, repo: &str, git_ref: &str) -> Result<String, TransportError>;

    /// Check whether the authenticated account has write permission for GitHub Actions.
    fn check_actions_write_permission(&self, repo: &str) -> Result<bool, TransportError> {
        let _ = repo;
        Ok(true)
    }

    /// Check whether `runner_label` is currently available before dispatching.
    ///
    /// Returning `Ok(false)` triggers hard-limit-preserving fallback to the next
    /// eligible destination without creating a run.
    fn is_runner_available(&self, repo: &str, runner_label: &str) -> Result<bool, TransportError> {
        let _ = (repo, runner_label);
        Ok(true)
    }

    /// Send `POST /repos/{repo}/actions/workflows/{workflow}/dispatches` with
    /// `{"ref": git_ref, "inputs": {"runner": runner_input}}`.
    ///
    /// Returns `Ok(Some(run_id))` if the host returns run details, or `Ok(None)`
    /// for standard `204 No Content`.
    fn dispatch_workflow(
        &self,
        repo: &str,
        workflow: &str,
        git_ref: &str,
        runner_input: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<Option<u64>, TransportError>;

    /// List `workflow_dispatch` runs for `(repo, workflow, head_sha)`.
    fn list_workflow_runs(
        &self,
        repo: &str,
        workflow: &str,
        head_sha: &str,
    ) -> Result<Vec<WorkflowRunSummary>, TransportError>;

    /// Fetch the current state of a single workflow run.
    fn get_workflow_run(
        &self,
        repo: &str,
        run_id: u64,
    ) -> Result<WorkflowRunSummary, TransportError>;

    /// List jobs belonging to a workflow run.
    fn list_run_jobs(
        &self,
        repo: &str,
        run_id: u64,
    ) -> Result<Vec<WorkflowJobSummary>, TransportError>;

    /// Fetch the immutable Git commit object for `sha` so evidence binds to its exact tree.
    fn get_commit_object(&self, repo: &str, sha: &str) -> Result<CommitObject, TransportError>;

    /// Send `POST /repos/{repo}/actions/runs/{run_id}/cancel`.
    fn cancel_workflow_run(
        &self,
        repo: &str,
        run_id: u64,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError>;

    /// Wait between poll attempts in [`GitHubActionsDispatcher::follow_and_bind`].
    ///
    /// Defaults to a no-op so in-memory test transports do not incur wall-clock
    /// sleep delays; live transports override this to wait for `delay`.
    fn sleep_for_poll(&self, _delay: Duration) {}
}

trait ErasedRateBudgetStore: Send {
    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, String>;

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), String>;
}

struct SharedBudgetStore<S>(Arc<Mutex<S>>);

impl<S> ErasedRateBudgetStore for SharedBudgetStore<S>
where
    S: RateBudgetStore + Send + 'static,
    S::Error: std::fmt::Display,
{
    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, String> {
        let guard = self
            .0
            .lock()
            .map_err(|_| "rate budget store lock poisoned".to_owned())?;
        guard.load_budget(key).map_err(|err| err.to_string())
    }

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), String> {
        let mut guard = self
            .0
            .lock()
            .map_err(|_| "rate budget store lock poisoned".to_owned())?;
        guard
            .save_budget(key, state, updated_at_ms)
            .map_err(|err| err.to_string())
    }
}

/// Profile-backed [`RateBudgetStore`] reusing the existing `rate_budgets` table
/// in `SqliteStore`, with an in-memory mirror when another in-process handle
/// holds the single-writer lock.
struct ProfileBudgetStore {
    db_path: PathBuf,
    fallback: HashMap<RateBudgetKey, (RateBudgetState, i64)>,
}

impl ProfileBudgetStore {
    fn new(db_path: PathBuf) -> Self {
        Self {
            db_path,
            fallback: HashMap::new(),
        }
    }
}

impl ErasedRateBudgetStore for ProfileBudgetStore {
    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, String> {
        let db_entry = SqliteStore::open_readonly(&self.db_path)
            .ok()
            .and_then(|store| {
                store
                    .load_rate_budget(&key.provider, &key.instance, &key.account)
                    .ok()
                    .flatten()
            })
            .map(|rec| {
                (
                    RateBudgetState {
                        hourly_limit: rec.hourly_limit,
                        window_start_ms: rec.window_start_ms,
                        spent: rec.spent,
                        last_remaining: rec.last_remaining,
                        remote_limit: rec.remote_limit,
                        reset_at_ms: rec.reset_at_ms,
                        reset_at_raw: rec.reset_at_raw,
                    },
                    rec.updated_at_ms,
                )
            });

        match (db_entry, self.fallback.get(key)) {
            (Some((db_state, db_ts)), Some((mem_state, mem_ts))) => {
                if *mem_ts > db_ts {
                    Ok(Some(mem_state.clone()))
                } else {
                    Ok(Some(db_state))
                }
            }
            (Some((db_state, _)), None) => Ok(Some(db_state)),
            (None, Some((mem_state, _))) => Ok(Some(mem_state.clone())),
            (None, None) => Ok(None),
        }
    }

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), String> {
        self.fallback
            .insert(key.clone(), (state.clone(), updated_at_ms));
        if let Ok(mut store) = SqliteStore::open(&self.db_path) {
            let _ = store.save_budget(key, state, updated_at_ms);
        }
        Ok(())
    }
}

struct BudgetStoreAdapter<'a>(&'a mut dyn ErasedRateBudgetStore);

impl RateBudgetStore for BudgetStoreAdapter<'_> {
    type Error = String;

    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, Self::Error> {
        self.0.load_budget(key)
    }

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), Self::Error> {
        self.0.save_budget(key, state, updated_at_ms)
    }
}

#[derive(Debug, Clone)]
struct LoginCacheEntry {
    account: String,
    verified_at_ms: i64,
}

#[derive(Debug, Clone)]
struct RunnerSnapshot {
    fetched_at_ms: i64,
    online_identifiers: HashSet<String>,
    complete: bool,
    capped_by_budget: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedRateLimitHeaders {
    status_code: Option<u16>,
    remaining: Option<u32>,
    limit: Option<u32>,
    reset_at: Option<String>,
    retry_after_secs: Option<u64>,
}

type ClockFn = Arc<dyn Fn() -> i64 + Send + Sync>;
type SleepFn = Arc<dyn Fn(Duration) + Send + Sync>;
#[cfg(test)]
type TestApiRunner = Arc<
    dyn Fn(&str, &str, Option<&Value>) -> Result<(bool, Vec<u8>, Vec<u8>), TransportError>
        + Send
        + Sync,
>;

#[allow(clippy::disallowed_methods)]
fn system_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur| i64::try_from(dur.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

#[allow(clippy::disallowed_methods)]
fn system_sleep(delay: Duration) {
    if !delay.is_zero() {
        std::thread::sleep(delay);
    }
}

/// Live GitHub Actions transport backed by `gh api` and a profile-scoped [`GhCliTransport`].
pub struct GhCliActionsTransport {
    account: String,
    transport: GhCliTransport,
    budget_store: Mutex<Box<dyn ErasedRateBudgetStore>>,
    priority: RequestPriority,
    clock: ClockFn,
    sleep_hook: SleepFn,
    login_cache_ttl_ms: i64,
    runner_cache_ttl_ms: i64,
    login_cache: Mutex<Option<LoginCacheEntry>>,
    runner_cache: Mutex<HashMap<String, RunnerSnapshot>>,
    #[cfg(test)]
    test_runner: Option<TestApiRunner>,
}

impl GhCliActionsTransport {
    pub fn new(transport: GhCliTransport) -> Self {
        let db_path = transport.profile().database().to_path_buf();
        Self {
            account: transport.account().to_string(),
            transport,
            budget_store: Mutex::new(Box::new(ProfileBudgetStore::new(db_path))),
            priority: RequestPriority::Background,
            clock: Arc::new(system_now_ms),
            sleep_hook: Arc::new(system_sleep),
            login_cache_ttl_ms: DEFAULT_LOGIN_CACHE_TTL_MS,
            runner_cache_ttl_ms: DEFAULT_RUNNER_CACHE_TTL_MS,
            login_cache: Mutex::new(None),
            runner_cache: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_runner: None,
        }
    }

    /// Inject a shared [`RateBudgetStore`] for loading and updating per-account
    /// rate-budget state around every REST GET and POST call.
    pub fn with_budget_store<S>(mut self, store: Arc<Mutex<S>>) -> Self
    where
        S: RateBudgetStore + Send + 'static,
        S::Error: std::fmt::Display,
    {
        self.budget_store = Mutex::new(Box::new(SharedBudgetStore(store)));
        self
    }

    /// Configure the [`RequestPriority`] used when checking [`RateBudget`].
    pub fn with_request_priority(mut self, priority: RequestPriority) -> Self {
        self.priority = priority;
        self
    }

    /// Configure a deterministic clock returning Unix epoch milliseconds.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = clock;
        self
    }

    /// Configure a custom sleep hook used by [`GitHubActionsTransport::sleep_for_poll`].
    pub fn with_sleep_hook(mut self, sleep_hook: Arc<dyn Fn(Duration) + Send + Sync>) -> Self {
        self.sleep_hook = sleep_hook;
        self
    }

    /// Configure the TTL (in milliseconds) for cached `verify_login` checks.
    pub fn with_login_cache_ttl_ms(mut self, ttl_ms: i64) -> Self {
        self.login_cache_ttl_ms = ttl_ms.max(0);
        self
    }

    /// Configure the TTL (in milliseconds) for cached repository runner snapshots.
    pub fn with_runner_cache_ttl_ms(mut self, ttl_ms: i64) -> Self {
        self.runner_cache_ttl_ms = ttl_ms.max(0);
        self
    }

    #[cfg(test)]
    fn with_test_runner(mut self, runner: TestApiRunner) -> Self {
        self.test_runner = Some(runner);
        self
    }

    fn now_ms(&self) -> i64 {
        (self.clock)()
    }

    fn budget_key(&self) -> RateBudgetKey {
        RateBudgetKey::new(
            "github",
            self.transport.account().instance(),
            self.account.as_str(),
        )
    }

    fn check_budget(&self, cost: u32, now_ms: i64) -> Result<RateBudget, TransportError> {
        let key = self.budget_key();
        let mut guard = self
            .budget_store
            .lock()
            .map_err(|_| TransportError::Failed("rate budget store lock poisoned".into()))?;
        let adapter = BudgetStoreAdapter(guard.as_mut());
        let mut budget = RateBudget::load_or_default(&adapter, &key, now_ms)
            .map_err(|err| TransportError::Failed(format!("could not load rate budget: {err}")))?;
        if !budget.can_spend_for(cost, self.priority, now_ms) {
            return Err(rate_limited_from_budget(&budget, self.priority, now_ms));
        }
        Ok(budget)
    }

    fn record_response_budget(
        &self,
        headers: &ParsedRateLimitHeaders,
        is_rate_limited: bool,
        now_ms: i64,
    ) -> Result<(), TransportError> {
        let key = self.budget_key();
        let mut guard = self
            .budget_store
            .lock()
            .map_err(|_| TransportError::Failed("rate budget store lock poisoned".into()))?;
        let mut adapter = BudgetStoreAdapter(guard.as_mut());
        let mut budget = RateBudget::load_or_default(&adapter, &key, now_ms)
            .map_err(|err| TransportError::Failed(format!("could not load rate budget: {err}")))?;

        if is_rate_limited {
            budget.record_local_spend(1, now_ms);
            budget.record_remote_exhausted(
                headers.remaining.unwrap_or(0),
                headers.reset_at.as_deref(),
                now_ms,
            );
        } else if let Some(remaining) = headers.remaining {
            let limit = headers
                .limit
                .or_else(|| budget.remote_limit())
                .unwrap_or(5_000);
            budget.record(
                &RateLimitSnapshot {
                    cost: 1,
                    remaining,
                    limit,
                    reset_at: headers.reset_at.clone(),
                },
                now_ms,
            );
        } else {
            budget.record_local_spend(1, now_ms);
        }

        budget
            .persist(&mut adapter, &key, now_ms)
            .map_err(|err| TransportError::Failed(format!("could not persist rate budget: {err}")))
    }

    fn require_account(&self, repo: &str) -> Result<(), TransportError> {
        validate_repo(repo)?;
        self.transport.require_repository(repo)?;
        self.transport.require_active()?;

        let now_ms = self.now_ms();
        if self.login_cache_ttl_ms > 0
            && let Ok(guard) = self.login_cache.lock()
            && let Some(entry) = guard.as_ref()
            && entry.account == self.account
            && now_ms >= entry.verified_at_ms
            && now_ms.saturating_sub(entry.verified_at_ms) < self.login_cache_ttl_ms
        {
            return Ok(());
        }

        let user = self.api_get("user")?;
        if user["id"]
            .as_u64()
            .is_none_or(|id| id.to_string() != self.transport.account().user_id())
        {
            return Err(TransportError::Failed(
                "isolated gh login does not match the selected permanent GitHub user ID".into(),
            ));
        }

        if let Ok(mut guard) = self.login_cache.lock() {
            *guard = Some(LoginCacheEntry {
                account: self.account.clone(),
                verified_at_ms: now_ms,
            });
        }
        Ok(())
    }

    fn api_get(&self, endpoint: &str) -> Result<Value, TransportError> {
        let now_ms = self.now_ms();
        let _ = self.check_budget(1, now_ms)?;

        let (success, stdout, stderr) = {
            #[cfg(test)]
            if let Some(runner) = &self.test_runner {
                runner("GET", endpoint, None)?
            } else {
                self.run_gh_get(endpoint)?
            }
            #[cfg(not(test))]
            {
                self.run_gh_get(endpoint)?
            }
        };

        let (headers, body, rate_limited) = parse_gh_api_response(&stdout, &stderr, now_ms);
        self.record_response_budget(&headers, rate_limited, now_ms)?;

        if rate_limited {
            return Err(rate_limited_from_headers("GET", endpoint, &headers));
        }
        if !success {
            if is_offline_stderr(&stderr) {
                return Err(TransportError::Offline(
                    "gh could not connect to GitHub".into(),
                ));
            }
            return Err(TransportError::Failed(format_safe_http_failure(
                "GET",
                endpoint,
                headers.status_code,
            )));
        }
        serde_json::from_slice(body)
            .map_err(|err| TransportError::Failed(format!("invalid JSON from gh api: {err}")))
    }

    fn run_gh_get(&self, endpoint: &str) -> Result<(bool, Vec<u8>, Vec<u8>), TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "--include",
            "--hostname",
            self.transport.account().instance(),
            "--method",
            "GET",
            endpoint,
        ])?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = command
            .output()
            .map_err(|err| TransportError::Failed(format!("gh api GET failed: {err}")))?;
        Ok((output.status.success(), output.stdout, output.stderr))
    }

    fn api_post(
        &self,
        endpoint: &str,
        body: Option<&Value>,
        dispatch: Dispatch<'_>,
    ) -> Result<Option<Value>, TransportError> {
        let now_ms = self.now_ms();
        let _ = self.check_budget(1, now_ms)?;

        let (success, stdout, stderr) = {
            #[cfg(test)]
            if let Some(runner) = &self.test_runner {
                dispatch.start(|| runner("POST", endpoint, body))?
            } else {
                self.run_gh_post(endpoint, body, dispatch)?
            }
            #[cfg(not(test))]
            {
                self.run_gh_post(endpoint, body, dispatch)?
            }
        };

        let (headers, resp_body, rate_limited) = parse_gh_api_response(&stdout, &stderr, now_ms);
        self.record_response_budget(&headers, rate_limited, now_ms)?;

        if rate_limited {
            return Err(rate_limited_from_headers("POST", endpoint, &headers));
        }
        if !success {
            if is_offline_stderr(&stderr) {
                return Err(TransportError::Offline(
                    "gh could not connect to GitHub".into(),
                ));
            }
            return Err(TransportError::Failed(format_safe_http_failure(
                "POST",
                endpoint,
                headers.status_code,
            )));
        }
        if resp_body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(None);
        }
        let parsed = serde_json::from_slice(resp_body)
            .map_err(|err| TransportError::Failed(format!("invalid JSON from gh api: {err}")))?;
        Ok(Some(parsed))
    }

    fn run_gh_post(
        &self,
        endpoint: &str,
        body: Option<&Value>,
        dispatch: Dispatch<'_>,
    ) -> Result<(bool, Vec<u8>, Vec<u8>), TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "--include",
            "--hostname",
            self.transport.account().instance(),
            "--method",
            "POST",
            endpoint,
        ])?;
        if body.is_some() {
            command.args(["--input", "-"]);
            command.stdin(Stdio::piped());
        } else {
            command.stdin(Stdio::null());
        }
        command.stdout(Stdio::piped()).stderr(Stdio::piped());

        let mut child = dispatch.start(|| {
            command
                .spawn()
                .map_err(|err| TransportError::Failed(format!("could not spawn gh api: {err}")))
        })?;
        if let Some(payload) = body
            && let Some(mut stdin) = child.stdin.take()
        {
            let bytes = serde_json::to_vec(payload)
                .map_err(|err| TransportError::Failed(format!("invalid request body: {err}")))?;
            stdin
                .write_all(&bytes)
                .map_err(|err| TransportError::Failed(format!("could not write body: {err}")))?;
        }
        let (status, stdout, stderr) = dispatch.wait_for_child_output(child)?;
        Ok((status.success(), stdout, stderr))
    }
}

impl GitHubActionsTransport for GhCliActionsTransport {
    fn account(&self) -> &str {
        &self.account
    }

    fn instance(&self) -> &str {
        self.transport.account().instance()
    }

    fn read_ref_sha(&self, repo: &str, git_ref: &str) -> Result<String, TransportError> {
        self.require_account(repo)?;
        if let Some(number) = git_ref.strip_prefix("pull/") {
            let value = self.api_get(&format!("repos/{repo}/pulls/{number}"))?;
            return value["head"]["sha"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| TransportError::Failed("missing pull head sha".into()));
        }
        let trimmed = git_ref.strip_prefix("refs/").unwrap_or(git_ref);
        let value = self.api_get(&format!("repos/{repo}/git/ref/{trimmed}"))?;
        value["object"]["sha"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| TransportError::Failed("missing git ref sha".into()))
    }

    fn check_actions_write_permission(&self, repo: &str) -> Result<bool, TransportError> {
        self.require_account(repo)?;
        let value = self.api_get(&format!("repos/{repo}"))?;
        Ok(value["permissions"]["push"].as_bool() == Some(true)
            || value["permissions"]["admin"].as_bool() == Some(true)
            || value["permissions"]["maintain"].as_bool() == Some(true))
    }

    fn is_runner_available(&self, repo: &str, runner_label: &str) -> Result<bool, TransportError> {
        if is_github_hosted_runner_label(runner_label) {
            return Ok(true);
        }
        self.require_account(repo)?;

        let now_ms = self.now_ms();
        if self.runner_cache_ttl_ms > 0
            && let Ok(guard) = self.runner_cache.lock()
            && let Some(snapshot) = guard.get(repo)
            && now_ms >= snapshot.fetched_at_ms
            && now_ms.saturating_sub(snapshot.fetched_at_ms) < self.runner_cache_ttl_ms
        {
            if snapshot.online_identifiers.contains(runner_label) {
                return Ok(true);
            }
            if snapshot.complete || snapshot.capped_by_budget {
                return Ok(false);
            }
        }

        let budget = self.check_budget(1, now_ms)?;
        let max_pages = runner_scan_page_cap(&budget, self.priority);
        let mut online_identifiers = HashSet::new();
        let mut complete = false;
        let mut capped_by_budget = false;

        for page in 1..=max_pages {
            let value = match self.api_get(&format!(
                "repos/{repo}/actions/runners?per_page={RUNNER_PER_PAGE}&page={page}"
            )) {
                Ok(value) => value,
                Err(TransportError::RateLimited { .. }) if page > 1 => {
                    // Stop pagination cleanly when a multi-page scan hits the safety floor.
                    capped_by_budget = true;
                    break;
                }
                Err(err) => return Err(err),
            };
            let runners = value["runners"]
                .as_array()
                .ok_or_else(|| TransportError::Failed("missing runners array".into()))?;
            for runner in runners {
                if runner["status"].as_str() == Some("online") {
                    if let Some(name) = runner["name"].as_str() {
                        online_identifiers.insert(name.to_owned());
                    }
                    if let Some(labels) = runner["labels"].as_array() {
                        for label in labels {
                            if let Some(name) = label["name"].as_str() {
                                online_identifiers.insert(name.to_owned());
                            }
                        }
                    }
                }
            }
            if runners.len() < RUNNER_PER_PAGE {
                complete = true;
                break;
            }
            if online_identifiers.contains(runner_label) {
                break;
            }
            if page == max_pages {
                capped_by_budget = true;
            }
        }

        let found = online_identifiers.contains(runner_label);
        if self.runner_cache_ttl_ms > 0
            && let Ok(mut guard) = self.runner_cache.lock()
        {
            guard.insert(
                repo.to_owned(),
                RunnerSnapshot {
                    fetched_at_ms: now_ms,
                    online_identifiers,
                    complete,
                    capped_by_budget,
                },
            );
        }
        Ok(found)
    }

    fn dispatch_workflow(
        &self,
        repo: &str,
        workflow: &str,
        git_ref: &str,
        runner_input: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<Option<u64>, TransportError> {
        self.require_account(repo)?;
        validate_workflow(workflow)?;
        let body = json!({
            "ref": git_ref,
            "inputs": {
                "runner": runner_input,
            }
        });
        let endpoint = format!("repos/{repo}/actions/workflows/{workflow}/dispatches");
        let response = self.api_post(&endpoint, Some(&body), dispatch)?;
        Ok(response.and_then(|v| v["workflow_run_id"].as_u64()))
    }

    fn list_workflow_runs(
        &self,
        repo: &str,
        workflow: &str,
        head_sha: &str,
    ) -> Result<Vec<WorkflowRunSummary>, TransportError> {
        self.require_account(repo)?;
        validate_workflow(workflow)?;
        let endpoint = format!(
            "repos/{repo}/actions/workflows/{workflow}/runs?event=workflow_dispatch&head_sha={head_sha}&per_page=20"
        );
        let value = self.api_get(&endpoint)?;
        let runs = value["workflow_runs"]
            .as_array()
            .ok_or_else(|| TransportError::Failed("missing workflow_runs array".into()))?;
        runs.iter().map(parse_workflow_run).collect()
    }

    fn get_workflow_run(
        &self,
        repo: &str,
        run_id: u64,
    ) -> Result<WorkflowRunSummary, TransportError> {
        self.require_account(repo)?;
        let value = self.api_get(&format!("repos/{repo}/actions/runs/{run_id}"))?;
        parse_workflow_run(&value)
    }

    fn list_run_jobs(
        &self,
        repo: &str,
        run_id: u64,
    ) -> Result<Vec<WorkflowJobSummary>, TransportError> {
        self.require_account(repo)?;
        let value = self.api_get(&format!(
            "repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
        ))?;
        let jobs = value["jobs"]
            .as_array()
            .ok_or_else(|| TransportError::Failed("missing jobs array".into()))?;
        jobs.iter().map(parse_workflow_job).collect()
    }

    fn get_commit_object(&self, repo: &str, sha: &str) -> Result<CommitObject, TransportError> {
        self.require_account(repo)?;
        let value = self.api_get(&format!("repos/{repo}/git/commits/{sha}"))?;
        let oid = value["sha"]
            .as_str()
            .ok_or_else(|| TransportError::Failed("missing commit sha".into()))?
            .to_owned();
        let tree = value["tree"]["sha"].as_str().map(str::to_owned);
        let parents = value["parents"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|p| p["sha"].as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        Ok(CommitObject { oid, tree, parents })
    }

    fn cancel_workflow_run(
        &self,
        repo: &str,
        run_id: u64,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        self.require_account(repo)?;
        let endpoint = format!("repos/{repo}/actions/runs/{run_id}/cancel");
        let _ = self.api_post(&endpoint, None, dispatch)?;
        Ok(())
    }

    fn sleep_for_poll(&self, delay: Duration) {
        (self.sleep_hook)(delay);
    }
}

/// Request to dispatch a GitHub Actions workflow using its `runner` input.
#[derive(Debug, Clone)]
pub struct WorkflowDispatchRequest {
    pub action_id: String,
    pub repository: String,
    pub workflow: String,
    pub target_ref: String,
    pub expected_revision: String,
    pub requirements: JobRequirements,
    pub destinations: Vec<RunnerDestination>,
    pub preferred_order: Vec<String>,
    pub actors: ActionActors,
    pub grant_id: Option<String>,
    pub now_ms: i64,
    pub policy_allowed: bool,
}

/// Result of dispatching a workflow through the action pipeline.
#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    pub action: ActionRecord,
    pub chosen: EligibleRunner,
    pub skipped_unavailable: Vec<String>,
    pub rejected: Vec<RejectedDestination>,
    pub run_id: Option<u64>,
    pub record: DispatchedRunRecord,
}

/// Trunk-pinned evidence binding policy for following and recording a run.
#[derive(Debug, Clone)]
pub struct EvidenceBindingPolicy {
    pub workflow_digest: String,
    pub base_sha: String,
    pub reporter: String,
    pub reporter_trust: ReporterTrust,
    pub required_checks: Vec<String>,
}

/// Result of following a dispatched run to completion and binding its evidence.
#[derive(Debug, Clone)]
pub struct FollowedRunOutcome {
    pub run: WorkflowRunSummary,
    pub jobs: Vec<WorkflowJobSummary>,
    pub bound_results: Vec<CiResult>,
    pub required_checks: RequiredCheckAudit,
    pub runner_verified: bool,
    pub duration_secs: u64,
    pub minutes_used: u64,
    pub record: DispatchedRunRecord,
}

/// Result of cancelling a superseded workflow run.
#[derive(Debug, Clone)]
pub struct CancelledRunOutcome {
    pub run_id: u64,
    pub action: ActionRecord,
    pub duration_secs: u64,
    pub minutes_used: u64,
}

/// Errors from GitHub Actions dispatch, follow, or cancellation.
#[derive(Debug)]
pub enum DispatchError {
    InvalidInput(String),
    NoEligibleDestination {
        rejected: Vec<RejectedDestination>,
    },
    AllEligibleUnavailable {
        attempted: Vec<String>,
        rejected: Vec<RejectedDestination>,
    },
    Action(ActionError),
    Transport(TransportError),
    Store(StoreError),
    RunNotCompleted {
        run_id: u64,
        status: String,
    },
}

impl From<ActionError> for DispatchError {
    fn from(value: ActionError) -> Self {
        Self::Action(value)
    }
}

impl From<TransportError> for DispatchError {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<StoreError> for DispatchError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

/// Coordinates GitHub Actions dispatch, run following, evidence binding, and cancellation.
pub struct GitHubActionsDispatcher<'a, T: GitHubActionsTransport> {
    store: &'a mut SqliteStore,
    transport: &'a T,
    poll_policy: PollPolicy,
}

impl<'a, T: GitHubActionsTransport> GitHubActionsDispatcher<'a, T> {
    pub fn new(store: &'a mut SqliteStore, transport: &'a T) -> Self {
        Self {
            store,
            transport,
            poll_policy: PollPolicy::default(),
        }
    }

    /// Configure the [`PollPolicy`] used by [`Self::follow_and_bind`].
    pub fn with_poll_policy(mut self, poll_policy: PollPolicy) -> Self {
        self.poll_policy = poll_policy;
        self
    }

    /// Dispatch a workflow run through [`ActionPipeline`], passing `inputs.runner`
    /// and falling back ONLY to destinations that satisfy every hard limit.
    pub fn dispatch(
        &mut self,
        request: &WorkflowDispatchRequest,
    ) -> Result<DispatchOutcome, DispatchError> {
        validate_repo(&request.repository)?;
        validate_workflow(&request.workflow)?;
        if request.target_ref.trim().is_empty() || request.expected_revision.trim().is_empty() {
            return Err(DispatchError::InvalidInput(
                "target_ref and expected_revision must be non-empty".into(),
            ));
        }

        let preferred: Vec<&str> = request.preferred_order.iter().map(String::as_str).collect();
        let plan = plan_fallback_order(&request.requirements, &request.destinations, &preferred);

        let existing_action = self.store.get_action(&request.action_id)?;
        let existing_record = self.store.get_dispatched_run(&request.action_id)?;

        // Fast-path replay of an already-confirmed dispatch: verify intent matches,
        // backfill a delayed github_run_id if still missing, and return the saved outcome
        // without re-checking runner availability or re-entering the pipeline.
        if let (Some(act), Some(mut rec)) = (&existing_action, existing_record.clone())
            && ActionState::parse(&act.state) == Some(ActionState::Confirmed)
        {
            if rec.repository != request.repository
                || rec.workflow != request.workflow
                || rec.target_ref != request.target_ref
                || rec.head_sha != request.expected_revision
            {
                return Err(DispatchError::Action(ActionError::Invalid(
                    "action id belongs to a different intent",
                )));
            }
            if rec.github_run_id.is_none() {
                let empty = HashSet::new();
                if let Ok(Some(run)) = find_dispatched_run(
                    self.transport,
                    &rec.repository,
                    &rec.workflow,
                    &rec.head_sha,
                    rec.created_at_ms,
                    &empty,
                ) {
                    rec.github_run_id = Some(run.id);
                    rec.updated_at_ms = request.now_ms;
                    self.store.upsert_dispatched_run(&rec)?;
                }
            }
            let chosen = plan
                .eligible
                .iter()
                .find(|c| {
                    c.destination_id == rec.destination_id && c.runner_label == rec.runner_label
                })
                .cloned()
                .unwrap_or_else(|| EligibleRunner {
                    destination_id: rec.destination_id.clone(),
                    runner_label: rec.runner_label.clone(),
                    reliability_bps: 0,
                    price_per_min_micro_usd: 0,
                });
            return Ok(DispatchOutcome {
                action: act.clone(),
                run_id: rec.github_run_id,
                chosen,
                rejected: plan.rejected,
                skipped_unavailable: Vec::new(),
                record: rec,
            });
        }

        let dispatch_window_start_ms = existing_record
            .as_ref()
            .map(|rec| rec.created_at_ms)
            .or_else(|| existing_action.as_ref().map(|act| act.created_at_ms))
            .unwrap_or(request.now_ms);

        let mut skipped_unavailable = Vec::new();
        let chosen = if let Some(ref act) = existing_action {
            // Recovery/replay of an existing action must match an eligible destination
            // from the current hard-limit plan without requiring an online runner check.
            let prev_match = if let Some(ref prev) = existing_record {
                plan.eligible.iter().find(|c| {
                    c.destination_id == prev.destination_id && c.runner_label == prev.runner_label
                })
            } else {
                let prefix = format!(
                    "gh-dispatch:{}:{}:{}:{}:",
                    request.repository,
                    request.workflow,
                    request.target_ref,
                    request.expected_revision
                );
                act.idempotency_key
                    .strip_prefix(&prefix)
                    .and_then(|label| plan.eligible.iter().find(|c| c.runner_label == label))
            };
            let Some(candidate) = prev_match.cloned() else {
                return Err(DispatchError::NoEligibleDestination {
                    rejected: plan.rejected,
                });
            };
            candidate
        } else {
            if plan.eligible.is_empty() {
                return Err(DispatchError::NoEligibleDestination {
                    rejected: plan.rejected,
                });
            }

            let mut selected: Option<EligibleRunner> = None;
            let mut last_availability_err: Option<TransportError> = None;
            for candidate in &plan.eligible {
                if candidate.runner_label.trim().is_empty() {
                    skipped_unavailable.push(candidate.destination_id.clone());
                    continue;
                }
                match self
                    .transport
                    .is_runner_available(&request.repository, &candidate.runner_label)
                {
                    Ok(true) => {
                        selected = Some(candidate.clone());
                        break;
                    }
                    Ok(false) => {
                        skipped_unavailable.push(candidate.destination_id.clone());
                    }
                    Err(err) => {
                        last_availability_err = Some(err);
                        skipped_unavailable.push(candidate.destination_id.clone());
                    }
                }
            }

            match selected {
                Some(candidate) => candidate,
                None => {
                    if let Some(err) = last_availability_err {
                        return Err(DispatchError::Transport(err));
                    }
                    return Err(DispatchError::AllEligibleUnavailable {
                        attempted: skipped_unavailable,
                        rejected: plan.rejected,
                    });
                }
            }
        };

        // Snapshot existing workflow_dispatch run IDs only on a fresh first attempt.
        // On recovery/replay of an existing action, keep baseline empty so the run
        // started by the original attempt is never excluded from read-back.
        let baseline_run_ids: HashSet<u64> = if existing_action.is_some() {
            HashSet::new()
        } else {
            self.transport
                .list_workflow_runs(
                    &request.repository,
                    &request.workflow,
                    &request.expected_revision,
                )
                .unwrap_or_default()
                .into_iter()
                .map(|run| run.id)
                .collect()
        };

        let idempotency_key = format!(
            "gh-dispatch:{}:{}:{}:{}:{}",
            request.repository,
            request.workflow,
            request.target_ref,
            request.expected_revision,
            chosen.runner_label
        );
        let preview = ActionPreview {
            account: self.transport.account().to_owned(),
            target: ActionTarget {
                repository: request.repository.clone(),
                subject: request.target_ref.clone(),
            },
            expected_revision: request.expected_revision.clone(),
            effect: format!(
                "dispatch {} on {} with inputs.runner={}",
                request.workflow, request.target_ref, chosen.runner_label
            ),
            cost: format!(
                "runs workflow on {} ({} micro-USD/min)",
                chosen.destination_id, chosen.price_per_min_micro_usd
            ),
            action_class: ActionKind::DispatchJob.class(),
            action_kind: ActionKind::DispatchJob,
            idempotency_key: idempotency_key.clone(),
        };

        let action_request = ActionRequest {
            id: request.action_id.clone(),
            preview,
            actors: request.actors.clone(),
            grant_id: request.grant_id.clone(),
            approval: None,
        };

        let adapter = WorkflowDispatchActionAdapter {
            transport: self.transport,
            workflow: &request.workflow,
            runner_label: &chosen.runner_label,
            dispatch_window_start_ms,
            baseline_run_ids: &baseline_run_ids,
            observed_run_id: RefCell::new(None),
        };

        let policy_allowed = request.policy_allowed;
        let now_ms = request.now_ms;
        let action = ActionPipeline::new(self.store, &adapter).execute(&action_request, |_| {
            Ok(ActionConditions {
                now_ms,
                policy_allowed,
                permission_allowed: true,
            })
        })?;

        let parsed_state = ActionState::parse(&action.state);
        let mut run_id = existing_record
            .as_ref()
            .and_then(|rec| rec.github_run_id)
            .or_else(|| *adapter.observed_run_id.borrow());
        if parsed_state == Some(ActionState::Confirmed) && run_id.is_none() {
            run_id = find_dispatched_run(
                self.transport,
                &request.repository,
                &request.workflow,
                &request.expected_revision,
                dispatch_window_start_ms,
                &baseline_run_ids,
            )
            .ok()
            .flatten()
            .map(|run| run.id);
        }

        let default_status = match parsed_state {
            Some(ActionState::Confirmed) => "dispatched",
            Some(ActionState::Unconfirmed) => "unconfirmed",
            Some(ActionState::Superseded) => "superseded",
            Some(ActionState::Refused | ActionState::NotSent) => "failed",
            _ => "dispatched",
        };

        let record = if let Some(mut prev) = existing_record {
            if prev.github_run_id.is_none() {
                prev.github_run_id = run_id;
            }
            if prev.status == "unconfirmed" && parsed_state == Some(ActionState::Confirmed) {
                prev.status = "dispatched".to_owned();
                prev.updated_at_ms = request.now_ms;
            }
            prev
        } else {
            DispatchedRunRecord {
                id: request.action_id.clone(),
                idempotency_key,
                repository: request.repository.clone(),
                workflow: request.workflow.clone(),
                target_ref: request.target_ref.clone(),
                head_sha: request.expected_revision.clone(),
                runner_label: chosen.runner_label.clone(),
                destination_id: chosen.destination_id.clone(),
                github_run_id: run_id,
                status: default_status.to_owned(),
                conclusion: None,
                superseded_by: None,
                duration_secs: 0,
                minutes_used: 0,
                created_at_ms: dispatch_window_start_ms,
                updated_at_ms: request.now_ms,
            }
        };
        if matches!(
            parsed_state,
            Some(ActionState::Confirmed | ActionState::Unconfirmed)
        ) {
            self.store.upsert_dispatched_run(&record)?;
        }

        Ok(DispatchOutcome {
            action,
            chosen,
            skipped_unavailable,
            rejected: plan.rejected,
            run_id,
            record,
        })
    }

    /// Follow a dispatched run until it reaches a terminal state, verify runner
    /// and required check names, and bind every job as exact [`CiResult`] evidence.
    pub fn follow_and_bind(
        &mut self,
        dispatch_id: &str,
        policy: &EvidenceBindingPolicy,
        max_polls: usize,
        now_ms: i64,
    ) -> Result<FollowedRunOutcome, DispatchError> {
        let poll_policy = self.poll_policy;
        let transport = self.transport;
        self.follow_and_bind_with_policy(
            dispatch_id,
            policy,
            max_polls,
            &poll_policy,
            now_ms,
            |delay| transport.sleep_for_poll(delay),
        )
    }

    /// Follow a dispatched run using an explicit [`PollPolicy`] and deterministic
    /// sleep hook (advancing simulated time by each wait interval).
    pub fn follow_and_bind_with_policy(
        &mut self,
        dispatch_id: &str,
        policy: &EvidenceBindingPolicy,
        max_polls: usize,
        poll_policy: &PollPolicy,
        now_ms: i64,
        mut sleep: impl FnMut(Duration),
    ) -> Result<FollowedRunOutcome, DispatchError> {
        let mut record = self.store.get_dispatched_run(dispatch_id)?.ok_or_else(|| {
            DispatchError::InvalidInput(format!("unknown dispatch {dispatch_id}"))
        })?;
        let polls = max_polls.max(1);
        let budget_key = RateBudgetKey::new(
            "github",
            self.transport.instance(),
            self.transport.account(),
        );
        let mut current_ms = now_ms;

        let run_id = if let Some(id) = record.github_run_id {
            id
        } else {
            let empty = HashSet::new();
            let mut found = None;
            for attempt in 0..polls {
                let mut budget = RateBudget::load_or_default(self.store, &budget_key, current_ms)?;
                if !budget.can_spend_for(1, poll_policy.request_priority, current_ms) {
                    record.updated_at_ms = current_ms;
                    self.store.upsert_dispatched_run(&record)?;
                    return Err(DispatchError::Transport(rate_limited_from_budget(
                        &budget,
                        poll_policy.request_priority,
                        current_ms,
                    )));
                }
                if let Some(run) = find_dispatched_run(
                    self.transport,
                    &record.repository,
                    &record.workflow,
                    &record.head_sha,
                    record.created_at_ms,
                    &empty,
                )? {
                    found = Some(run.id);
                    break;
                }
                if attempt + 1 < polls {
                    let mut budget =
                        RateBudget::load_or_default(self.store, &budget_key, current_ms)?;
                    let delay_ms = poll_policy.delay_ms(attempt, budget.slowdown_factor());
                    let next_ms =
                        current_ms.saturating_add(i64::try_from(delay_ms).unwrap_or(i64::MAX));
                    if !budget.can_spend_for(1, poll_policy.request_priority, next_ms) {
                        record.updated_at_ms = current_ms;
                        self.store.upsert_dispatched_run(&record)?;
                        return Err(DispatchError::Transport(rate_limited_from_budget(
                            &budget,
                            poll_policy.request_priority,
                            current_ms,
                        )));
                    }
                    if delay_ms > 0 {
                        sleep(Duration::from_millis(delay_ms));
                        current_ms = next_ms;
                    }
                }
            }
            let Some(id) = found else {
                return Err(DispatchError::RunNotCompleted {
                    run_id: 0,
                    status: record.status,
                });
            };
            record.github_run_id = Some(id);
            record.updated_at_ms = current_ms;
            self.store.upsert_dispatched_run(&record)?;
            id
        };

        let mut latest_run: Option<WorkflowRunSummary> = None;
        for attempt in 0..polls {
            let mut budget = RateBudget::load_or_default(self.store, &budget_key, current_ms)?;
            if !budget.can_spend_for(1, poll_policy.request_priority, current_ms) {
                if let Some(ref run) = latest_run {
                    record.status = run.status.clone();
                }
                record.updated_at_ms = current_ms;
                self.store.upsert_dispatched_run(&record)?;
                return Err(DispatchError::Transport(rate_limited_from_budget(
                    &budget,
                    poll_policy.request_priority,
                    current_ms,
                )));
            }
            let run = match self.transport.get_workflow_run(&record.repository, run_id) {
                Ok(run) => run,
                Err(err @ TransportError::RateLimited { .. }) => {
                    if let Some(ref prev) = latest_run {
                        record.status = prev.status.clone();
                    }
                    record.updated_at_ms = current_ms;
                    self.store.upsert_dispatched_run(&record)?;
                    return Err(DispatchError::Transport(err));
                }
                Err(err) => return Err(DispatchError::Transport(err)),
            };
            let is_terminal = run.is_terminal();
            latest_run = Some(run);
            if is_terminal {
                break;
            }
            if attempt + 1 < polls {
                let mut budget = RateBudget::load_or_default(self.store, &budget_key, current_ms)?;
                let delay_ms = poll_policy.delay_ms(attempt, budget.slowdown_factor());
                let next_ms =
                    current_ms.saturating_add(i64::try_from(delay_ms).unwrap_or(i64::MAX));
                if !budget.can_spend_for(1, poll_policy.request_priority, next_ms) {
                    if let Some(ref run) = latest_run {
                        record.status = run.status.clone();
                    }
                    record.updated_at_ms = current_ms;
                    self.store.upsert_dispatched_run(&record)?;
                    return Err(DispatchError::Transport(rate_limited_from_budget(
                        &budget,
                        poll_policy.request_priority,
                        current_ms,
                    )));
                }
                if delay_ms > 0 {
                    sleep(Duration::from_millis(delay_ms));
                    current_ms = next_ms;
                }
            }
        }

        let latest_run = latest_run.ok_or_else(|| DispatchError::RunNotCompleted {
            run_id,
            status: record.status.clone(),
        })?;

        if !latest_run.is_terminal() {
            record.status = latest_run.status.clone();
            record.updated_at_ms = current_ms;
            self.store.upsert_dispatched_run(&record)?;
            return Err(DispatchError::RunNotCompleted {
                run_id,
                status: latest_run.status,
            });
        }

        let jobs = self.transport.list_run_jobs(&record.repository, run_id)?;
        let (duration_secs, minutes_used) = compute_run_usage(&latest_run, &jobs);

        let observed_names: Vec<String> = jobs.iter().map(|j| j.name.clone()).collect();
        let required_checks =
            verify_required_checks_unchanged(&policy.required_checks, &observed_names);

        let runner_verified = !jobs.is_empty()
            && jobs
                .iter()
                .all(|job| job_matches_runner_label(job, &record.runner_label));

        let commit_obj = self
            .transport
            .get_commit_object(&record.repository, &latest_run.head_sha)?;
        let scope = CiScope {
            provider: "github",
            instance: self.transport.instance(),
            repository: &record.repository,
        };

        let mut bound_results = Vec::with_capacity(jobs.len());
        for job in &jobs {
            let candidate = TestedCandidate::resolve(
                Some(&latest_run.head_sha),
                Some(&policy.base_sha),
                Some(&commit_obj),
            );
            let job_runner_verified = job_matches_runner_label(job, &record.runner_label);
            let evidence_verified =
                runner_verified && required_checks.unchanged && job_runner_verified;
            let (workflow_digest, reporter_trust) = if evidence_verified {
                (Some(policy.workflow_digest.clone()), policy.reporter_trust)
            } else {
                (None, ReporterTrust::Untrusted)
            };
            let result = candidate.bind(ReportedCheck {
                name: Some(job.name.clone()),
                workflow_digest,
                environment: observed_job_environment(job, &record.runner_label),
                reporter: Some(policy.reporter.clone()),
                reporter_trust,
                attempt: Some(latest_run.run_attempt),
                conclusion: job
                    .conclusion
                    .clone()
                    .or_else(|| latest_run.conclusion.clone()),
            });
            self.store.append_ci_result(scope, &result)?;
            bound_results.push(result);
        }

        record.status = if latest_run.is_cancelled() {
            "cancelled".to_owned()
        } else {
            "completed".to_owned()
        };
        record.conclusion = latest_run.conclusion.clone();
        record.duration_secs = duration_secs;
        record.minutes_used = minutes_used;
        record.updated_at_ms = current_ms;
        self.store.upsert_dispatched_run(&record)?;

        Ok(FollowedRunOutcome {
            run: latest_run,
            jobs,
            bound_results,
            required_checks,
            runner_verified,
            duration_secs,
            minutes_used,
            record,
        })
    }

    /// Cancel active dispatched runs for `(repository, target_ref)` that a newer
    /// revision has made pointless, recording the minutes used for each cancelled run.
    pub fn cancel_superseded(
        &mut self,
        repository: &str,
        target_ref: &str,
        current_revision: &str,
        actors: &ActionActors,
        grant_id: Option<&str>,
        now_ms: i64,
    ) -> Result<Vec<CancelledRunOutcome>, DispatchError> {
        validate_repo(repository)?;
        let active_records = self
            .store
            .list_active_dispatched_runs(repository, target_ref)?;
        let tracked: Vec<TrackedDispatch> = active_records
            .iter()
            .filter_map(|rec| {
                let run_id = rec.github_run_id?;
                let state = match rec.status.as_str() {
                    "queued" | "dispatched" | "waiting" | "pending" | "requested"
                    | "action_required" => DispatchRunState::Queued,
                    "in_progress" | "cancelling" => DispatchRunState::InProgress,
                    "cancelled" => DispatchRunState::Cancelled,
                    _ => DispatchRunState::Completed,
                };
                Some(TrackedDispatch {
                    run_id,
                    repository: rec.repository.clone(),
                    target_ref: rec.target_ref.clone(),
                    head_sha: rec.head_sha.clone(),
                    state,
                })
            })
            .collect();

        let to_cancel =
            plan_superseded_cancellations(&tracked, repository, target_ref, current_revision);
        let mut outcomes = Vec::with_capacity(to_cancel.len());

        for run_id in to_cancel {
            let preview = ActionPreview {
                account: self.transport.account().to_owned(),
                target: ActionTarget {
                    repository: repository.to_owned(),
                    subject: target_ref.to_owned(),
                },
                expected_revision: current_revision.to_owned(),
                effect: format!("cancel superseded workflow run {run_id}"),
                cost: "stops in-flight CI jobs and records minutes used".to_owned(),
                action_class: ActionKind::CancelJob.class(),
                action_kind: ActionKind::CancelJob,
                idempotency_key: format!("gh-cancel:{repository}:{run_id}:{current_revision}"),
            };
            let request = ActionRequest {
                id: format!("cancel-{run_id}-{current_revision}"),
                preview,
                actors: actors.clone(),
                grant_id: grant_id.map(str::to_owned),
                approval: None,
            };
            let adapter = CancelRunActionAdapter {
                transport: self.transport,
                run_id,
            };
            let action = ActionPipeline::new(self.store, &adapter).execute(&request, |_| {
                Ok(ActionConditions {
                    now_ms,
                    policy_allowed: true,
                    permission_allowed: true,
                })
            })?;

            let (duration_secs, minutes_used) =
                if ActionState::parse(&action.state) == Some(ActionState::Confirmed) {
                    let run = self.transport.get_workflow_run(repository, run_id)?;
                    let jobs = self.transport.list_run_jobs(repository, run_id)?;
                    let (secs, mins) = compute_run_usage(&run, &jobs);
                    if run.status == "completed" && run.conclusion.as_deref() == Some("cancelled") {
                        self.store.record_run_cancellation(
                            run_id,
                            current_revision,
                            secs,
                            mins,
                            now_ms,
                        )?;
                    } else if let Some(mut rec) = active_records
                        .iter()
                        .find(|r| r.github_run_id == Some(run_id))
                        .cloned()
                    {
                        if run.status == "completed" {
                            rec.status = "completed".to_owned();
                            rec.conclusion = run.conclusion.clone();
                        } else {
                            rec.status = "cancelling".to_owned();
                            rec.superseded_by = Some(current_revision.to_owned());
                        }
                        rec.duration_secs = secs;
                        rec.minutes_used = mins;
                        rec.updated_at_ms = now_ms;
                        self.store.upsert_dispatched_run(&rec)?;
                    }
                    (secs, mins)
                } else if let Ok(run) = self.transport.get_workflow_run(repository, run_id) {
                    // If the run already finished before cancellation took effect, record
                    // its true terminal outcome and final job usage so it does not stay active.
                    // If listing jobs fails, leave the run active so a later pass records
                    // accurate job-level usage instead of falling back to workflow elapsed time.
                    if run.status == "completed"
                        && let Ok(jobs) = self.transport.list_run_jobs(repository, run_id)
                    {
                        let (secs, mins) = compute_run_usage(&run, &jobs);
                        if let Some(mut rec) = active_records
                            .iter()
                            .find(|r| r.github_run_id == Some(run_id))
                            .cloned()
                        {
                            rec.status = "completed".to_owned();
                            rec.conclusion = run.conclusion.clone();
                            rec.duration_secs = secs;
                            rec.minutes_used = mins;
                            rec.updated_at_ms = now_ms;
                            self.store.upsert_dispatched_run(&rec)?;
                        }
                        (secs, mins)
                    } else {
                        (0, 0)
                    }
                } else {
                    (0, 0)
                };

            outcomes.push(CancelledRunOutcome {
                run_id,
                action,
                duration_secs,
                minutes_used,
            });
        }

        Ok(outcomes)
    }
}

struct WorkflowDispatchActionAdapter<'a, T: GitHubActionsTransport> {
    transport: &'a T,
    workflow: &'a str,
    runner_label: &'a str,
    dispatch_window_start_ms: i64,
    baseline_run_ids: &'a HashSet<u64>,
    observed_run_id: RefCell<Option<u64>>,
}

impl<T: GitHubActionsTransport> ActionTransport for WorkflowDispatchActionAdapter<'_, T> {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        self.transport.read_ref_sha(repository, target)
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.transport
            .check_actions_write_permission(&preview.target.repository)
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        let found = find_dispatched_run(
            self.transport,
            &preview.target.repository,
            self.workflow,
            &preview.expected_revision,
            self.dispatch_window_start_ms,
            self.baseline_run_ids,
        )?;
        if let Some(run) = found {
            *self.observed_run_id.borrow_mut() = Some(run.id);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        let maybe_id = self.transport.dispatch_workflow(
            &preview.target.repository,
            self.workflow,
            &preview.target.subject,
            self.runner_label,
            dispatch,
        )?;
        if let Some(id) = maybe_id {
            *self.observed_run_id.borrow_mut() = Some(id);
            Ok(format!("dispatched workflow run {id}"))
        } else {
            Ok(format!(
                "dispatched {} with runner={}",
                self.workflow, self.runner_label
            ))
        }
    }
}

struct CancelRunActionAdapter<'a, T: GitHubActionsTransport> {
    transport: &'a T,
    run_id: u64,
}

impl<T: GitHubActionsTransport> ActionTransport for CancelRunActionAdapter<'_, T> {
    fn read_revision(&self, repository: &str, target: &str) -> Result<String, TransportError> {
        self.transport.read_ref_sha(repository, target)
    }

    fn permission_allowed(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        self.transport
            .check_actions_write_permission(&preview.target.repository)
    }

    fn read_effect_applied(&self, preview: &ActionPreview) -> Result<bool, TransportError> {
        let run = self
            .transport
            .get_workflow_run(&preview.target.repository, self.run_id)?;
        Ok(run.is_cancelled())
    }

    fn send(
        &self,
        preview: &ActionPreview,
        dispatch: Dispatch<'_>,
    ) -> Result<String, TransportError> {
        self.transport
            .cancel_workflow_run(&preview.target.repository, self.run_id, dispatch)?;
        Ok(format!("cancelled workflow run {}", self.run_id))
    }
}

fn find_dispatched_run<T: GitHubActionsTransport>(
    transport: &T,
    repo: &str,
    workflow: &str,
    head_sha: &str,
    dispatch_window_start_ms: i64,
    baseline_run_ids: &HashSet<u64>,
) -> Result<Option<WorkflowRunSummary>, TransportError> {
    let runs = transport.list_workflow_runs(repo, workflow, head_sha)?;
    let min_created_at_ms = dispatch_window_start_ms.saturating_sub(60_000);
    Ok(runs
        .into_iter()
        .filter(|run| {
            run.event == "workflow_dispatch"
                && run.head_sha == head_sha
                && run.created_at_ms >= min_created_at_ms
                && !baseline_run_ids.contains(&run.id)
        })
        .max_by_key(|run| (run.created_at_ms, run.id)))
}

fn job_matches_runner_label(job: &WorkflowJobSummary, expected_runner_label: &str) -> bool {
    !expected_runner_label.trim().is_empty()
        && (job.labels.iter().any(|l| l == expected_runner_label)
            || job.runner_name.as_deref() == Some(expected_runner_label))
}

fn observed_job_environment(
    job: &WorkflowJobSummary,
    expected_runner_label: &str,
) -> Option<String> {
    job.labels
        .iter()
        .find(|label| *label == expected_runner_label && !label.trim().is_empty())
        .or_else(|| job.labels.iter().find(|label| !label.trim().is_empty()))
        .cloned()
        .or_else(|| {
            job.runner_name
                .as_deref()
                .filter(|name| !name.trim().is_empty())
                .map(str::to_owned)
        })
}

fn compute_run_usage(run: &WorkflowRunSummary, jobs: &[WorkflowJobSummary]) -> (u64, u64) {
    let mut total_secs = 0u64;
    let mut total_mins = 0u64;
    let mut any_job_timed = false;
    for job in jobs {
        if job.started_at_ms.is_some() && job.completed_at_ms.is_some() {
            any_job_timed = true;
            let (secs, mins) = billable_usage_from_ms(job.started_at_ms, job.completed_at_ms);
            total_secs = total_secs.saturating_add(secs);
            total_mins = total_mins.saturating_add(mins);
        }
    }
    if any_job_timed {
        (total_secs, total_mins)
    } else {
        billable_usage_from_ms(run.started_at_ms, run.updated_at_ms)
    }
}

fn validate_repo(repo: &str) -> Result<(), TransportError> {
    let mut parts = repo.split('/');
    let (Some(owner), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(TransportError::Failed(format!(
            "invalid repository: {repo}"
        )));
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if valid(owner) && valid(name) {
        Ok(())
    } else {
        Err(TransportError::Failed(format!(
            "invalid repository: {repo}"
        )))
    }
}

fn validate_workflow(workflow: &str) -> Result<(), TransportError> {
    if !workflow.is_empty()
        && workflow != "."
        && workflow != ".."
        && workflow
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        Ok(())
    } else {
        Err(TransportError::Failed(format!(
            "invalid workflow identifier: {workflow}"
        )))
    }
}

fn parse_workflow_run(value: &Value) -> Result<WorkflowRunSummary, TransportError> {
    let id = value["id"]
        .as_u64()
        .ok_or_else(|| TransportError::Failed("missing workflow run id".into()))?;
    let event = value["event"].as_str().unwrap_or_default().to_owned();
    let head_sha = value["head_sha"].as_str().unwrap_or_default().to_owned();
    let status = value["status"].as_str().unwrap_or_default().to_owned();
    let conclusion = value["conclusion"].as_str().map(str::to_owned);
    let run_attempt = value["run_attempt"].as_u64().unwrap_or(1) as u32;
    let created_at_ms = value["created_at"]
        .as_str()
        .and_then(parse_iso8601_ms)
        .unwrap_or(0);
    let started_at_ms = value["run_started_at"].as_str().and_then(parse_iso8601_ms);
    let updated_at_ms = value["updated_at"].as_str().and_then(parse_iso8601_ms);
    Ok(WorkflowRunSummary {
        id,
        event,
        head_sha,
        status,
        conclusion,
        run_attempt,
        created_at_ms,
        started_at_ms,
        updated_at_ms,
    })
}

fn parse_workflow_job(value: &Value) -> Result<WorkflowJobSummary, TransportError> {
    let id = value["id"]
        .as_u64()
        .ok_or_else(|| TransportError::Failed("missing workflow job id".into()))?;
    let name = value["name"].as_str().unwrap_or_default().to_owned();
    let status = value["status"].as_str().unwrap_or_default().to_owned();
    let conclusion = value["conclusion"].as_str().map(str::to_owned);
    let runner_name = value["runner_name"].as_str().map(str::to_owned);
    let labels = value["labels"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let started_at_ms = value["started_at"].as_str().and_then(parse_iso8601_ms);
    let completed_at_ms = value["completed_at"].as_str().and_then(parse_iso8601_ms);
    Ok(WorkflowJobSummary {
        id,
        name,
        status,
        conclusion,
        runner_name,
        labels,
        started_at_ms,
        completed_at_ms,
    })
}

fn is_github_hosted_runner_label(label: &str) -> bool {
    matches!(
        label,
        "ubuntu-latest"
            | "ubuntu-24.04"
            | "ubuntu-24.04-arm"
            | "ubuntu-22.04"
            | "ubuntu-22.04-arm"
            | "ubuntu-20.04"
            | "ubuntu-slim"
            | "windows-latest"
            | "windows-2025"
            | "windows-2022"
            | "windows-2019"
            | "windows-11-arm"
            | "macos-latest"
            | "macos-15"
            | "macos-15-intel"
            | "macos-14"
            | "macos-13"
    )
}

/// Parses a UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) to Unix milliseconds.
pub fn parse_iso8601_ms(ts: &str) -> Option<i64> {
    let s = ts.strip_suffix('Z')?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    let time_main = time.split('.').next()?;
    let mut t = time_main.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let min: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let total_secs = days * 86_400 + hour * 3_600 + min * 60 + sec;
    Some(total_secs * 1_000)
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn runner_scan_page_cap(budget: &RateBudget, priority: RequestPriority) -> usize {
    let slowdown_cap = match budget.slowdown_factor() {
        1 => RUNNER_MAX_PAGES_HEALTHY,
        2 => RUNNER_MAX_PAGES_SLOWDOWN_2X,
        _ => RUNNER_MAX_PAGES_SLOWDOWN_4X,
    };
    let local_headroom = budget
        .hourly_limit()
        .saturating_sub(budget.reserve_floor(priority))
        .saturating_sub(budget.spent()) as usize;
    let remote_headroom = budget
        .last_remaining()
        .map(|rem| rem.saturating_sub(budget.remote_floor_for(priority)) as usize)
        .unwrap_or(usize::MAX);
    slowdown_cap.min(local_headroom).min(remote_headroom).max(1)
}

fn rate_limited_from_budget(
    budget: &RateBudget,
    priority: RequestPriority,
    now_ms: i64,
) -> TransportError {
    let remote_gated = budget.is_remote_gated(1, priority);
    let remaining = if remote_gated {
        budget.last_remaining().unwrap_or(0)
    } else {
        budget.remaining_budget()
    };
    let retry_after_secs = budget.reset_at_ms().and_then(|reset_ms| {
        if reset_ms > now_ms {
            let diff_ms = reset_ms.saturating_sub(now_ms);
            u64::try_from((diff_ms.saturating_add(999)) / 1_000).ok()
        } else {
            None
        }
    });
    let message = if remote_gated {
        format!(
            "GitHub remote rate-limit remaining ({remaining}) reached safety floor ({})",
            budget.remote_floor_for(priority)
        )
    } else {
        format!(
            "local hourly GitHub API budget exhausted ({}/{} spent)",
            budget.spent(),
            budget.hourly_limit()
        )
    };
    TransportError::RateLimited {
        remaining,
        reset_at: budget.reset_at_raw().map(str::to_owned),
        retry_after_secs,
        message,
    }
}

fn rate_limited_from_headers(
    method: &str,
    endpoint: &str,
    headers: &ParsedRateLimitHeaders,
) -> TransportError {
    let status_note = headers
        .status_code
        .map(|code| format!(" (HTTP {code})"))
        .unwrap_or_default();
    TransportError::RateLimited {
        remaining: headers.remaining.unwrap_or(0),
        reset_at: headers.reset_at.clone(),
        retry_after_secs: headers.retry_after_secs,
        message: format!("GitHub API rate limit exceeded on {method} {endpoint}{status_note}"),
    }
}

fn format_safe_http_failure(method: &str, endpoint: &str, status_code: Option<u16>) -> String {
    match status_code {
        Some(code) => format!("gh api {method} {endpoint} failed (HTTP {code})"),
        None => format!("gh api {method} {endpoint} failed"),
    }
}

fn is_offline_stderr(stderr: &[u8]) -> bool {
    let lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    [
        "no such host",
        "could not resolve",
        "network is unreachable",
        "connection refused",
        "i/o timeout",
        "temporary failure in name resolution",
        "dial tcp",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn find_header_separator(bytes: &[u8]) -> Option<(usize, usize)> {
    for idx in 0..bytes.len() {
        if bytes[idx..].starts_with(b"\r\n\r\n") {
            return Some((idx, 4));
        }
        if bytes[idx..].starts_with(b"\n\n") {
            return Some((idx, 2));
        }
    }
    None
}

fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn parse_gh_api_response<'a>(
    stdout: &'a [u8],
    stderr: &[u8],
    now_ms: i64,
) -> (ParsedRateLimitHeaders, &'a [u8], bool) {
    let mut headers = ParsedRateLimitHeaders::default();
    let mut body = stdout;

    while body.starts_with(b"HTTP/") {
        let Some((sep_idx, sep_len)) = find_header_separator(body) else {
            break;
        };
        let header_block = String::from_utf8_lossy(&body[..sep_idx]);
        let mut lines = header_block.lines();
        let status_code = lines.next().and_then(parse_status_line);

        let mut block_headers = ParsedRateLimitHeaders {
            status_code,
            ..ParsedRateLimitHeaders::default()
        };
        for line in lines {
            let Some((raw_name, raw_value)) = line.split_once(':') else {
                continue;
            };
            let name = raw_name.trim().to_ascii_lowercase();
            let value = raw_value.trim();
            match name.as_str() {
                "x-ratelimit-remaining" => {
                    if let Ok(val) = value.parse::<u32>() {
                        block_headers.remaining = Some(val);
                    }
                }
                "x-ratelimit-limit" => {
                    if let Ok(val) = value.parse::<u32>() {
                        block_headers.limit = Some(val);
                    }
                }
                "x-ratelimit-reset" => {
                    if let Ok(epoch_secs) = value.parse::<i64>() {
                        block_headers.reset_at = format_unix_secs_rfc3339(epoch_secs);
                    } else if parse_rfc3339_ms(value).is_some() {
                        block_headers.reset_at = Some(value.to_owned());
                    }
                }
                "retry-after" => {
                    if let Ok(secs) = value.parse::<u64>() {
                        block_headers.retry_after_secs = Some(secs);
                    }
                }
                _ => {}
            }
        }

        let next_body = &body[sep_idx + sep_len..];
        headers = block_headers;
        body = next_body;

        let is_intermediate = matches!(status_code, Some(100 | 301 | 302 | 303 | 307 | 308));
        if !(is_intermediate && body.starts_with(b"HTTP/")) {
            break;
        }
    }

    let stderr_lower = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    if headers.status_code.is_none() {
        if stderr_lower.contains("http 429") {
            headers.status_code = Some(429);
        } else if stderr_lower.contains("http 403") {
            headers.status_code = Some(403);
        }
    }
    if headers.retry_after_secs.is_none()
        && let Some(pos) = stderr_lower.find("retry-after:")
    {
        let tail = stderr_lower[pos + "retry-after:".len()..].trim_start();
        let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(secs) = digits.parse::<u64>() {
            headers.retry_after_secs = Some(secs);
        }
    }
    if headers.reset_at.is_none()
        && let Some(secs) = headers.retry_after_secs
    {
        let reset_secs = now_ms
            .div_euclid(1_000)
            .saturating_add(i64::try_from(secs).unwrap_or(i64::MAX));
        headers.reset_at = format_unix_secs_rfc3339(reset_secs);
    }

    let body_lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    let mentions_rate_limit = [
        "rate limit",
        "secondary rate limit",
        "abuse detection",
        "too many requests",
    ]
    .iter()
    .any(|needle| body_lower.contains(needle) || stderr_lower.contains(needle));

    let is_rate_limited = match headers.status_code {
        Some(429) => true,
        Some(403) => {
            headers.remaining == Some(0)
                || headers.retry_after_secs.is_some()
                || mentions_rate_limit
        }
        _ => false,
    };

    (headers, body, is_rate_limited)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs;
    use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};

    use forge_core::account::AccountId;
    use forge_store::profile::Profile;

    use super::*;
    use crate::model::DEFAULT_HOURLY_BUDGET;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct MemoryBudgetStore {
        rows: HashMap<RateBudgetKey, RateBudgetState>,
    }

    impl RateBudgetStore for MemoryBudgetStore {
        type Error = String;

        fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, Self::Error> {
            Ok(self.rows.get(key).cloned())
        }

        fn save_budget(
            &mut self,
            key: &RateBudgetKey,
            state: &RateBudgetState,
            _updated_at_ms: i64,
        ) -> Result<(), Self::Error> {
            self.rows.insert(key.clone(), state.clone());
            Ok(())
        }
    }

    struct TestProfileHarness {
        root: PathBuf,
        transport: Option<GhCliTransport>,
    }

    impl TestProfileHarness {
        fn new(name: &str, repo: &str) -> Self {
            let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = std::env::temp_dir().join(format!(
                "sup-gh-actions-unit-{name}-{}-{id}",
                std::process::id()
            ));
            let profile = Profile::new(&root, "work").unwrap();
            let account = AccountId::new("github", "github.com", "42").unwrap();
            let mut store = SqliteStore::open(profile.database()).unwrap();
            store.activate_account(&account).unwrap();
            store.bind_repository(repo, &account).unwrap();
            drop(store);
            let transport = GhCliTransport::new(profile, account).unwrap();
            Self {
                root,
                transport: Some(transport),
            }
        }

        fn take_transport(&mut self) -> GhCliTransport {
            self.transport.take().expect("transport already taken")
        }
    }

    impl Drop for TestProfileHarness {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn http_response(status: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
        let mut out = format!("HTTP/2.0 {status}\r\n");
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        out.push_str(body);
        out.into_bytes()
    }

    #[test]
    fn parses_ratelimit_and_retry_after_headers_without_leaking_tokens() {
        let now_ms = 1_735_640_000_000i64;
        let reset_secs = 1_735_643_600i64;
        let stdout = http_response(
            "200 OK",
            &[
                ("X-RateLimit-Limit", "5000"),
                ("X-RateLimit-Remaining", "4987"),
                ("X-RateLimit-Reset", &reset_secs.to_string()),
                ("Authorization", "Bearer ghp_super_secret_token_12345"),
            ],
            r#"{"ok":true}"#,
        );
        let (headers, body, rate_limited) = parse_gh_api_response(&stdout, b"", now_ms);
        assert!(!rate_limited);
        assert_eq!(headers.status_code, Some(200));
        assert_eq!(headers.limit, Some(5000));
        assert_eq!(headers.remaining, Some(4987));
        assert_eq!(
            headers.reset_at.as_deref(),
            format_unix_secs_rfc3339(reset_secs).as_deref()
        );
        assert_eq!(body, br#"{"ok":true}"#);

        // HTTP 429 with Retry-After and secret in stderr must produce a safe RateLimited error.
        let stdout_429 = http_response(
            "429 Too Many Requests",
            &[("Retry-After", "60"), ("X-RateLimit-Remaining", "0")],
            r#"{"message":"secondary rate limit"}"#,
        );
        let stderr_429 = b"gh: HTTP 429 token=ghp_super_secret_token_12345";
        let (h429, _, rl429) = parse_gh_api_response(&stdout_429, stderr_429, now_ms);
        assert!(rl429);
        assert_eq!(h429.status_code, Some(429));
        assert_eq!(h429.retry_after_secs, Some(60));
        assert_eq!(
            h429.reset_at.as_deref(),
            format_unix_secs_rfc3339(now_ms / 1_000 + 60).as_deref()
        );
        let err = rate_limited_from_headers("GET", "repos/org/repo/actions/runs/1", &h429);
        let msg = err.to_string();
        assert!(!msg.contains("ghp_super_secret_token_12345"));

        // Non-rate-limit HTTP 403 must not be misclassified as rate-limited.
        let stdout_403 = http_response(
            "403 Forbidden",
            &[("X-RateLimit-Remaining", "4990")],
            r#"{"message":"Resource not accessible by integration"}"#,
        );
        let (_, _, rl403) = parse_gh_api_response(&stdout_403, b"HTTP 403 Forbidden", now_ms);
        assert!(!rl403);
    }

    #[test]
    fn transport_updates_rate_budget_from_headers_and_returns_rate_limited_on_exhaustion() {
        let repo = "Ordinality-Labs/ordinality";
        let mut harness = TestProfileHarness::new("budget-headers", repo);
        let now = Arc::new(AtomicI64::new(1_735_640_000_000));
        let reset_secs = 1_735_643_600i64;
        let budget_store = Arc::new(Mutex::new(MemoryBudgetStore::default()));
        let calls = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(Mutex::new("ok".to_owned()));

        let calls_clone = calls.clone();
        let mode_clone = mode.clone();
        let runner: TestApiRunner = Arc::new(move |method, endpoint, _body| {
            calls_clone.fetch_add(1, Ordering::SeqCst);
            if endpoint == "user" {
                return Ok((
                    true,
                    http_response(
                        "200 OK",
                        &[
                            ("X-RateLimit-Limit", "5000"),
                            ("X-RateLimit-Remaining", "4999"),
                            ("X-RateLimit-Reset", &reset_secs.to_string()),
                        ],
                        r#"{"id":42,"login":"bot"}"#,
                    ),
                    Vec::new(),
                ));
            }
            let current_mode = mode_clone.lock().unwrap().clone();
            match current_mode.as_str() {
                "ok" => Ok((
                    true,
                    http_response(
                        "200 OK",
                        &[
                            ("X-RateLimit-Limit", "5000"),
                            ("X-RateLimit-Remaining", "4990"),
                            ("X-RateLimit-Reset", &reset_secs.to_string()),
                        ],
                        r#"{"id":77,"event":"workflow_dispatch","head_sha":"abc","status":"completed","conclusion":"success","run_attempt":1,"created_at":"2025-01-01T00:00:00Z"}"#,
                    ),
                    Vec::new(),
                )),
                "http429" => Ok((
                    false,
                    http_response(
                        "429 Too Many Requests",
                        &[("Retry-After", "45"), ("X-RateLimit-Remaining", "0")],
                        r#"{"message":"You have exceeded a secondary rate limit"}"#,
                    ),
                    b"gh: API rate limit exceeded (HTTP 429)".to_vec(),
                )),
                other => panic!("unexpected mode {other} on {method} {endpoint}"),
            }
        });

        let clock_ref = now.clone();
        let transport = GhCliActionsTransport::new(harness.take_transport())
            .with_budget_store(budget_store.clone())
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)))
            .with_test_runner(runner);

        // First call: verify_login ("user") + get_workflow_run => 2 points spent.
        let run = transport.get_workflow_run(repo, 77).unwrap();
        assert_eq!(run.id, 77);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        let key = RateBudgetKey::new("github", "github.com", "github:github.com:42");
        let saved = budget_store
            .lock()
            .unwrap()
            .load_budget(&key)
            .unwrap()
            .unwrap();
        assert_eq!(saved.spent, 2);
        assert_eq!(saved.last_remaining, Some(4990));
        assert_eq!(saved.remote_limit, Some(5000));
        assert_eq!(
            saved.reset_at_raw.as_deref(),
            format_unix_secs_rfc3339(reset_secs).as_deref()
        );

        // HTTP 429 returns structured TransportError::RateLimited and marks remote exhausted.
        *mode.lock().unwrap() = "http429".to_owned();
        let err = transport.get_workflow_run(repo, 77).unwrap_err();
        match err {
            TransportError::RateLimited {
                remaining,
                retry_after_secs,
                reset_at,
                ..
            } => {
                assert_eq!(remaining, 0);
                assert_eq!(retry_after_secs, Some(45));
                assert!(reset_at.is_some());
            }
            other => panic!("expected TransportError::RateLimited, got {other:?}"),
        }
        let calls_after_429 = calls.load(Ordering::SeqCst);

        // Subsequent call while still inside the Retry-After window is blocked locally
        // without invoking gh api again.
        let blocked = transport.get_workflow_run(repo, 77).unwrap_err();
        assert!(matches!(blocked, TransportError::RateLimited { .. }));
        assert_eq!(calls.load(Ordering::SeqCst), calls_after_429);
    }

    #[test]
    fn caches_verify_login_and_runner_availability_within_ttl_windows() {
        let repo = "Ordinality-Labs/ordinality";
        let mut harness = TestProfileHarness::new("ttl-caches", repo);
        let now = Arc::new(AtomicI64::new(1_735_640_000_000));
        let budget_store = Arc::new(Mutex::new(MemoryBudgetStore::default()));
        let user_calls = Arc::new(AtomicUsize::new(0));
        let runner_calls = Arc::new(AtomicUsize::new(0));

        let user_calls_c = user_calls.clone();
        let runner_calls_c = runner_calls.clone();
        let runner: TestApiRunner = Arc::new(move |_method, endpoint, _body| {
            if endpoint == "user" {
                user_calls_c.fetch_add(1, Ordering::SeqCst);
                return Ok((
                    true,
                    http_response(
                        "200 OK",
                        &[("X-RateLimit-Remaining", "4990")],
                        r#"{"id":42,"login":"bot"}"#,
                    ),
                    Vec::new(),
                ));
            }
            if endpoint.starts_with("repos/Ordinality-Labs/ordinality/actions/runners") {
                runner_calls_c.fetch_add(1, Ordering::SeqCst);
                return Ok((
                    true,
                    http_response(
                        "200 OK",
                        &[("X-RateLimit-Remaining", "4989")],
                        r#"{"runners":[{"name":"ord-local-01","status":"online","labels":[{"name":"ord-local"}]}]}"#,
                    ),
                    Vec::new(),
                ));
            }
            panic!("unexpected endpoint {endpoint}");
        });

        let clock_ref = now.clone();
        let transport = GhCliActionsTransport::new(harness.take_transport())
            .with_budget_store(budget_store)
            .with_clock(Arc::new(move || clock_ref.load(Ordering::SeqCst)))
            .with_login_cache_ttl_ms(60_000)
            .with_runner_cache_ttl_ms(30_000)
            .with_test_runner(runner);

        // First check populates both verify_login cache and runner snapshot cache.
        assert!(transport.is_runner_available(repo, "ord-local").unwrap());
        assert_eq!(user_calls.load(Ordering::SeqCst), 1);
        assert_eq!(runner_calls.load(Ordering::SeqCst), 1);

        // Consecutive checks within TTL reuse both caches (0 new API calls).
        now.fetch_add(10_000, Ordering::SeqCst);
        assert!(transport.is_runner_available(repo, "ord-local").unwrap());
        assert!(
            !transport
                .is_runner_available(repo, "offline-runner")
                .unwrap()
        );
        assert_eq!(user_calls.load(Ordering::SeqCst), 1);
        assert_eq!(runner_calls.load(Ordering::SeqCst), 1);

        // After runner TTL (30s) expires but before login TTL (60s) expires:
        // runner snapshot refreshes, verify_login stays cached.
        now.fetch_add(25_000, Ordering::SeqCst);
        assert!(transport.is_runner_available(repo, "ord-local").unwrap());
        assert_eq!(user_calls.load(Ordering::SeqCst), 1);
        assert_eq!(runner_calls.load(Ordering::SeqCst), 2);

        // After login TTL (60s) expires: verify_login refreshes too.
        now.fetch_add(30_000, Ordering::SeqCst);
        assert!(transport.is_runner_available(repo, "ord-local").unwrap());
        assert_eq!(user_calls.load(Ordering::SeqCst), 2);
        assert_eq!(runner_calls.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn is_runner_available_refuses_below_safety_floor_and_caps_multipage_scans_when_low() {
        let repo = "Ordinality-Labs/ordinality";
        let now_ms = 1_735_640_000_000i64;
        let key = RateBudgetKey::new("github", "github.com", "github:github.com:42");

        // Case 1: Remote quota at or below background safety floor (500) -> refused with 0 runner calls.
        {
            let mut harness = TestProfileHarness::new("runner-refuse-floor", repo);
            let mut budget = RateBudget::new(DEFAULT_HOURLY_BUDGET, now_ms);
            budget.record(
                &RateLimitSnapshot {
                    cost: 10,
                    remaining: 500,
                    limit: 5_000,
                    reset_at: format_unix_secs_rfc3339(now_ms / 1_000 + 1800),
                },
                now_ms,
            );
            let mut mem = MemoryBudgetStore::default();
            budget.persist(&mut mem, &key, now_ms).unwrap();
            let budget_store = Arc::new(Mutex::new(mem));
            let runner_calls = Arc::new(AtomicUsize::new(0));
            let runner_calls_c = runner_calls.clone();

            let runner: TestApiRunner = Arc::new(move |_m, endpoint, _b| {
                if endpoint.contains("/actions/runners") {
                    runner_calls_c.fetch_add(1, Ordering::SeqCst);
                }
                Ok((
                    true,
                    http_response("200 OK", &[], r#"{"id":42,"runners":[]}"#),
                    Vec::new(),
                ))
            });

            let transport = GhCliActionsTransport::new(harness.take_transport())
                .with_budget_store(budget_store)
                .with_clock(Arc::new(move || now_ms))
                .with_test_runner(runner);

            let err = transport
                .is_runner_available(repo, "ord-local")
                .unwrap_err();
            assert!(matches!(err, TransportError::RateLimited { .. }));
            assert_eq!(runner_calls.load(Ordering::SeqCst), 0);
        }

        // Case 2: Low local budget (24% remaining -> slowdown_factor == 2) caps multi-page scan
        // to at most RUNNER_MAX_PAGES_SLOWDOWN_2X (2) pages instead of scanning 50 pages.
        {
            let mut harness = TestProfileHarness::new("runner-cap-low", repo);
            let mut budget = RateBudget::new(DEFAULT_HOURLY_BUDGET, now_ms);
            budget.record(
                &RateLimitSnapshot {
                    cost: 760,
                    remaining: 4_000,
                    limit: 5_000,
                    reset_at: format_unix_secs_rfc3339(now_ms / 1_000 + 1800),
                },
                now_ms,
            );
            assert_eq!(budget.slowdown_factor(), 2);
            let mut mem = MemoryBudgetStore::default();
            budget.persist(&mut mem, &key, now_ms).unwrap();
            let budget_store = Arc::new(Mutex::new(mem));

            let full_page_runners: Vec<Value> = (0..RUNNER_PER_PAGE)
                .map(|i| {
                    json!({
                        "name": format!("other-runner-{i}"),
                        "status": "online",
                        "labels": [{"name": "other"}]
                    })
                })
                .collect();
            let full_page_body = json!({ "runners": full_page_runners }).to_string();

            let runner_pages = Arc::new(AtomicUsize::new(0));
            let runner_pages_c = runner_pages.clone();
            let runner: TestApiRunner = Arc::new(move |_m, endpoint, _b| {
                if endpoint == "user" {
                    return Ok((
                        true,
                        http_response(
                            "200 OK",
                            &[("X-RateLimit-Remaining", "3999")],
                            r#"{"id":42,"login":"bot"}"#,
                        ),
                        Vec::new(),
                    ));
                }
                runner_pages_c.fetch_add(1, Ordering::SeqCst);
                Ok((
                    true,
                    http_response(
                        "200 OK",
                        &[("X-RateLimit-Remaining", "3990")],
                        &full_page_body,
                    ),
                    Vec::new(),
                ))
            });

            let transport = GhCliActionsTransport::new(harness.take_transport())
                .with_budget_store(budget_store)
                .with_clock(Arc::new(move || now_ms))
                .with_test_runner(runner);

            assert!(
                !transport
                    .is_runner_available(repo, "missing-label")
                    .unwrap()
            );
            assert_eq!(
                runner_pages.load(Ordering::SeqCst),
                RUNNER_MAX_PAGES_SLOWDOWN_2X
            );

            // Second lookup within TTL reuses the capped snapshot (0 extra pages).
            assert!(
                !transport
                    .is_runner_available(repo, "another-missing")
                    .unwrap()
            );
            assert_eq!(
                runner_pages.load(Ordering::SeqCst),
                RUNNER_MAX_PAGES_SLOWDOWN_2X
            );
        }
    }
}
