//! GitHub Actions workflow dispatch through the action pipeline, run tracking,
//! CI evidence binding, hard-limit-preserving fallback, and superseded-run cancellation.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Write;
use std::process::Stdio;

use forge_core::action::{ActionActors, ActionKind, ActionPreview, ActionState, ActionTarget};
use forge_core::budget::Cost;
use forge_core::ci_evidence::{CiResult, ReporterTrust};
use forge_core::routing::{
    DispatchRunState, EligibleRunner, JobRequirements, RejectedDestination, RequiredCheckAudit,
    RunnerDestination, TrackedDispatch, billable_usage_from_ms, plan_fallback_order,
    plan_superseded_cancellations, verify_required_checks_unchanged,
};
use forge_store::budget::{BudgetStore, JobRequest, JobState};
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

/// Default GitHub Actions reporter identity (GitHub Actions App ID 15368).
pub const GITHUB_ACTIONS_REPORTER: &str = "github-app:15368";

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

    /// Read the current commit SHA of the repository's default branch (trunk).
    fn read_default_branch_sha(&self, repo: &str) -> Result<String, TransportError> {
        self.read_ref_sha(repo, "refs/heads/main")
    }

    /// Read the immutable digest of `.github/workflows/{workflow}` at `git_ref` (commit SHA or ref).
    fn read_workflow_digest(
        &self,
        repo: &str,
        workflow: &str,
        git_ref: &str,
    ) -> Result<String, TransportError>;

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
}

/// Live GitHub Actions transport backed by `gh api` and a profile-scoped [`GhCliTransport`].
pub struct GhCliActionsTransport {
    account: String,
    transport: GhCliTransport,
}

impl GhCliActionsTransport {
    pub fn new(transport: GhCliTransport) -> Self {
        Self {
            account: transport.account().to_string(),
            transport,
        }
    }

    fn require_account(&self, repo: &str) -> Result<(), TransportError> {
        validate_repo(repo)?;
        self.transport.require_repository(repo)?;
        self.transport.verify_login()
    }

    fn api_get(&self, endpoint: &str) -> Result<Value, TransportError> {
        let mut command = self.transport.command(&[
            "api",
            "--hostname",
            self.transport.account().instance(),
            "--method",
            "GET",
            endpoint,
        ])?;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let output = command
            .output()
            .map_err(|err| TransportError::Failed(format!("gh api GET failed: {err}")))?;
        if !output.status.success() {
            return Err(TransportError::Failed(format!(
                "gh api GET {endpoint} exited with {}",
                output.status
            )));
        }
        serde_json::from_slice(&output.stdout)
            .map_err(|err| TransportError::Failed(format!("invalid JSON from gh api: {err}")))
    }

    fn api_post(
        &self,
        endpoint: &str,
        body: Option<&Value>,
        dispatch: Dispatch<'_>,
    ) -> Result<Option<Value>, TransportError> {
        let mut command = self.transport.command(&[
            "api",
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
        command.stdout(Stdio::piped()).stderr(Stdio::null());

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
        let (status, stdout) = dispatch.wait_for_child(child)?;
        if !status.success() {
            return Err(TransportError::Failed(format!(
                "gh api POST {endpoint} exited with {status}"
            )));
        }
        if stdout.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(None);
        }
        let parsed = serde_json::from_slice(&stdout)
            .map_err(|err| TransportError::Failed(format!("invalid JSON from gh api: {err}")))?;
        Ok(Some(parsed))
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

    fn read_default_branch_sha(&self, repo: &str) -> Result<String, TransportError> {
        self.require_account(repo)?;
        let value = self.api_get(&format!("repos/{repo}"))?;
        let default_branch = value["default_branch"]
            .as_str()
            .filter(|branch| !branch.trim().is_empty())
            .ok_or_else(|| TransportError::Failed("missing repository default_branch".into()))?;
        self.read_ref_sha(repo, &format!("refs/heads/{default_branch}"))
    }

    fn read_workflow_digest(
        &self,
        repo: &str,
        workflow: &str,
        git_ref: &str,
    ) -> Result<String, TransportError> {
        self.require_account(repo)?;
        validate_workflow(workflow)?;
        let value = self.api_get(&format!(
            "repos/{repo}/contents/.github/workflows/{workflow}?ref={git_ref}"
        ))?;
        let sha = value["sha"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| TransportError::Failed("missing workflow content sha".into()))?;
        Ok(format!("git-blob:{sha}"))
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
        const PER_PAGE: usize = 100;
        const MAX_PAGES: usize = 50;
        for page in 1..=MAX_PAGES {
            let value = self.api_get(&format!(
                "repos/{repo}/actions/runners?per_page={PER_PAGE}&page={page}"
            ))?;
            let runners = value["runners"]
                .as_array()
                .ok_or_else(|| TransportError::Failed("missing runners array".into()))?;
            if runners.iter().any(|runner| {
                let online = runner["status"].as_str() == Some("online");
                let name_matches = runner["name"].as_str() == Some(runner_label);
                let label_matches = runner["labels"].as_array().is_some_and(|labels| {
                    labels
                        .iter()
                        .any(|label| label["name"].as_str() == Some(runner_label))
                });
                online && (name_matches || label_matches)
            }) {
                return Ok(true);
            }
            if runners.len() < PER_PAGE {
                break;
            }
        }
        Ok(false)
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
}

/// Trunk-resolved dispatch policy bound to the repository's default branch commit.
#[derive(Debug, Clone)]
pub struct TrunkDispatchPolicy {
    pub trunk_commit_sha: String,
    pub workflow_digest: String,
    pub requirements: JobRequirements,
    pub destinations: Vec<RunnerDestination>,
    pub preferred_order: Vec<String>,
    pub required_checks: Vec<String>,
    pub policy_allowed: bool,
    pub estimated_minutes: Option<u64>,
    pub quota_minutes: Option<u64>,
    pub price_known: bool,
}

/// Resolves routing, required checks, and budget inputs exclusively from the
/// repository's default branch (trunk) commit.
pub trait TrunkPolicyResolver {
    fn resolve_trunk_policy(
        &self,
        repository: &str,
        workflow: &str,
        trunk_commit_sha: &str,
        target_ref: &str,
    ) -> Result<TrunkDispatchPolicy, TransportError>;
}

/// Request to dispatch a GitHub Actions workflow using its `runner` input.
///
/// Runner requirements, candidate destinations, preferred order, required checks,
/// and policy admission are resolved exclusively from trunk via [`TrunkPolicyResolver`].
#[derive(Debug, Clone)]
pub struct WorkflowDispatchRequest {
    pub action_id: String,
    pub repository: String,
    pub workflow: String,
    pub target_ref: String,
    pub expected_revision: String,
    pub actors: ActionActors,
    pub grant_id: Option<String>,
    pub now_ms: i64,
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
    UntrustedPolicy(String),
    ApprovalRequired {
        job_id: String,
        reason: String,
    },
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
    AuditFailed {
        dispatch_id: String,
        run_id: u64,
        required_checks: RequiredCheckAudit,
        runner_verified: bool,
        expected_workflow_digest: String,
        observed_workflow_digest: String,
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
pub struct GitHubActionsDispatcher<'a, T: GitHubActionsTransport, P: TrunkPolicyResolver> {
    store: &'a mut SqliteStore,
    transport: &'a T,
    policy_resolver: &'a P,
}

impl<'a, T: GitHubActionsTransport, P: TrunkPolicyResolver> GitHubActionsDispatcher<'a, T, P> {
    pub fn new(store: &'a mut SqliteStore, transport: &'a T, policy_resolver: &'a P) -> Self {
        Self {
            store,
            transport,
            policy_resolver,
        }
    }

    /// Dispatch a workflow run through [`ActionPipeline`], resolving routing, check,
    /// and budget policy exclusively from trunk and falling back ONLY to destinations
    /// that satisfy every hard limit.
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

        let trunk_commit_sha = self
            .transport
            .read_default_branch_sha(&request.repository)?;
        let trunk_policy = self.policy_resolver.resolve_trunk_policy(
            &request.repository,
            &request.workflow,
            &trunk_commit_sha,
            &request.target_ref,
        )?;
        if trunk_commit_sha.trim().is_empty()
            || trunk_policy.trunk_commit_sha.trim().is_empty()
            || trunk_policy.trunk_commit_sha != trunk_commit_sha
        {
            return Err(DispatchError::UntrustedPolicy(format!(
                "policy commit '{}' does not match repository default branch commit '{trunk_commit_sha}'",
                trunk_policy.trunk_commit_sha
            )));
        }
        if trunk_policy.workflow_digest.trim().is_empty() {
            return Err(DispatchError::UntrustedPolicy(
                "trunk policy must specify a non-empty workflow_digest".into(),
            ));
        }

        let preferred: Vec<&str> = trunk_policy
            .preferred_order
            .iter()
            .map(String::as_str)
            .collect();
        let plan = plan_fallback_order(
            &trunk_policy.requirements,
            &trunk_policy.destinations,
            &preferred,
        );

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

        // Enforce dispatch budget admission before sending through ActionPipeline.
        let mut budget = BudgetStore::open(self.store.path())?;
        let budget_agent = request
            .actors
            .agent
            .as_deref()
            .unwrap_or(&request.actors.initiator);
        let estimated_minutes = trunk_policy.estimated_minutes;
        let estimated_list_money = if trunk_policy.price_known {
            estimated_minutes.and_then(|mins| mins.checked_mul(chosen.price_per_min_micro_usd))
        } else {
            None
        };
        let budget_job = match budget.status(&request.action_id)? {
            Some(existing) => existing,
            None => budget.reserve(
                JobRequest {
                    id: &request.action_id,
                    repository: &request.repository,
                    provider: "github-actions",
                    agent: budget_agent,
                    account: self.transport.account(),
                    list_money: estimated_list_money,
                    minutes: estimated_minutes,
                    quota_minutes: trunk_policy.quota_minutes,
                },
                || Ok(request.now_ms),
            )?,
        };
        let budget_admitted = match budget_job.state {
            JobState::Reserved => true,
            JobState::PendingApproval => {
                return Err(DispatchError::ApprovalRequired {
                    job_id: budget_job.id,
                    reason: budget_job
                        .reason
                        .unwrap_or_else(|| "budget approval required".into()),
                });
            }
            JobState::Denied => {
                return Err(DispatchError::ApprovalRequired {
                    job_id: budget_job.id,
                    reason: "budget request denied".into(),
                });
            }
            JobState::Canceled | JobState::Settled => {
                return Err(DispatchError::InvalidInput(format!(
                    "budget job {} is already {}",
                    budget_job.id,
                    budget_job.state.as_str()
                )));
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

        let policy_allowed = trunk_policy.policy_allowed && budget_admitted;
        let now_ms = request.now_ms;
        let action = ActionPipeline::new(self.store, &adapter).execute(&action_request, |_| {
            Ok(ActionConditions {
                now_ms,
                policy_allowed,
                permission_allowed: true,
            })
        })?;

        let parsed_state = ActionState::parse(&action.state);
        if matches!(
            parsed_state,
            Some(ActionState::Refused | ActionState::NotSent | ActionState::Superseded)
        ) {
            let _ = budget.cancel(&request.action_id);
        }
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
                trunk_commit_sha: trunk_policy.trunk_commit_sha.clone(),
                trunk_workflow_digest: trunk_policy.workflow_digest.clone(),
                required_checks: trunk_policy.required_checks.clone(),
                price_per_min_micro_usd: chosen.price_per_min_micro_usd,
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

    /// Follow a dispatched run until it reaches a terminal state, verify runner,
    /// executed workflow digest, and required check names against the trunk snapshot
    /// stored at dispatch time, settle budget usage, and fail closed on audit failure.
    pub fn follow_and_bind(
        &mut self,
        dispatch_id: &str,
        max_polls: usize,
        now_ms: i64,
    ) -> Result<FollowedRunOutcome, DispatchError> {
        let mut record = self.store.get_dispatched_run(dispatch_id)?.ok_or_else(|| {
            DispatchError::InvalidInput(format!("unknown dispatch {dispatch_id}"))
        })?;
        let polls = max_polls.max(1);
        let run_id = if let Some(id) = record.github_run_id {
            id
        } else {
            let empty = HashSet::new();
            let mut found = None;
            for _ in 0..polls {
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
            }
            let Some(id) = found else {
                return Err(DispatchError::RunNotCompleted {
                    run_id: 0,
                    status: record.status,
                });
            };
            record.github_run_id = Some(id);
            record.updated_at_ms = now_ms;
            self.store.upsert_dispatched_run(&record)?;
            id
        };

        let mut latest_run = self
            .transport
            .get_workflow_run(&record.repository, run_id)?;
        for _ in 1..polls {
            if latest_run.is_terminal() {
                break;
            }
            latest_run = self
                .transport
                .get_workflow_run(&record.repository, run_id)?;
        }

        if !latest_run.is_terminal() {
            record.status = latest_run.status.clone();
            record.updated_at_ms = now_ms;
            self.store.upsert_dispatched_run(&record)?;
            return Err(DispatchError::RunNotCompleted {
                run_id,
                status: latest_run.status,
            });
        }

        let jobs = self.transport.list_run_jobs(&record.repository, run_id)?;
        let (duration_secs, minutes_used) = compute_run_usage(&latest_run, &jobs);
        self.settle_dispatch_budget(&record, minutes_used, now_ms)?;

        let observed_names: Vec<String> = jobs.iter().map(|j| j.name.clone()).collect();
        let required_checks =
            verify_required_checks_unchanged(&record.required_checks, &observed_names);

        let runner_verified = !jobs.is_empty()
            && jobs
                .iter()
                .all(|job| job_matches_runner_label(job, &record.runner_label));

        let observed_workflow_digest = self.transport.read_workflow_digest(
            &record.repository,
            &record.workflow,
            &latest_run.head_sha,
        )?;
        let workflow_digest_matched = !record.trunk_workflow_digest.trim().is_empty()
            && observed_workflow_digest == record.trunk_workflow_digest;
        let trunk_base_present = !record.trunk_commit_sha.trim().is_empty();

        if !trunk_base_present
            || !required_checks.unchanged
            || !runner_verified
            || !workflow_digest_matched
        {
            record.status = "audit_failed".to_owned();
            record.conclusion = latest_run.conclusion.clone();
            record.duration_secs = duration_secs;
            record.minutes_used = minutes_used;
            record.updated_at_ms = now_ms;
            self.store.upsert_dispatched_run(&record)?;
            return Err(DispatchError::AuditFailed {
                dispatch_id: record.id,
                run_id,
                required_checks,
                runner_verified,
                expected_workflow_digest: record.trunk_workflow_digest,
                observed_workflow_digest,
            });
        }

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
                Some(&record.trunk_commit_sha),
                Some(&commit_obj),
            );
            let result = candidate.bind(ReportedCheck {
                name: Some(job.name.clone()),
                workflow_digest: Some(record.trunk_workflow_digest.clone()),
                environment: observed_job_environment(job, &record.runner_label),
                reporter: Some(GITHUB_ACTIONS_REPORTER.to_owned()),
                reporter_trust: ReporterTrust::Trusted,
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
        record.updated_at_ms = now_ms;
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
                        if let Some(rec) = active_records
                            .iter()
                            .find(|r| r.github_run_id == Some(run_id))
                        {
                            self.settle_dispatch_budget(rec, mins, now_ms)?;
                        }
                    } else if let Some(mut rec) = active_records
                        .iter()
                        .find(|r| r.github_run_id == Some(run_id))
                        .cloned()
                    {
                        let terminal = run.status == "completed";
                        if terminal {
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
                        if terminal {
                            self.settle_dispatch_budget(&rec, mins, now_ms)?;
                        }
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
                            self.settle_dispatch_budget(&rec, mins, now_ms)?;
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

    fn settle_dispatch_budget(
        &self,
        record: &DispatchedRunRecord,
        minutes_used: u64,
        now_ms: i64,
    ) -> Result<(), DispatchError> {
        let mut budget = BudgetStore::open(self.store.path())?;
        let Some(job) = budget.status(&record.id)? else {
            return Ok(());
        };
        if job.state != JobState::Reserved {
            return Ok(());
        }
        let actual_money = minutes_used.saturating_mul(record.price_per_min_micro_usd);
        let available_credit = budget
            .credit(&job.provider, &job.account)?
            .map(|credit| credit.available(now_ms, 0))
            .unwrap_or(0);
        let net_money = actual_money.saturating_sub(available_credit);
        budget.settle(
            &record.id,
            Cost {
                money: actual_money,
                minutes: minutes_used,
            },
            net_money,
        )?;
        Ok(())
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
