use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_connect::action::Dispatch;
use forge_connect::ci_evidence::CommitObject;
use forge_connect::github_actions::{
    DispatchError, EvidenceBindingPolicy, GITHUB_ACTIONS_REPORTER, GitHubActionsDispatcher,
    GitHubActionsTransport, WorkflowDispatchRequest, WorkflowJobSummary, WorkflowRunSummary,
    parse_iso8601_ms,
};
use forge_connect::{
    CheckAnnotation, DEFAULT_BACKGROUND_REMOTE_FLOOR, MAX_HYDRATED_FAILING_JOBS, RateBudget,
    RateLimitSnapshot, TransportError,
};
use forge_core::action::{ActionActors, ActionClass, ActionKind, ActionState, ActorRole, Grant};
use forge_core::ci_evidence::{CheckBinding, Comparison, ReporterTrust};
use forge_core::incident::{extract_failing_files, parse_failure_signature};
use forge_core::routing::{
    Destination, HardLimitViolation, JobRequirements, Network, RunnerDestination, TrustClass,
};
use forge_store::SqliteStore;
use forge_store::ci_evidence::CiScope;

const REPO: &str = "Ordinality-Labs/ordinality";
const WORKFLOW: &str = "check.yml";
const REF: &str = "refs/heads/feat/routing";
const HEAD_SHA: &str = "1111111111111111111111111111111111111111";
const NEW_SHA: &str = "2222222222222222222222222222222222222222";
const TREE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const WORKFLOW_DIGEST: &str = "sha256:check-yml-trunk-pinned-digest";
const NOW: i64 = 1_735_640_000_000;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempStore {
    path: PathBuf,
    store: SqliteStore,
}

impl TempStore {
    fn new(name: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "supremal-gh-dispatch-{name}-{}-{id}.sqlite",
            std::process::id()
        ));
        let store = SqliteStore::open(&path).unwrap();
        Self { path, store }
    }
}

impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        let _ = std::fs::remove_file(format!("{}-wal", self.path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", self.path.display()));
        let _ = std::fs::remove_file(self.path.with_file_name(format!(
            "{}.writer.lock",
            self.path.file_name().unwrap().to_string_lossy()
        )));
    }
}

#[derive(Clone)]
enum DispatchBehavior {
    Succeed(Option<u64>),
    /// Simulate the host creating the run, then dropping the HTTP reply.
    DropReplyAfterHostCreated(u64),
    /// Simulate the request failing before reaching the host (no run created).
    FailBeforeHost,
}

struct FakeGitHubActions {
    account: String,
    ref_shas: Mutex<HashMap<String, String>>,
    unavailable_runners: Mutex<HashSet<String>>,
    dispatch_behaviors: Mutex<VecDeque<DispatchBehavior>>,
    fail_list_runs: Mutex<bool>,
    dispatched_calls: Mutex<Vec<(String, String, String)>>,
    cancelled_runs: Mutex<Vec<u64>>,
    runs: Mutex<HashMap<u64, VecDeque<WorkflowRunSummary>>>,
    planned_runs: Mutex<HashMap<u64, VecDeque<WorkflowRunSummary>>>,
    jobs: Mutex<HashMap<u64, Vec<WorkflowJobSummary>>>,
    job_annotations: Mutex<HashMap<u64, Result<Vec<CheckAnnotation>, TransportError>>>,
    job_logs: Mutex<HashMap<u64, Result<Option<String>, TransportError>>>,
    annotation_calls: Mutex<Vec<u64>>,
    log_calls: Mutex<Vec<u64>>,
    commits: Mutex<HashMap<String, CommitObject>>,
    next_run_id: AtomicU64,
}

impl FakeGitHubActions {
    fn new() -> Self {
        let mut ref_shas = HashMap::new();
        ref_shas.insert(REF.into(), HEAD_SHA.into());

        let mut commits = HashMap::new();
        commits.insert(
            HEAD_SHA.into(),
            CommitObject {
                oid: HEAD_SHA.into(),
                tree: Some(TREE_SHA.into()),
                parents: vec![BASE_SHA.into()],
            },
        );

        Self {
            account: "github:github.com:42".into(),
            ref_shas: Mutex::new(ref_shas),
            unavailable_runners: Mutex::new(HashSet::new()),
            dispatch_behaviors: Mutex::new(VecDeque::new()),
            fail_list_runs: Mutex::new(false),
            dispatched_calls: Mutex::new(Vec::new()),
            cancelled_runs: Mutex::new(Vec::new()),
            runs: Mutex::new(HashMap::new()),
            planned_runs: Mutex::new(HashMap::new()),
            jobs: Mutex::new(HashMap::new()),
            job_annotations: Mutex::new(HashMap::new()),
            job_logs: Mutex::new(HashMap::new()),
            annotation_calls: Mutex::new(Vec::new()),
            log_calls: Mutex::new(Vec::new()),
            commits: Mutex::new(commits),
            next_run_id: AtomicU64::new(9001),
        }
    }

    fn push_dispatch_behavior(&self, behavior: DispatchBehavior) {
        self.dispatch_behaviors.lock().unwrap().push_back(behavior);
    }

    fn set_run_progression(&self, run_id: u64, states: Vec<WorkflowRunSummary>) {
        self.planned_runs
            .lock()
            .unwrap()
            .insert(run_id, VecDeque::from(states));
    }

    fn set_jobs(&self, run_id: u64, job_list: Vec<WorkflowJobSummary>) {
        self.jobs.lock().unwrap().insert(run_id, job_list);
    }

    fn set_job_annotations(
        &self,
        job_id: u64,
        result: Result<Vec<CheckAnnotation>, TransportError>,
    ) {
        self.job_annotations.lock().unwrap().insert(job_id, result);
    }

    fn set_job_logs(&self, job_id: u64, result: Result<Option<String>, TransportError>) {
        self.job_logs.lock().unwrap().insert(job_id, result);
    }
}

impl GitHubActionsTransport for FakeGitHubActions {
    fn account(&self) -> &str {
        &self.account
    }

    fn instance(&self) -> &str {
        "github.com"
    }

    fn read_ref_sha(&self, _repo: &str, git_ref: &str) -> Result<String, TransportError> {
        self.ref_shas
            .lock()
            .unwrap()
            .get(git_ref)
            .cloned()
            .ok_or_else(|| TransportError::Failed(format!("unknown ref {git_ref}")))
    }

    fn is_runner_available(&self, _repo: &str, runner_label: &str) -> Result<bool, TransportError> {
        Ok(!self
            .unavailable_runners
            .lock()
            .unwrap()
            .contains(runner_label))
    }

    fn dispatch_workflow(
        &self,
        _repo: &str,
        workflow: &str,
        git_ref: &str,
        runner_input: &str,
        dispatch: Dispatch<'_>,
    ) -> Result<Option<u64>, TransportError> {
        dispatch.start(|| {
            self.dispatched_calls.lock().unwrap().push((
                workflow.to_owned(),
                git_ref.to_owned(),
                runner_input.to_owned(),
            ));
            let behavior = self
                .dispatch_behaviors
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(DispatchBehavior::Succeed(None));
            match behavior {
                DispatchBehavior::Succeed(explicit_id) => {
                    let run_id = explicit_id
                        .unwrap_or_else(|| self.next_run_id.fetch_add(1, Ordering::Relaxed));
                    let head_sha = self
                        .ref_shas
                        .lock()
                        .unwrap()
                        .get(git_ref)
                        .cloned()
                        .unwrap_or_else(|| HEAD_SHA.into());
                    let planned = self.planned_runs.lock().unwrap().remove(&run_id);
                    self.runs.lock().unwrap().entry(run_id).or_insert_with(|| {
                        planned.unwrap_or_else(|| {
                            VecDeque::from([WorkflowRunSummary {
                                id: run_id,
                                event: "workflow_dispatch".into(),
                                head_sha,
                                status: "queued".into(),
                                conclusion: None,
                                run_attempt: 1,
                                created_at_ms: NOW + 10,
                                started_at_ms: None,
                                updated_at_ms: Some(NOW + 10),
                            }])
                        })
                    });
                    Ok(explicit_id)
                }
                DispatchBehavior::DropReplyAfterHostCreated(run_id) => {
                    let head_sha = self
                        .ref_shas
                        .lock()
                        .unwrap()
                        .get(git_ref)
                        .cloned()
                        .unwrap_or_else(|| HEAD_SHA.into());
                    self.runs.lock().unwrap().entry(run_id).or_insert_with(|| {
                        VecDeque::from([WorkflowRunSummary {
                            id: run_id,
                            event: "workflow_dispatch".into(),
                            head_sha,
                            status: "queued".into(),
                            conclusion: None,
                            run_attempt: 1,
                            created_at_ms: NOW + 50,
                            started_at_ms: None,
                            updated_at_ms: Some(NOW + 50),
                        }])
                    });
                    Err(TransportError::Failed(
                        "connection reset while reading dispatch reply".into(),
                    ))
                }
                DispatchBehavior::FailBeforeHost => Err(TransportError::Failed(
                    "transient timeout before reaching host".into(),
                )),
            }
        })
    }

    fn list_workflow_runs(
        &self,
        _repo: &str,
        _workflow: &str,
        head_sha: &str,
    ) -> Result<Vec<WorkflowRunSummary>, TransportError> {
        if *self.fail_list_runs.lock().unwrap() {
            return Err(TransportError::Failed("github api unreachable".into()));
        }
        let runs = self.runs.lock().unwrap();
        Ok(runs
            .values()
            .filter_map(|queue| queue.front().cloned())
            .filter(|run| run.head_sha == head_sha)
            .collect())
    }

    fn get_workflow_run(
        &self,
        _repo: &str,
        run_id: u64,
    ) -> Result<WorkflowRunSummary, TransportError> {
        let mut runs = self.runs.lock().unwrap();
        let queue = runs
            .get_mut(&run_id)
            .ok_or_else(|| TransportError::Failed(format!("unknown run {run_id}")))?;
        if queue.len() > 1 {
            Ok(queue.pop_front().unwrap())
        } else {
            Ok(queue.front().unwrap().clone())
        }
    }

    fn list_run_jobs(
        &self,
        _repo: &str,
        run_id: u64,
    ) -> Result<Vec<WorkflowJobSummary>, TransportError> {
        Ok(self
            .jobs
            .lock()
            .unwrap()
            .get(&run_id)
            .cloned()
            .unwrap_or_default())
    }

    fn get_commit_object(&self, _repo: &str, sha: &str) -> Result<CommitObject, TransportError> {
        self.commits
            .lock()
            .unwrap()
            .get(sha)
            .cloned()
            .ok_or_else(|| TransportError::Failed(format!("unknown commit {sha}")))
    }

    fn cancel_workflow_run(
        &self,
        _repo: &str,
        run_id: u64,
        dispatch: Dispatch<'_>,
    ) -> Result<(), TransportError> {
        dispatch.start(|| {
            self.cancelled_runs.lock().unwrap().push(run_id);
            if let Some(queue) = self.runs.lock().unwrap().get_mut(&run_id)
                && let Some(front) = queue.front_mut()
            {
                front.status = "completed".into();
                front.conclusion = Some("cancelled".into());
            }
            Ok(())
        })
    }

    fn get_check_run_annotations(
        &self,
        _repo: &str,
        check_run_id: u64,
    ) -> Result<Vec<CheckAnnotation>, TransportError> {
        self.annotation_calls.lock().unwrap().push(check_run_id);
        self.job_annotations
            .lock()
            .unwrap()
            .get(&check_run_id)
            .cloned()
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    fn get_job_logs(&self, _repo: &str, job_id: u64) -> Result<Option<String>, TransportError> {
        self.log_calls.lock().unwrap().push(job_id);
        self.job_logs
            .lock()
            .unwrap()
            .get(&job_id)
            .cloned()
            .unwrap_or(Ok(None))
    }
}

fn actors() -> ActionActors {
    ActionActors {
        initiator: "human:daniel".into(),
        agent: Some("agent:router".into()),
        executor: "supremal-local".into(),
        account: "github:github.com:42".into(),
    }
}

fn create_grant(store: &mut SqliteStore, id: &str, kinds: Vec<ActionKind>) {
    let grant = Grant {
        id: id.into(),
        actor: "agent:router".into(),
        repository: REPO.into(),
        max_class: ActionClass::A1,
        kinds,
        expires_at_ms: NOW + 3_600_000,
        rate_limit_count: 10,
        rate_limit_window_ms: 60_000,
        issued_by: "human:daniel".into(),
        issued_by_role: ActorRole::Human,
    };
    let kinds_csv = grant
        .kinds
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(",");
    let record = forge_store::GrantRecord {
        id: grant.id,
        actor: grant.actor,
        repository: grant.repository,
        max_class: grant.max_class.as_str().into(),
        kinds: kinds_csv,
        expires_at_ms: grant.expires_at_ms,
        rate_limit_count: grant.rate_limit_count,
        rate_limit_window_ms: grant.rate_limit_window_ms,
        issued_by: grant.issued_by,
        created_at_ms: NOW,
    };
    store.save_grant(&record).unwrap();
}

fn runner_dest(
    id: &str,
    label: &str,
    trust: TrustClass,
    secrets: bool,
    platform: &str,
) -> RunnerDestination {
    RunnerDestination {
        destination: Destination {
            id: id.into(),
            platform: platform.into(),
            arch: "x64".into(),
            tools: vec!["cargo".into(), "git".into()],
            trust_class: trust,
            network: Network::Limited,
            secrets_allowed: secrets,
            region: "us".into(),
            licence: "oss".into(),
            capacity: 2,
            startup_secs: 5,
            artifact_transfer_secs: 2,
            speed_factor_bps: NonZeroU32::new(10_000).unwrap(),
            reliability_bps: 9_900,
            price_per_min_micro_usd: 6_000,
            artifact_transfer_micro_usd: 0,
        },
        runner_label: label.into(),
    }
}

fn trusted_linux_requirements() -> JobRequirements {
    JobRequirements {
        platform: "linux".into(),
        arch: "x64".into(),
        required_tools: vec!["cargo".into(), "git".into()],
        trust_class: TrustClass::Trusted,
        network: Network::Limited,
        needs_secrets: true,
        region: None,
        licence: None,
    }
}

fn sample_request(action_id: &str, grant_id: Option<&str>) -> WorkflowDispatchRequest {
    WorkflowDispatchRequest {
        action_id: action_id.into(),
        repository: REPO.into(),
        workflow: WORKFLOW.into(),
        target_ref: REF.into(),
        expected_revision: HEAD_SHA.into(),
        requirements: trusted_linux_requirements(),
        destinations: vec![
            runner_dest("ord-local", "ord-local", TrustClass::Trusted, true, "linux"),
            runner_dest(
                "gh-linux-trusted",
                "ubuntu-latest",
                TrustClass::Trusted,
                true,
                "linux",
            ),
            runner_dest(
                "gh-linux-untrusted",
                "ubuntu-untrusted",
                TrustClass::Untrusted,
                false,
                "linux",
            ),
        ],
        preferred_order: vec!["ord-local".into()],
        actors: actors(),
        grant_id: grant_id.map(str::to_owned),
        now_ms: NOW,
        policy_allowed: true,
    }
}

#[test]
fn dispatches_with_runner_input_follows_run_and_binds_exact_ci_evidence() {
    let mut temp = TempStore::new("happy-path");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(None)); // Standard 204 No Content

    // Progression for correlated run 9001: queued -> in_progress -> completed
    transport.set_run_progression(
        9001,
        vec![
            WorkflowRunSummary {
                id: 9001,
                event: "workflow_dispatch".into(),
                head_sha: HEAD_SHA.into(),
                status: "queued".into(),
                conclusion: None,
                run_attempt: 1,
                created_at_ms: NOW + 10,
                started_at_ms: None,
                updated_at_ms: Some(NOW + 10),
            },
            WorkflowRunSummary {
                id: 9001,
                event: "workflow_dispatch".into(),
                head_sha: HEAD_SHA.into(),
                status: "in_progress".into(),
                conclusion: None,
                run_attempt: 1,
                created_at_ms: NOW + 10,
                started_at_ms: Some(NOW + 5_000),
                updated_at_ms: Some(NOW + 30_000),
            },
            WorkflowRunSummary {
                id: 9001,
                event: "workflow_dispatch".into(),
                head_sha: HEAD_SHA.into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                run_attempt: 1,
                created_at_ms: NOW + 10,
                started_at_ms: Some(NOW + 5_000),
                updated_at_ms: Some(NOW + 95_000),
            },
        ],
    );
    transport.set_jobs(
        9001,
        vec![
            WorkflowJobSummary {
                id: 101,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 95_000),
                diagnostics: None,
            },
            WorkflowJobSummary {
                id: 102,
                name: "Gitleaks secret scan".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("ord-local-02".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 25_000),
                diagnostics: None,
            },
            WorkflowJobSummary {
                id: 103,
                name: "Privacy & hygiene guard".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("ord-local-03".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 20_000),
                diagnostics: None,
            },
        ],
    );

    let req = sample_request("dispatch-1", Some("grant-dispatch"));
    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    let outcome = dispatcher.dispatch(&req).unwrap();

    assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
    assert_eq!(outcome.chosen.destination_id, "ord-local");
    assert_eq!(outcome.chosen.runner_label, "ord-local");
    assert_eq!(outcome.run_id, Some(9001));
    assert_eq!(
        *transport.dispatched_calls.lock().unwrap(),
        vec![(WORKFLOW.into(), REF.into(), "ord-local".into())]
    );

    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec![
            "check (linux)".into(),
            "Gitleaks secret scan".into(),
            "Privacy & hygiene guard".into(),
        ],
    };

    let followed = dispatcher
        .follow_and_bind("dispatch-1", &policy, 5, NOW + 100_000)
        .unwrap();

    assert!(followed.runner_verified);
    assert!(followed.required_checks.unchanged);
    assert!(followed.required_checks.missing.is_empty());
    assert_eq!(followed.bound_results.len(), 3);
    assert_eq!(followed.duration_secs, 90 + 20 + 15);
    assert_eq!(followed.minutes_used, 2 + 1 + 1);
    assert_eq!(followed.record.status, "completed");
    assert_eq!(followed.record.conclusion.as_deref(), Some("success"));

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert_eq!(stored.len(), 3);

    for (result, check_name) in stored.iter().zip([
        "check (linux)",
        "Gitleaks secret scan",
        "Privacy & hygiene guard",
    ]) {
        let expected = CheckBinding {
            tree: Some(TREE_SHA.into()),
            commit: Some(HEAD_SHA.into()),
            base: Some(BASE_SHA.into()),
            check: Some(check_name.into()),
            workflow_digest: Some(WORKFLOW_DIGEST.into()),
            environment: Some("ord-local".into()),
            reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
        };
        assert_eq!(result.reporter_trust, ReporterTrust::Trusted);
        assert!(result.compare(&expected).satisfies());
    }
}

#[test]
fn lost_dispatch_reply_confirms_via_readback_without_starting_job_twice() {
    let mut temp = TempStore::new("lost-reply");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::DropReplyAfterHostCreated(9055));

    let req = sample_request("dispatch-lost-reply", Some("grant-dispatch"));
    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    let outcome = dispatcher.dispatch(&req).unwrap();

    // Confirmed via read-back with exactly ONE dispatch call — never started twice.
    assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
    assert_eq!(outcome.run_id, Some(9055));
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 1);
}

#[test]
fn unreachable_readback_leaves_action_unconfirmed_and_never_retries_blindly() {
    let mut temp = TempStore::new("unconfirmed-reply");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::DropReplyAfterHostCreated(9056));
    *transport.fail_list_runs.lock().unwrap() = true;

    let req = sample_request("dispatch-unconfirmed", Some("grant-dispatch"));
    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    let outcome = dispatcher.dispatch(&req).unwrap();

    assert_eq!(outcome.action.state, ActionState::Unconfirmed.as_str());
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 1);
}

#[test]
fn confirmed_absent_dispatch_retries_once_and_succeeds() {
    let mut temp = TempStore::new("not-sent-retry");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::FailBeforeHost);
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9077)));

    let req = sample_request("dispatch-retry", Some("grant-dispatch"));
    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    let outcome = dispatcher.dispatch(&req).unwrap();

    assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
    assert_eq!(outcome.run_id, Some(9077));
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 2);
}

#[test]
fn cancelling_superseded_runs_stops_older_work_and_records_minutes_used() {
    let mut temp = TempStore::new("cancel-superseded");
    create_grant(
        &mut temp.store,
        "grant-ci",
        vec![ActionKind::DispatchJob, ActionKind::CancelJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9101)));

    let req = sample_request("dispatch-old", Some("grant-ci"));
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let outcome = dispatcher.dispatch(&req).unwrap();
        assert_eq!(outcome.run_id, Some(9101));
    }

    // Set job timings on run 9101 (65s -> 2 billable min, 60s -> 1 billable min = 3 min total).
    transport.set_jobs(
        9101,
        vec![
            WorkflowJobSummary {
                id: 201,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("cancelled".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["ord-local".into()],
                started_at_ms: Some(NOW + 10_000),
                completed_at_ms: Some(NOW + 75_000),
                diagnostics: None,
            },
            WorkflowJobSummary {
                id: 202,
                name: "Gitleaks secret scan".into(),
                status: "completed".into(),
                conclusion: Some("cancelled".into()),
                runner_name: Some("GitHub Actions 2".into()),
                labels: vec!["ubuntu-latest".into()],
                started_at_ms: Some(NOW + 10_000),
                completed_at_ms: Some(NOW + 70_000),
                diagnostics: None,
            },
        ],
    );

    // Newer revision arrives on the same ref.
    transport
        .ref_shas
        .lock()
        .unwrap()
        .insert(REF.into(), NEW_SHA.into());

    let cancelled = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher
            .cancel_superseded(
                REPO,
                REF,
                NEW_SHA,
                &actors(),
                Some("grant-ci"),
                NOW + 80_000,
            )
            .unwrap()
    };

    assert_eq!(cancelled.len(), 1);
    assert_eq!(cancelled[0].run_id, 9101);
    assert_eq!(cancelled[0].action.state, ActionState::Confirmed.as_str());
    assert_eq!(cancelled[0].duration_secs, 125);
    assert_eq!(cancelled[0].minutes_used, 3);
    assert_eq!(*transport.cancelled_runs.lock().unwrap(), vec![9101]);

    let persisted = temp
        .store
        .get_dispatched_run("dispatch-old")
        .unwrap()
        .unwrap();
    assert_eq!(persisted.status, "cancelled");
    assert_eq!(persisted.conclusion.as_deref(), Some("cancelled"));
    assert_eq!(persisted.superseded_by.as_deref(), Some(NEW_SHA));
    assert_eq!(persisted.duration_secs, 125);
    assert_eq!(persisted.minutes_used, 3);
}

#[test]
fn fallback_uses_only_destinations_meeting_the_same_hard_limits() {
    let mut temp = TempStore::new("hard-limit-fallback");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport
        .unavailable_runners
        .lock()
        .unwrap()
        .insert("ord-local".into());
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9201)));

    // Primary unavailable -> falls back to gh-linux-trusted (same hard limits).
    let req = sample_request("dispatch-fallback-ok", Some("grant-dispatch"));
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let outcome = dispatcher.dispatch(&req).unwrap();
        assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
        assert_eq!(outcome.chosen.destination_id, "gh-linux-trusted");
        assert_eq!(outcome.chosen.runner_label, "ubuntu-latest");
        assert_eq!(outcome.skipped_unavailable, vec!["ord-local"]);
        assert_eq!(outcome.rejected.len(), 1);
        assert_eq!(outcome.rejected[0].destination_id, "gh-linux-untrusted");
        assert!(
            outcome.rejected[0]
                .reasons
                .contains(&HardLimitViolation::Trust)
        );
        assert!(
            outcome.rejected[0]
                .reasons
                .contains(&HardLimitViolation::Secrets)
        );
    }

    // Now mark the only remaining compliant destination unavailable too:
    // MUST refuse rather than falling back to gh-linux-untrusted.
    transport
        .unavailable_runners
        .lock()
        .unwrap()
        .insert("ubuntu-latest".into());
    let req2 = sample_request("dispatch-fallback-refused", Some("grant-dispatch"));
    let err = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req2).unwrap_err()
    };
    match err {
        DispatchError::AllEligibleUnavailable {
            attempted,
            rejected,
        } => {
            assert_eq!(attempted, vec!["ord-local", "gh-linux-trusted"]);
            assert_eq!(rejected.len(), 1);
            assert_eq!(rejected[0].destination_id, "gh-linux-untrusted");
        }
        other => panic!("expected AllEligibleUnavailable, got {other:?}"),
    }
    // Untrusted runner was never dispatched to.
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 1);
}

#[test]
fn refuses_without_dispatch_grant_and_supersedes_on_stale_revision() {
    let mut temp = TempStore::new("grant-and-stale");
    // Grant covers AddLabel only — NOT DispatchJob.
    create_grant(
        &mut temp.store,
        "grant-label-only",
        vec![ActionKind::AddLabel],
    );
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();

    // Missing / wrong grant kind -> Refused, 0 host calls.
    let req_wrong_grant = sample_request("dispatch-no-grant", Some("grant-label-only"));
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let outcome = dispatcher.dispatch(&req_wrong_grant).unwrap();
        assert_eq!(outcome.action.state, ActionState::Refused.as_str());
    }
    assert!(transport.dispatched_calls.lock().unwrap().is_empty());

    // Ref already moved to NEW_SHA -> Superseded, 0 host calls.
    let mut temp_stale = TempStore::new("stale-revision");
    create_grant(
        &mut temp_stale.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );
    transport
        .ref_shas
        .lock()
        .unwrap()
        .insert(REF.into(), NEW_SHA.into());
    let req_stale = sample_request("dispatch-stale", Some("grant-dispatch"));
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp_stale.store, &transport);
        let outcome = dispatcher.dispatch(&req_stale).unwrap();
        assert_eq!(outcome.action.state, ActionState::Superseded.as_str());
    }
    assert!(transport.dispatched_calls.lock().unwrap().is_empty());
}

#[test]
fn parses_github_rfc3339_timestamps() {
    assert_eq!(parse_iso8601_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        parse_iso8601_ms("2026-12-31T00:00:00Z"),
        Some(1_798_675_200_000)
    );
    assert_eq!(parse_iso8601_ms("not-a-timestamp"), None);
}

#[test]
fn recovery_after_unconfirmed_dispatch_does_not_start_duplicate_run() {
    let mut temp = TempStore::new("recovery-no-dup");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::DropReplyAfterHostCreated(9301));
    *transport.fail_list_runs.lock().unwrap() = true;

    let req = sample_request("dispatch-recover", Some("grant-dispatch"));
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let first = dispatcher.dispatch(&req).unwrap();
        assert_eq!(first.action.state, ActionState::Unconfirmed.as_str());
        assert_eq!(first.run_id, None);
    }

    // Network recovers; retrying dispatch with the same action_id must see run 9301
    // via read-back and confirm WITHOUT starting a second workflow run.
    *transport.fail_list_runs.lock().unwrap() = false;
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let second = dispatcher.dispatch(&req).unwrap();
        assert_eq!(second.action.state, ActionState::Confirmed.as_str());
        assert_eq!(second.run_id, Some(9301));
    }
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 1);
}

#[test]
fn replaying_confirmed_dispatch_preserves_completed_status_and_minutes() {
    let mut temp = TempStore::new("replay-preserves-usage");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9401)));
    transport.set_run_progression(
        9401,
        vec![WorkflowRunSummary {
            id: 9401,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 5_000),
            updated_at_ms: Some(NOW + 125_000),
        }],
    );
    transport.set_jobs(
        9401,
        vec![WorkflowJobSummary {
            id: 401,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            runner_name: Some("ord-local-01".into()),
            labels: vec!["ord-local".into()],
            started_at_ms: Some(NOW + 5_000),
            completed_at_ms: Some(NOW + 125_000),
            diagnostics: None,
        }],
    );

    let req = sample_request("dispatch-replay", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into()],
    };
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        let followed = dispatcher
            .follow_and_bind("dispatch-replay", &policy, 2, NOW + 130_000)
            .unwrap();
        assert_eq!(followed.record.status, "completed");
        assert_eq!(followed.record.minutes_used, 2);

        // Replaying the same dispatch must NOT reset status or zero minutes_used.
        let replayed = dispatcher.dispatch(&req).unwrap();
        assert_eq!(replayed.record.status, "completed");
        assert_eq!(replayed.record.conclusion.as_deref(), Some("success"));
        assert_eq!(replayed.record.minutes_used, 2);
        assert_eq!(replayed.record.duration_secs, 120);
    }
    let stored = temp
        .store
        .get_dispatched_run("dispatch-replay")
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, "completed");
    assert_eq!(stored.minutes_used, 2);
}

#[test]
fn follow_and_bind_correlates_delayed_run_id_after_204_dispatch() {
    let mut temp = TempStore::new("delayed-run-id");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    // Simulate list_workflow_runs failing briefly right after 204 so dispatch saves run_id = None.
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(None));
    *transport.fail_list_runs.lock().unwrap() = true;
    transport.set_run_progression(
        9001,
        vec![WorkflowRunSummary {
            id: 9001,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    transport.set_jobs(
        9001,
        vec![WorkflowJobSummary {
            id: 501,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            runner_name: Some("ord-local-01".into()),
            labels: vec!["ord-local".into()],
            started_at_ms: Some(NOW + 1_000),
            completed_at_ms: Some(NOW + 61_000),
            diagnostics: None,
        }],
    );

    let req = sample_request("dispatch-delayed", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into()],
    };
    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let outcome = dispatcher.dispatch(&req).unwrap();
        assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
        assert_eq!(outcome.run_id, None);

        // GitHub now lists the run; follow_and_bind correlates it and binds evidence.
        *transport.fail_list_runs.lock().unwrap() = false;
        let followed = dispatcher
            .follow_and_bind("dispatch-delayed", &policy, 3, NOW + 70_000)
            .unwrap();
        assert_eq!(followed.run.id, 9001);
        assert_eq!(followed.record.github_run_id, Some(9001));
        assert_eq!(followed.bound_results.len(), 1);
    }
}

#[test]
fn follow_and_bind_downgrades_evidence_when_required_check_is_missing() {
    let mut temp = TempStore::new("missing-required-check");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9501)));
    transport.set_run_progression(
        9501,
        vec![WorkflowRunSummary {
            id: 9501,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    transport.set_jobs(
        9501,
        vec![WorkflowJobSummary {
            id: 601,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            runner_name: Some("ord-local-01".into()),
            labels: vec!["self-hosted".into(), "ord-local".into()],
            started_at_ms: Some(NOW + 1_000),
            completed_at_ms: Some(NOW + 61_000),
            diagnostics: None,
        }],
    );

    let req = sample_request("dispatch-missing-check", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into(), "Gitleaks secret scan".into()],
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-missing-check", &policy, 2, NOW + 70_000)
            .unwrap()
    };

    assert!(followed.runner_verified);
    assert!(!followed.required_checks.unchanged);
    assert_eq!(
        followed.required_checks.missing,
        vec!["Gitleaks secret scan"]
    );
    assert_eq!(followed.record.status, "completed");
    assert_eq!(followed.duration_secs, 60);
    assert_eq!(followed.minutes_used, 1);
    assert_eq!(followed.bound_results.len(), 1);

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].reporter_trust, ReporterTrust::Untrusted);
    assert_eq!(stored[0].binding.workflow_digest, None);
    assert_eq!(stored[0].binding.environment.as_deref(), Some("ord-local"));

    let expected = CheckBinding {
        tree: Some(TREE_SHA.into()),
        commit: Some(HEAD_SHA.into()),
        base: Some(BASE_SHA.into()),
        check: Some("check (linux)".into()),
        workflow_digest: Some(WORKFLOW_DIGEST.into()),
        environment: Some("ord-local".into()),
        reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
    };
    let cmp = stored[0].compare(&expected);
    assert_eq!(cmp.workflow_digest, Comparison::CannotTell);
    assert_eq!(cmp.reporter, Comparison::Untrusted);
    assert!(!cmp.satisfies());
}

#[test]
fn follow_and_bind_rejects_partial_runner_mismatch_across_jobs() {
    let mut temp = TempStore::new("partial-runner-mismatch");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9502)));
    transport.set_run_progression(
        9502,
        vec![WorkflowRunSummary {
            id: 9502,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 5_000),
            updated_at_ms: Some(NOW + 95_000),
        }],
    );
    transport.set_jobs(
        9502,
        vec![
            WorkflowJobSummary {
                id: 701,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 95_000),
                diagnostics: None,
            },
            WorkflowJobSummary {
                id: 702,
                name: "Gitleaks secret scan".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("GitHub Actions 4".into()),
                labels: vec!["ubuntu-latest".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 25_000),
                diagnostics: None,
            },
        ],
    );

    let req = sample_request("dispatch-partial-mismatch", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into(), "Gitleaks secret scan".into()],
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-partial-mismatch", &policy, 2, NOW + 100_000)
            .unwrap()
    };

    assert!(!followed.runner_verified);
    assert!(followed.required_checks.unchanged);
    assert_eq!(followed.record.status, "completed");
    assert_eq!(followed.duration_secs, 90 + 20);
    assert_eq!(followed.minutes_used, 2 + 1);

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert_eq!(stored.len(), 2);

    assert_eq!(stored[0].binding.check.as_deref(), Some("check (linux)"));
    assert_eq!(stored[0].binding.environment.as_deref(), Some("ord-local"));
    assert_eq!(stored[0].binding.workflow_digest, None);
    assert_eq!(stored[0].reporter_trust, ReporterTrust::Untrusted);

    assert_eq!(
        stored[1].binding.check.as_deref(),
        Some("Gitleaks secret scan")
    );
    assert_eq!(
        stored[1].binding.environment.as_deref(),
        Some("ubuntu-latest")
    );
    assert_eq!(stored[1].binding.workflow_digest, None);
    assert_eq!(stored[1].reporter_trust, ReporterTrust::Untrusted);

    for (result, check_name) in stored.iter().zip(["check (linux)", "Gitleaks secret scan"]) {
        let expected = CheckBinding {
            tree: Some(TREE_SHA.into()),
            commit: Some(HEAD_SHA.into()),
            base: Some(BASE_SHA.into()),
            check: Some(check_name.into()),
            workflow_digest: Some(WORKFLOW_DIGEST.into()),
            environment: Some("ord-local".into()),
            reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
        };
        let cmp = result.compare(&expected);
        assert_eq!(cmp.workflow_digest, Comparison::CannotTell);
        assert_eq!(cmp.reporter, Comparison::Untrusted);
        assert!(!cmp.satisfies());
    }
}

#[test]
fn follow_and_bind_records_none_environment_when_job_runner_metadata_missing() {
    let mut temp = TempStore::new("missing-runner-metadata");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9503)));
    transport.set_run_progression(
        9503,
        vec![WorkflowRunSummary {
            id: 9503,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 31_000),
        }],
    );
    transport.set_jobs(
        9503,
        vec![WorkflowJobSummary {
            id: 801,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            runner_name: None,
            labels: Vec::new(),
            started_at_ms: Some(NOW + 1_000),
            completed_at_ms: Some(NOW + 31_000),
            diagnostics: None,
        }],
    );

    let req = sample_request("dispatch-no-runner-meta", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into()],
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-no-runner-meta", &policy, 2, NOW + 40_000)
            .unwrap()
    };

    assert!(!followed.runner_verified);
    assert!(followed.required_checks.unchanged);
    assert_eq!(followed.bound_results.len(), 1);

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].binding.environment, None);
    assert_eq!(stored[0].binding.workflow_digest, None);
    assert_eq!(stored[0].reporter_trust, ReporterTrust::Untrusted);

    let expected = CheckBinding {
        tree: Some(TREE_SHA.into()),
        commit: Some(HEAD_SHA.into()),
        base: Some(BASE_SHA.into()),
        check: Some("check (linux)".into()),
        workflow_digest: Some(WORKFLOW_DIGEST.into()),
        environment: Some("ord-local".into()),
        reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
    };
    let cmp = stored[0].compare(&expected);
    assert_eq!(cmp.environment, Comparison::CannotTell);
    assert_eq!(cmp.workflow_digest, Comparison::CannotTell);
    assert_eq!(cmp.reporter, Comparison::Untrusted);
    assert!(!cmp.satisfies());
}

#[test]
fn follow_and_bind_handles_empty_job_list_without_trusted_evidence() {
    let mut temp = TempStore::new("empty-jobs");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9504)));
    transport.set_run_progression(
        9504,
        vec![WorkflowRunSummary {
            id: 9504,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 11_000),
        }],
    );
    transport.set_jobs(9504, Vec::new());

    let req = sample_request("dispatch-empty-jobs", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: Vec::new(),
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-empty-jobs", &policy, 2, NOW + 20_000)
            .unwrap()
    };

    assert!(!followed.runner_verified);
    assert!(followed.bound_results.is_empty());
    assert_eq!(followed.record.status, "completed");

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert!(stored.is_empty());
}

#[test]
fn follow_and_bind_accepts_runner_name_match_when_labels_empty() {
    let mut temp = TempStore::new("runner-name-match");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9505)));
    transport.set_run_progression(
        9505,
        vec![WorkflowRunSummary {
            id: 9505,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    transport.set_jobs(
        9505,
        vec![WorkflowJobSummary {
            id: 901,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            runner_name: Some("ord-local".into()),
            labels: Vec::new(),
            started_at_ms: Some(NOW + 1_000),
            completed_at_ms: Some(NOW + 61_000),
            diagnostics: None,
        }],
    );

    let req = sample_request("dispatch-runner-name", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into()],
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-runner-name", &policy, 2, NOW + 70_000)
            .unwrap()
    };

    assert!(followed.runner_verified);
    assert!(followed.required_checks.unchanged);
    assert_eq!(followed.bound_results.len(), 1);

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].reporter_trust, ReporterTrust::Trusted);
    assert_eq!(
        stored[0].binding.workflow_digest.as_deref(),
        Some(WORKFLOW_DIGEST)
    );
    assert_eq!(stored[0].binding.environment.as_deref(), Some("ord-local"));

    let expected = CheckBinding {
        tree: Some(TREE_SHA.into()),
        commit: Some(HEAD_SHA.into()),
        base: Some(BASE_SHA.into()),
        check: Some("check (linux)".into()),
        workflow_digest: Some(WORKFLOW_DIGEST.into()),
        environment: Some("ord-local".into()),
        reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
    };
    assert!(stored[0].compare(&expected).satisfies());
}

#[test]
fn follow_run_hydrates_only_failing_jobs_and_preserves_ci_result_trust_binding() {
    let mut temp = TempStore::new("follow_run_hydrates_only_failing_jobs");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );
    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9601)));
    transport.set_run_progression(
        9601,
        vec![WorkflowRunSummary {
            id: 9601,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("failure".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    transport.set_jobs(
        9601,
        vec![
            WorkflowJobSummary {
                id: 9101,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 1_000),
                completed_at_ms: Some(NOW + 30_000),
                diagnostics: None,
            },
            WorkflowJobSummary {
                id: 9102,
                name: "Gitleaks secret scan".into(),
                status: "completed".into(),
                conclusion: Some("failure".into()),
                runner_name: Some("ord-local-02".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 1_000),
                completed_at_ms: Some(NOW + 61_000),
                diagnostics: None,
            },
        ],
    );
    transport.set_job_annotations(
        9102,
        Ok(vec![CheckAnnotation {
            path: "crates/forge-core/src/incident.rs".into(),
            start_line: Some(120),
            level: Some("failure".into()),
            message: "expected `;`".into(),
        }]),
    );
    transport.set_job_logs(
        9102,
        Ok(Some(
            "2026-12-30T12:00:01.0000000Z \x1b[31merror[E0425]: cannot find value `broken`\x1b[0m\n\
             2026-12-30T12:00:01.0000001Z   --> crates/forge-core/src/incident.rs:120:5"
                .into(),
        )),
    );

    let req = sample_request("dispatch-fail-hydrate", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into(), "Gitleaks secret scan".into()],
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-fail-hydrate", &policy, 2, NOW + 70_000)
            .unwrap()
    };

    // Only the failing job (9102) triggered annotation and log fetches.
    assert_eq!(*transport.annotation_calls.lock().unwrap(), vec![9102]);
    assert_eq!(*transport.log_calls.lock().unwrap(), vec![9102]);
    assert!(followed.jobs[0].diagnostics.is_none());
    let diag = followed.jobs[1]
        .diagnostics
        .as_ref()
        .expect("failing job diagnostics");
    assert_eq!(diag.annotations.len(), 1);
    let rendered = diag.format_diagnostic_text();
    let sig = parse_failure_signature(&followed.jobs[1].name, &rendered);
    let files = extract_failing_files(&rendered);
    assert_eq!(sig.kind, "compile-error");
    assert_eq!(sig.subject, "E0425");
    assert_eq!(files, vec!["crates/forge-core/src/incident.rs"]);

    // Trust binding rules remain completely unchanged.
    assert!(followed.runner_verified);
    assert!(followed.required_checks.unchanged);
    assert_eq!(followed.bound_results.len(), 2);
    for result in &followed.bound_results {
        assert_eq!(result.reporter_trust, ReporterTrust::Trusted);
        assert_eq!(
            result.binding.workflow_digest.as_deref(),
            Some(WORKFLOW_DIGEST)
        );
    }
}

#[test]
fn follow_run_isolates_missing_expired_and_denied_job_logs() {
    let mut temp = TempStore::new("follow_run_isolates_degraded_logs");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );
    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9602)));
    transport.set_run_progression(
        9602,
        vec![WorkflowRunSummary {
            id: 9602,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("failure".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    transport.set_jobs(
        9602,
        vec![
            WorkflowJobSummary {
                id: 9201,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("failure".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 1_000),
                completed_at_ms: Some(NOW + 61_000),
                diagnostics: None,
            },
            WorkflowJobSummary {
                id: 9202,
                name: "Gitleaks secret scan".into(),
                status: "completed".into(),
                conclusion: Some("timed_out".into()),
                runner_name: Some("ord-local-02".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 1_000),
                completed_at_ms: Some(NOW + 61_000),
                diagnostics: None,
            },
        ],
    );
    transport.set_job_annotations(
        9201,
        Ok(vec![CheckAnnotation {
            path: "src/main.rs".into(),
            start_line: Some(7),
            level: Some("failure".into()),
            message: "kept despite expired log".into(),
        }]),
    );
    transport.set_job_logs(9201, Err(TransportError::Failed("HTTP 410 Gone".into())));
    transport.set_job_annotations(
        9202,
        Err(TransportError::Failed("HTTP 403 Forbidden".into())),
    );
    transport.set_job_logs(9202, Ok(None));

    let req = sample_request("dispatch-degraded-logs", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into(), "Gitleaks secret scan".into()],
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-degraded-logs", &policy, 2, NOW + 70_000)
            .unwrap()
    };

    assert_eq!(followed.bound_results.len(), 2);
    assert_eq!(
        followed.jobs[0]
            .diagnostics
            .as_ref()
            .unwrap()
            .annotations
            .len(),
        1
    );
    assert!(
        followed.jobs[0]
            .diagnostics
            .as_ref()
            .unwrap()
            .log_excerpt
            .is_none()
    );
    assert!(followed.jobs[1].diagnostics.is_none());
}

#[test]
fn follow_run_caps_failing_job_hydration_at_five_and_respects_rate_budget_floor() {
    // 1. Cap at 5 failing jobs.
    let mut temp = TempStore::new("follow_run_caps_five");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );
    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9603)));
    transport.set_run_progression(
        9603,
        vec![WorkflowRunSummary {
            id: 9603,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("failure".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    let mut seven_jobs = Vec::new();
    let mut required_names = Vec::new();
    for i in 0..7_u64 {
        let id = 9301 + i;
        let name = format!("job-{i}");
        required_names.push(name.clone());
        transport.set_job_logs(id, Ok(Some(format!("error[E0425]: fail {id}"))));
        seven_jobs.push(WorkflowJobSummary {
            id,
            name,
            status: "completed".into(),
            conclusion: Some("failure".into()),
            runner_name: Some("ord-local-01".into()),
            labels: vec!["self-hosted".into(), "ord-local".into()],
            started_at_ms: Some(NOW + 1_000),
            completed_at_ms: Some(NOW + 61_000),
            diagnostics: None,
        });
    }
    transport.set_jobs(9603, seven_jobs);

    let req = sample_request("dispatch-cap-5", Some("grant-dispatch"));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: required_names.clone(),
    };

    let followed = {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        dispatcher.dispatch(&req).unwrap();
        dispatcher
            .follow_and_bind("dispatch-cap-5", &policy, 2, NOW + 70_000)
            .unwrap()
    };
    assert_eq!(
        transport.log_calls.lock().unwrap().len(),
        MAX_HYDRATED_FAILING_JOBS
    );
    assert!(followed.jobs[4].diagnostics.is_some());
    assert!(followed.jobs[5].diagnostics.is_none());

    // 2. RateBudget remote floor blocks hydration while still binding CiResults.
    let mut temp2 = TempStore::new("follow_run_rate_budget_floor");
    create_grant(
        &mut temp2.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );
    let transport2 = FakeGitHubActions::new();
    transport2.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9604)));
    transport2.set_run_progression(
        9604,
        vec![WorkflowRunSummary {
            id: 9604,
            event: "workflow_dispatch".into(),
            head_sha: HEAD_SHA.into(),
            status: "completed".into(),
            conclusion: Some("failure".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 1_000),
            updated_at_ms: Some(NOW + 61_000),
        }],
    );
    transport2.set_jobs(
        9604,
        vec![WorkflowJobSummary {
            id: 9401,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("failure".into()),
            runner_name: Some("ord-local-01".into()),
            labels: vec!["self-hosted".into(), "ord-local".into()],
            started_at_ms: Some(NOW + 1_000),
            completed_at_ms: Some(NOW + 61_000),
            diagnostics: None,
        }],
    );
    transport2.set_job_logs(9401, Ok(Some("error[E0425]: should not be fetched".into())));

    let mut low_budget = RateBudget::default_at(NOW);
    low_budget.record(
        &RateLimitSnapshot {
            cost: 1,
            remaining: DEFAULT_BACKGROUND_REMOTE_FLOOR,
            limit: 5000,
            reset_at: Some("2026-12-31T05:00:00Z".into()),
        },
        NOW,
    );

    let req2 = sample_request("dispatch-low-budget", Some("grant-dispatch"));
    let policy2 = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: BASE_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into()],
    };
    let followed2 = {
        let mut dispatcher =
            GitHubActionsDispatcher::new(&mut temp2.store, &transport2).with_budget(low_budget);
        dispatcher.dispatch(&req2).unwrap();
        dispatcher
            .follow_and_bind("dispatch-low-budget", &policy2, 2, NOW + 70_000)
            .unwrap()
    };
    assert_eq!(followed2.bound_results.len(), 1);
    assert!(transport2.annotation_calls.lock().unwrap().is_empty());
    assert!(transport2.log_calls.lock().unwrap().is_empty());
    assert!(followed2.jobs[0].diagnostics.is_none());
}
