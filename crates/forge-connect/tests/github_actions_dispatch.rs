use std::collections::{HashMap, HashSet, VecDeque};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_connect::TransportError;
use forge_connect::action::{ActionError, Dispatch};
use forge_connect::ci_evidence::CommitObject;
use forge_connect::github_actions::{
    DispatchError, EvidenceBindingPolicy, GITHUB_ACTIONS_REPORTER, GitHubActionsDispatcher,
    GitHubActionsTransport, WorkflowDispatchInputs, WorkflowDispatchRequest, WorkflowJobSummary,
    WorkflowRunSummary, parse_iso8601_ms,
};
use forge_core::action::{ActionActors, ActionClass, ActionKind, ActionState, ActorRole, Grant};
use forge_core::ci_evidence::{CheckBinding, ReporterTrust};
use forge_core::routing::{
    Destination, HardLimitViolation, JobRequirements, Network, RunnerDestination, TrustClass,
};
use forge_store::SqliteStore;
use forge_store::ci_evidence::CiScope;

const REPO: &str = "Ordinality-Labs/ordinality";
const WORKFLOW: &str = "check.yml";
const REF: &str = "refs/heads/feat/routing";
const TRUNK_REF: &str = "refs/heads/main";
const FORK_REF: &str = "pull/42";
const HEAD_SHA: &str = "1111111111111111111111111111111111111111";
const NEW_SHA: &str = "2222222222222222222222222222222222222222";
const TRUNK_SHA: &str = "3333333333333333333333333333333333333333";
const FORK_SHA: &str = "4444444444444444444444444444444444444444";
const TREE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TRUNK_TREE_SHA: &str = "cccccccccccccccccccccccccccccccccccccccc";
const FORK_TREE_SHA: &str = "dddddddddddddddddddddddddddddddddddddddd";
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
    dispatched_calls: Mutex<Vec<(String, String, WorkflowDispatchInputs)>>,
    cancelled_runs: Mutex<Vec<u64>>,
    runs: Mutex<HashMap<u64, VecDeque<WorkflowRunSummary>>>,
    planned_runs: Mutex<HashMap<u64, VecDeque<WorkflowRunSummary>>>,
    jobs: Mutex<HashMap<u64, Vec<WorkflowJobSummary>>>,
    commits: Mutex<HashMap<String, CommitObject>>,
    next_run_id: AtomicU64,
}

impl FakeGitHubActions {
    fn new() -> Self {
        let mut ref_shas = HashMap::new();
        ref_shas.insert(REF.into(), HEAD_SHA.into());
        ref_shas.insert(TRUNK_REF.into(), TRUNK_SHA.into());
        ref_shas.insert(FORK_REF.into(), FORK_SHA.into());

        let mut commits = HashMap::new();
        commits.insert(
            HEAD_SHA.into(),
            CommitObject {
                oid: HEAD_SHA.into(),
                tree: Some(TREE_SHA.into()),
                parents: vec![BASE_SHA.into()],
            },
        );
        commits.insert(
            TRUNK_SHA.into(),
            CommitObject {
                oid: TRUNK_SHA.into(),
                tree: Some(TRUNK_TREE_SHA.into()),
                parents: vec![BASE_SHA.into()],
            },
        );
        commits.insert(
            FORK_SHA.into(),
            CommitObject {
                oid: FORK_SHA.into(),
                tree: Some(FORK_TREE_SHA.into()),
                parents: vec![TRUNK_SHA.into()],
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
        inputs: &WorkflowDispatchInputs,
        dispatch: Dispatch<'_>,
    ) -> Result<Option<u64>, TransportError> {
        dispatch.start(|| {
            self.dispatched_calls.lock().unwrap().push((
                workflow.to_owned(),
                git_ref.to_owned(),
                inputs.clone(),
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
        trunk_ref: None,
        is_fork: false,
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
            },
            WorkflowJobSummary {
                id: 102,
                name: "Gitleaks secret scan".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("GitHub Actions 4".into()),
                labels: vec!["ubuntu-latest".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 25_000),
            },
            WorkflowJobSummary {
                id: 103,
                name: "Privacy & hygiene guard".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("GitHub Actions 7".into()),
                labels: vec!["ubuntu-latest".into()],
                started_at_ms: Some(NOW + 5_000),
                completed_at_ms: Some(NOW + 20_000),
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
        vec![(
            WORKFLOW.into(),
            REF.into(),
            WorkflowDispatchInputs {
                runner: "ord-local".into(),
                candidate_sha: None,
                dispatch_id: None,
            }
        )]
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

    let expected_linux = CheckBinding {
        tree: Some(TREE_SHA.into()),
        commit: Some(HEAD_SHA.into()),
        base: Some(BASE_SHA.into()),
        check: Some("check (linux)".into()),
        workflow_digest: Some(WORKFLOW_DIGEST.into()),
        environment: Some("ord-local".into()),
        reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
    };
    assert!(stored[0].compare(&expected_linux).satisfies());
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

fn untrusted_linux_requirements() -> JobRequirements {
    JobRequirements {
        platform: "linux".into(),
        arch: "x64".into(),
        required_tools: vec!["cargo".into(), "git".into()],
        trust_class: TrustClass::Untrusted,
        network: Network::Limited,
        needs_secrets: false,
        region: None,
        licence: None,
    }
}

fn fork_request(
    action_id: &str,
    grant_id: Option<&str>,
    trunk_ref: Option<&str>,
) -> WorkflowDispatchRequest {
    WorkflowDispatchRequest {
        action_id: action_id.into(),
        repository: REPO.into(),
        workflow: WORKFLOW.into(),
        target_ref: FORK_REF.into(),
        trunk_ref: trunk_ref.map(str::to_owned),
        is_fork: true,
        expected_revision: FORK_SHA.into(),
        requirements: untrusted_linux_requirements(),
        destinations: vec![
            runner_dest("ord-local", "ord-local", TrustClass::Trusted, true, "linux"),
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
fn untrusted_and_fork_dispatches_reject_missing_or_unverified_trunk_ref() {
    let mut temp = TempStore::new("reject-missing-trunk");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );
    let transport = FakeGitHubActions::new();

    // 1. Fork request omitting trunk_ref
    let missing_fork = fork_request("fork-no-trunk", Some("grant-dispatch"), None);
    // 2. Non-fork Untrusted request omitting trunk_ref
    let mut missing_untrusted = sample_request("untrusted-no-trunk", Some("grant-dispatch"));
    missing_untrusted.requirements = untrusted_linux_requirements();
    missing_untrusted.is_fork = false;
    missing_untrusted.trunk_ref = None;
    // 3. Whitespace-only trunk_ref
    let blank_trunk = fork_request("fork-blank-trunk", Some("grant-dispatch"), Some("   "));
    // 4. PR ref as trunk_ref
    let pr_trunk = fork_request("fork-pr-trunk", Some("grant-dispatch"), Some("pull/42"));
    let refs_pr_trunk = fork_request(
        "fork-refs-pr-trunk",
        Some("grant-dispatch"),
        Some("refs/pull/42/head"),
    );
    // 5. Cross-repo fork ref syntax
    let colon_trunk = fork_request(
        "fork-colon-trunk",
        Some("grant-dispatch"),
        Some("external-user:main"),
    );
    // 6. Fork target_ref matching trunk_ref
    let mut same_as_fork = fork_request(
        "fork-same-ref",
        Some("grant-dispatch"),
        Some("refs/heads/fork-branch"),
    );
    same_as_fork.target_ref = "fork-branch".into();

    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    for req in [
        missing_fork,
        missing_untrusted,
        blank_trunk,
        pr_trunk,
        refs_pr_trunk,
        colon_trunk,
        same_as_fork,
    ] {
        let err = dispatcher.dispatch(&req).unwrap_err();
        assert!(
            matches!(err, DispatchError::InvalidInput(_)),
            "expected InvalidInput for {}, got {err:?}",
            req.action_id
        );
    }
    assert!(transport.dispatched_calls.lock().unwrap().is_empty());
}

#[test]
fn untrusted_fork_dispatch_posts_trunk_ref_with_candidate_inputs_and_binds_candidate_evidence() {
    let mut temp = TempStore::new("fork-trunk-dispatch");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    // 204 No Content with delayed run correlation
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(None));
    *transport.fail_list_runs.lock().unwrap() = true;
    transport.set_run_progression(
        9001,
        vec![WorkflowRunSummary {
            id: 9001,
            event: "workflow_dispatch".into(),
            // GitHub Actions records trunk's SHA as head_sha for trunk-dispatched runs.
            head_sha: TRUNK_SHA.into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            run_attempt: 1,
            created_at_ms: NOW + 10,
            started_at_ms: Some(NOW + 2_000),
            updated_at_ms: Some(NOW + 62_000),
        }],
    );
    transport.set_jobs(
        9001,
        vec![WorkflowJobSummary {
            id: 601,
            name: "check (linux)".into(),
            status: "completed".into(),
            conclusion: Some("success".into()),
            runner_name: Some("untrusted-vm-01".into()),
            labels: vec!["ubuntu-untrusted".into()],
            started_at_ms: Some(NOW + 2_000),
            completed_at_ms: Some(NOW + 62_000),
        }],
    );

    let req = fork_request("dispatch-fork-1", Some("grant-dispatch"), Some(TRUNK_REF));
    let policy = EvidenceBindingPolicy {
        workflow_digest: WORKFLOW_DIGEST.into(),
        base_sha: TRUNK_SHA.into(),
        reporter: GITHUB_ACTIONS_REPORTER.into(),
        reporter_trust: ReporterTrust::Trusted,
        required_checks: vec!["check (linux)".into()],
    };

    {
        let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
        let outcome = dispatcher.dispatch(&req).unwrap();

        assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
        assert_eq!(outcome.chosen.destination_id, "gh-linux-untrusted");
        assert_eq!(outcome.chosen.runner_label, "ubuntu-untrusted");
        assert_eq!(outcome.run_id, None);
        assert!(
            outcome
                .action
                .idempotency_key
                .contains(&format!("trunk={TRUNK_REF}"))
        );
        assert!(outcome.action.payload.contains(TRUNK_REF));
        assert_eq!(outcome.record.target_ref, FORK_REF);
        assert_eq!(outcome.record.trunk_ref.as_deref(), Some(TRUNK_REF));
        assert_eq!(outcome.record.trunk_sha.as_deref(), Some(TRUNK_SHA));
        assert_eq!(outcome.record.head_sha, FORK_SHA);

        assert_eq!(
            *transport.dispatched_calls.lock().unwrap(),
            vec![(
                WORKFLOW.into(),
                TRUNK_REF.into(),
                WorkflowDispatchInputs {
                    runner: "ubuntu-untrusted".into(),
                    candidate_sha: Some(FORK_SHA.into()),
                    dispatch_id: Some("dispatch-fork-1".into()),
                }
            )]
        );

        // GitHub now lists the trunk-dispatched run; follow_and_bind correlates by TRUNK_SHA
        // and binds CiResult evidence to the candidate commit (FORK_SHA / FORK_TREE_SHA).
        *transport.fail_list_runs.lock().unwrap() = false;
        let followed = dispatcher
            .follow_and_bind("dispatch-fork-1", &policy, 3, NOW + 70_000)
            .unwrap();
        assert_eq!(followed.run.id, 9001);
        assert_eq!(followed.run.head_sha, TRUNK_SHA);
        assert!(followed.runner_verified);
        assert!(followed.required_checks.unchanged);
        assert_eq!(followed.bound_results.len(), 1);
    }

    let stored = temp
        .store
        .list_ci_results(CiScope {
            provider: "github",
            instance: "github.com",
            repository: REPO,
        })
        .unwrap();
    assert_eq!(stored.len(), 1);
    let expected_candidate = CheckBinding {
        tree: Some(FORK_TREE_SHA.into()),
        commit: Some(FORK_SHA.into()),
        base: Some(TRUNK_SHA.into()),
        check: Some("check (linux)".into()),
        workflow_digest: Some(WORKFLOW_DIGEST.into()),
        environment: Some("ubuntu-untrusted".into()),
        reporter: Some(GITHUB_ACTIONS_REPORTER.into()),
    };
    assert!(stored[0].compare(&expected_candidate).satisfies());
    assert_ne!(stored[0].binding.commit.as_deref(), Some(TRUNK_SHA));
    assert_ne!(stored[0].binding.tree.as_deref(), Some(TRUNK_TREE_SHA));
}

#[test]
fn replaying_confirmed_untrusted_dispatch_validates_trunk_ref_target_ref_and_revision() {
    let mut temp = TempStore::new("replay-untrusted-intent");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::Succeed(Some(9601)));

    let req = fork_request(
        "dispatch-fork-replay",
        Some("grant-dispatch"),
        Some(TRUNK_REF),
    );
    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    let first = dispatcher.dispatch(&req).unwrap();
    assert_eq!(first.run_id, Some(9601));

    // Exact replay returns cached outcome without re-dispatching.
    let replayed = dispatcher.dispatch(&req).unwrap();
    assert_eq!(replayed.run_id, Some(9601));
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 1);

    // Mismatched trunk_ref must fail.
    let mut diff_trunk = req.clone();
    diff_trunk.trunk_ref = Some("refs/heads/release".into());
    assert!(matches!(
        dispatcher.dispatch(&diff_trunk),
        Err(DispatchError::Action(ActionError::Invalid(_)))
    ));

    // Mismatched target_ref must fail.
    let mut diff_target = req.clone();
    diff_target.target_ref = "pull/99".into();
    assert!(matches!(
        dispatcher.dispatch(&diff_target),
        Err(DispatchError::Action(ActionError::Invalid(_)))
    ));

    // Mismatched expected_revision must fail.
    let mut diff_rev = req.clone();
    diff_rev.expected_revision = NEW_SHA.into();
    assert!(matches!(
        dispatcher.dispatch(&diff_rev),
        Err(DispatchError::Action(ActionError::Invalid(_)))
    ));

    // Replaying an untrusted dispatch as trusted (trunk_ref = None) must fail.
    let mut as_trusted = req.clone();
    as_trusted.is_fork = false;
    as_trusted.trunk_ref = None;
    as_trusted.requirements = trusted_linux_requirements();
    assert!(matches!(
        dispatcher.dispatch(&as_trusted),
        Err(DispatchError::Action(ActionError::Invalid(_)))
    ));
}

#[test]
fn untrusted_lost_dispatch_reply_recovers_via_trunk_sha_without_duplicate_run() {
    let mut temp = TempStore::new("fork-lost-reply");
    create_grant(
        &mut temp.store,
        "grant-dispatch",
        vec![ActionKind::DispatchJob],
    );

    let transport = FakeGitHubActions::new();
    transport.push_dispatch_behavior(DispatchBehavior::DropReplyAfterHostCreated(9555));

    let req = fork_request(
        "dispatch-fork-lost",
        Some("grant-dispatch"),
        Some(TRUNK_REF),
    );
    let mut dispatcher = GitHubActionsDispatcher::new(&mut temp.store, &transport);
    let outcome = dispatcher.dispatch(&req).unwrap();

    assert_eq!(outcome.action.state, ActionState::Confirmed.as_str());
    assert_eq!(outcome.run_id, Some(9555));
    assert_eq!(outcome.record.trunk_ref.as_deref(), Some(TRUNK_REF));
    assert_eq!(outcome.record.trunk_sha.as_deref(), Some(TRUNK_SHA));
    assert_eq!(outcome.record.head_sha, FORK_SHA);
    assert_eq!(transport.dispatched_calls.lock().unwrap().len(), 1);
}
