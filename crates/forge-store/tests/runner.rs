use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::budget::{Comparison, Credit, Limits, Scope};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    CacheLookupOutcome, ChangeRequest, HashedBlobRef, JobBudget, JobLease, JobOutcome,
    JobResultSubmission, JobSpec, JobStatus, LogChunk, LogStream, RunnerConstraints, RunnerError,
    RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::budget::{BudgetStore, JobRequest, JobState, Period};
use forge_store::ci_evidence::{CiScope, NATIVE_RUNNER_CI_INSTANCE, NATIVE_RUNNER_CI_PROVIDER};
use forge_store::runner::{LeaseClaim, RunnerStoreError};
use forge_store::{SqliteStore, sha256_hex};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sup-runner-store-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn store(&self) -> SqliteStore {
        SqliteStore::open(self.0.join("store.db")).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn constraints() -> RunnerConstraints {
    RunnerConstraints {
        platform: "linux".into(),
        arch: "x86_64".into(),
        tools: vec!["cargo".into()],
    }
}

fn policy(trust_class: TrustClass) -> TrunkPolicy {
    TrunkPolicy {
        checks: vec!["test".into()],
        trust_class,
        runner: constraints(),
        budget: JobBudget {
            max_duration_secs: 2,
            max_cost_micro_usd: 10,
        },
        secrets: vec!["build-token".into()],
    }
}

fn runner(store: &mut SqliteStore, id: &str, trust: TrustClass) {
    let runner = RunnerRecord {
        id: id.into(),
        status: RunnerStatus::Approved,
        trust_class: trust,
        capabilities: constraints(),
    };
    assert_eq!(
        store.register_runner(runner).unwrap().status,
        RunnerStatus::Pending
    );
    store.approve_runner(id).unwrap();
}

fn job(id: &str, publishes: bool) -> JobSpec {
    JobSpec {
        id: id.into(),
        repository: "owner/repo".into(),
        publishes,
        protected_approved: publishes,
        policy: resolve_job_policy(
            &policy(if publishes {
                TrustClass::Protected
            } else {
                TrustClass::Untrusted
            }),
            &ChangeRequest::default(),
            false,
        ),
        commit_oid: None,
        tree_oid: None,
        base_oid: None,
        workflow_digest: None,
        budget_job_id: None,
    }
}

fn lease(store: &mut SqliteStore, runner: &str, now: u64) -> JobLease {
    store
        .lease_runner_job(runner, now, 10)
        .unwrap()
        .unwrap()
        .lease
        .unwrap()
}

fn log(text: &str) -> LogChunk {
    LogChunk {
        stream: LogStream::Stdout,
        text: text.into(),
    }
}

fn pass(artifacts: Vec<HashedBlobRef>) -> JobResultSubmission {
    JobResultSubmission {
        outcome: JobOutcome::Passed,
        artifacts,
        actual_cost_micro_usd: None,
        actual_net_micro_usd: None,
        log_url: None,
    }
}

#[test]
fn a_lost_runner_is_replaced_and_its_late_updates_are_refused() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "first", TrustClass::Untrusted);
    runner(&mut store, "second", TrustClass::Untrusted);
    store.enqueue_runner_job(job("build", false)).unwrap();

    let first = lease(&mut store, "first", 0);
    store
        .append_runner_log((&first).into(), 1, &log("old attempt"))
        .unwrap();
    let workspace = store
        .runner_blobs((&first).into(), 1)
        .unwrap()
        .create_workspace()
        .unwrap();
    fs::write(workspace.join("old-file"), b"old attempt").unwrap();
    drop(store);

    let mut store = fixture.store();
    assert!(store.lease_runner_job("second", 9, 10).unwrap().is_none());
    let replacement = lease(&mut store, "second", 10);
    assert_eq!(replacement.job_id, first.job_id);
    assert!(replacement.fence > first.fence);
    assert!(
        store
            .list_runner_logs((&replacement).into(), 11)
            .unwrap()
            .is_empty()
    );
    let workspace = store
        .runner_blobs((&replacement).into(), 11)
        .unwrap()
        .create_workspace()
        .unwrap();
    assert!(!workspace.join("old-file").exists());
    assert!(matches!(
        store.renew_runner_lease((&first).into(), 11, 10),
        Err(RunnerStoreError::Domain(RunnerError::StaleFence))
    ));
    assert!(matches!(
        store.append_runner_log((&first).into(), 11, &log("late")),
        Err(RunnerStoreError::Domain(RunnerError::StaleFence))
    ));
    assert!(matches!(
        store.submit_runner_result((&first).into(), 11, pass(vec![])),
        Err(RunnerStoreError::Domain(RunnerError::StaleFence))
    ));
    let wrong = LeaseClaim {
        runner_id: "first",
        ..(&replacement).into()
    };
    assert!(matches!(
        store.submit_runner_result(wrong, 11, pass(vec![])),
        Err(RunnerStoreError::Domain(RunnerError::WrongRunner))
    ));
    assert_eq!(
        store
            .submit_runner_result((&replacement).into(), 11, pass(vec![]))
            .unwrap()
            .status,
        JobStatus::Completed
    );
}

#[test]
fn a_fork_cannot_upgrade_its_checks_runner_budget_or_secrets() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "trusted", TrustClass::Trusted);
    runner(&mut store, "untrusted", TrustClass::Untrusted);
    let trunk = policy(TrustClass::Trusted);
    let mut fork = job("fork", false);
    fork.policy = resolve_job_policy(
        &trunk,
        &ChangeRequest {
            checks: Some(vec![]),
            trust_class: Some(TrustClass::Protected),
            runner: Some(RunnerConstraints {
                platform: "macos".into(),
                ..constraints()
            }),
            budget: Some(JobBudget {
                max_duration_secs: 999,
                max_cost_micro_usd: 999,
            }),
            secrets: Some(vec!["release-token".into()]),
        },
        true,
    );
    store.enqueue_runner_job(fork.clone()).unwrap();
    assert!(store.lease_runner_job("trusted", 0, 10).unwrap().is_none());
    let leased = store
        .lease_runner_job("untrusted", 0, 999_999)
        .unwrap()
        .unwrap();
    assert_eq!(leased.spec, fork);
    assert_eq!(leased.lease.unwrap().expires_at_ms, 2_000);
    let effective = leased.spec.policy.effective;
    assert_eq!(effective.trust_class, TrustClass::Untrusted);
    assert_eq!(effective.checks, trunk.checks);
    assert_eq!(effective.runner, trunk.runner);
    assert_eq!(effective.budget, trunk.budget);
    assert!(effective.secrets.is_empty());
}

#[test]
fn jobs_cannot_read_one_anothers_workspace_cache_logs_or_artifacts() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "first", TrustClass::Untrusted);
    runner(&mut store, "second", TrustClass::Untrusted);
    store.enqueue_runner_job(job("first", false)).unwrap();
    store.enqueue_runner_job(job("second", false)).unwrap();
    let first = lease(&mut store, "first", 0);
    let second = lease(&mut store, "second", 0);
    store
        .append_runner_log((&first).into(), 1, &log("job one"))
        .unwrap();
    assert_eq!(
        store.list_runner_logs((&first).into(), 1).unwrap(),
        vec![log("job one")]
    );
    assert!(
        store
            .list_runner_logs((&second).into(), 1)
            .unwrap()
            .is_empty()
    );
    let mismatched = LeaseClaim {
        job_id: "first",
        ..(&second).into()
    };
    assert!(matches!(
        store.list_runner_logs(mismatched, 1),
        Err(RunnerStoreError::Domain(RunnerError::WrongRunner))
    ));
    assert!(store.runner_blobs(mismatched, 1).is_err());

    let a = store.runner_blobs((&first).into(), 1).unwrap();
    let b = store.runner_blobs((&second).into(), 1).unwrap();
    let workspace = a.create_workspace().unwrap();
    fs::write(workspace.join("job-one"), b"private").unwrap();
    assert!(a.create_workspace().is_err());
    assert!(!b.create_workspace().unwrap().join("job-one").exists());
    a.put_cache("same-key", b"private").unwrap();
    assert_eq!(
        b.lookup_cache("same-key").unwrap(),
        CacheLookupOutcome::Miss
    );
    let reference = HashedBlobRef {
        name: "../artifact".into(),
        sha256: sha256_hex(b"private"),
        size_bytes: 7,
    };
    assert!(matches!(
        a.write_artifact(&reference, b"invalid"),
        Err(RunnerStoreError::Domain(RunnerError::InvalidBlob))
    ));
    a.write_artifact(&reference, b"private").unwrap();
    assert_eq!(a.read_artifact(&reference).unwrap(), b"private");
    assert!(b.read_artifact(&reference).is_err());
    assert!(matches!(
        store.list_finished_runner_logs("first"),
        Err(RunnerStoreError::Domain(RunnerError::JobNotFinished))
    ));
    assert!(matches!(
        store.read_finished_runner_artifact("first", &reference),
        Err(RunnerStoreError::Domain(RunnerError::JobNotFinished))
    ));
    assert_eq!(
        store
            .submit_runner_result((&first).into(), 2, pass(vec![reference.clone()]))
            .unwrap()
            .status,
        JobStatus::Completed
    );
    assert!(store.list_runner_logs((&first).into(), 2).is_err());
    assert!(store.runner_blobs((&first).into(), 2).is_err());
    store
        .submit_runner_result(
            (&second).into(),
            2,
            JobResultSubmission {
                outcome: JobOutcome::Failed,
                artifacts: vec![],
                actual_cost_micro_usd: None,
                actual_net_micro_usd: None,
                log_url: None,
            },
        )
        .unwrap();
    drop(store);

    let reader = SqliteStore::open_readonly(fixture.0.join("store.db")).unwrap();
    assert_eq!(
        reader.list_finished_runner_logs("first").unwrap(),
        vec![log("job one")]
    );
    assert_eq!(
        reader
            .read_finished_runner_artifact("first", &reference)
            .unwrap()
            .as_deref(),
        Some(b"private".as_slice())
    );
    assert!(
        reader
            .list_finished_runner_logs("second")
            .unwrap()
            .is_empty()
    );
    assert!(
        reader
            .read_finished_runner_artifact("second", &reference)
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        reader.list_finished_runner_logs("missing"),
        Err(RunnerStoreError::Domain(RunnerError::UnknownJob))
    ));
}

#[test]
fn an_expired_job_does_not_starve_jobs_that_have_never_been_leased() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r", TrustClass::Untrusted);
    store.enqueue_runner_job(job("retry", false)).unwrap();
    assert_eq!(lease(&mut store, "r", 0).job_id, "retry");
    store.enqueue_runner_job(job("z-first", false)).unwrap();
    store.enqueue_runner_job(job("a-second", false)).unwrap();
    assert_eq!(lease(&mut store, "r", 10).job_id, "z-first");
    assert_eq!(lease(&mut store, "r", 11).job_id, "a-second");
    let retry = lease(&mut store, "r", 12);
    assert_eq!(retry.job_id, "retry");
    assert_eq!(retry.fence, 2);
}

#[test]
fn enqueue_rejects_publish_jobs_below_protected_trust_even_if_marked_approved() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "fork-runner", TrustClass::Untrusted);
    runner(&mut store, "release-runner", TrustClass::Protected);
    let mut fork = job("fork-publish", true);
    fork.policy = resolve_job_policy(
        &policy(TrustClass::Protected),
        &ChangeRequest::default(),
        true,
    );
    let mut trusted = job("trusted-publish", true);
    trusted.policy = resolve_job_policy(
        &policy(TrustClass::Trusted),
        &ChangeRequest::default(),
        false,
    );
    for spec in [fork, trusted] {
        let id = spec.id.clone();
        assert!(matches!(
            store.enqueue_runner_job(spec),
            Err(RunnerStoreError::Domain(RunnerError::InvalidJob))
        ));
        assert!(store.get_runner_job(&id).unwrap().is_none());
    }
    let mut unapproved = job("unapproved", true);
    unapproved.protected_approved = false;
    store.enqueue_runner_job(unapproved).unwrap();
    assert!(
        store
            .lease_runner_job("fork-runner", 0, 10)
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .lease_runner_job("release-runner", 0, 10)
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_publish_job_is_not_released_after_expiry_or_revocation() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "first", TrustClass::Protected);
    runner(&mut store, "second", TrustClass::Protected);
    store.enqueue_runner_job(job("publish", true)).unwrap();
    let first = lease(&mut store, "first", 0);
    assert!(matches!(
        store.submit_runner_result((&first).into(), 10, pass(vec![])),
        Err(RunnerStoreError::Domain(RunnerError::ExpiredLease))
    ));
    assert!(store.lease_runner_job("second", 10, 10).unwrap().is_none());
    let published = store.get_runner_job("publish").unwrap().unwrap();
    assert_eq!(published.status, JobStatus::Uncertain);
    assert_eq!(published.current_fence, first.fence);
    store.enqueue_runner_job(job("publish-two", true)).unwrap();
    let first = lease(&mut store, "first", 10);
    store.drain_runner("first").unwrap();
    assert!(matches!(
        store.lease_runner_job("first", 11, 10),
        Err(RunnerStoreError::Domain(RunnerError::IneligibleRunner))
    ));
    assert_eq!(
        store
            .renew_runner_lease((&first).into(), 11, 20)
            .unwrap()
            .expires_at_ms,
        31
    );
    store.revoke_runner("first").unwrap();
    assert!(
        store
            .append_runner_log((&first).into(), 12, &log("revoked"))
            .is_err()
    );
    assert!(store.lease_runner_job("second", 12, 10).unwrap().is_none());
    assert_eq!(
        store.get_runner_job("publish-two").unwrap().unwrap().status,
        JobStatus::Uncertain
    );
}

#[test]
fn corrupt_cache_is_removed_and_recomputation_produces_the_same_result() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r", TrustClass::Untrusted);
    store.enqueue_runner_job(job("build", false)).unwrap();
    let lease = lease(&mut store, "r", 0);
    let blobs = store.runner_blobs((&lease).into(), 0).unwrap();
    let compute = || b"deterministic build output".to_vec();
    let read_or_compute = || match blobs.lookup_cache("build").unwrap() {
        CacheLookupOutcome::Hit(bytes) => bytes,
        CacheLookupOutcome::Miss | CacheLookupOutcome::CorruptFallbackToMiss => compute(),
    };
    let fresh = read_or_compute();
    blobs.put_cache("build", &fresh).unwrap();
    assert!(matches!(
        blobs.lookup_cache("build").unwrap(),
        CacheLookupOutcome::Hit(_)
    ));
    let cached = read_or_compute();
    let cache = fixture.0.join("store.db.runner-blobs").join("caches");
    let scope = fs::read_dir(cache).unwrap().next().unwrap().unwrap().path();
    let entry = scope.join(sha256_hex(b"build"));
    fs::write(&entry, b"corrupted").unwrap();
    assert_eq!(
        blobs.lookup_cache("build").unwrap(),
        CacheLookupOutcome::CorruptFallbackToMiss
    );
    assert!(!entry.exists());
    assert_eq!(
        blobs.lookup_cache("build").unwrap(),
        CacheLookupOutcome::Miss
    );
    fs::write(&entry, b"corrupted").unwrap();
    let recomputed = read_or_compute();
    assert_eq!(cached, recomputed);
    let reference = HashedBlobRef {
        name: "output".into(),
        sha256: sha256_hex(&cached),
        size_bytes: cached.len() as u64,
    };
    blobs.write_artifact(&reference, &recomputed).unwrap();
    let artifact_root = fixture.0.join("store.db.runner-blobs").join("artifacts");
    let job_dir = fs::read_dir(artifact_root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let attempt_dir = fs::read_dir(job_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let artifact_path = fs::read_dir(attempt_dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    fs::write(artifact_path, b"tampered").unwrap();
    assert!(matches!(
        blobs.read_artifact(&reference),
        Err(RunnerStoreError::Domain(RunnerError::InvalidBlob))
    ));
    assert!(matches!(
        store.submit_runner_result((&lease).into(), 2, pass(vec![reference])),
        Err(RunnerStoreError::Domain(RunnerError::InvalidBlob))
    ));
}

#[test]
fn submit_runner_result_records_provenance_settles_budget_and_writes_satisfying_ci_evidence() {
    let fixture = Fixture::new();
    let db_path = fixture.0.join("store.db");
    let mut store = fixture.store();
    runner(&mut store, "runner-alpha", TrustClass::Trusted);
    drop(store);

    let mut budget = BudgetStore::open(&db_path).unwrap();
    budget
        .set_budget(
            Scope {
                period: Period::Daily,
                repository: Some("owner/repo"),
                provider: None,
                agent: None,
            },
            Limits {
                money: Some(10_000),
                minutes: Some(60),
            },
        )
        .unwrap();
    budget
        .set_credit(
            "supremal",
            "local",
            Credit {
                balance: 0,
                expires_at_ms: 0,
            },
            &[],
        )
        .unwrap();
    let reserved = budget
        .reserve(
            JobRequest {
                id: "budget-1",
                repository: "owner/repo",
                provider: "supremal",
                agent: "runner",
                account: "local",
                list_money: Some(1_000),
                minutes: Some(3),
                quota_minutes: Some(60),
            },
            || Ok(1_700_000_000_000),
        )
        .unwrap();
    assert_eq!(reserved.state, JobState::Reserved);
    drop(budget);

    let commit = "1111111111111111111111111111111111111111";
    let tree = "2222222222222222222222222222222222222222";
    let base = "3333333333333333333333333333333333333333";
    let workflow_digest = "wf-sha256-abc";

    let mut store = fixture.store();
    let mut trunk_policy = policy(TrustClass::Trusted);
    trunk_policy.budget.max_duration_secs = 600;
    trunk_policy.budget.max_cost_micro_usd = 2_000;
    let spec = JobSpec {
        id: "job-bound".into(),
        repository: "owner/repo".into(),
        policy: resolve_job_policy(&trunk_policy, &ChangeRequest::default(), false),
        publishes: false,
        protected_approved: false,
        commit_oid: Some(commit.into()),
        tree_oid: Some(tree.into()),
        base_oid: Some(base.into()),
        workflow_digest: Some(workflow_digest.into()),
        budget_job_id: Some("budget-1".into()),
    };
    let queued = store.enqueue_runner_job_at(spec, 1_000).unwrap();
    assert_eq!(queued.enqueued_at_ms, Some(1_000));

    let leased = store
        .lease_runner_job("runner-alpha", 6_000, 300_000)
        .unwrap()
        .unwrap();
    let lease = leased.lease.unwrap();
    assert_eq!(lease.fence, 1);

    let finished = store
        .submit_runner_result(
            (&lease).into(),
            126_000,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: Some(850),
                actual_net_micro_usd: Some(850),
                log_url: Some("https://logs.example/jobs/job-bound/1".into()),
            },
        )
        .unwrap();
    assert_eq!(finished.status, JobStatus::Completed);
    assert!(finished.lease.is_none());
    assert_eq!(
        finished.completed_runner_id.as_deref(),
        Some("runner-alpha")
    );
    assert_eq!(finished.enqueued_at_ms, Some(1_000));
    assert_eq!(finished.started_at_ms, Some(6_000));
    assert_eq!(finished.finished_at_ms, Some(126_000));
    assert_eq!(finished.wait_time_ms(), Some(5_000));
    assert_eq!(finished.run_duration_ms(), Some(120_000));
    assert_eq!(finished.actual_cost_micro_usd, Some(850));
    assert_eq!(finished.actual_net_micro_usd, Some(850));

    // Late write from finished lease must still be rejected.
    assert!(matches!(
        store.append_runner_log((&lease).into(), 126_001, &log("late")),
        Err(RunnerStoreError::Domain(RunnerError::InactiveLease))
    ));

    // Verify bound CI evidence satisfies RunnerReport::satisfies.
    let evidence_rows = store
        .list_ci_results(CiScope {
            provider: NATIVE_RUNNER_CI_PROVIDER,
            instance: NATIVE_RUNNER_CI_INSTANCE,
            repository: "owner/repo",
        })
        .unwrap();
    assert_eq!(evidence_rows.len(), 1);
    let evidence = &evidence_rows[0];
    let revision = Revision { commit, tree };
    let report = RunnerReport::new(
        RunnerResult {
            tested: revision,
            check: "test",
            attempt: 1,
            conclusion: Conclusion::Success,
            log_url: "https://logs.example/jobs/job-bound/1",
        },
        revision,
        TrustClass::Trusted,
    )
    .unwrap();
    assert!(report.satisfies(evidence, &evidence.binding, TrustClass::Trusted));
    assert!(!report.satisfies(evidence, &evidence.binding, TrustClass::Protected));
    drop(store);

    // Verify linked spending_jobs row settled and Job::comparison returns predicted vs actual.
    let budget = BudgetStore::open(&db_path).unwrap();
    let settled = budget.status("budget-1").unwrap().unwrap();
    assert_eq!(settled.state, JobState::Settled);
    let comparison = settled.comparison().unwrap();
    assert_eq!(
        comparison,
        Comparison {
            list_money: Some(-150),
            net_money: Some(-150),
            minutes: Some(-1),
        }
    );
}

#[test]
fn stale_fence_and_expired_lease_leave_spending_jobs_and_ci_results_unchanged() {
    let fixture = Fixture::new();
    let db_path = fixture.0.join("store.db");
    let mut store = fixture.store();
    runner(&mut store, "runner-1", TrustClass::Trusted);
    runner(&mut store, "runner-2", TrustClass::Trusted);
    drop(store);

    let mut budget = BudgetStore::open(&db_path).unwrap();
    budget
        .set_budget(
            Scope {
                period: Period::Daily,
                repository: Some("owner/repo"),
                provider: None,
                agent: None,
            },
            Limits {
                money: Some(10_000),
                minutes: Some(60),
            },
        )
        .unwrap();
    budget
        .set_credit(
            "supremal",
            "local",
            Credit {
                balance: 0,
                expires_at_ms: 0,
            },
            &[],
        )
        .unwrap();
    budget
        .reserve(
            JobRequest {
                id: "budget-fault",
                repository: "owner/repo",
                provider: "supremal",
                agent: "runner",
                account: "local",
                list_money: Some(500),
                minutes: Some(2),
                quota_minutes: Some(60),
            },
            || Ok(1_700_000_000_000),
        )
        .unwrap();
    drop(budget);

    let commit = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let tree = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mut store = fixture.store();
    let spec = JobSpec {
        id: "job-fault".into(),
        repository: "owner/repo".into(),
        policy: resolve_job_policy(
            &policy(TrustClass::Trusted),
            &ChangeRequest::default(),
            false,
        ),
        publishes: false,
        protected_approved: false,
        commit_oid: Some(commit.into()),
        tree_oid: Some(tree.into()),
        base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
        workflow_digest: Some("wf-fault".into()),
        budget_job_id: Some("budget-fault".into()),
    };
    store.enqueue_runner_job_at(spec, 0).unwrap();
    let first = lease(&mut store, "runner-1", 0);

    // Expired lease must fail and leave spending_jobs and ci_results untouched.
    assert!(matches!(
        store.submit_runner_result(
            (&first).into(),
            10,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: Some(400),
                actual_net_micro_usd: Some(400),
                log_url: None,
            },
        ),
        Err(RunnerStoreError::Domain(RunnerError::ExpiredLease))
    ));

    // Re-lease on runner-2 advances fence to 2; runner-1's stale fence must fail cleanly.
    let second = lease(&mut store, "runner-2", 10);
    assert_eq!(second.fence, 2);
    assert!(matches!(
        store.submit_runner_result(
            (&first).into(),
            11,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: Some(400),
                actual_net_micro_usd: Some(400),
                log_url: None,
            },
        ),
        Err(RunnerStoreError::Domain(RunnerError::StaleFence))
    ));

    let scope = CiScope {
        provider: NATIVE_RUNNER_CI_PROVIDER,
        instance: NATIVE_RUNNER_CI_INSTANCE,
        repository: "owner/repo",
    };
    assert!(store.list_ci_results(scope).unwrap().is_empty());
    drop(store);

    let budget = BudgetStore::open(&db_path).unwrap();
    assert_eq!(
        budget.status("budget-fault").unwrap().unwrap().state,
        JobState::Reserved
    );
}
