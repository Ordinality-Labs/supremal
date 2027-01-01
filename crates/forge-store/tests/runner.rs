use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::routing::TrustClass;
use forge_core::runner::{
    CacheLookupOutcome, ChangeRequest, HashedBlobRef, JobBudget, JobLease, JobOutcome,
    JobResultSubmission, JobSpec, JobStatus, LogChunk, LogStream, RunnerConstraints, RunnerError,
    RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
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
            max_attempts: 3,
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
        cost_micro_usd: None,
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
                max_attempts: 99,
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
                cost_micro_usd: None,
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
fn enqueue_rejects_zero_duration_cost_or_attempt_budgets() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    for (id, budget) in [
        (
            "zero-duration",
            JobBudget {
                max_duration_secs: 0,
                max_cost_micro_usd: 100,
                max_attempts: 2,
            },
        ),
        (
            "zero-cost",
            JobBudget {
                max_duration_secs: 60,
                max_cost_micro_usd: 0,
                max_attempts: 2,
            },
        ),
        (
            "zero-attempts",
            JobBudget {
                max_duration_secs: 60,
                max_cost_micro_usd: 100,
                max_attempts: 0,
            },
        ),
    ] {
        let mut spec = job(id, false);
        spec.policy.effective.budget = budget;
        assert!(matches!(
            store.enqueue_runner_job(spec),
            Err(RunnerStoreError::Domain(RunnerError::InvalidJob))
        ));
        assert!(store.get_runner_job(id).unwrap().is_none());
    }
}

#[test]
fn timed_out_untrusted_job_requeues_until_max_attempts_then_fails_with_quota() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r1", TrustClass::Untrusted);
    runner(&mut store, "r2", TrustClass::Untrusted);
    let mut spec = job("fork-loop", false);
    spec.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 1_000,
        max_attempts: 2,
    };
    store.enqueue_runner_job(spec).unwrap();

    // First attempt expires -> re-queued with accrued elapsed_ms and estimated cost.
    let first = store
        .lease_runner_job("r1", 0, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    assert_eq!(first.fence, 1);
    store.expire_runner_leases(10_000).unwrap();
    let after_first = store.get_runner_job("fork-loop").unwrap().unwrap();
    assert_eq!(after_first.status, JobStatus::Queued);
    assert_eq!(after_first.elapsed_ms, 10_000);
    assert!(after_first.cost_micro_usd > 0);
    assert!(after_first.result.is_none());

    // Second attempt expires -> hits max_attempts = 2 -> terminal Failed (Quota).
    let second = store
        .lease_runner_job("r2", 10_000, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    assert_eq!(second.fence, 2);
    store.expire_runner_leases(20_000).unwrap();
    let after_second = store.get_runner_job("fork-loop").unwrap().unwrap();
    assert_eq!(after_second.status, JobStatus::Failed);
    assert_eq!(after_second.elapsed_ms, 20_000);
    assert_eq!(
        after_second.result.as_ref().map(|r| r.outcome),
        Some(JobOutcome::Quota)
    );
    // Cannot lease again.
    assert!(
        store
            .lease_runner_job("r1", 25_000, 10_000)
            .unwrap()
            .is_none()
    );
}

#[test]
fn cumulative_duration_caps_subsequent_leases_and_rejects_renewals_past_budget() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r1", TrustClass::Untrusted);
    let mut spec = job("duration-cap", false);
    spec.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 10_000,
        max_attempts: 3,
    };
    store.enqueue_runner_job(spec).unwrap();

    // First attempt runs for 40 seconds and expires.
    let first = store
        .lease_runner_job("r1", 0, 40_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    assert_eq!(first.expires_at_ms, 40_000);

    // Next lease requests 30 seconds at t=40_000, but receives at most 20 seconds (until t=60_000).
    let second = store
        .lease_runner_job("r1", 40_000, 30_000)
        .unwrap()
        .unwrap();
    assert_eq!(second.elapsed_ms, 40_000);
    let second_lease = second.lease.unwrap();
    assert_eq!(second_lease.leased_at_ms, 40_000);
    assert_eq!(second_lease.expires_at_ms, 60_000);

    // Attempting to renew past the 60s cumulative budget fails.
    assert!(matches!(
        store.renew_runner_lease((&second_lease).into(), 50_000, 20_000),
        Err(RunnerStoreError::Domain(RunnerError::InvalidDuration))
    ));
    assert!(matches!(
        store.renew_runner_lease((&second_lease).into(), 60_000, 10_000),
        Err(RunnerStoreError::Domain(RunnerError::ExpiredLease))
    ));

    // After the second lease expires at 60s total, the job transitions to Failed (Quota).
    store.expire_runner_leases(60_000).unwrap();
    let finished = store.get_runner_job("duration-cap").unwrap().unwrap();
    assert_eq!(finished.status, JobStatus::Failed);
    assert_eq!(finished.elapsed_ms, 60_000);
    assert_eq!(
        finished.result.as_ref().map(|r| r.outcome),
        Some(JobOutcome::Quota)
    );
    assert!(
        store
            .lease_runner_job("r1", 65_000, 10_000)
            .unwrap()
            .is_none()
    );
}

#[test]
fn submit_runner_result_settles_cumulative_cost_against_budget() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r1", TrustClass::Untrusted);

    // Within-budget submission succeeds.
    let mut ok_spec = job("cost-ok", false);
    ok_spec.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 500,
        max_attempts: 2,
    };
    store.enqueue_runner_job(ok_spec).unwrap();
    let ok_lease = store
        .lease_runner_job("r1", 0, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    let completed = store
        .submit_runner_result(
            (&ok_lease).into(),
            5_000,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                cost_micro_usd: Some(500),
            },
        )
        .unwrap();
    assert_eq!(completed.status, JobStatus::Completed);
    assert_eq!(completed.elapsed_ms, 5_000);
    assert_eq!(completed.cost_micro_usd, 500);
    assert_eq!(
        completed.result.as_ref().map(|r| r.outcome),
        Some(JobOutcome::Passed)
    );

    // Over-budget cumulative cost (prior expired lease + submitted cost) transitions to Failed (Quota).
    let mut over_spec = job("cost-over", false);
    over_spec.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 600,
        max_attempts: 2,
    };
    store.enqueue_runner_job(over_spec).unwrap();
    let first = store
        .lease_runner_job("r1", 10_000, 30_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    assert_eq!(first.fence, 1);
    // Expire attempt 1 -> accrues 30_000ms and 300 micro-USD estimated cost.
    let second = store
        .lease_runner_job("r1", 40_000, 20_000)
        .unwrap()
        .unwrap();
    assert_eq!(second.cost_micro_usd, 300);
    let second_lease = second.lease.unwrap();
    let failed = store
        .submit_runner_result(
            (&second_lease).into(),
            45_000,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                cost_micro_usd: Some(301),
            },
        )
        .unwrap();
    assert_eq!(failed.status, JobStatus::Failed);
    assert_eq!(failed.elapsed_ms, 35_000);
    assert_eq!(failed.cost_micro_usd, 601);
    assert_eq!(
        failed.result.as_ref().map(|r| r.outcome),
        Some(JobOutcome::Quota)
    );
    assert!(
        store
            .lease_runner_job("r1", 50_000, 10_000)
            .unwrap()
            .is_none()
    );
}

#[test]
fn revoking_runner_accrues_budget_and_enforces_attempt_cap() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r1", TrustClass::Untrusted);
    let mut spec = job("revoke-cap", false);
    spec.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 600,
        max_attempts: 1,
    };
    store.enqueue_runner_job(spec).unwrap();
    let _lease = store.lease_runner_job("r1", 0, 15_000).unwrap().unwrap();
    store.revoke_runner("r1").unwrap();
    let job = store.get_runner_job("revoke-cap").unwrap().unwrap();
    assert_eq!(job.status, JobStatus::Failed);
    assert_eq!(job.elapsed_ms, 15_000);
    assert_eq!(job.cost_micro_usd, 150);
    assert_eq!(
        job.result.as_ref().map(|r| r.outcome),
        Some(JobOutcome::Quota)
    );
}
