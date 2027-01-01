use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::action::ActorRole;
use forge_core::budget::{Limits, Period, Scope};
use forge_core::routing::{Network, TrustClass};
use forge_core::runner::{
    CacheLookupOutcome, ChangeRequest, HashedBlobRef, JobBudget, JobLease, JobOutcome,
    JobResultSubmission, JobSpec, JobStatus, LogChunk, LogStream, RunnerConstraints, RunnerError,
    RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
use forge_store::budget::{BudgetStore, JobState};
use forge_store::runner::{LeaseClaim, NATIVE_RUNNER_PROVIDER, RunnerStoreError};
use forge_store::{NewAction, NewActionLogEntry, SqliteStore, StoreError, sha256_hex};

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

    fn db_path(&self) -> PathBuf {
        self.0.join("store.db")
    }

    fn store(&self) -> SqliteStore {
        SqliteStore::open(self.db_path()).unwrap()
    }

    fn budget_store(&self) -> BudgetStore {
        BudgetStore::open(self.db_path()).unwrap()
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
        network: Network::Limited,
        region: None,
        licence: None,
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
        secrets_allowed: trust != TrustClass::Untrusted,
        price_per_min_micro_usd: Some(0),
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
        approval_action_id: None,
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

fn record_verified_approval(store: &mut SqliteStore, job_id: &str, repo: &str, approver: &str) {
    let action_id = format!("approve-{job_id}");
    let key = format!("runner-job-approval:{repo}:{job_id}:0");
    let payload = serde_json::json!({
        "kind": "publish",
        "class": "A3",
        "repository": repo,
        "subject": format!("runner-job:{job_id}"),
        "expected_revision": "fence:0",
        "effect": format!("approve protected native runner job {job_id}"),
        "cost": "max_cost_micro_usd=10",
        "account": "local",
        "actor_account": "local",
        "initiator": approver,
        "agent": serde_json::Value::Null,
        "executor": "local-operator",
        "approval": {
            "approver": approver,
            "at_ms": 0,
            "human": true,
            "same_preview": true
        }
    })
    .to_string();
    store
        .record_action_with_log(
            &NewAction {
                id: action_id.clone(),
                idempotency_key: key.clone(),
                action_class: "A3".into(),
                state: "confirmed".into(),
                actor: approver.into(),
                account: "local".into(),
                grant_id: Some(format!("grant-{job_id}")),
                payload,
                outcome: Some(format!("approved runner-job:{job_id}")),
                created_at_ms: 0,
                updated_at_ms: 0,
            },
            &NewActionLogEntry {
                action_id: action_id.clone(),
                idempotency_key: key,
                event_kind: "approved".into(),
                state: "approved".into(),
                initiator: approver.into(),
                agent: None,
                executor: "local-operator".into(),
                account: "local".into(),
                grant_id: Some(format!("grant-{job_id}")),
                detail: "authorization recorded".into(),
                created_at_ms: 0,
            },
        )
        .unwrap();
    store.link_runner_job_approval(job_id, &action_id).unwrap();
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
    let unapproved = job("unapproved", true);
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
    record_verified_approval(&mut store, "publish", "owner/repo", "alice");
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
    record_verified_approval(&mut store, "publish-two", "owner/repo", "alice");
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
fn hard_limits_reject_mismatched_network_region_licence_and_secrets() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    let base_constraints = RunnerConstraints {
        platform: "linux".into(),
        arch: "x86_64".into(),
        tools: vec!["cargo".into()],
        network: Network::Internet,
        region: Some("us-east".into()),
        licence: Some("enterprise".into()),
    };
    let mut add_runner = |id: &str, caps: RunnerConstraints, secrets_allowed: bool| {
        store
            .register_runner(RunnerRecord {
                id: id.into(),
                status: RunnerStatus::Pending,
                trust_class: TrustClass::Trusted,
                capabilities: caps,
                secrets_allowed,
                price_per_min_micro_usd: Some(0),
            })
            .unwrap();
        store.approve_runner(id).unwrap();
    };
    add_runner(
        "wrong-network",
        RunnerConstraints {
            network: Network::Offline,
            ..base_constraints.clone()
        },
        true,
    );
    add_runner(
        "wrong-region",
        RunnerConstraints {
            region: Some("eu-west".into()),
            ..base_constraints.clone()
        },
        true,
    );
    add_runner(
        "wrong-licence",
        RunnerConstraints {
            licence: Some("oss".into()),
            ..base_constraints.clone()
        },
        true,
    );
    add_runner("no-secrets", base_constraints.clone(), false);
    add_runner("matching", base_constraints.clone(), true);

    let strict_policy = TrunkPolicy {
        checks: vec!["build".into()],
        trust_class: TrustClass::Trusted,
        runner: base_constraints,
        budget: JobBudget {
            max_duration_secs: 60,
            max_cost_micro_usd: 100,
        },
        secrets: vec!["deploy-key".into()],
    };
    store
        .enqueue_runner_job(JobSpec {
            id: "strict-job".into(),
            repository: "owner/repo".into(),
            publishes: false,
            approval_action_id: None,
            policy: resolve_job_policy(&strict_policy, &ChangeRequest::default(), false),
        })
        .unwrap();

    for rejected in [
        "wrong-network",
        "wrong-region",
        "wrong-licence",
        "no-secrets",
    ] {
        assert!(
            store
                .lease_runner_job(rejected, 0, 10_000)
                .unwrap()
                .is_none(),
            "runner {rejected} must not lease a job that violates R10.2 hard limits"
        );
    }
    let leased = store
        .lease_runner_job("matching", 0, 10_000)
        .unwrap()
        .expect("matching runner should lease the job");
    assert_eq!(leased.spec.id, "strict-job");
}

#[test]
fn budget_enforcement_pending_approval_and_atomic_settlement_and_cancellation() {
    let fixture = Fixture::new();
    let mut store = fixture.store();

    // 1. Unknown runner price enters PendingApproval and does not lease until approved.
    store
        .register_runner(RunnerRecord {
            id: "unpriced".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Untrusted,
            capabilities: constraints(),
            secrets_allowed: false,
            price_per_min_micro_usd: None,
        })
        .unwrap();
    store.approve_runner("unpriced").unwrap();
    store.enqueue_runner_job(job("needs-price", false)).unwrap();
    assert!(
        store
            .lease_runner_job("unpriced", 1_000, 10_000)
            .unwrap()
            .is_none()
    );
    let mut budgets = fixture.budget_store();
    let pending = budgets.status("needs-price").unwrap().unwrap();
    assert_eq!(pending.state, JobState::PendingApproval);
    assert_eq!(pending.provider, NATIVE_RUNNER_PROVIDER);
    assert_eq!(pending.account, "unpriced");
    budgets
        .approve(
            "needs-price",
            Limits {
                money: Some(500),
                minutes: Some(1),
            },
            || Ok(1_000),
        )
        .unwrap();
    let leased = store
        .lease_runner_job("unpriced", 1_000, 10_000)
        .unwrap()
        .expect("approved unpriced job should now lease");
    assert_eq!(leased.spec.id, "needs-price");
    let claim = leased.lease.unwrap();
    store
        .submit_runner_result((&claim).into(), 1_500, pass(vec![]))
        .unwrap();
    assert_eq!(
        budgets.status("needs-price").unwrap().unwrap().state,
        JobState::Settled
    );

    // 2. Priced runner exceeding max_cost_micro_usd enters PendingApproval.
    store
        .register_runner(RunnerRecord {
            id: "priced".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Untrusted,
            capabilities: constraints(),
            secrets_allowed: false,
            price_per_min_micro_usd: Some(500),
        })
        .unwrap();
    store.approve_runner("priced").unwrap();
    let mut over_cap = job("over-cap", false);
    over_cap.policy.effective.budget = JobBudget {
        max_duration_secs: 120,
        max_cost_micro_usd: 500, // estimated cost is 2 min * 500 = 1000 > 500
    };
    store.enqueue_runner_job(over_cap).unwrap();
    assert!(
        store
            .lease_runner_job("priced", 2_000, 120_000)
            .unwrap()
            .is_none()
    );
    let over_cap_budget = budgets.status("over-cap").unwrap().unwrap();
    assert_eq!(over_cap_budget.state, JobState::PendingApproval);
    assert!(
        over_cap_budget
            .reason
            .as_deref()
            .unwrap_or_default()
            .contains("max_cost_micro_usd")
    );

    // 3. BudgetStore limit enforcement + atomic settlement with actual elapsed minutes & cost.
    budgets
        .set_budget(
            Scope {
                period: Period::Daily,
                repository: Some("owner/repo"),
                provider: Some(NATIVE_RUNNER_PROVIDER),
                agent: None,
            },
            Limits {
                money: Some(1_000),
                minutes: Some(5),
            },
        )
        .unwrap();
    let mut within_budget = job("within-budget", false);
    within_budget.policy.effective.budget = JobBudget {
        max_duration_secs: 120,
        max_cost_micro_usd: 1_000,
    };
    store.enqueue_runner_job(within_budget).unwrap();
    let leased = store
        .lease_runner_job("priced", 2_000, 120_000)
        .unwrap()
        .expect("job within max_cost_micro_usd and BudgetStore limit should lease");
    assert_eq!(leased.spec.id, "within-budget");
    assert_eq!(
        budgets.status("within-budget").unwrap().unwrap().state,
        JobState::Reserved
    );

    // Second job exceeds remaining daily budget (1000 already reserved, limit is 1000).
    let mut second = job("second-over-daily", false);
    second.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 500,
    };
    store.enqueue_runner_job(second).unwrap();
    assert!(
        store
            .lease_runner_job("priced", 2_000, 60_000)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        budgets.status("second-over-daily").unwrap().unwrap().state,
        JobState::PendingApproval
    );

    // Settle first job after 65 seconds (ceil = 2 minutes -> 1000 micro-USD).
    let claim = leased.lease.unwrap();
    store
        .submit_runner_result((&claim).into(), 67_000, pass(vec![]))
        .unwrap();
    let settled = budgets.status("within-budget").unwrap().unwrap();
    assert_eq!(settled.state, JobState::Settled);
    assert_eq!(settled.actual.unwrap().minutes, 2);
    assert_eq!(settled.actual.unwrap().money, 1_000);
    assert_eq!(settled.actual_net_money, Some(1_000));

    // 4. Lease expiry and runner revocation atomically cancel reservations.
    budgets
        .set_budget(
            Scope {
                period: Period::Daily,
                repository: Some("owner/repo"),
                provider: Some(NATIVE_RUNNER_PROVIDER),
                agent: None,
            },
            Limits {
                money: Some(5_000),
                minutes: Some(20),
            },
        )
        .unwrap();
    let mut expirable = job("expirable", false);
    expirable.policy.effective.budget = JobBudget {
        max_duration_secs: 60,
        max_cost_micro_usd: 500,
    };
    store.enqueue_runner_job(expirable).unwrap();
    let leased = store
        .lease_runner_job("priced", 100_000, 5_000)
        .unwrap()
        .unwrap();
    assert_eq!(leased.spec.id, "expirable");
    assert_eq!(
        budgets.status("expirable").unwrap().unwrap().state,
        JobState::Reserved
    );
    store.expire_runner_leases(105_000).unwrap();
    assert_eq!(
        budgets.status("expirable").unwrap().unwrap().state,
        JobState::Canceled
    );

    // Re-lease on fence 2 creates reservation "expirable:2", canceled on revoke_runner.
    let rel = store
        .lease_runner_job("priced", 106_000, 5_000)
        .unwrap()
        .unwrap();
    assert_eq!(rel.current_fence, 2);
    assert_eq!(
        budgets.status("expirable:2").unwrap().unwrap().state,
        JobState::Reserved
    );
    store.revoke_runner("priced").unwrap();
    assert_eq!(
        budgets.status("expirable:2").unwrap().unwrap().state,
        JobState::Canceled
    );
}

#[test]
fn emergency_stop_blocks_enqueue_and_lease_until_human_resume() {
    let fixture = Fixture::new();
    let mut store = fixture.store();
    runner(&mut store, "r", TrustClass::Untrusted);
    store.enqueue_runner_job(job("before-stop", false)).unwrap();

    SqliteStore::stop_at_path(&fixture.db_path(), 100, "oncall", "incident")
        .unwrap()
        .unwrap();
    assert!(matches!(
        store.enqueue_runner_job(job("during-stop", false)),
        Err(RunnerStoreError::Store(StoreError::AutomationStopped))
    ));
    assert!(matches!(
        store.lease_runner_job("r", 200, 10_000),
        Err(RunnerStoreError::Store(StoreError::AutomationStopped))
    ));

    store.resume_automation(ActorRole::Human).unwrap();
    store
        .enqueue_runner_job(job("after-resume", false))
        .unwrap();
    let leased = store.lease_runner_job("r", 300, 10_000).unwrap().unwrap();
    assert_eq!(leased.spec.id, "before-stop");
}
