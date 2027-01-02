use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_connect::runner_report::{
    Authorization, Destination, GitHubAppSession, Host, MAX_PAGES, Outcome, ReportError, Transport,
    publish,
};
use forge_connect::{ForgejoHttpResponse, RateBudget, TransportError, parse_rfc3339_ms};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    ChangeRequest, JobBudget, JobOutcome, JobResultSubmission, JobSpec, RunnerConstraints,
    RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const TREE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const LOGS: &str = "https://logs.example/build";
const NOW_MS: i64 = 1_798_761_600_000; // 2027-01-01T00:00:00Z
const CURRENT: Revision<'_> = Revision {
    commit: SHA,
    tree: TREE,
};

struct Db(PathBuf);

impl Db {
    fn new() -> Self {
        static SERIAL: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sup-runner-report-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn open(&self) -> SqliteStore {
        SqliteStore::open(self.0.join("test.db")).unwrap()
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Exchange {
    method: &'static str,
    url: String,
    auth: String,
    body: Option<Value>,
    status: u16,
    response: Value,
    rate_limit_remaining: Option<u32>,
    rate_limit_reset: Option<i64>,
    retry_after: Option<u64>,
}

impl Exchange {
    fn new(
        method: &'static str,
        url: String,
        auth: impl Into<String>,
        body: Option<Value>,
        status: u16,
        response: Value,
    ) -> Self {
        Self {
            method,
            url,
            auth: auth.into(),
            body,
            status,
            response,
            rate_limit_remaining: None,
            rate_limit_reset: None,
            retry_after: None,
        }
    }

    fn with_rate_limit(
        mut self,
        remaining: Option<u32>,
        reset: Option<i64>,
        retry_after: Option<u64>,
    ) -> Self {
        self.rate_limit_remaining = remaining;
        self.rate_limit_reset = reset;
        self.retry_after = retry_after;
        self
    }
}

struct Script(VecDeque<Exchange>);

impl Transport for Script {
    fn request(
        &mut self,
        method: &str,
        url: &str,
        auth: &str,
        body: Option<&Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        let expected = self.0.pop_front().expect("unexpected API request");
        assert_eq!(method, expected.method);
        assert_eq!(url, expected.url);
        assert_eq!(auth, expected.auth);
        assert_eq!(body, expected.body.as_ref());
        Ok(ForgejoHttpResponse {
            status: expected.status,
            body: expected.response.to_string(),
            total_count: None,
            rate_limit_remaining: expected.rate_limit_remaining,
            rate_limit_reset: expected.rate_limit_reset,
            retry_after: expected.retry_after,
        })
    }
}

fn report_check(
    check: &'static str,
    attempt: u32,
    conclusion: Conclusion,
    class: TrustClass,
) -> RunnerReport<'static> {
    RunnerReport::new(
        RunnerResult {
            tested: CURRENT,
            check,
            attempt,
            conclusion,
            log_url: LOGS,
        },
        CURRENT,
        class,
    )
    .unwrap()
}

fn report(attempt: u32, conclusion: Conclusion, class: TrustClass) -> RunnerReport<'static> {
    report_check("build", attempt, conclusion, class)
}

fn seed_finished_job(
    store: &mut SqliteStore,
    job_id: &str,
    repository: &str,
    report: &RunnerReport<'_>,
    record_log_url: bool,
) -> u64 {
    let runner_id = format!("runner-{}", report.trust_label());
    if store.get_runner(&runner_id).unwrap().is_none() {
        store
            .register_runner(RunnerRecord {
                id: runner_id.clone(),
                status: RunnerStatus::Pending,
                trust_class: report.trust_class(),
                capabilities: RunnerConstraints {
                    platform: "linux".into(),
                    arch: "x86_64".into(),
                    tools: vec!["cargo".into()],
                },
            })
            .unwrap();
        store.approve_runner(&runner_id).unwrap();
    }
    let result = report.result();
    let policy = TrunkPolicy {
        checks: vec![result.check.into()],
        trust_class: report.trust_class(),
        runner: RunnerConstraints {
            platform: "linux".into(),
            arch: "x86_64".into(),
            tools: vec!["cargo".into()],
        },
        budget: JobBudget {
            max_duration_secs: 600,
            max_cost_micro_usd: 1_000,
        },
        secrets: vec![],
    };
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: job_id.into(),
                repository: repository.into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: report.trust_class() == TrustClass::Protected,
                commit_oid: Some(result.tested.commit.into()),
                tree_oid: Some(result.tested.tree.into()),
                base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                workflow_digest: Some("wf-digest".into()),
                budget_job_id: None,
            },
            100,
        )
        .unwrap();
    let mut now = 200;
    let mut lease = None;
    for _ in 0..result.attempt {
        let leased = store
            .lease_runner_job(&runner_id, now, 50)
            .unwrap()
            .unwrap()
            .lease
            .unwrap();
        lease = Some(leased);
        now += 60;
    }
    let lease = lease.unwrap();
    let outcome = match result.conclusion {
        Conclusion::Success => JobOutcome::Passed,
        Conclusion::Failure => JobOutcome::Failed,
        Conclusion::Cancelled => JobOutcome::Canceled,
    };
    store
        .submit_runner_result(
            (&lease).into(),
            lease.leased_at_ms + 10,
            JobResultSubmission {
                outcome,
                artifacts: vec![],
                actual_cost_micro_usd: Some(100),
                actual_net_micro_usd: Some(100),
                log_url: record_log_url.then(|| result.log_url.into()),
            },
        )
        .unwrap();
    lease.fence
}

#[test]
fn github_recovers_an_ambiguous_create_and_patches_the_same_app_run_on_new_attempt() {
    let db = Db::new();
    let origin = "https://api.github.com";
    let dest = Destination::new(Host::GitHub, origin, "Org/Repo").unwrap();
    let first = report(1, Conclusion::Failure, TrustClass::Trusted);
    let second = report(2, Conclusion::Success, TrustClass::Trusted);
    let stream = dest.stream_id(&first);
    assert_eq!(stream, dest.stream_id(&second));
    assert_ne!(
        stream,
        dest.stream_id(&report(1, Conclusion::Failure, TrustClass::Untrusted))
    );
    let base = format!("{origin}/repos/org/repo");
    let list = format!(
        "{base}/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
    );
    let checks = format!("{base}/check-runs");
    let mut exchanges = VecDeque::new();
    let output = |attempt| {
        json!({
            "title": "Supremal runner result", "summary": format!("tree={TREE} trust=trusted attempt={attempt}"),
        })
    };
    let existing = json!({"id": 17, "app": {"id": 42}, "external_id": stream, "status": "completed",
                         "conclusion": "failure", "details_url": LOGS, "output": output(1)});
    for (write, list_response) in [
        (
            Some((
                "POST",
                checks.clone(),
                json!({
                    "name": "supremal/trusted/build", "head_sha": SHA, "external_id": stream,
                    "status": "completed", "conclusion": "failure", "details_url": LOGS, "output": output(1),
                }),
                502,
            )),
            json!({"check_runs": [{"id": 16, "app": {"id": 41}, "external_id": stream}]}),
        ),
        (None, json!({"check_runs": [existing]})),
        (
            Some((
                "PATCH",
                format!("{checks}/17"),
                json!({
                    "name": "supremal/trusted/build", "status": "completed", "conclusion": "success",
                    "details_url": LOGS, "output": output(2),
                }),
                200,
            )),
            json!({"check_runs": [existing]}),
        ),
    ] {
        exchanges.extend([
            Exchange::new(
                "GET",
                format!("{origin}/app"),
                "Bearer fixture.jwt.signature",
                None,
                200,
                json!({"id": 42}),
            ),
            Exchange::new(
                "POST",
                format!("{origin}/app/installations/5/access_tokens"),
                "Bearer fixture.jwt.signature",
                Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
                201,
                json!({"token": "fixture_installation"}),
            ),
            Exchange::new(
                "GET",
                list.clone(),
                "Bearer fixture_installation",
                None,
                200,
                list_response,
            ),
        ]);
        if let Some((method, url, body, status)) = write {
            exchanges.push_back(Exchange::new(
                method,
                url,
                "Bearer fixture_installation",
                Some(body),
                status,
                json!({}),
            ));
        }
    }
    let auth = || Authorization::GitHubApp {
        installation_id: 5,
        jwt: "fixture.jwt.signature",
    };
    let mut transport = Script(exchanges);
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let mut store = db.open();
    let first_fence = seed_finished_job(&mut store, "gh-job-1", "Org/Repo", &first, true);
    let second_fence = seed_finished_job(&mut store, "gh-job-2", "Org/Repo", &second, true);
    let error = publish(
        &mut store,
        &mut transport,
        &dest,
        auth(),
        &first,
        "gh-job-1",
        first_fence,
        &mut session,
        &mut budget,
        NOW_MS,
    )
    .unwrap_err();
    assert!(error.to_string().contains("HTTP 502"));
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .tries,
        1
    );
    drop(store);
    let mut store = db.open();
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &first,
            "gh-job-1",
            first_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .tries,
        2
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &second,
            "gh-job-2",
            second_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &second,
            "gh-job-2",
            second_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::AlreadyDelivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &first,
            "gh-job-1",
            first_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Superseded
    );
    assert!(transport.0.is_empty());
}

#[test]
fn status_hosts_use_the_correct_sha_namespace_and_reconcile_a_failed_response() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Failure, TrustClass::Untrusted);
    let origin = "https://forge.example";
    let name = "supremal/untrusted/build";
    for (host, repo, auth, key, state, base, list) in [
        (
            Host::GitLab,
            "group/sub/repo",
            "Bearer fixture",
            "name",
            "failed",
            format!("{origin}/api/v4/projects/group%2Fsub%2Frepo"),
            format!(
                "repository/commits/{SHA}/statuses?name=supremal%2Funtrusted%2Fbuild&order_by=id&sort=desc"
            ),
        ),
        (
            Host::Forgejo,
            "owner/repo",
            "token fixture",
            "context",
            "failure",
            format!("{origin}/api/v1/repos/owner/repo"),
            format!("commits/{SHA}/statuses?sort=highestindex&limit=50&page=1"),
        ),
    ] {
        let dest = Destination::new(host, origin, repo).unwrap();
        let auth_variant = || match host {
            Host::GitLab => Authorization::GitLabToken("fixture"),
            Host::Forgejo => Authorization::ForgejoToken("fixture"),
            Host::GitHub => unreachable!(),
        };
        let summary = format!("tree={TREE} trust=untrusted attempt=1");
        let mut transport = Script(VecDeque::from([
            Exchange::new("GET", format!("{base}/{list}"), auth, None, 200, json!([])),
            Exchange::new(
                "POST",
                format!("{base}/statuses/{SHA}"),
                auth,
                Some(
                    json!({key: name, "state": state, "description": summary, "target_url": LOGS}),
                ),
                503,
                json!({}),
            ),
            Exchange::new(
                "GET",
                format!("{base}/{list}"),
                auth,
                None,
                200,
                json!([{key: name, "status": state, "description": summary, "target_url": LOGS}]),
            ),
        ]));
        let mut session = GitHubAppSession::new();
        let mut budget = RateBudget::default_at(NOW_MS);
        let stream = dest.stream_id(&report);
        let job_id = format!("status-{key}");
        let fence = seed_finished_job(&mut store, &job_id, repo, &report, true);
        let error = publish(
            &mut store,
            &mut transport,
            &dest,
            auth_variant(),
            &report,
            &job_id,
            fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap_err();
        assert!(error.to_string().contains("HTTP 503"));
        let state = store.latest_runner_delivery(&stream).unwrap().unwrap();
        assert!(!state.delivered);
        assert!(state.last_error.unwrap().contains("HTTP 503"));
        assert_eq!(
            publish(
                &mut store,
                &mut transport,
                &dest,
                auth_variant(),
                &report,
                &job_id,
                fence,
                &mut session,
                &mut budget,
                NOW_MS,
            )
            .unwrap(),
            Outcome::Delivered
        );
        assert_eq!(
            publish(
                &mut store,
                &mut transport,
                &dest,
                auth_variant(),
                &report,
                &job_id,
                fence,
                &mut session,
                &mut budget,
                NOW_MS,
            )
            .unwrap(),
            Outcome::AlreadyDelivered
        );
        assert!(transport.0.is_empty());
    }
}

#[test]
fn gitlab_sends_source_ref_when_reading_and_writing_commit_status() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Success, TrustClass::Trusted);
    let origin = "https://gitlab.example";
    let target = || Destination::new(Host::GitLab, origin, "123").unwrap();
    let dest = target().with_source_ref("feature/build+test").unwrap();
    assert_eq!(dest.stream_id(&report), target().stream_id(&report));
    assert_eq!(
        dest.stream_id(&report),
        target().with_source_ref("main").unwrap().stream_id(&report)
    );
    assert!(target().with_source_ref("").is_err());
    let base = format!("{origin}/api/v4/projects/123");
    let description = format!("tree={TREE} trust=trusted attempt=1");
    let mut transport = Script(VecDeque::from([
        Exchange::new(
            "GET",
            format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc&ref=feature%2Fbuild%2Btest"
            ),
            "Bearer fixture",
            None,
            200,
            json!([{"name": report.name(), "ref": "main", "status": "success",
                "description": description, "target_url": LOGS}]),
        ),
        Exchange::new(
            "POST",
            format!("{base}/statuses/{SHA}"),
            "Bearer fixture",
            Some(
                json!({"name": report.name(), "ref": "feature/build+test", "state": "success",
                "description": description, "target_url": LOGS}),
            ),
            201,
            json!({}),
        ),
    ]));
    let fence = seed_finished_job(&mut store, "gitlab-ref-job", "123", &report, true);
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::GitLabToken("fixture"),
            &report,
            "gitlab-ref-job",
            fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn gitlab_changing_source_ref_does_not_allow_an_older_attempt_to_overwrite_a_newer_result() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(Host::GitLab, origin, "123").unwrap();
    let with_ref = Destination::new(Host::GitLab, origin, "123")
        .unwrap()
        .with_source_ref("main")
        .unwrap();
    let older = report(1, Conclusion::Failure, TrustClass::Trusted);
    let newer = report(2, Conclusion::Success, TrustClass::Trusted);
    let mut transport = Script(VecDeque::from([Exchange::new(
        "GET",
        format!(
            "{origin}/api/v4/projects/123/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc"
        ),
        "Bearer fixture",
        None,
        200,
        json!([{"name": newer.name(), "ref": "main", "status": "success",
                "description": format!("tree={TREE} trust=trusted attempt=2"), "target_url": LOGS}]),
    )]));
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let auth = || Authorization::GitLabToken("fixture");
    let older_fence = seed_finished_job(&mut store, "gitlab-old", "123", &older, true);
    let newer_fence = seed_finished_job(&mut store, "gitlab-new", "123", &newer, true);
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &newer,
            "gitlab-new",
            newer_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &with_ref,
            auth(),
            &older,
            "gitlab-old",
            older_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Superseded
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &with_ref,
            auth(),
            &newer,
            "gitlab-new",
            newer_fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::AlreadyDelivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn gitlab_rejects_an_oversized_log_link_without_reserving_the_attempt() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://gitlab.example";
    let dest = Destination::new(Host::GitLab, origin, "123").unwrap();
    let first = report(1, Conclusion::Success, TrustClass::Trusted).result();
    let limit = format!("{LOGS}/{}", "a".repeat(254 - LOGS.len()));
    let oversized = format!("{limit}a");
    let too_long = RunnerReport::new(
        RunnerResult {
            log_url: &oversized,
            ..first
        },
        CURRENT,
        TrustClass::Trusted,
    )
    .unwrap();
    let corrected = RunnerReport::new(
        RunnerResult {
            log_url: &limit,
            ..first
        },
        CURRENT,
        TrustClass::Trusted,
    )
    .unwrap();
    let stream = dest.stream_id(&too_long);
    assert_eq!(stream, dest.stream_id(&corrected));
    let fence = seed_finished_job(&mut store, "gitlab-len", "123", &corrected, false);
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    assert!(matches!(
        publish(
            &mut store,
            &mut Script(VecDeque::new()),
            &dest,
            Authorization::GitLabToken("fixture"),
            &too_long,
            "gitlab-len",
            fence,
            &mut session,
            &mut budget,
            NOW_MS,
        ),
        Err(ReportError::InvalidPayload(_))
    ));
    assert_eq!(store.latest_runner_delivery(&stream).unwrap(), None);
    let base = format!("{origin}/api/v4/projects/123");
    let mut transport = Script(VecDeque::from([
        Exchange::new(
            "GET",
            format!(
                "{base}/repository/commits/{SHA}/statuses?name=supremal%2Ftrusted%2Fbuild&order_by=id&sort=desc"
            ),
            "Bearer fixture",
            None,
            200,
            json!([]),
        ),
        Exchange::new(
            "POST",
            format!("{base}/statuses/{SHA}"),
            "Bearer fixture",
            Some(json!({"name": corrected.name(), "state": "success",
                "description": format!("tree={TREE} trust=trusted attempt=1"), "target_url": limit})),
            201,
            json!({}),
        ),
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            Authorization::GitLabToken("fixture"),
            &corrected,
            "gitlab-len",
            fence,
            &mut session,
            &mut budget,
            NOW_MS,
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        store
            .latest_runner_delivery(&stream)
            .unwrap()
            .unwrap()
            .tries,
        1
    );
    assert!(transport.0.is_empty());
}

#[test]
fn rejects_wrong_auth_and_invalid_destinations_without_a_host_call() {
    let db = Db::new();
    let mut store = db.open();
    let report = report(1, Conclusion::Success, TrustClass::Protected);
    let mut transport = Script(VecDeque::new());
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let dest = Destination::new(Host::GitHub, "https://api.github.com", "org/repo").unwrap();
    let fence = seed_finished_job(&mut store, "auth-job", "org/repo", &report, true);
    let error = publish(
        &mut store,
        &mut transport,
        &dest,
        Authorization::GitLabToken("fixture"),
        &report,
        "auth-job",
        fence,
        &mut session,
        &mut budget,
        NOW_MS,
    )
    .unwrap_err();
    assert!(error.to_string().contains("invalid credentials"));
    assert!(Destination::new(Host::GitHub, "https://forge.example", "org/repo").is_err());
    assert!(Destination::new(Host::GitLab, "https://forge.example", "org/../repo").is_err());
    assert!(Destination::new(Host::Forgejo, "https://user@forge.example", "org/repo").is_err());
}

#[test]
fn publish_rejects_unfinished_wrong_fence_mismatched_revision_and_unbound_jobs() {
    let db = Db::new();
    let mut store = db.open();
    let dest = Destination::new(Host::Forgejo, "https://forge.example", "owner/repo").unwrap();
    let mut transport = Script(VecDeque::new());
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let ok_report = report(1, Conclusion::Success, TrustClass::Trusted);
    let auth = || Authorization::ForgejoToken("fixture");

    // Unknown job ID is rejected.
    assert!(matches!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &ok_report,
            "missing",
            1,
            &mut session,
            &mut budget,
            NOW_MS,
        ),
        Err(ReportError::UnverifiedJob(_))
    ));

    // Seed an unfinished (leased) job.
    store
        .register_runner(RunnerRecord {
            id: "r1".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Trusted,
            capabilities: RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec!["cargo".into()],
            },
        })
        .unwrap();
    store.approve_runner("r1").unwrap();
    let policy = TrunkPolicy {
        checks: vec!["build".into()],
        trust_class: TrustClass::Trusted,
        runner: RunnerConstraints {
            platform: "linux".into(),
            arch: "x86_64".into(),
            tools: vec!["cargo".into()],
        },
        budget: JobBudget {
            max_duration_secs: 600,
            max_cost_micro_usd: 1_000,
        },
        secrets: vec![],
    };
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: "unfinished".into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: false,
                commit_oid: Some(SHA.into()),
                tree_oid: Some(TREE.into()),
                base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                workflow_digest: Some("wf".into()),
                budget_job_id: None,
            },
            10,
        )
        .unwrap();
    let leased = store
        .lease_runner_job("r1", 20, 100)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    assert!(matches!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &ok_report,
            "unfinished",
            leased.fence,
            &mut session,
            &mut budget,
            NOW_MS,
        ),
        Err(ReportError::UnverifiedJob(_))
    ));

    // Seed a finished job WITHOUT revision binding -> rejected by publish.
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: "unbound".into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: false,
                commit_oid: None,
                tree_oid: None,
                base_oid: None,
                workflow_digest: None,
                budget_job_id: None,
            },
            30,
        )
        .unwrap();
    let unbound_lease = store
        .lease_runner_job("r1", 40, 100)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .submit_runner_result(
            (&unbound_lease).into(),
            50,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: None,
                actual_net_micro_usd: None,
                log_url: Some(LOGS.into()),
            },
        )
        .unwrap();
    assert!(matches!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &ok_report,
            "unbound",
            unbound_lease.fence,
            &mut session,
            &mut budget,
            NOW_MS,
        ),
        Err(ReportError::UnverifiedJob(_))
    ));

    // Seed a finished bound job, then reject wrong fence and mismatched revision.
    let fence = seed_finished_job(&mut store, "bound", "owner/repo", &ok_report, true);
    assert!(matches!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &ok_report,
            "bound",
            fence + 1,
            &mut session,
            &mut budget,
            NOW_MS,
        ),
        Err(ReportError::UnverifiedJob(_))
    ));
    let other_rev = Revision {
        commit: "dddddddddddddddddddddddddddddddddddddddd",
        tree: TREE,
    };
    let mismatched_report = RunnerReport::new(
        RunnerResult {
            tested: other_rev,
            check: "build",
            attempt: 1,
            conclusion: Conclusion::Success,
            log_url: LOGS,
        },
        other_rev,
        TrustClass::Trusted,
    )
    .unwrap();
    assert!(matches!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &mismatched_report,
            "bound",
            fence,
            &mut session,
            &mut budget,
            NOW_MS,
        ),
        Err(ReportError::UnverifiedJob(_))
    ));
}

#[test]
fn github_reuses_cached_app_id_and_installation_token_across_checks_and_isolates_repos() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://api.github.com";
    let dest_a = Destination::new(Host::GitHub, origin, "Org/RepoA").unwrap();
    let dest_b = Destination::new(Host::GitHub, origin, "Org/RepoB").unwrap();
    let check_build = report_check("build", 1, Conclusion::Success, TrustClass::Trusted);
    let check_lint = report_check("lint", 1, Conclusion::Success, TrustClass::Trusted);
    let token_a = format!("fixture-install-token-{}", "a");
    let token_b = format!("fixture-install-token-{}", "b");
    let bearer_a = format!("Bearer {token_a}");
    let bearer_b = format!("Bearer {token_b}");
    let expires_at = "2027-01-01T01:00:00Z";
    let summary = format!("tree={TREE} trust=trusted attempt=1");

    let mut transport = Script(VecDeque::from([
        // First check on RepoA mints token
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/7/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repoa"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": token_a, "expires_at": expires_at}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repoa/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
            ),
            bearer_a.clone(),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repoa/check-runs"),
            bearer_a.clone(),
            Some(json!({
                "name": "supremal/trusted/build", "head_sha": SHA, "external_id": dest_a.stream_id(&check_build),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 101}),
        ),
        // Second check on RepoA reuses cached app_id and token (only 2 REST calls)
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repoa/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Flint&per_page=100&page=1"
            ),
            bearer_a.clone(),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repoa/check-runs"),
            bearer_a,
            Some(json!({
                "name": "supremal/trusted/lint", "head_sha": SHA, "external_id": dest_a.stream_id(&check_lint),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 102}),
        ),
        // Check on RepoB mints its own repo-scoped token
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/7/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repob"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": token_b, "expires_at": expires_at}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repob/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
            ),
            bearer_b.clone(),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repob/check-runs"),
            bearer_b,
            Some(json!({
                "name": "supremal/trusted/build", "head_sha": SHA, "external_id": dest_b.stream_id(&check_build),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 103}),
        ),
    ]));

    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let auth = || Authorization::GitHubApp {
        installation_id: 7,
        jwt: "fixture.jwt.signature",
    };

    let fence_a_build =
        seed_finished_job(&mut store, "cache-a-build", "Org/RepoA", &check_build, true);
    let fence_a_lint =
        seed_finished_job(&mut store, "cache-a-lint", "Org/RepoA", &check_lint, true);
    let fence_b_build =
        seed_finished_job(&mut store, "cache-b-build", "Org/RepoB", &check_build, true);

    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest_a,
            auth(),
            &check_build,
            "cache-a-build",
            fence_a_build,
            &mut session,
            &mut budget,
            NOW_MS
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest_a,
            auth(),
            &check_lint,
            "cache-a-lint",
            fence_a_lint,
            &mut session,
            &mut budget,
            NOW_MS + 1_000
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest_b,
            auth(),
            &check_build,
            "cache-b-build",
            fence_b_build,
            &mut session,
            &mut budget,
            NOW_MS + 2_000
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn github_refreshes_cached_token_within_60_seconds_of_expiry() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://api.github.com";
    let dest = Destination::new(Host::GitHub, origin, "org/repo").unwrap();
    let check_1 = report_check("build", 1, Conclusion::Success, TrustClass::Trusted);
    let check_2 = report_check("lint", 1, Conclusion::Success, TrustClass::Trusted);
    let check_3 = report_check("test", 1, Conclusion::Success, TrustClass::Trusted);
    let token_1 = format!("fixture-token-{}", 1);
    let token_2 = format!("fixture-token-{}", 2);
    let expires_1 = "2027-01-01T01:00:00Z";
    let expires_1_ms = parse_rfc3339_ms(expires_1).unwrap();
    let expires_2 = "2027-01-01T02:00:00Z";
    let summary = format!("tree={TREE} trust=trusted attempt=1");

    let mut transport = Script(VecDeque::from([
        // Mint token_1 at NOW_MS
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/9/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": token_1, "expires_at": expires_1}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
            ),
            format!("Bearer {token_1}"),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repo/check-runs"),
            format!("Bearer {token_1}"),
            Some(json!({
                "name": "supremal/trusted/build", "head_sha": SHA, "external_id": dest.stream_id(&check_1),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 201}),
        ),
        // Still valid 60_001ms before expires_1 -> reuses token_1
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Flint&per_page=100&page=1"
            ),
            format!("Bearer {token_1}"),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repo/check-runs"),
            format!("Bearer {token_1}"),
            Some(json!({
                "name": "supremal/trusted/lint", "head_sha": SHA, "external_id": dest.stream_id(&check_2),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 202}),
        ),
        // At exactly 60_000ms before expires_1 -> refreshes to token_2
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/9/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": token_2, "expires_at": expires_2}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Ftest&per_page=100&page=1"
            ),
            format!("Bearer {token_2}"),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repo/check-runs"),
            format!("Bearer {token_2}"),
            Some(json!({
                "name": "supremal/trusted/test", "head_sha": SHA, "external_id": dest.stream_id(&check_3),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 203}),
        ),
    ]));

    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let auth = || Authorization::GitHubApp {
        installation_id: 9,
        jwt: "fixture.jwt.signature",
    };

    let fence_1 = seed_finished_job(&mut store, "exp-1", "org/repo", &check_1, true);
    let fence_2 = seed_finished_job(&mut store, "exp-2", "org/repo", &check_2, true);
    let fence_3 = seed_finished_job(&mut store, "exp-3", "org/repo", &check_3, true);

    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &check_1,
            "exp-1",
            fence_1,
            &mut session,
            &mut budget,
            NOW_MS
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &check_2,
            "exp-2",
            fence_2,
            &mut session,
            &mut budget,
            expires_1_ms - 60_001
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &check_3,
            "exp-3",
            fence_3,
            &mut session,
            &mut budget,
            expires_1_ms - 60_000
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert!(transport.0.is_empty());
}

#[test]
fn github_refreshes_cached_token_once_on_http_401() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://api.github.com";
    let dest = Destination::new(Host::GitHub, origin, "org/repo").unwrap();
    let check_1 = report_check("build", 1, Conclusion::Success, TrustClass::Trusted);
    let check_2 = report_check("lint", 1, Conclusion::Success, TrustClass::Trusted);
    let check_3 = report_check("test", 1, Conclusion::Success, TrustClass::Trusted);
    let stale_token = format!("fixture-revoked-{}", 1);
    let fresh_token = format!("fixture-fresh-{}", 2);
    let expires_at = "2027-01-01T01:00:00Z";
    let summary = format!("tree={TREE} trust=trusted attempt=1");

    let mut transport = Script(VecDeque::from([
        // Prime cache with stale_token
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/11/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": stale_token, "expires_at": expires_at}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
            ),
            format!("Bearer {stale_token}"),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repo/check-runs"),
            format!("Bearer {stale_token}"),
            Some(json!({
                "name": "supremal/trusted/build", "head_sha": SHA, "external_id": dest.stream_id(&check_1),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 301}),
        ),
        // Second check hits HTTP 401 with cached stale_token -> refreshes once -> succeeds
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Flint&per_page=100&page=1"
            ),
            format!("Bearer {stale_token}"),
            None,
            401,
            json!({"message": "Bad credentials"}),
        ),
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/11/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": fresh_token, "expires_at": expires_at}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Flint&per_page=100&page=1"
            ),
            format!("Bearer {fresh_token}"),
            None,
            200,
            json!({"check_runs": []}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repo/check-runs"),
            format!("Bearer {fresh_token}"),
            Some(json!({
                "name": "supremal/trusted/lint", "head_sha": SHA, "external_id": dest.stream_id(&check_2),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 302}),
        ),
        // Third check hits 401 on cached fresh_token, refreshes once, and still gets 401 -> stops without looping
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Ftest&per_page=100&page=1"
            ),
            format!("Bearer {fresh_token}"),
            None,
            401,
            json!({"message": "Bad credentials"}),
        ),
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/11/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": fresh_token, "expires_at": expires_at}),
        ),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Ftest&per_page=100&page=1"
            ),
            format!("Bearer {fresh_token}"),
            None,
            401,
            json!({"message": "Bad credentials"}),
        ),
    ]));

    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let auth = || Authorization::GitHubApp {
        installation_id: 11,
        jwt: "fixture.jwt.signature",
    };

    let fence_1 = seed_finished_job(&mut store, "auth401-1", "org/repo", &check_1, true);
    let fence_2 = seed_finished_job(&mut store, "auth401-2", "org/repo", &check_2, true);
    let fence_3 = seed_finished_job(&mut store, "auth401-3", "org/repo", &check_3, true);

    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &check_1,
            "auth401-1",
            fence_1,
            &mut session,
            &mut budget,
            NOW_MS
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(
        publish(
            &mut store,
            &mut transport,
            &dest,
            auth(),
            &check_2,
            "auth401-2",
            fence_2,
            &mut session,
            &mut budget,
            NOW_MS + 1_000
        )
        .unwrap(),
        Outcome::Delivered
    );
    let err = publish(
        &mut store,
        &mut transport,
        &dest,
        auth(),
        &check_3,
        "auth401-3",
        fence_3,
        &mut session,
        &mut budget,
        NOW_MS + 2_000,
    )
    .unwrap_err();
    assert!(err.to_string().contains("HTTP 401"));
    assert!(transport.0.is_empty());
}

#[test]
fn pagination_stops_at_max_pages_and_fails_without_posting_duplicates() {
    let db = Db::new();
    let mut store = db.open();
    let check = report(1, Conclusion::Success, TrustClass::Trusted);

    // GitHub check-run pagination cap
    let origin = "https://api.github.com";
    let gh_dest = Destination::new(Host::GitHub, origin, "org/repo").unwrap();
    let token = format!("fixture-paged-{}", 1);
    let mut gh_exchanges = VecDeque::from([
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        ),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/12/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": token, "expires_at": "2027-01-01T01:00:00Z"}),
        ),
    ]);
    let full_gh_page: Vec<Value> = (0..100)
        .map(|idx| json!({"id": idx + 1, "app": {"id": 99}, "external_id": "other"}))
        .collect();
    for page in 1..=MAX_PAGES {
        gh_exchanges.push_back(Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page={page}"
            ),
            format!("Bearer {token}"),
            None,
            200,
            json!({"check_runs": full_gh_page}),
        ));
    }
    let mut gh_transport = Script(gh_exchanges);
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let gh_fence = seed_finished_job(&mut store, "page-gh", "org/repo", &check, true);
    let gh_err = publish(
        &mut store,
        &mut gh_transport,
        &gh_dest,
        Authorization::GitHubApp {
            installation_id: 12,
            jwt: "fixture.jwt.signature",
        },
        &check,
        "page-gh",
        gh_fence,
        &mut session,
        &mut budget,
        NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(
        gh_err,
        ReportError::Delivery(TransportError::Failed(_))
    ));
    assert!(gh_err.to_string().contains(&format!("{MAX_PAGES} pages")));
    assert!(gh_transport.0.is_empty());

    // Forgejo commit-status pagination cap
    let fj_origin = "https://forge.example";
    let fj_dest = Destination::new(Host::Forgejo, fj_origin, "owner/repo").unwrap();
    let full_fj_page: Vec<Value> = (0..50)
        .map(|_| json!({"context": "other/check", "status": "success"}))
        .collect();
    let mut fj_exchanges = VecDeque::new();
    for page in 1..=MAX_PAGES {
        fj_exchanges.push_back(Exchange::new(
            "GET",
            format!(
                "{fj_origin}/api/v1/repos/owner/repo/commits/{SHA}/statuses?sort=highestindex&limit=50&page={page}"
            ),
            "token fixture",
            None,
            200,
            Value::Array(full_fj_page.clone()),
        ));
    }
    let mut fj_transport = Script(fj_exchanges);
    let fj_fence = seed_finished_job(&mut store, "page-fj", "owner/repo", &check, true);
    let fj_err = publish(
        &mut store,
        &mut fj_transport,
        &fj_dest,
        Authorization::ForgejoToken("fixture"),
        &check,
        "page-fj",
        fj_fence,
        &mut session,
        &mut budget,
        NOW_MS,
    )
    .unwrap_err();
    assert!(matches!(
        fj_err,
        ReportError::Delivery(TransportError::Failed(_))
    ));
    assert!(fj_err.to_string().contains(&format!("{MAX_PAGES} pages")));
    assert!(fj_transport.0.is_empty());
}

#[test]
fn rate_limit_headers_and_429_exhaust_budget_and_fail_fast_until_reset() {
    let db = Db::new();
    let mut store = db.open();
    let origin = "https://api.github.com";
    let dest = Destination::new(Host::GitHub, origin, "org/repo").unwrap();
    let check_1 = report_check("build", 1, Conclusion::Success, TrustClass::Trusted);
    let check_2 = report_check("lint", 1, Conclusion::Success, TrustClass::Trusted);
    let token = format!("fixture-rate-{}", 1);
    let reset_epoch = NOW_MS / 1_000 + 120;
    let summary = format!("tree={TREE} trust=trusted attempt=1");

    // 1) HTTP 429 with Retry-After exhausts budget and blocks subsequent publish until reset
    let mut transport = Script(VecDeque::from([Exchange::new(
        "GET",
        format!("{origin}/app"),
        "Bearer fixture.jwt.signature",
        None,
        429,
        json!({"message": "rate limit exceeded"}),
    )
    .with_rate_limit(Some(0), None, Some(120))]));
    let mut session = GitHubAppSession::new();
    let mut budget = RateBudget::default_at(NOW_MS);
    let auth = || Authorization::GitHubApp {
        installation_id: 15,
        jwt: "fixture.jwt.signature",
    };

    let fence_1 = seed_finished_job(&mut store, "rate-1", "org/repo", &check_1, true);
    let fence_2 = seed_finished_job(&mut store, "rate-2", "org/repo", &check_2, true);

    let err = publish(
        &mut store,
        &mut transport,
        &dest,
        auth(),
        &check_1,
        "rate-1",
        fence_1,
        &mut session,
        &mut budget,
        NOW_MS,
    )
    .unwrap_err();
    assert!(err.to_string().contains("rate-limited"));
    assert_eq!(budget.last_remaining(), Some(0));
    assert_eq!(budget.reset_at_ms(), Some(reset_epoch * 1_000));
    assert!(transport.0.is_empty());

    // Subsequent call before reset fails fast without calling transport
    let mut empty_transport = Script(VecDeque::new());
    let gated = publish(
        &mut store,
        &mut empty_transport,
        &dest,
        auth(),
        &check_1,
        "rate-1",
        fence_1,
        &mut session,
        &mut budget,
        NOW_MS + 60_000,
    )
    .unwrap_err();
    assert!(gated.to_string().contains("rate-limit budget exhausted"));

    // 2) After reset passes, quota is restored; zero X-RateLimit-Remaining on GET also fails fast
    let after_reset_ms = reset_epoch * 1_000 + 1_000;
    let next_reset_epoch = after_reset_ms / 1_000 + 300;
    let mut transport_zero = Script(VecDeque::from([
        Exchange::new(
            "GET",
            format!("{origin}/app"),
            "Bearer fixture.jwt.signature",
            None,
            200,
            json!({"id": 42}),
        )
        .with_rate_limit(Some(4_999), Some(next_reset_epoch), None),
        Exchange::new(
            "POST",
            format!("{origin}/app/installations/15/access_tokens"),
            "Bearer fixture.jwt.signature",
            Some(json!({"repositories": ["repo"], "permissions": {"checks": "write"}})),
            201,
            json!({"token": token, "expires_at": "2027-01-01T02:00:00Z"}),
        )
        .with_rate_limit(Some(4_998), Some(next_reset_epoch), None),
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Fbuild&per_page=100&page=1"
            ),
            format!("Bearer {token}"),
            None,
            200,
            json!({"check_runs": []}),
        )
        .with_rate_limit(Some(0), Some(next_reset_epoch), None),
    ]));
    let err_zero = publish(
        &mut store,
        &mut transport_zero,
        &dest,
        auth(),
        &check_1,
        "rate-1",
        fence_1,
        &mut session,
        &mut budget,
        after_reset_ms,
    )
    .unwrap_err();
    assert!(err_zero.to_string().contains("rate-limited"));
    assert_eq!(budget.last_remaining(), Some(0));
    assert!(transport_zero.0.is_empty());

    // After second reset, delivery succeeds using cached token and updates RateBudget
    let final_ms = next_reset_epoch * 1_000 + 1_000;
    let mut transport_ok = Script(VecDeque::from([
        Exchange::new(
            "GET",
            format!(
                "{origin}/repos/org/repo/commits/{SHA}/check-runs?filter=all&check_name=supremal%2Ftrusted%2Flint&per_page=100&page=1"
            ),
            format!("Bearer {token}"),
            None,
            200,
            json!({"check_runs": []}),
        )
        .with_rate_limit(Some(4_950), Some(final_ms / 1_000 + 3_600), None),
        Exchange::new(
            "POST",
            format!("{origin}/repos/org/repo/check-runs"),
            format!("Bearer {token}"),
            Some(json!({
                "name": "supremal/trusted/lint", "head_sha": SHA, "external_id": dest.stream_id(&check_2),
                "status": "completed", "conclusion": "success", "details_url": LOGS,
                "output": {"title": "Supremal runner result", "summary": summary},
            })),
            201,
            json!({"id": 401}),
        )
        .with_rate_limit(Some(4_949), Some(final_ms / 1_000 + 3_600), None),
    ]));
    assert_eq!(
        publish(
            &mut store,
            &mut transport_ok,
            &dest,
            auth(),
            &check_2,
            "rate-2",
            fence_2,
            &mut session,
            &mut budget,
            final_ms
        )
        .unwrap(),
        Outcome::Delivered
    );
    assert_eq!(budget.last_remaining(), Some(4_949));
    assert_eq!(budget.spent(), 2);
    assert!(transport_ok.0.is_empty());
}
