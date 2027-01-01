use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use forge_connect::azure_devops::{
    AzureCredential, AzureHttpResponse, AzureHttpTransport, AzureTokenProvider, CurlAzureTransport,
};
use forge_connect::{
    ActionResult, AzureDevOpsConnector, CapabilityKind, Connector, ConnectorAction,
    ConnectorCapabilitySupport, ConnectorScope, FetchOutcome, ListChangedRequest, ProposalOrigin,
    RecordRef, TransportError,
};
use forge_core::action::{ActionKind, ActionTarget};
use serde_json::{Value, json};

const NOW: i64 = 10_000;
const BASE: &str = "https://dev.azure.com/acme/Project%20One";
const PR: &str = "/_apis/git/repositories/R%C3%A9sum%C3%A9/pullrequests/42";

type Step = (String, Result<AzureHttpResponse, TransportError>);

struct Rest(VecDeque<Step>);

impl AzureHttpTransport for Rest {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError> {
        let (expected, response) = self.0.pop_front().expect("unscripted REST call");
        assert_eq!(url, expected);
        response
    }
}

fn scope() -> ConnectorScope {
    ConnectorScope {
        host: "https://acme.visualstudio.com/".to_owned(),
        account: Some("test-account".to_owned()),
        repository: Some("acme/Project One/Résumé".to_owned()),
    }
}

fn reply(url: String, status: u16, body: Value) -> Step {
    (
        url,
        Ok(AzureHttpResponse {
            status,
            body: body.to_string(),
            continuation: None,
            retry_after_seconds: None,
        }),
    )
}

fn list(items: Vec<Value>) -> Value {
    json!({"count": items.len(), "value": items})
}

fn complete<T>(outcome: FetchOutcome<T>) -> T {
    match outcome {
        FetchOutcome::Complete { value, .. } => value,
        other => panic!("expected complete, got {}", other.kind()),
    }
}

fn pull(state: &str) -> Value {
    json!({
        "pullRequestId": 42, "title": "Change", "status": state,
        "repository": {"id":"repo-id", "project":{"id":"project-id"}},
        "lastMergeSourceCommit": {"commitId":"new"},
        "closedDate": if state == "completed" { Some("2026-12-30T00:00:00Z") } else { None },
    })
}

fn pr_url(suffix: &str) -> String {
    format!("{BASE}{PR}{suffix}?api-version=7.1")
}

fn iteration(id: u64, oid: &str) -> Value {
    json!({"id":id, "sourceRefCommit":{"commitId":oid}, "reason":"push"})
}

struct EvidenceFixture {
    iterations: Vec<Value>,
    threads: Vec<Value>,
    votes: Vec<Value>,
    statuses: Vec<Value>,
    policies: Vec<Value>,
    builds: Vec<Value>,
}

impl EvidenceFixture {
    fn steps(&self, state: &str) -> Vec<Step> {
        vec![
            reply(pr_url(""), 200, pull(state)),
            reply(pr_url("/iterations"), 200, list(self.iterations.clone())),
            reply(pr_url("/threads"), 200, list(self.threads.clone())),
            reply(pr_url("/reviewers"), 200, list(self.votes.clone())),
            reply(pr_url("/statuses"), 200, list(self.statuses.clone())),
            reply(
                format!(
                    "{BASE}/_apis/policy/evaluations?api-version=7.1-preview.1&artifactId=vstfs%3A%2F%2F%2FCodeReview%2FCodeReviewId%2Fproject-id%2F42&$top=100&$skip=0"
                ),
                200,
                list(self.policies.clone()),
            ),
            reply(
                format!(
                    "{BASE}/_apis/build/builds?api-version=7.1&repositoryType=TfsGit&repositoryId=repo-id&branchName=refs%2Fpull%2F42%2Fmerge"
                ),
                200,
                list(self.builds.clone()),
            ),
        ]
    }
}

#[test]
fn follows_a_pull_request_from_active_to_completed_with_host_evidence() {
    let mut fixture = EvidenceFixture {
        iterations: vec![iteration(1, "old")],
        threads: vec![],
        votes: vec![],
        statuses: vec![],
        policies: vec![],
        builds: vec![],
    };
    let mut steps = fixture.steps("active");
    fixture.iterations = vec![iteration(2, "new")];
    fixture.threads = vec![json!({
        "id":5, "status":"active",
        "threadContext":{"filePath":"/src/lib.rs","leftFileStart":{"line":1,"offset":2},
            "rightFileStart":{"line":7},"rightFileEnd":{"line":9}},
        "comments":[{"id":1,"content":"Please test this"}],
    })];
    fixture.votes = [10, 5, 0, -5, -10, 17]
        .into_iter()
        .enumerate()
        .map(|(id, vote)| json!({"id":format!("reviewer-{id}"), "vote":vote}))
        .collect();
    fixture.policies = vec![json!({
        "evaluationId":"evaluation-9","status":"queued",
        "configuration":{"isBlocking":true,"type":{"displayName":"Build validation"}},
    })];
    fixture.builds = vec![json!({"id":11,"buildNumber":"11","status":"inProgress"})];
    fixture.statuses = vec![json!({"id":12,"state":"pending","context":{"name":"CI"}})];
    steps.extend(fixture.steps("active"));
    fixture.threads[0]["status"] = json!("fixed");
    fixture.policies[0]["status"] = json!("approved");
    fixture.builds[0]["status"] = json!("completed");
    fixture.builds[0]["result"] = json!("succeeded");
    fixture.statuses[0]["state"] = json!("succeeded");
    steps.extend(fixture.steps("completed"));
    let mut connector = AzureDevOpsConnector::new(Rest(steps.into()));
    let scope = scope();

    let opened = complete(connector.read_pull_request_evidence(&scope, 42, NOW));
    assert_eq!(opened.pull_request.state.as_deref(), Some("active"));
    assert!(
        opened.threads.is_empty()
            && opened.votes.is_empty()
            && opened.policies.is_empty()
            && opened.builds.is_empty()
            && opened.statuses.is_empty()
    );
    assert_eq!(opened.revisions[0].oid, "old");

    let in_review = complete(connector.read_pull_request_evidence(&scope, 42, NOW + 1));
    assert_eq!(in_review.iterations[0].raw_provider, iteration(1, "old"));
    assert_eq!(in_review.revisions[0].replaced_by.as_deref(), Some("new"));
    assert_eq!(in_review.threads[0].status.as_deref(), Some("active"));
    let inline = in_review.threads[0].inline.as_ref().unwrap();
    assert_eq!(inline.path, "/src/lib.rs");
    assert_eq!(inline.left_start_line, Some(1));
    assert_eq!(inline.right_start_line, Some(7));
    assert_eq!(inline.right_end_line, Some(9));
    assert_eq!(
        in_review.threads[0].raw_provider["comments"][0]["content"],
        "Please test this"
    );
    let labels: Vec<_> = in_review
        .votes
        .iter()
        .map(|vote| (vote.vote, vote.summary.as_str()))
        .collect();
    assert_eq!(
        labels,
        [
            (10, "approved"),
            (5, "approved_with_suggestions"),
            (0, "no_vote"),
            (-5, "waiting_for_author"),
            (-10, "rejected"),
            (17, "17")
        ]
    );
    assert_eq!(in_review.votes[5].raw_provider, fixture.votes[5]);
    assert_eq!(in_review.policies[0].status.as_deref(), Some("queued"));
    assert_eq!(in_review.policies[0].origin, "host");
    assert!(in_review.policies[0].raw_provider.get("origin").is_none());
    assert_eq!(in_review.builds[0].state.as_deref(), Some("inProgress"));
    assert_eq!(in_review.statuses[0].state.as_deref(), Some("pending"));

    let completed = complete(connector.read_pull_request_evidence(&scope, 42, NOW + 2));
    assert_eq!(completed.pull_request.raw_provider, pull("completed"));
    assert_eq!(completed.pull_request.state.as_deref(), Some("completed"));
    assert_eq!(completed.threads[0].raw_provider, fixture.threads[0]);
    assert_eq!(completed.policies[0].raw_provider, fixture.policies[0]);
    assert_eq!(completed.builds[0].state.as_deref(), Some("succeeded"));
    assert_eq!(completed.builds[0].raw_provider, fixture.builds[0]);
    assert_eq!(completed.statuses[0].raw_provider, fixture.statuses[0]);
}

#[test]
fn maps_azure_devops_build_state_from_completed_result_or_lifecycle_status() {
    let cases = [
        (
            json!({"id": 1, "buildNumber": "1", "status": "completed", "result": "succeeded"}),
            Some("succeeded"),
        ),
        (
            json!({"id": 2, "buildNumber": "2", "status": "completed", "result": "partiallySucceeded"}),
            Some("partiallySucceeded"),
        ),
        (
            json!({"id": 3, "buildNumber": "3", "status": "completed", "result": "failed"}),
            Some("failed"),
        ),
        (
            json!({"id": 4, "buildNumber": "4", "status": "completed", "result": "canceled"}),
            Some("canceled"),
        ),
        (
            json!({"id": 5, "buildNumber": "5", "status": "completed", "result": "none"}),
            Some("none"),
        ),
        (
            json!({"id": 6, "buildNumber": "6", "status": "completed", "result": "futureOutcome"}),
            Some("futureOutcome"),
        ),
        (
            json!({"id": 7, "buildNumber": "7", "status": "Completed", "result": "failed"}),
            Some("failed"),
        ),
        (
            json!({"id": 8, "buildNumber": "8", "status": "completed"}),
            Some("completed"),
        ),
        (
            json!({"id": 9, "buildNumber": "9", "status": "completed", "result": null}),
            Some("completed"),
        ),
        (
            json!({"id": 10, "buildNumber": "10", "status": "completed", "result": ""}),
            Some("completed"),
        ),
        (
            json!({"id": 11, "buildNumber": "11", "status": "completed", "result": "   \t "}),
            Some("completed"),
        ),
        (
            json!({"id": 12, "buildNumber": "12", "status": "inProgress"}),
            Some("inProgress"),
        ),
        (
            json!({"id": 13, "buildNumber": "13", "status": "inProgress", "result": "none"}),
            Some("inProgress"),
        ),
        (
            json!({"id": 14, "buildNumber": "14", "status": "notStarted"}),
            Some("notStarted"),
        ),
        (
            json!({"id": 15, "buildNumber": "15", "status": "cancelling"}),
            Some("cancelling"),
        ),
        (
            json!({"id": 16, "buildNumber": "16", "status": "postponed"}),
            Some("postponed"),
        ),
    ];
    let fixture = EvidenceFixture {
        iterations: vec![iteration(1, "old")],
        threads: vec![],
        votes: vec![],
        statuses: vec![],
        policies: vec![],
        builds: cases.iter().map(|(raw, _)| raw.clone()).collect(),
    };
    let mut connector = AzureDevOpsConnector::new(Rest(fixture.steps("active").into()));
    let evidence = complete(connector.read_pull_request_evidence(&scope(), 42, NOW));
    assert_eq!(evidence.builds.len(), cases.len());
    for (record, (raw, expected_state)) in evidence.builds.iter().zip(cases.iter()) {
        assert_eq!(record.state.as_deref(), *expected_state);
        assert_eq!(&record.raw_provider, raw);
    }
}

#[test]
fn lists_projects_across_opaque_pages_without_following_host_links() {
    let original =
        json!({"id":"project-id", "name":"Project One", "state":"future", "arbitrary":[1,null]});
    let base = "https://dev.azure.com/acme/_apis/projects?api-version=7.1&$top=100";
    let mut first = reply(base.to_owned(), 200, list(vec![original.clone()]));
    first.1.as_mut().unwrap().continuation = Some("a+/=".to_owned());
    let steps = [
        first,
        reply(
            format!("{base}&continuationToken=a%2B%2F%3D"),
            200,
            list(vec![]),
        ),
    ];
    let mut connector = AzureDevOpsConnector::new(Rest(steps.into()));
    let mut scope = scope();
    scope.repository = None;
    let page = complete(connector.list_projects(&scope, &ListChangedRequest::default(), NOW));
    assert_eq!(page.records[0].kind, "project");
    assert_eq!(page.records[0].state.as_deref(), Some("future"));
    assert_eq!(page.records[0].raw_provider, original);
    assert!(!page.complete);
    let empty = complete(connector.list_projects(
        &scope,
        &ListChangedRequest {
            cursor: page.next_cursor,
        },
        NOW,
    ));
    assert!(empty.complete && empty.records.is_empty());
}

#[test]
fn distinguishes_absence_permissions_throttling_and_offline_cache() {
    let pr = pr_url("");
    let offline = || {
        (
            pr.clone(),
            Err(TransportError::Offline("mock secret".to_owned())),
        )
    };
    let mut throttled = reply(pr.clone(), 429, json!({"message":"mock secret"}));
    throttled.1.as_mut().unwrap().retry_after_seconds = Some(3);
    let steps = [
        reply(pr.clone(), 200, pull("active")),
        offline(),
        reply(
            pr.clone(),
            401,
            json!({"message":"expired login: mock secret"}),
        ),
        reply(pr.clone(), 403, json!({"message":"mock secret"})),
        throttled,
        reply(
            pr.clone(),
            404,
            json!({"typeKey":"GitPullRequestNotFoundException"}),
        ),
        offline(),
        reply(pr.clone(), 204, Value::Null),
    ];
    let mut connector = AzureDevOpsConnector::new(Rest(steps.into()));
    let scope = scope();
    let mut read = |time| {
        connector.read_one(
            &scope,
            &RecordRef {
                provider_id: "42".to_owned(),
            },
            time,
        )
    };
    assert!(read(NOW).is_complete());
    assert!(
        matches!(read(NOW + 9), FetchOutcome::Stale { age_ms: 9, reason, .. } if !reason.contains("mock secret"))
    );
    for status in [401, 403] {
        assert!(
            matches!(read(NOW), FetchOutcome::Denied { message, .. } if message.ends_with(&status.to_string()))
        );
    }
    assert!(
        matches!(read(NOW), FetchOutcome::RateLimited { remaining: 0, message, .. } if message.ends_with("3s"))
    );
    assert!(matches!(read(NOW), FetchOutcome::Deleted { target, .. } if target == "42"));
    assert!(matches!(read(NOW), FetchOutcome::Denied { .. }));
    assert!(matches!(read(NOW), FetchOutcome::Empty { .. }));
}

#[test]
fn returns_available_evidence_when_secondary_requests_fail() {
    let fixture = EvidenceFixture {
        iterations: vec![iteration(1, "old"), Value::Null],
        threads: vec![],
        votes: vec![],
        statuses: vec![],
        policies: vec![],
        builds: vec![],
    };
    let mut steps = fixture.steps("active");
    steps[5].1.as_mut().unwrap().status = 403;
    steps[6].1.as_mut().unwrap().status = 429;
    let mut connector = AzureDevOpsConnector::new(Rest(steps.into()));
    let FetchOutcome::Partial { value, reason, .. } =
        connector.read_pull_request_evidence(&scope(), 42, NOW)
    else {
        panic!("failed endpoints must not look like empty evidence");
    };
    assert_eq!(value.iterations.len(), 1);
    assert!(reason.contains("iterations: malformed"));
    assert!(reason.contains("host policies: Azure DevOps API returned HTTP 403"));
    assert!(reason.contains("builds: Azure DevOps rate limited"));
}

#[test]
fn missing_login_and_unsupported_queue_never_dispatch_http() {
    struct NoLogin;
    impl AzureTokenProvider for NoLogin {
        fn token(&mut self) -> Result<AzureCredential, TransportError> {
            Err(TransportError::Failed("mock secret".to_owned()))
        }
    }
    let mut connector = AzureDevOpsConnector::new(CurlAzureTransport::new(NoLogin));
    assert!(
        matches!(connector.identify(&scope(), NOW), FetchOutcome::Denied { message, .. }
        if message.contains("az login") && !message.contains("mock secret"))
    );
    let mut connector = AzureDevOpsConnector::new(Rest(VecDeque::new()));
    let scope = scope();
    let report = connector.capabilities(&scope);
    let queue = report
        .entries
        .iter()
        .find(|entry| entry.capability == CapabilityKind::MergeQueue)
        .unwrap();
    assert_eq!(queue.support, ConnectorCapabilitySupport::Unsupported);
    assert!(queue.reason.contains("rehearse"));
    for action_kind in [
        ActionKind::PauseQueue,
        ActionKind::ResumeQueue,
        ActionKind::ChangePriority,
    ] {
        let action = ConnectorAction {
            account: scope.account.clone().unwrap(),
            target: ActionTarget {
                repository: scope.repository.clone().unwrap(),
                subject: "42".to_owned(),
            },
            expected_revision: "new".to_owned(),
            effect: "queue action".to_owned(),
            cost: "one write".to_owned(),
            action_class: action_kind.class(),
            action_kind,
            idempotency_key: "test".to_owned(),
        };
        assert!(
            matches!(connector.act(&scope, &action), ActionResult::Denied(denial)
            if denial.reason.contains("no native merge queue"))
        );
    }
    for host in [
        "acme.visualstudio.com.example.org",
        "other.visualstudio.com",
        "https://dev.azure.com@other.test",
        "http://dev.azure.com",
    ] {
        let mut bad_scope = scope.clone();
        bad_scope.host = host.to_owned();
        assert!(matches!(
            connector.identify(&bad_scope, NOW),
            FetchOutcome::Denied { .. }
        ));
    }
}

#[test]
#[ignore = "requires an az login and a disposable Azure DevOps PR"]
#[allow(
    clippy::disallowed_methods,
    reason = "live test observes a remote PR while the operator changes it"
)]
fn live_azure_devops_pr_lifecycle() {
    let mut connector = AzureDevOpsConnector::default();
    let scope = ConnectorScope {
        host: "dev.azure.com".to_owned(),
        account: None,
        repository: Some(std::env::var("AZURE_DEVOPS_TEST_REPOSITORY").expect("org/project/repo")),
    };
    let number = std::env::var("AZURE_DEVOPS_TEST_PR")
        .expect("PR number")
        .parse()
        .expect("numeric PR number");
    let now = || {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    };
    assert!(
        connector.identify(&scope, now()).is_complete(),
        "check the az login and repository access"
    );
    assert!(
        connector
            .list_projects(&scope, &ListChangedRequest::default(), now())
            .is_complete()
    );
    let first = complete(connector.read_pull_request_evidence(&scope, number, now()));
    assert_eq!(first.pull_request.state.as_deref(), Some("active"));
    eprintln!("Observed active pull request; push a revision, review it, then complete it.");
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(900) {
        std::thread::sleep(Duration::from_secs(15));
        let current = complete(connector.read_pull_request_evidence(&scope, number, now()));
        if current.pull_request.state.as_deref() == Some("completed") {
            assert!(
                current
                    .iterations
                    .iter()
                    .any(|i| !first.iterations.iter().any(|old| old.id == i.id))
            );
            assert!(current.threads.iter().any(|thread| thread.inline.is_some()));
            assert!(current.votes.iter().any(|vote| vote.vote != 0));
            assert!(
                !current.policies.is_empty()
                    && current
                        .policies
                        .iter()
                        .all(|policy| policy.origin == "host")
            );
            assert!(!current.builds.is_empty());
            return;
        }
    }
    panic!("did not observe the Azure DevOps pull request complete within 15 minutes");
}

#[test]
fn azure_devops_proposal_origin_maps_same_repo_fork_unknown_and_omits_projects() {
    let prs_url = format!(
        "{BASE}/_apis/git/repositories/R%C3%A9sum%C3%A9/pullrequests?api-version=7.1&searchCriteria.status=all&$top=100&$skip=0"
    );
    let projects_url = "https://dev.azure.com/acme/_apis/projects?api-version=7.1&$top=100";
    let mut connector = AzureDevOpsConnector::new(Rest(VecDeque::from([
        reply(
            prs_url,
            200,
            list(vec![
                // Same-repository PR (no forkSource)
                json!({
                    "pullRequestId": 1,
                    "title": "Internal PR",
                    "status": "active",
                    "repository": {"id": "repo-guid-1", "name": "Résumé"}
                }),
                // Cross-repository fork PR
                json!({
                    "pullRequestId": 2,
                    "title": "Fork PR",
                    "status": "active",
                    "repository": {"id": "repo-guid-1", "name": "Résumé"},
                    "forkSource": {
                        "repository": {
                            "id": "repo-guid-fork",
                            "name": "fork-repo",
                            "project": {"name": "ExternalProject"}
                        }
                    }
                }),
                // Same-repository via matching forkSource.repository.id (case-insensitive GUID)
                json!({
                    "pullRequestId": 3,
                    "title": "Same repo with forkSource",
                    "status": "active",
                    "repository": {"id": "repo-guid-1", "name": "Résumé"},
                    "forkSource": {
                        "repository": {"id": "REPO-GUID-1", "name": "Résumé"}
                    }
                }),
                // Explicit null forkSource fails closed to Unknown
                json!({
                    "pullRequestId": 4,
                    "title": "Null forkSource",
                    "status": "active",
                    "repository": {"id": "repo-guid-1", "name": "Résumé"},
                    "forkSource": null
                }),
                // Null forkSource.repository fails closed to Unknown
                json!({
                    "pullRequestId": 5,
                    "title": "Deleted fork repo",
                    "status": "active",
                    "repository": {"id": "repo-guid-1", "name": "Résumé"},
                    "forkSource": {"repository": null}
                }),
                // Missing target repository.id fails closed to Unknown
                json!({
                    "pullRequestId": 6,
                    "title": "Missing target repo id",
                    "status": "active"
                }),
            ]),
        ),
        reply(
            projects_url.to_owned(),
            200,
            list(vec![json!({
                "id": "proj-1",
                "name": "Project One",
                "state": "wellFormed"
            })]),
        ),
    ])));

    let page = complete(connector.list_changed(&scope(), &ListChangedRequest::default(), NOW));
    assert_eq!(page.records.len(), 6);

    assert_eq!(page.records[0].origin, Some(ProposalOrigin::SameRepository));
    assert!(!page.records[0].origin.as_ref().unwrap().is_untrusted());

    assert_eq!(
        page.records[1].origin,
        Some(ProposalOrigin::Fork {
            head_repository: Some("ExternalProject/fork-repo".to_owned()),
        })
    );
    assert!(page.records[1].origin.as_ref().unwrap().is_untrusted());

    assert_eq!(page.records[2].origin, Some(ProposalOrigin::SameRepository));
    assert_eq!(page.records[3].origin, Some(ProposalOrigin::Unknown));
    assert!(page.records[3].origin.as_ref().unwrap().is_untrusted());
    assert_eq!(page.records[4].origin, Some(ProposalOrigin::Unknown));
    assert!(page.records[4].origin.as_ref().unwrap().is_untrusted());
    assert_eq!(page.records[5].origin, Some(ProposalOrigin::Unknown));
    assert!(page.records[5].origin.as_ref().unwrap().is_untrusted());

    // Non-proposal project records must set origin to None and omit it from export JSON.
    let mut project_scope = scope();
    project_scope.repository = None;
    let projects =
        complete(connector.list_changed(&project_scope, &ListChangedRequest::default(), NOW));
    assert_eq!(projects.records.len(), 1);
    assert_eq!(projects.records[0].kind, "project");
    assert_eq!(projects.records[0].origin, None);
    assert!(
        projects.records[0].to_export_json()["summary"]
            .get("origin")
            .is_none(),
        "non-proposal records must omit summary.origin from export JSON"
    );
}
