use std::collections::VecDeque;

use forge_connect::contract::{CapabilityKind, CapabilitySupport, Connector, ConnectorScope};
use forge_connect::{
    CheckEntry, FetchOutcome, GitLabConnector, GitLabHttpResponse, GitLabHttpTransport,
    ListChangedRequest, ProposalOrigin, RecordRef, TransportError,
};
use forge_core::incident::{IncidentThresholds, should_close_incident, should_open_incident};
use forge_core::next_step::{ChangeState, NextStep, decide_next_step};
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, HostGateStatus, ObservedConclusion, ObservedRun, TrunkHealth,
    VerdictDecision, classify_trunk, judge_check,
};
use serde_json::{Value, json};

const NOW: i64 = 500;
const PROJECT: &str = "/projects/org%2Fteam%2Fsub%2Frepo";
const REPO: &str = "org/team/sub/repo";
const HOSTED: &str = "https://gitlab.com";
const LEGACY: &str = "http://git.internal:8080/gitlab";

struct Script<'a> {
    base: &'a str,
    steps: VecDeque<(String, GitLabHttpResponse)>,
}

impl<'a> Script<'a> {
    fn new(base: &'a str) -> Self {
        Self {
            base,
            steps: VecDeque::new(),
        }
    }

    fn response(&mut self, suffix: &str, status: u16, body: Value) {
        self.steps.push_back((
            if suffix.starts_with("/projects/") {
                suffix.to_owned()
            } else {
                format!("{PROJECT}{suffix}")
            },
            GitLabHttpResponse {
                status,
                body: body.to_string(),
                next_page: None,
                location: None,
            },
        ));
    }

    fn ok(&mut self, suffix: &str, body: Value) {
        self.response(suffix, 200, body);
    }

    fn page(&mut self, suffix: &str, body: Value) {
        self.ok(
            &format!(
                "{suffix}{}per_page=100&page=1",
                if suffix.contains('?') { '&' } else { '?' }
            ),
            body,
        );
    }

    fn project(&mut self, trains: Option<bool>) {
        let mut project = json!({"id":42,"path_with_namespace":REPO,"default_branch":"main"});
        if let Some(trains) = trains {
            project["merge_trains_enabled"] = json!(trains);
        }
        self.ok("", project);
    }

    fn merge_request(&mut self, head_pipeline: Value, versions: Value, pipelines: Value) {
        self.project(None);
        self.ok("/merge_requests/8", json!({
            "iid":8,"title":"Change","state":"opened","sha":"candidate","target_branch":"main",
            "updated_at":"2026-12-30T01:01:00Z","web_url":format!("{}/{REPO}/-/merge_requests/8", self.base),
            "head_pipeline":head_pipeline,
        }));
        self.page("/merge_requests/8/versions", versions);
        self.page("/merge_requests/8/discussions", json!([]));
        self.ok("/merge_requests/8/approvals", json!({"approvals_left":0}));
        self.page("/merge_requests/8/pipelines", pipelines);
    }

    fn change(&mut self, mr_state: &str, sha: &str, pipeline: &str, approved: bool) {
        self.project(None);
        self.ok(
            "/merge_requests/8",
            json!({
                "id":8000,"iid":8,"target_project_id":42,"source_project_id":43,"title":"Change","state":mr_state,
                "sha":sha,"target_branch":"main","updated_at":"2026-12-30T01:01:00Z",
                "web_url":format!("{}/{REPO}/-/merge_requests/8", self.base),
            }),
        );
        self.page(
            "/merge_requests/8/versions",
            json!([
                {"id":5,"head_commit_sha":sha},
                {"id":2,"head_commit_sha":"replaced","future_field":[null,true]},
            ]),
        );
        self.page("/merge_requests/8/discussions", json!([
            {"id":"inline","notes":[{"type":"DiffNote","position":{"new_path":"src/app.rs","new_line":10}}]},
            {"id":"general","notes":[{"type":null,"body":"General discussion"}]},
        ]));
        self.ok(
            "/merge_requests/8/approvals",
            json!({"approvals_left":if approved {0} else {1}}),
        );
        self.page(
            "/merge_requests/8/pipelines",
            json!([
                {"id":21,"project_id":43,"sha":sha,"status":pipeline},
                {"id":20,"project_id":42,"sha":"replaced","status":"failed"}
            ]),
        );
        self.page(
            "/projects/43/pipelines/21/jobs",
            json!([{"id":410,"name":"test","status":pipeline}]),
        );
        self.page(
            "/pipelines/20/jobs",
            json!([{"id":390,"name":"test","status":"failed"}]),
        );
    }

    fn trunk(&mut self, pipeline: &str) {
        self.project(None);
        self.ok(
            "/repository/branches/main",
            json!({"commit":{"id":"main-sha","committed_date":"2026-12-30T01:01:00Z"}}),
        );
        self.page(
            "/pipelines?sha=main-sha&ref=main",
            json!([{"id":30,"status":pipeline,"sha":"main-sha"}]),
        );
        self.page(
            "/pipelines/30/jobs",
            json!([{"id":440,"name":"test","status":pipeline}]),
        );
    }

    fn connector(self) -> GitLabConnector<Self> {
        let host = self.base;
        GitLabConnector::new(self, host, None).unwrap()
    }
}

impl GitLabHttpTransport for Script<'_> {
    fn get(&mut self, url: &str) -> Result<GitLabHttpResponse, TransportError> {
        let (path, response) = self
            .steps
            .pop_front()
            .unwrap_or_else(|| panic!("unexpected GET {url}"));
        assert_eq!(url, format!("{}/api/v4{path}", self.base));
        Ok(response)
    }
}

impl Drop for Script<'_> {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            assert!(self.steps.is_empty(), "unused HTTP steps: {:?}", self.steps);
        }
    }
}

fn scope(host: &str) -> ConnectorScope {
    ConnectorScope {
        host: host.into(),
        account: None,
        repository: Some(REPO.into()),
    }
}

fn complete<T: std::fmt::Debug>(outcome: FetchOutcome<T>) -> T {
    match outcome {
        FetchOutcome::Complete {
            value,
            fetched_at_ms: NOW,
        } => value,
        other => panic!("expected complete: {other:?}"),
    }
}

fn verdict(check: &CheckEntry) -> VerdictDecision {
    let conclusion = match check.conclusion.as_deref() {
        Some("SUCCESS") => ObservedConclusion::Success,
        Some("FAILURE") => ObservedConclusion::Failure,
        _ => ObservedConclusion::Other,
    };
    judge_check(&CheckJudgmentInput {
        observed: Some(ObservedRun {
            conclusion,
            trusted_reporter: true,
        }),
        evaluated: None,
        previous_verdict: None,
        declares_inputs: false,
        inputs_unchanged: false,
        change_edits_checker: false,
    })
}

fn change_state() -> ChangeState<'static> {
    ChangeState::EMPTY
}

#[test]
fn hosted_nested_project_open_to_merged() {
    let scope = scope("gitlab.com");
    let mut script = Script::new(HOSTED);
    script.project(Some(true));
    script.change("opened", "candidate", "running", false);
    script.change("opened", "candidate", "failed", false);
    script.trunk("failed");
    script.change("opened", "candidate", "success", true);
    let mut train = json!({
        "id":555,"status":"fresh","merge_request":{"iid":8},
        "pipeline":{"id":22},"created_at":"2026-12-30T01:02:00Z","merged_at":null,
    });
    script.project(Some(true));
    script.page("/merge_trains?scope=active", json!([train.clone()]));
    script.page("/merge_trains?scope=complete", json!([]));
    script.change("merged", "candidate", "success", true);
    script.trunk("success");
    train["status"] = json!("merged");
    train["merged_at"] = json!("2026-12-30T01:09:00Z");
    script.project(Some(true));
    script.ok("/merge_trains/merge_requests/8", train.clone());
    script.project(Some(true));
    script.page("/merge_trains?scope=active", json!([]));
    script.page("/merge_trains?scope=complete", json!([]));
    let mut gitlab = script.connector();

    let project = complete(gitlab.read_project(&scope, NOW));
    assert_eq!(project["path_with_namespace"], REPO);
    let running = complete(gitlab.read_merge_request(&scope, 8, NOW));
    assert_eq!(running.proposal.state, "opened");
    assert_eq!(running.proposal.head_oid.as_deref(), Some("candidate"));
    assert_eq!(running.proposal.revisions[0].oid, "replaced");
    assert_eq!(
        running.proposal.revisions[0].replaced_by.as_deref(),
        Some("candidate")
    );
    assert_eq!(running.versions[1]["future_field"], json!([null, true]));
    assert_eq!(
        running.discussions[0]["notes"][0]["position"]["new_line"],
        10
    );
    assert_eq!(
        running.discussions[1]["notes"][0]["body"],
        "General discussion"
    );
    assert_eq!(running.pipelines[0].jobs[0]["id"], 410);
    assert!(running.proposal.checks_complete);
    assert_eq!(
        verdict(&running.proposal.checks[0]).verdict,
        CheckVerdict::NotEvaluated
    );
    assert_eq!(decide_next_step(&change_state()).step, NextStep::Wait);

    let failed = complete(gitlab.read_merge_request(&scope, 8, NOW));
    assert_eq!(
        verdict(&failed.proposal.checks[1]).verdict,
        CheckVerdict::Fail
    );
    assert_eq!(failed.approvals.unwrap()["approvals_left"], 1);
    let trunk = complete(gitlab.read_trunk_tip(&scope, "main", NOW));
    let decision = verdict(&trunk.checks[1]);
    assert_eq!(
        classify_trunk(&[decision], HostGateStatus::Red).health,
        TrunkHealth::Broken
    );
    let incident_open = should_open_incident(
        decision.verdict == CheckVerdict::Fail,
        0,
        false,
        IncidentThresholds::DEFAULT,
    );
    assert!(incident_open);
    let advice = decide_next_step(&ChangeState {
        incident_open,
        ..change_state()
    });
    assert_eq!(advice.reason_code, "open_incident");

    let approved = complete(gitlab.read_merge_request(&scope, 8, NOW));
    assert_eq!(approved.approvals.unwrap()["approvals_left"], 0);
    let active = complete(gitlab.list_merge_trains(&scope, NOW));
    assert_eq!(active[0].attempt.pr_number, 8);
    assert_eq!(active[0].attempt.reason_raw, "fresh");
    assert_eq!(active[0].attempt.left_at, None);
    assert!(
        decide_next_step(&ChangeState {
            queued: true,
            ..change_state()
        })
        .do_not_push
    );

    let merged = complete(gitlab.read_merge_request(&scope, 8, NOW));
    assert_eq!(merged.proposal.state, "merged");
    let trunk = complete(gitlab.read_trunk_tip(&scope, "main", NOW));
    assert_eq!(
        classify_trunk(&[verdict(&trunk.checks[1])], HostGateStatus::Green).health,
        TrunkHealth::Working
    );
    assert!(should_close_incident(verdict(&trunk.checks[1]).verdict));
    let finished = complete(gitlab.read_merge_train(&scope, 8, NOW));
    assert_eq!(finished.raw_provider, train);
    assert_eq!(finished.attempt.batch_number, Some(555));
    assert_eq!(
        finished.attempt.left_at.as_deref(),
        Some("2026-12-30T01:09:00Z")
    );
    assert!(matches!(
        gitlab.list_merge_trains(&scope, NOW),
        FetchOutcome::Empty { .. }
    ));
}

#[test]
fn self_managed_missing_capabilities_do_not_hide_trunk_or_change_evidence() {
    for status in [403, 404, 405, 501] {
        let scope = scope(LEGACY);
        let mut script = Script::new(LEGACY);
        script.project(None);
        script.ok(
            "/merge_requests?scope=all&per_page=1&page=1",
            json!([{"iid":8}]),
        );
        script.response("/merge_requests/8/approvals", status, json!(null));
        script.ok("/merge_requests/8/discussions?per_page=1&page=1", json!([]));
        script.ok("/pipelines?per_page=1&page=1", json!([]));
        script.response(
            "/merge_trains?scope=active&per_page=1&page=1",
            status,
            json!(null),
        );
        script.project(None);
        script.response(
            "/merge_trains?scope=active&per_page=100&page=1",
            status,
            json!(null),
        );
        script.trunk("success");
        script.project(None);
        script.ok(
            "/merge_requests/8",
            json!({"id":80,"iid":8,"state":"opened","target_project_id":42}),
        );
        let mut gitlab = script.connector();

        let report = gitlab.capabilities(&scope);
        assert_eq!(report.scope, scope);
        for kind in [CapabilityKind::Reviews, CapabilityKind::MergeQueue] {
            let entry = report
                .entries
                .iter()
                .find(|entry| entry.capability == kind)
                .unwrap();
            assert_eq!(entry.support, CapabilitySupport::Unsupported);
            assert!(entry.reason.contains(&format!("HTTP {status}")));
        }
        assert!(matches!(gitlab.list_merge_trains(&scope, NOW),
            FetchOutcome::Denied { message, .. } if message.contains("merge trains API is unavailable")));
        let trunk = complete(gitlab.read_trunk_tip(&scope, "main", NOW));
        let change = complete(gitlab.read_one(
            &scope,
            &RecordRef {
                provider_id: "8".into(),
            },
            NOW,
        ));
        assert_eq!(change.state.as_deref(), Some("opened"));
        let next = decide_next_step(&ChangeState {
            data_missing_or_stale: !trunk.checks_complete,
            ..change_state()
        });
        assert_eq!(next.step, NextStep::Wait);
    }
}

#[test]
fn project_and_page_errors_are_not_deletions_or_empty_complete_pages() {
    let scope = scope(LEGACY);
    let mut script = Script::new(LEGACY);
    script.response("", 404, json!(null));
    script.project(None);
    script.response(
        "/merge_requests?scope=all&order_by=updated_at&sort=desc&per_page=100&page=1",
        429,
        json!(null),
    );
    script.project(Some(false));
    let mut gitlab = script.connector();
    assert!(matches!(
        gitlab.read_one(
            &scope,
            &RecordRef {
                provider_id: "8".into()
            },
            NOW
        ),
        FetchOutcome::Denied { .. }
    ));
    assert!(matches!(
        gitlab.list_changed(&scope, &ListChangedRequest::default(), NOW),
        FetchOutcome::RateLimited { .. }
    ));
    assert!(
        matches!(gitlab.list_merge_trains(&scope, NOW), FetchOutcome::Denied { message, .. } if message.contains("disabled"))
    );
    assert!(matches!(
        gitlab.identify(
            &ConnectorScope {
                host: "other.example".into(),
                ..scope
            },
            NOW
        ),
        FetchOutcome::Denied { .. }
    ));
}

#[test]
fn partial_jobs_and_unavailable_approvals_keep_successful_reads() {
    let scope = scope(LEGACY);
    let mut script = Script::new(LEGACY);
    script.project(None);
    script.ok("/merge_requests/8", json!({
        "iid":8,"title":"Change","state":"opened","sha":"candidate","target_branch":"main",
        "updated_at":"2026-12-30T01:01:00Z","web_url":format!("{LEGACY}/{REPO}/-/merge_requests/8"),
    }));
    script.page("/merge_requests/8/versions", json!([]));
    script.page("/merge_requests/8/discussions", json!([]));
    script.response("/merge_requests/8/approvals", 404, json!(null));
    script.page(
        "/merge_requests/8/pipelines",
        json!([{"id":21,"sha":"candidate","status":"success"}]),
    );
    script.page(
        "/pipelines/21/jobs",
        json!([{"id":410,"name":"test","status":"success"}]),
    );
    script.steps.back_mut().unwrap().1.next_page = Some("2".into());
    script.response("/pipelines/21/jobs?per_page=100&page=2", 429, json!(null));
    let mut gitlab = script.connector();
    let FetchOutcome::Partial { value, reason, .. } = gitlab.read_merge_request(&scope, 8, NOW)
    else {
        panic!("incomplete related evidence must stay partial");
    };
    assert!(reason.contains("approvals API is unavailable"));
    assert!(reason.contains("jobs: GitLab API returned HTTP 429"));
    assert_eq!(value.approvals, None);
    assert!(!value.proposal.checks_complete);
    assert_eq!(value.proposal.checks.len(), 2);
    assert_eq!(value.pipelines[0].jobs[0]["id"], 410);
}

#[test]
fn merge_result_head_pipeline_checks_are_included_even_when_absent_from_the_list() {
    let mut script = Script::new(HOSTED);
    script.merge_request(
        json!({"id":21,"project_id":42,"sha":"synthetic-merge","status":"failed"}),
        json!([{"id":1,"head_commit_sha":"candidate"}]),
        json!([{"id":22,"sha":"candidate","status":"success","source":"push"}]),
    );
    script.page("/pipelines/22/jobs", json!([]));
    script.page(
        "/pipelines/21/jobs",
        json!([{"id":41,"name":"merge check","status":"failed"}]),
    );
    let value = complete(
        script
            .connector()
            .read_merge_request(&scope(HOSTED), 8, NOW),
    );
    assert_eq!(value.proposal.head_oid.as_deref(), Some("candidate"));
    assert!(value.proposal.checks_complete);
    assert_eq!(value.proposal.checks[1].name, "merge check");
    assert_eq!(
        value.proposal.checks[1].conclusion.as_deref(),
        Some("FAILURE")
    );
    assert_eq!(value.proposal.revisions[0].checks, value.proposal.checks);
}

#[test]
fn newer_branch_pipeline_cannot_override_the_merge_request_pipeline() {
    for head in [
        json!({"id":21,"sha":"candidate","status":"failed"}),
        Value::Null,
    ] {
        let mut script = Script::new(HOSTED);
        script.merge_request(
            head.clone(),
            json!([]),
            json!([
                {"id":21,"sha":"candidate","status":"failed","source":if head.is_null() { "merge_request_event" } else { "push" }},
                {"id":22,"sha":"candidate","status":"success","source":"push"}
            ]),
        );
        script.page("/pipelines/21/jobs", json!([]));
        script.page("/pipelines/22/jobs", json!([]));
        let value = complete(
            script
                .connector()
                .read_merge_request(&scope(HOSTED), 8, NOW),
        );
        assert!(value.proposal.checks_complete);
        assert_eq!(
            value.proposal.checks[0].conclusion.as_deref(),
            Some("FAILURE")
        );
    }
}

#[test]
fn restored_head_is_the_only_current_revision() {
    let mut script = Script::new(HOSTED);
    script.merge_request(
        Value::Null,
        json!([
            {"id":4,"head_commit_sha":"candidate"},
            {"id":3,"head_commit_sha":"newer"},
            {"id":2,"head_commit_sha":"intermediate"},
            {"id":1,"head_commit_sha":"candidate"}
        ]),
        json!([]),
    );
    let value = complete(
        script
            .connector()
            .read_merge_request(&scope(HOSTED), 8, NOW),
    );
    let revisions: Vec<_> = value
        .proposal
        .revisions
        .iter()
        .map(|revision| (revision.oid.as_str(), revision.replaced_by.as_deref()))
        .collect();
    assert_eq!(
        revisions,
        [
            ("intermediate", Some("newer")),
            ("newer", Some("candidate")),
            ("candidate", None)
        ]
    );
}

#[test]
fn canonical_project_casing_does_not_indicate_a_move() {
    for (canonical, renamed, transferred) in [
        ("Org/Team/Sub/Repo", None, None),
        ("Org/Team/Sub/New", Some(REPO), None),
        ("Other/Team/Sub/Repo", None, Some(REPO)),
    ] {
        let mut script = Script::new(HOSTED);
        script.ok("", json!({"id":42,"path_with_namespace":canonical}));
        script.ok("/merge_requests/8", json!({"iid":8,"target_project_id":42}));
        let record = complete(script.connector().read_one(
            &scope(HOSTED),
            &RecordRef {
                provider_id: "8".into(),
            },
            NOW,
        ));
        assert_eq!(record.repository.as_deref(), Some(canonical));
        assert_eq!(record.renamed_from.as_deref(), renamed);
        assert_eq!(record.transferred_from.as_deref(), transferred);
    }
}

#[test]
fn gitlab_proposal_origin_maps_same_project_fork_and_unknown() {
    // 1. Cross-project fork via read_merge_request (ProposalRecord)
    let mut script = Script::new(HOSTED);
    script.change("opened", "candidate", "success", true);
    let fork_mr = complete(
        script
            .connector()
            .read_merge_request(&scope(HOSTED), 8, NOW),
    );
    assert_eq!(
        fork_mr.proposal.origin,
        ProposalOrigin::Fork {
            head_repository: None,
        }
    );
    assert!(fork_mr.proposal.origin.is_untrusted());

    // 2. Same-project MR falling back to project.id when target_project_id is omitted
    let mut script = Script::new(HOSTED);
    script.project(None);
    script.ok(
        "/merge_requests/9",
        json!({
            "iid": 9,
            "source_project_id": 42,
            "title": "Internal MR",
            "state": "opened",
            "sha": "abc",
            "target_branch": "main",
            "updated_at": "2027-01-01T00:00:00Z",
            "web_url": format!("{HOSTED}/{REPO}/-/merge_requests/9"),
        }),
    );
    script.page("/merge_requests/9/versions", json!([]));
    script.page("/merge_requests/9/discussions", json!([]));
    script.ok("/merge_requests/9/approvals", json!({"approvals_left": 0}));
    script.page("/merge_requests/9/pipelines", json!([]));
    let same_mr = complete(
        script
            .connector()
            .read_merge_request(&scope(HOSTED), 9, NOW),
    );
    assert_eq!(same_mr.proposal.origin, ProposalOrigin::SameRepository);
    assert!(!same_mr.proposal.origin.is_untrusted());

    // 3. Deleted/missing source_project_id fails closed to Unknown
    let mut script = Script::new(HOSTED);
    script.project(None);
    script.ok(
        "/merge_requests/10",
        json!({
            "iid": 10,
            "target_project_id": 42,
            "source_project_id": null,
            "title": "Deleted fork MR",
            "state": "opened",
            "sha": "def",
            "target_branch": "main",
            "updated_at": "2027-01-01T00:00:00Z",
            "web_url": format!("{HOSTED}/{REPO}/-/merge_requests/10"),
        }),
    );
    script.page("/merge_requests/10/versions", json!([]));
    script.page("/merge_requests/10/discussions", json!([]));
    script.ok("/merge_requests/10/approvals", json!({"approvals_left": 0}));
    script.page("/merge_requests/10/pipelines", json!([]));
    let deleted_fork_mr = complete(
        script
            .connector()
            .read_merge_request(&scope(HOSTED), 10, NOW),
    );
    assert_eq!(deleted_fork_mr.proposal.origin, ProposalOrigin::Unknown);
    assert!(deleted_fork_mr.proposal.origin.is_untrusted());

    // 4. Connector::list_changed preserves origin on ConnectorRecord and to_export_json
    let mut script = Script::new(HOSTED);
    script.project(None);
    script.page(
        "/merge_requests?scope=all&order_by=updated_at&sort=desc",
        json!([
            {"iid": 1, "target_project_id": 42, "source_project_id": 42, "title": "Same"},
            {"iid": 2, "target_project_id": 42, "source_project_id": 99, "title": "Fork"},
            {"iid": 3, "target_project_id": 42, "source_project_id": null, "title": "Deleted fork"}
        ]),
    );
    let page = complete(script.connector().list_changed(
        &scope(HOSTED),
        &ListChangedRequest::default(),
        NOW,
    ));
    assert_eq!(page.records.len(), 3);
    assert_eq!(page.records[0].origin, Some(ProposalOrigin::SameRepository));
    assert_eq!(
        page.records[1].origin,
        Some(ProposalOrigin::Fork {
            head_repository: None,
        })
    );
    assert_eq!(page.records[2].origin, Some(ProposalOrigin::Unknown));
    assert!(page.records[2].origin.as_ref().unwrap().is_untrusted());
    assert_eq!(
        page.records[1].to_export_json()["summary"]["origin"],
        json!({"kind": "fork", "head_repository": null, "untrusted": true})
    );
}
