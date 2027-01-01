use std::cell::Cell;
use std::collections::VecDeque;
use std::rc::Rc;

use forge_connect::azure_devops::{AzureDevOpsConnector, AzureHttpResponse, AzureHttpTransport};
use forge_connect::contract::{CapabilityEntry, CapabilitySupport, extend_unsupported_actions};
use forge_connect::fixture::{FixtureError, record_github_fixture, record_mergify_fixture};
use forge_connect::{
    ActionResult, CapabilityKind, CapabilityReport, ChangedPage, Connector, ConnectorAction,
    ConnectorError, ConnectorIdentity, ConnectorRecord, ConnectorRegistry, ConnectorScope,
    DEFAULT_MERGIFY_API_VERSION, FetchOutcome, GitHubConnector, GitLabConnector,
    GitLabHttpResponse, GitLabHttpTransport, GraphQlTransport, ListChangedRequest,
    MergifyConnector, MergifyHttpTransport, RateBudget, RecordRef, TransportError,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionKind, ActionTarget};
use serde_json::{Value, json};

const NOW: i64 = 1_000;
const REPO: &str = "example/old";

#[derive(Clone, Copy)]
enum Provider {
    GitHub,
    Mergify,
    AzureDevOps,
    GitLab,
}

struct Script {
    steps: VecDeque<(&'static str, Value)>,
    calls: Rc<Cell<usize>>,
}

impl Script {
    fn reply(&mut self, request: &str) -> String {
        let (expected, reply) = self.steps.pop_front().expect("unexpected transport call");
        assert!(
            request.contains(expected),
            "{request} must include {expected}"
        );
        self.calls.set(self.calls.get() + 1);
        reply.to_string()
    }
}

impl GraphQlTransport for Script {
    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        Ok(self.reply(query))
    }

    fn execute_for_host(&mut self, host: &str, query: &str) -> Result<String, TransportError> {
        assert_eq!(host, "github.example");
        self.execute(query)
    }
}

impl MergifyHttpTransport for Script {
    fn get(&mut self, url: &str, version: &str) -> Result<String, TransportError> {
        assert_eq!(
            url,
            "https://api.mergify.com/v1/repos/example/old/merge-queue/status"
        );
        assert_eq!(version, DEFAULT_MERGIFY_API_VERSION);
        Ok(self.reply(url))
    }
}

impl AzureHttpTransport for Script {
    fn get(&mut self, url: &str) -> Result<AzureHttpResponse, TransportError> {
        assert!(url.starts_with("https://dev.azure.com/example/"));
        let body = self.reply(url);
        let value: Value = serde_json::from_str(&body).unwrap();
        let status = match value["typeKey"].as_str() {
            Some("GitPullRequestNotFoundException") => 404,
            _ if value.is_null() => 204,
            _ if value["message"] == "unauthorized" => 401,
            _ if value["message"] == "provider denied" => 403,
            _ if value["message"] == "unknown repository" => 404,
            _ => 200,
        };
        Ok(AzureHttpResponse {
            status,
            body,
            continuation: None,
            retry_after_seconds: None,
        })
    }
}

impl GitLabHttpTransport for Script {
    fn get(&mut self, url: &str) -> Result<GitLabHttpResponse, TransportError> {
        let path = url.strip_prefix("https://gitlab.example/api/v4").unwrap();
        let response = if path == "/projects/example%2Fold"
            && self
                .steps
                .front()
                .is_none_or(|(expected, _)| *expected != path)
        {
            json!({"id": 17, "path_with_namespace": REPO, "merge_trains_enabled": false})
        } else {
            serde_json::from_str(&self.reply(path)).unwrap()
        };
        Ok(GitLabHttpResponse {
            status: response["http_status"].as_u64().unwrap_or(200) as u16,
            body: response.get("json").unwrap_or(&response).to_string(),
            next_page: response["next_page"].as_str().map(str::to_owned),
            location: response["location"].as_str().map(str::to_owned),
        })
    }
}

impl Provider {
    fn repo(self) -> &'static str {
        match self {
            Self::AzureDevOps => "example/team/old",
            _ => REPO,
        }
    }

    fn scope(self) -> ConnectorScope {
        ConnectorScope {
            host: match self {
                Self::GitHub => "github.example",
                Self::Mergify => "api.mergify.com",
                Self::AzureDevOps => "dev.azure.com",
                Self::GitLab => "gitlab.example",
            }
            .to_owned(),
            account: Some("ACCOUNT".to_owned()),
            repository: Some(self.repo().to_owned()),
        }
    }

    fn script(
        self,
        registry: &mut ConnectorRegistry,
        steps: Vec<(&'static str, Value)>,
    ) -> Rc<Cell<usize>> {
        let calls = Rc::new(Cell::new(0));
        let script = Script {
            steps: steps.into(),
            calls: calls.clone(),
        };
        match self {
            Self::GitHub => {
                registry.register(GitHubConnector::new(script, RateBudget::default_at(NOW)))
            }
            Self::Mergify => registry.register(MergifyConnector::with_transport(script)),
            Self::AzureDevOps => registry.register(AzureDevOpsConnector::new(script)),
            Self::GitLab => registry.register(
                GitLabConnector::new(script, "https://gitlab.example", self.scope().account)
                    .unwrap(),
            ),
        }
        .unwrap();
        calls
    }

    fn id(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::Mergify => "mergify",
            Self::AzureDevOps => "azure-devops",
            Self::GitLab => "gitlab",
        }
    }

    fn record(self) -> Value {
        let extra = json!({"nested": [null, 123, "value"]});
        match self {
            Self::GitHub => json!({
                "id":"123", "number":123, "title":"A change", "state":"future_state",
                "baseRefName":"main", "repository":{"id":"R1","nameWithOwner":REPO},
                "extra":extra, "checks":[{"conclusion":"future_conclusion"}]
            }),
            Self::Mergify => json!({
                "id":123, "status":{"code":"future_state", "detail":"unfamiliar"},
                "extra":extra, "checks":[{"conclusion":"future_conclusion"}]
            }),
            Self::AzureDevOps => json!({
                "pullRequestId":123, "status":"future_state", "title":"A change",
                "extra":extra, "checks":[{"conclusion":"future_conclusion"}]
            }),
            Self::GitLab => json!({
                "id":987, "iid":123, "title":"A change", "state":"future_state",
                "target_project_id":17,
                "extra":extra, "checks":[{"conclusion":"future_conclusion"}]
            }),
        }
    }

    fn list(self, nodes: Vec<Value>, cursor: Option<&str>) -> Value {
        match self {
            Self::GitHub => json!({"data": {
                "viewer":{"id":"ACCOUNT"},
                "repository":{"id":"R1","nameWithOwner":REPO,"pullRequests":{
                    "nodes": nodes, "pageInfo":{"hasNextPage":cursor.is_some(),"endCursor":cursor}
                }}
            }}),
            Self::Mergify => json!({"paused":false, "batches":nodes}),
            Self::AzureDevOps => json!({"count":nodes.len(), "value":nodes}),
            Self::GitLab => json!({"json":nodes, "next_page":cursor.unwrap_or("")}),
        }
    }

    fn read(self, node: Value, next_repo: &str) -> Value {
        match self {
            Self::GitHub => json!({"data": {
                "viewer":{"id":"ACCOUNT"},
                "repository":{"id":"R1","nameWithOwner":next_repo}, "node":node
            }}),
            Self::Mergify if node.is_null() => self.list(vec![], None),
            Self::Mergify => self.list(vec![node], None),
            Self::AzureDevOps => node,
            Self::GitLab if node.is_null() => json!({"http_status":404}),
            Self::GitLab => node,
        }
    }

    fn action(self) -> (ActionKind, &'static str) {
        match self {
            Self::GitHub => (
                ActionKind::AddLabel,
                "issues: write or pull requests: write",
            ),
            Self::Mergify => (ActionKind::PauseQueue, "merge_queue_pause: write"),
            Self::AzureDevOps => (ActionKind::PauseQueue, ""),
            Self::GitLab => (ActionKind::AddLabel, ""),
        }
    }

    fn list_request(self) -> &'static str {
        match self {
            Self::GitHub => "pullRequests(first:50",
            Self::Mergify => "merge-queue/status",
            Self::AzureDevOps => "pullrequests?api-version=7.1&searchCriteria.status=all",
            Self::GitLab => "merge_requests?scope=all&order_by=updated_at",
        }
    }
}

fn complete<T>(outcome: FetchOutcome<T>) -> T {
    match outcome {
        FetchOutcome::Complete {
            value,
            fetched_at_ms: NOW,
        } => value,
        other => panic!("expected complete at {NOW}, got {}", other.kind()),
    }
}

fn action(kind: ActionKind) -> ConnectorAction {
    ConnectorAction {
        account: "ACCOUNT".to_owned(),
        target: ActionTarget {
            repository: REPO.to_owned(),
            subject: "123".to_owned(),
        },
        expected_revision: "HEAD123".to_owned(),
        effect: "requested effect".to_owned(),
        cost: "one write".to_owned(),
        action_class: kind.class(),
        action_kind: kind,
        idempotency_key: "request-123".to_owned(),
    }
}

fn run_contract(provider: Provider) {
    let scope = provider.scope();
    let id = provider.id();
    let record = provider.record();
    let target = RecordRef {
        provider_id: "123".to_owned(),
    };
    let request = ListChangedRequest::default();
    let list = provider.list_request();
    let mut registry = ConnectorRegistry::default();
    let (identify_request, identify_response, identity, read, denied) = match provider {
        Provider::GitHub => (
            "viewer { id databaseId login }",
            json!({"data":{"viewer":{"id":"ACCOUNT","login":"example","extra":42}}}),
            "ACCOUNT",
            "node(id:\"123\")",
            json!({"errors":[{"type":"FORBIDDEN","message":"provider denied"}]}),
        ),
        Provider::Mergify => (
            list,
            provider.list(vec![], None),
            REPO,
            list,
            json!({"message":"provider denied"}),
        ),
        Provider::AzureDevOps => (
            "/_apis/connectionData?",
            json!({"authenticatedUser":{"id":"ACCOUNT","providerDisplayName":"Example","extra":42}}),
            "ACCOUNT",
            "/pullrequests/123?",
            json!({"message":"provider denied"}),
        ),
        Provider::GitLab => (
            "/user",
            json!({"id":87,"username":"example","extra":42}),
            "87",
            "/merge_requests/123",
            json!({"http_status":403}),
        ),
    };
    let mut steps = vec![(identify_request, identify_response.clone())];
    let expected_cursor = match provider {
        Provider::GitHub => Some("next"),
        Provider::Mergify => None,
        Provider::AzureDevOps => Some("100"),
        Provider::GitLab => Some("2"),
    };
    let has_pages = expected_cursor.is_some();
    let mut first_page = vec![record.clone()];
    if matches!(provider, Provider::AzureDevOps) {
        first_page.extend((1..100).map(|number| json!({"pullRequestId":number})));
    }
    steps.push((list, provider.list(first_page, expected_cursor)));
    if has_pages {
        let mut next_record = record.clone();
        let next_request = match provider {
            Provider::AzureDevOps => {
                next_record["pullRequestId"] = json!(456);
                "$skip=100"
            }
            Provider::GitLab => {
                next_record["id"] = json!("456");
                next_record["iid"] = json!(456);
                "&page=2"
            }
            _ => {
                next_record["id"] = json!("456");
                "after:\"next\""
            }
        };
        steps.push((next_request, provider.list(vec![next_record], None)));
    }
    steps.extend([
        (list, provider.list(vec![], None)),
        (list, provider.list(vec![record.clone(), Value::Null], None)),
        (read, provider.read(record.clone(), provider.repo())),
        (read, provider.read(Value::Null, provider.repo())),
    ]);
    if matches!(provider, Provider::GitLab) {
        steps.push(("/merge_requests?per_page=1", provider.list(vec![], None)));
    }
    steps.push((list, denied));
    if matches!(provider, Provider::AzureDevOps) {
        for _ in 0..2 {
            steps.push((
                "/_apis/git/repositories/old?api-version=7.1",
                json!({"id":"repo-1","name":"old"}),
            ));
        }
    }
    if matches!(provider, Provider::GitLab) {
        for _ in 0..2 {
            steps.extend([
                (
                    "/merge_requests?scope=all&per_page=1",
                    provider.list(vec![], None),
                ),
                ("/pipelines?per_page=1", provider.list(vec![], None)),
            ]);
        }
    }
    let expected_calls = steps.len();
    let calls = provider.script(&mut registry, steps);

    let observed = complete(registry.identify(id, &scope, NOW).unwrap());
    assert_eq!(observed.provider_id, identity);
    assert_eq!(
        observed.raw_provider,
        match provider {
            Provider::GitHub => identify_response["data"]["viewer"].clone(),
            Provider::AzureDevOps => identify_response["authenticatedUser"].clone(),
            Provider::Mergify | Provider::GitLab => identify_response,
        }
    );

    let page = complete(registry.list_changed(id, &scope, &request, NOW).unwrap());
    assert_eq!(page.complete, !has_pages);
    assert_eq!(page.next_cursor.as_deref(), expected_cursor);
    assert_eq!(page.records[0].state.as_deref(), Some("future_state"));
    assert_eq!(page.records[0].to_export_json()["raw_provider"], record);
    assert_eq!(
        page.records[0].to_export_json()["raw_provider"]["checks"][0]["conclusion"],
        "future_conclusion"
    );
    assert_eq!(
        page.records[0].to_export_json()["summary"]["provider_id"],
        "123"
    );
    let cursor = ListChangedRequest {
        cursor: Some(expected_cursor.unwrap_or("next").to_owned()),
    };
    let continuation = registry.list_changed(id, &scope, &cursor, NOW).unwrap();
    if has_pages {
        let page = complete(continuation);
        assert!(page.complete);
        assert_eq!(page.next_cursor, None);
        assert_eq!(page.records[0].provider_id, "456");
    } else {
        assert!(matches!(continuation, FetchOutcome::Denied { .. }));
    }

    let empty = complete(registry.list_changed(id, &scope, &request, NOW).unwrap());
    assert_eq!(
        empty,
        ChangedPage {
            records: vec![],
            complete: true,
            next_cursor: None
        }
    );
    let FetchOutcome::Partial { value: partial, .. } =
        registry.list_changed(id, &scope, &request, NOW).unwrap()
    else {
        panic!("an invalid row cannot turn into a complete list");
    };
    assert!(!partial.complete);
    assert_eq!(partial.records[0].raw_provider, record);
    let observed = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
    assert_eq!(observed.raw_provider, record);
    assert_eq!(observed.repository.as_deref(), Some(provider.repo()));
    assert_eq!(observed.renamed_from, None);
    assert_eq!(observed.transferred_from, None);
    let missing = registry.read_one(id, &scope, &target, NOW).unwrap();
    if matches!(provider, Provider::GitLab) {
        assert!(
            matches!(missing, FetchOutcome::Deleted { target, fetched_at_ms: NOW, .. } if target == "123")
        );
    } else {
        assert!(matches!(
            missing,
            FetchOutcome::Empty { fetched_at_ms: NOW }
        ));
    }
    let expected_message = match provider {
        Provider::AzureDevOps => "Azure DevOps API returned HTTP 403",
        Provider::GitLab => "GitLab API returned HTTP 403",
        _ => "provider denied",
    };
    assert!(
        matches!(registry.list_changed(id, &scope, &request, NOW).unwrap(), FetchOutcome::Denied { message, .. } if message == expected_message)
    );

    let (kind, permission) = provider.action();
    let mut action = action(kind);
    action.target.repository = provider.repo().to_owned();
    let report = registry.capabilities(id, &scope).unwrap();
    assert_eq!(report.scope, scope);
    assert_complete_capability_report(&report);
    let denial = report.preflight_action(&action).unwrap_err();
    if matches!(provider, Provider::AzureDevOps) {
        assert!(denial.missing_permissions.is_empty());
        assert!(denial.reason.contains("no native merge queue"));
    } else if matches!(provider, Provider::GitLab) {
        let queue = report
            .entries
            .iter()
            .find(|entry| entry.capability == CapabilityKind::MergeQueue)
            .unwrap();
        assert_eq!(queue.support, CapabilitySupport::Unsupported);
        assert!(queue.reason.contains("disabled"));
        assert!(denial.missing_permissions.is_empty());
        assert!(denial.reason.contains("does not dispatch writes"));
    } else {
        assert_eq!(denial.missing_permissions, [permission]);
    }
    assert_eq!(
        registry.act(id, &scope, &action),
        Ok(ActionResult::Denied(denial))
    );
    assert_eq!(calls.get(), expected_calls);
    run_repository_lifecycle(provider);
}

#[test]
fn github_contract() {
    run_contract(Provider::GitHub);
}

#[test]
fn mergify_contract() {
    run_contract(Provider::Mergify);
}

#[test]
fn azure_devops_contract() {
    run_contract(Provider::AzureDevOps);
}

#[test]
fn gitlab_contract() {
    run_contract(Provider::GitLab);
}

#[test]
fn recorded_fixtures_are_cleaned_and_replayable_by_both_providers() {
    for provider in [Provider::GitHub, Provider::Mergify] {
        let mut record = provider.record();
        record["private"] = json!({
            "Authorization":"Bearer synthetic",
            "email":"example@example.test",
        });
        let mut script = Script {
            steps: [(
                provider.list_request(),
                provider.list(vec![record.clone()], None),
            )]
            .into(),
            calls: Rc::new(Cell::new(0)),
        };
        let scope = provider.scope();
        let request = ListChangedRequest::default();
        let cleaned = match provider {
            Provider::GitHub => record_github_fixture(&mut script, &scope, &request),
            Provider::Mergify => record_mergify_fixture(&mut script, &scope),
            Provider::AzureDevOps => unreachable!("Azure DevOps uses REST response fixtures"),
            Provider::GitLab => unreachable!("no GitLab fixture recorder"),
        }
        .unwrap();
        let mut registry = ConnectorRegistry::default();
        provider.script(&mut registry, vec![(provider.list_request(), cleaned)]);
        let page = complete(
            registry
                .list_changed(provider.id(), &scope, &request, NOW)
                .unwrap(),
        );
        record["private"] = json!({"Authorization":"[REDACTED]","email":"[REDACTED]"});
        assert_eq!(page.records[0].to_export_json()["raw_provider"], record);
    }
}

#[test]
fn github_fixture_replays_under_its_numeric_profile_account() {
    let provider = Provider::GitHub;
    let record = provider.record();
    let request = ListChangedRequest::default();
    let mut scope = provider.scope();
    scope.account = Some("42".to_owned());
    let mut response = provider.list(vec![record.clone()], None);
    response["data"]["viewer"] = json!({"id": "NODE_ID", "databaseId": 42});
    let mut transport = Script {
        steps: [("viewer { id databaseId login }", response.clone())].into(),
        calls: Rc::new(Cell::new(0)),
    };
    let fixture = record_github_fixture(&mut transport, &scope, &request).unwrap();
    assert_eq!(fixture, response);

    let mut registry = ConnectorRegistry::default();
    provider.script(
        &mut registry,
        vec![
            (provider.list_request(), fixture.clone()),
            (provider.list_request(), fixture),
        ],
    );
    let page = complete(
        registry
            .list_changed(provider.id(), &scope, &request, NOW)
            .unwrap(),
    );
    assert_eq!(page.records[0].to_export_json()["raw_provider"], record);

    scope.account = Some("43".to_owned());
    assert!(matches!(
        registry.list_changed(provider.id(), &scope, &request, NOW).unwrap(),
        FetchOutcome::Denied { message, .. } if message.contains("does not match")
    ));
}

#[test]
fn fixture_recording_rejects_invalid_scopes_and_invalid_provider_responses() {
    for provider in [Provider::GitHub, Provider::Mergify] {
        let mut script = Script {
            steps: [(provider.list_request(), Value::Null)].into(),
            calls: Rc::new(Cell::new(0)),
        };
        let mut scope = provider.scope();
        scope.repository = Some("example/invalid/repository".to_owned());
        let record = |script: &mut Script, scope: &ConnectorScope| match provider {
            Provider::GitHub => {
                record_github_fixture(script, scope, &ListChangedRequest::default())
            }
            Provider::Mergify => record_mergify_fixture(script, scope),
            Provider::AzureDevOps => unreachable!("Azure DevOps uses REST response fixtures"),
            Provider::GitLab => unreachable!("no GitLab fixture recorder"),
        };
        assert!(matches!(
            record(&mut script, &scope),
            Err(FixtureError::InvalidScope(_))
        ));
        assert_eq!(script.calls.get(), 0);
        assert_eq!(
            record(&mut script, &provider.scope()),
            Err(FixtureError::InvalidResponse)
        );
    }
}

fn run_repository_lifecycle(provider: Provider) {
    let mut registry = ConnectorRegistry::default();
    let target = RecordRef {
        provider_id: "123".to_owned(),
    };
    let scope = provider.scope();
    let id = provider.id();
    if matches!(provider, Provider::AzureDevOps) {
        provider.script(
            &mut registry,
            vec![
                (
                    "/pullrequests/123?",
                    json!({"message":"unknown repository"}),
                ),
                (
                    "/pullrequests/123?",
                    json!({"typeKey":"GitPullRequestNotFoundException"}),
                ),
            ],
        );
        assert!(matches!(
            registry.read_one(id, &scope, &target, NOW).unwrap(),
            FetchOutcome::Denied { .. }
        ));
        assert!(matches!(
            registry.read_one(id, &scope, &target, NOW).unwrap(),
            FetchOutcome::Deleted { target, .. } if target == "123"
        ));
        return;
    }
    if matches!(provider, Provider::GitLab) {
        let record = provider.record();
        let mut steps = Vec::new();
        for canonical in ["example/new", "destination/new"] {
            steps.extend([
                (
                    "/projects/example%2Fold",
                    json!({
                        "http_status":301, "location":"https://gitlab.example/api/v4/projects/17"
                    }),
                ),
                (
                    "/projects/17",
                    json!({"id":17,"path_with_namespace":canonical}),
                ),
                ("/projects/17/merge_requests/123", record.clone()),
            ]);
        }
        steps.extend([
            ("/merge_requests/123", json!({"http_status":404})),
            ("/merge_requests?per_page=1", provider.list(vec![], None)),
        ]);
        provider.script(&mut registry, steps);
        let renamed = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
        assert_eq!(renamed.renamed_from.as_deref(), Some(REPO));
        assert_eq!(renamed.transferred_from, None);
        assert_eq!(renamed.raw_provider, record);
        let transferred = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
        assert_eq!(transferred.transferred_from.as_deref(), Some(REPO));
        assert_eq!(transferred.renamed_from, None);
        assert_eq!(transferred.raw_provider, record);
        assert!(matches!(
            registry.read_one(id, &scope, &target, NOW).unwrap(),
            FetchOutcome::Deleted { target, fetched_at_ms: NOW, .. } if target == "123"
        ));
        return;
    }
    if matches!(provider, Provider::Mergify) {
        let mut renamed = provider.record();
        renamed["renamed_from"] = json!("other/name");
        let mut transferred = provider.record();
        transferred["transferred_from"] = json!("other/name");
        let list = provider.list_request();
        provider.script(
            &mut registry,
            vec![
                (list, provider.read(renamed.clone(), REPO)),
                (list, provider.read(transferred.clone(), REPO)),
                (list, provider.read(Value::Null, REPO)),
            ],
        );
        // Live queue snapshots do not attest to repository moves or deletions.
        let record = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
        assert_eq!(record.renamed_from, None);
        assert_eq!(record.to_export_json()["raw_provider"], renamed);
        let record = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
        assert_eq!(record.transferred_from, None);
        assert_eq!(record.to_export_json()["raw_provider"], transferred);
        assert!(matches!(
            registry.read_one(id, &scope, &target, NOW).unwrap(),
            FetchOutcome::Empty { fetched_at_ms: NOW }
        ));
        return;
    }
    let mut renamed = provider.record();
    renamed["repository"]["nameWithOwner"] = json!("example/new");
    let mut transferred = renamed.clone();
    transferred["repository"]["nameWithOwner"] = json!("destination/new");
    let node_query = "node(id:\"123\")";
    provider.script(&mut registry, vec![
        (node_query, provider.read(renamed.clone(), "example/new")),
        (node_query, provider.read(transferred.clone(), "destination/new")),
        (node_query, json!({
            "data":{"node":null,"viewer":{"id":"ACCOUNT"},"repository":{"id":"R1","nameWithOwner":REPO}},
            "errors":[{"type":"NOT_FOUND","message":"pull request was deleted","path":["node"]}]
        })),
    ]);
    let observed = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
    assert_eq!(observed.renamed_from.as_deref(), Some(REPO));
    assert_eq!(observed.transferred_from, None);
    assert_eq!(observed.raw_provider, renamed);
    let observed = complete(registry.read_one(id, &scope, &target, NOW).unwrap());
    assert_eq!(observed.transferred_from.as_deref(), Some(REPO));
    assert_eq!(observed.renamed_from, None);
    assert_eq!(observed.raw_provider, transferred);
    assert!(matches!(
        registry.read_one(id, &scope, &target, NOW).unwrap(),
        FetchOutcome::Deleted { target, fetched_at_ms: NOW, .. } if target == "123"
    ));
}

#[test]
fn github_missing_repository_does_not_confirm_pull_request_deletion() {
    let provider = Provider::GitHub;
    let mut registry = ConnectorRegistry::default();
    let data = json!({"viewer":{"id":"ACCOUNT"},"repository":null,"node":null});
    let not_found = json!({
        "data": data,
        "errors":[{"type":"NOT_FOUND","message":"repository not found","path":["repository"]}],
    });
    let read = "node(id:\"123\")";
    provider.script(
        &mut registry,
        vec![
            (read, not_found.clone()),
            (read, json!({"data":data})),
            (provider.list_request(), not_found),
        ],
    );
    let scope = provider.scope();
    let target = RecordRef {
        provider_id: "123".to_owned(),
    };
    for _ in 0..2 {
        assert!(matches!(
            registry.read_one(provider.id(), &scope, &target, NOW).unwrap(),
            FetchOutcome::Denied { message, .. } if message.contains("scoped repository")
        ));
    }
    assert!(matches!(
        registry.list_changed(provider.id(), &scope, &ListChangedRequest::default(), NOW).unwrap(),
        FetchOutcome::Deleted { target, .. } if target == REPO
    ));
}

#[test]
fn github_does_not_return_records_outside_the_selected_scope() {
    let provider = Provider::GitHub;
    let mut response = provider.list(vec![provider.record()], None);
    response["data"]["viewer"]["id"] = json!("SOMEONE-ELSE");
    let mut registry = ConnectorRegistry::default();
    let mut elsewhere = provider.record();
    elsewhere["repository"] = json!({"id":"OTHER", "nameWithOwner":"everyone/else"});
    provider.script(
        &mut registry,
        vec![
            (provider.list_request(), response),
            ("node(id:\"123\")", provider.read(elsewhere, REPO)),
        ],
    );
    assert!(matches!(
        registry.list_changed(provider.id(), &provider.scope(), &ListChangedRequest::default(), NOW).unwrap(),
        FetchOutcome::Denied { message, .. } if message.contains("does not match")
    ));
    assert!(matches!(
        registry.read_one(provider.id(), &provider.scope(), &RecordRef { provider_id: "123".to_owned() }, NOW).unwrap(),
        FetchOutcome::Denied { message, .. } if message.contains("scoped repository")
    ));
}

#[test]
fn github_contract_and_recorder_honor_the_bound_profile_account_and_repository() {
    struct BoundScript {
        account: AccountId,
        reads: Script,
        remaining_authorizations: Cell<usize>,
    }

    impl GraphQlTransport for BoundScript {
        fn account_id(&self) -> Option<&AccountId> {
            Some(&self.account)
        }

        fn authorize_repository(&self, owner: &str, repo: &str) -> Result<(), TransportError> {
            assert_eq!((owner, repo), ("example", "old"));
            let remaining = self.remaining_authorizations.get();
            if remaining == 0 {
                return Err(TransportError::Failed(
                    "repository binding changed".to_owned(),
                ));
            }
            self.remaining_authorizations.set(remaining - 1);
            Ok(())
        }

        fn execute(&mut self, query: &str) -> Result<String, TransportError> {
            self.reads.execute(query)
        }
    }

    let provider = Provider::GitHub;
    let mut scope = provider.scope();
    let calls = Rc::new(Cell::new(0));
    let mut transport = BoundScript {
        account: AccountId::new("github", &scope.host, "42").unwrap(),
        reads: Script {
            steps: [
                (provider.list_request(), provider.list(vec![], None)),
                (provider.list_request(), provider.list(vec![], None)),
            ]
            .into(),
            calls: calls.clone(),
        },
        remaining_authorizations: Cell::new(3),
    };
    let request = ListChangedRequest::default();
    assert_eq!(
        record_github_fixture(&mut transport, &scope, &request),
        Err(FixtureError::Transport("GitHub"))
    );
    assert_eq!(calls.get(), 0);
    scope.account = Some("42".to_owned());
    assert!(record_github_fixture(&mut transport, &scope, &request).is_ok());
    assert_eq!(calls.get(), 1);
    let mut github = GitHubConnector::new(transport, RateBudget::default_at(NOW));
    assert!(
        matches!(github.list_changed(&scope, &request, NOW), FetchOutcome::Denied { message, .. } if message == "repository binding changed")
    );
    assert_eq!(calls.get(), 2);
}

struct Broken {
    invalid: bool,
}

impl Connector for Broken {
    fn id(&self) -> &str {
        if self.invalid { "invalid" } else { "panic" }
    }

    fn identify(
        &mut self,
        _scope: &ConnectorScope,
        _now_ms: i64,
    ) -> FetchOutcome<ConnectorIdentity> {
        assert!(self.invalid, "connector panic");
        FetchOutcome::Complete {
            value: ConnectorIdentity {
                provider_id: String::new(),
                name: None,
                raw_provider: Value::Null,
            },
            fetched_at_ms: NOW,
        }
    }

    fn list_changed(
        &mut self,
        _scope: &ConnectorScope,
        _request: &ListChangedRequest,
        _now_ms: i64,
    ) -> FetchOutcome<ChangedPage> {
        assert!(self.invalid, "connector panic");
        FetchOutcome::Complete {
            value: ChangedPage {
                records: vec![],
                complete: true,
                next_cursor: Some("loop".to_owned()),
            },
            fetched_at_ms: NOW,
        }
    }

    fn read_one(
        &mut self,
        _scope: &ConnectorScope,
        _target: &RecordRef,
        _now_ms: i64,
    ) -> FetchOutcome<ConnectorRecord> {
        assert!(self.invalid, "connector panic");
        let mut value = ConnectorRecord {
            provider_id: "123".to_owned(),
            kind: "change".to_owned(),
            number: None,
            title: None,
            state: None,
            url: None,
            updated_at: None,
            repository: Some(REPO.to_owned()),
            renamed_from: None,
            transferred_from: None,
            raw_provider: json!({"id":"123"}),
        };
        value.raw_provider = json!("not an object");
        FetchOutcome::Complete {
            value,
            fetched_at_ms: NOW,
        }
    }

    fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
        assert!(
            self.invalid || scope.host == "github.example",
            "connector panic"
        );
        let mut entries: Vec<CapabilityEntry> = CapabilityKind::CORE
            .into_iter()
            .chain([CapabilityKind::Act(ActionKind::AddLabel)])
            .map(|capability| CapabilityEntry {
                capability,
                support: CapabilitySupport::Native,
                reason: "test capability".to_owned(),
                missing_permissions: vec![],
            })
            .collect();
        extend_unsupported_actions(&mut entries, "test capability");
        CapabilityReport {
            scope: scope.clone(),
            entries,
        }
    }

    fn act(&mut self, _scope: &ConnectorScope, _action: &ConnectorAction) -> ActionResult {
        assert!(self.invalid, "connector panic");
        ActionResult::Confirmed {
            provider_confirmation: String::new(),
        }
    }
}

#[test]
fn isolated_connector_errors_do_not_interrupt_other_connectors() {
    run_isolation(Provider::Mergify);
    run_isolation(Provider::GitLab);
}

fn run_isolation(provider: Provider) {
    let mut registry = ConnectorRegistry::default();
    let calls = provider.script(
        &mut registry,
        vec![(provider.list_request(), provider.list(vec![], None))],
    );
    let scope = Provider::GitHub.scope();
    let request = ListChangedRequest::default();
    let target = RecordRef {
        provider_id: "123".to_owned(),
    };
    let action = action(ActionKind::AddLabel);
    for (id, invalid) in [("panic", false), ("invalid", true)] {
        registry.register(Broken { invalid }).unwrap();
        let error = |operation| {
            if invalid {
                ConnectorError::InvalidOutput { operation }
            } else {
                ConnectorError::Panicked { operation }
            }
        };
        assert_eq!(registry.identify(id, &scope, NOW), Err(error("identify")));
        assert_eq!(
            registry.list_changed(id, &scope, &request, NOW),
            Err(error("list_changed"))
        );
        assert_eq!(
            registry.read_one(id, &scope, &target, NOW),
            Err(error("read_one"))
        );
        assert_eq!(registry.act(id, &scope, &action), Err(error("act")));
    }
    assert_eq!(
        registry.capabilities("panic", &provider.scope()),
        Err(ConnectorError::Panicked {
            operation: "capabilities"
        })
    );
    registry.disable(provider.id()).unwrap();
    assert!(!registry.is_enabled(provider.id()));
    assert_eq!(
        registry.list_changed(provider.id(), &provider.scope(), &request, NOW),
        Err(ConnectorError::Disabled(provider.id().to_owned()))
    );
    assert!(registry.is_enabled("invalid"));
    assert_eq!(calls.get(), 0);
    registry.enable(provider.id()).unwrap();
    assert!(
        complete(
            registry
                .list_changed(provider.id(), &provider.scope(), &request, NOW)
                .unwrap()
        )
        .complete
    );
    assert_eq!(calls.get(), 1);
}

fn assert_complete_capability_report(report: &CapabilityReport) {
    assert_eq!(
        report.entries.len(),
        CapabilityKind::CORE.len() + ActionKind::ALL_CONTROLLED.len()
    );
    for required in CapabilityKind::CORE {
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.capability == required),
            "missing core capability {required:?}"
        );
    }
    for action_kind in ActionKind::ALL_CONTROLLED {
        assert!(
            report
                .entries
                .iter()
                .any(|entry| entry.capability == CapabilityKind::Act(action_kind)),
            "missing action capability {action_kind:?}"
        );
    }
}

fn capability_entry(report: &CapabilityReport, capability: CapabilityKind) -> &CapabilityEntry {
    report
        .entries
        .iter()
        .find(|entry| entry.capability == capability)
        .unwrap_or_else(|| panic!("missing capability {capability:?}"))
}

#[test]
fn registry_rejects_incomplete_or_duplicate_capability_reports() {
    struct CustomCapabilities {
        id: &'static str,
        entries: Vec<CapabilityEntry>,
    }

    impl Connector for CustomCapabilities {
        fn id(&self) -> &str {
            self.id
        }

        fn identify(
            &mut self,
            _scope: &ConnectorScope,
            _now_ms: i64,
        ) -> FetchOutcome<ConnectorIdentity> {
            unreachable!()
        }

        fn list_changed(
            &mut self,
            _scope: &ConnectorScope,
            _request: &ListChangedRequest,
            _now_ms: i64,
        ) -> FetchOutcome<ChangedPage> {
            unreachable!()
        }

        fn read_one(
            &mut self,
            _scope: &ConnectorScope,
            _target: &RecordRef,
            _now_ms: i64,
        ) -> FetchOutcome<ConnectorRecord> {
            unreachable!()
        }

        fn capabilities(&mut self, scope: &ConnectorScope) -> CapabilityReport {
            CapabilityReport {
                scope: scope.clone(),
                entries: self.entries.clone(),
            }
        }

        fn act(&mut self, _scope: &ConnectorScope, _action: &ConnectorAction) -> ActionResult {
            unreachable!()
        }
    }

    let complete_entries = || {
        let mut entries: Vec<CapabilityEntry> = CapabilityKind::CORE
            .into_iter()
            .map(|capability| CapabilityEntry {
                capability,
                support: CapabilitySupport::Native,
                reason: "supported".to_owned(),
                missing_permissions: vec![],
            })
            .collect();
        extend_unsupported_actions(&mut entries, "unsupported");
        entries
    };

    let mut missing_core = complete_entries();
    missing_core.retain(|entry| entry.capability != CapabilityKind::Checks);

    let mut missing_action = complete_entries();
    missing_action.retain(|entry| entry.capability != CapabilityKind::Act(ActionKind::DispatchJob));

    let mut duplicate_entry = complete_entries();
    duplicate_entry.push(duplicate_entry[0].clone());

    let mut registry = ConnectorRegistry::default();
    let scope = Provider::GitHub.scope();
    for (id, entries) in [
        ("missing-core", missing_core),
        ("missing-action", missing_action),
        ("duplicate-entry", duplicate_entry),
    ] {
        registry
            .register(CustomCapabilities { id, entries })
            .unwrap();
        assert_eq!(
            registry.capabilities(id, &scope),
            Err(ConnectorError::InvalidOutput {
                operation: "capabilities",
            })
        );
    }
}

#[test]
fn gitlab_capabilities_empty_mr_project_and_missing_permissions() {
    let scope = Provider::GitLab.scope();
    let mut registry = ConnectorRegistry::default();
    Provider::GitLab.script(
        &mut registry,
        vec![
            (
                "/merge_requests?scope=all&per_page=1",
                Provider::GitLab.list(vec![], None),
            ),
            ("/pipelines?per_page=1", Provider::GitLab.list(vec![], None)),
        ],
    );
    let report = registry
        .capabilities(Provider::GitLab.id(), &scope)
        .unwrap();
    assert_complete_capability_report(&report);
    for kind in [
        CapabilityKind::ReadChanges,
        CapabilityKind::Reviews,
        CapabilityKind::InlineComments,
        CapabilityKind::Checks,
    ] {
        let entry = capability_entry(&report, kind);
        assert_eq!(entry.support, CapabilitySupport::Native);
        assert!(entry.missing_permissions.is_empty());
    }
    assert_eq!(
        capability_entry(&report, CapabilityKind::DiffAndEdit).support,
        CapabilitySupport::LinkOnly
    );
    assert_eq!(
        capability_entry(&report, CapabilityKind::MergeQueue).support,
        CapabilitySupport::Unsupported
    );
    for action_kind in [ActionKind::DispatchJob, ActionKind::CancelJob] {
        let entry = capability_entry(&report, CapabilityKind::Act(action_kind));
        assert_eq!(entry.support, CapabilitySupport::Unsupported);
    }

    for status in [401, 403] {
        let mut registry = ConnectorRegistry::default();
        Provider::GitLab.script(
            &mut registry,
            vec![("/projects/example%2Fold", json!({"http_status": status}))],
        );
        let report = registry
            .capabilities(Provider::GitLab.id(), &scope)
            .unwrap();
        assert_complete_capability_report(&report);
        for kind in CapabilityKind::CORE {
            let entry = capability_entry(&report, kind);
            assert_eq!(entry.support, CapabilitySupport::Unsupported);
            assert!(entry.reason.contains(&format!("HTTP {status}")));
            assert_eq!(entry.missing_permissions, ["read_api"]);
        }
    }

    for status in [401, 403] {
        let mut registry = ConnectorRegistry::default();
        Provider::GitLab.script(
            &mut registry,
            vec![
                (
                    "/projects/example%2Fold",
                    json!({"id": 17, "path_with_namespace": REPO, "merge_trains_enabled": true}),
                ),
                (
                    "/merge_requests?scope=all&per_page=1",
                    Provider::GitLab.list(vec![json!({"iid": 5})], None),
                ),
                (
                    "/merge_requests/5/approvals",
                    json!({"http_status": status}),
                ),
                (
                    "/merge_requests/5/discussions?per_page=1",
                    Provider::GitLab.list(vec![], None),
                ),
                ("/pipelines?per_page=1", Provider::GitLab.list(vec![], None)),
                (
                    "/merge_trains?scope=active&per_page=1",
                    json!({"http_status": status}),
                ),
            ],
        );
        let report = registry
            .capabilities(Provider::GitLab.id(), &scope)
            .unwrap();
        assert_complete_capability_report(&report);
        for kind in [CapabilityKind::Reviews, CapabilityKind::MergeQueue] {
            let entry = capability_entry(&report, kind);
            assert_eq!(entry.support, CapabilitySupport::Unsupported);
            assert_eq!(entry.missing_permissions, ["read_api"]);
        }
        assert_eq!(
            capability_entry(&report, CapabilityKind::InlineComments).support,
            CapabilitySupport::Native
        );
    }
}

#[test]
fn azure_devops_capabilities_validates_scopes_and_probes_credentials() {
    let mut registry = ConnectorRegistry::default();
    let calls = Provider::AzureDevOps.script(&mut registry, vec![]);

    for bad_scope in [
        ConnectorScope {
            host: "evil.example.com".to_owned(),
            account: Some("ACCOUNT".to_owned()),
            repository: Some("example/team/old".to_owned()),
        },
        ConnectorScope {
            host: "dev.azure.com".to_owned(),
            account: Some("ACCOUNT".to_owned()),
            repository: Some("example/only-two".to_owned()),
        },
        ConnectorScope {
            host: "dev.azure.com".to_owned(),
            account: Some("ACCOUNT".to_owned()),
            repository: None,
        },
    ] {
        let report = registry
            .capabilities(Provider::AzureDevOps.id(), &bad_scope)
            .unwrap();
        assert_complete_capability_report(&report);
        for kind in CapabilityKind::CORE {
            let entry = capability_entry(&report, kind);
            assert_eq!(entry.support, CapabilitySupport::Unsupported);
            assert!(entry.missing_permissions.is_empty());
        }
    }
    assert_eq!(calls.get(), 0);

    let org_scope = ConnectorScope {
        host: "https://dev.azure.com/example".to_owned(),
        account: Some("ACCOUNT".to_owned()),
        repository: None,
    };
    let mut registry = ConnectorRegistry::default();
    let calls = Provider::AzureDevOps.script(
        &mut registry,
        vec![(
            "/_apis/connectionData?api-version=7.1-preview.1",
            json!({"authenticatedUser": {"id": "ACCOUNT"}}),
        )],
    );
    let report = registry
        .capabilities(Provider::AzureDevOps.id(), &org_scope)
        .unwrap();
    assert_complete_capability_report(&report);
    assert_eq!(calls.get(), 1);
    assert_eq!(
        capability_entry(&report, CapabilityKind::ReadChanges).support,
        CapabilitySupport::Native
    );
    for kind in [
        CapabilityKind::Checks,
        CapabilityKind::Reviews,
        CapabilityKind::InlineComments,
    ] {
        let entry = capability_entry(&report, kind);
        assert_eq!(entry.support, CapabilitySupport::Unsupported);
        assert!(entry.reason.contains("org/project/repo"));
    }

    let repo_scope = Provider::AzureDevOps.scope();
    for (message, status) in [("unauthorized", 401), ("provider denied", 403)] {
        let mut registry = ConnectorRegistry::default();
        let calls = Provider::AzureDevOps.script(
            &mut registry,
            vec![(
                "/_apis/git/repositories/old?api-version=7.1",
                json!({"message": message}),
            )],
        );
        let report = registry
            .capabilities(Provider::AzureDevOps.id(), &repo_scope)
            .unwrap();
        assert_complete_capability_report(&report);
        assert_eq!(calls.get(), 1);
        for kind in [
            CapabilityKind::ReadChanges,
            CapabilityKind::Checks,
            CapabilityKind::Reviews,
            CapabilityKind::InlineComments,
        ] {
            let entry = capability_entry(&report, kind);
            assert_eq!(entry.support, CapabilitySupport::Unsupported);
            assert!(entry.reason.contains(&format!("HTTP {status}")));
            assert_eq!(entry.missing_permissions, ["vso.code"]);
        }
        let non_queue = capability_entry(&report, CapabilityKind::Act(ActionKind::AddLabel));
        assert_eq!(non_queue.support, CapabilitySupport::Unsupported);
        assert!(non_queue.reason.contains("does not dispatch writes"));
    }
}
