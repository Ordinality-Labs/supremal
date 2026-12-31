use std::collections::VecDeque;
use std::path::PathBuf;

use forge_connect::{
    CheckEntry, DEFAULT_HOURLY_BUDGET, FetchOutcome, GitHubConnector, GraphQlTransport,
    OPEN_CHANGES_POLL_INTERVAL_MS, RateBudget, RateLimitSnapshot, RevisionRecord,
    TRUNK_POLL_INTERVAL_MS, TransportError, merge_revisions, stale_from_cache,
    with_offline_fallback,
};

struct MockTransport {
    responses: VecDeque<Result<String, TransportError>>,
    queries: Vec<String>,
}

impl MockTransport {
    fn from_responses(responses: impl IntoIterator<Item = Result<String, TransportError>>) -> Self {
        Self {
            responses: responses.into_iter().collect(),
            queries: Vec::new(),
        }
    }
}

impl GraphQlTransport for MockTransport {
    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        self.queries.push(query.to_owned());
        self.responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Failed("no mock response left".to_owned())))
    }
}

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/github")
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn http_error_messages_are_not_repository_deletion() {
    for (message, expected) in [
        ("Bad credentials", "denied"),
        ("Not Found", "denied"),
        ("API rate limit exceeded", "rate_limited"),
    ] {
        let body = serde_json::json!({"message": message}).to_string();
        let mut connector = GitHubConnector::new(
            MockTransport::from_responses([Ok(body.clone()), Ok(body)]),
            RateBudget::default_at(0),
        );
        assert_eq!(
            connector.fetch_trunk_tip("o", "r", "main", 0).kind(),
            expected
        );
        assert_eq!(connector.fetch_open_changes("o", "r", 0).kind(), expected);
    }
}

#[test]
fn offline_connector_read_uses_cache_only_when_available() {
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Err(TransportError::Offline("no network".to_owned())),
            Err(TransportError::Offline("no network".to_owned())),
            Err(TransportError::Failed("access denied".to_owned())),
        ]),
        RateBudget::default_at(0),
    );
    let outcome = connector.fetch_open_changes("o", "r", 1_000);
    assert_eq!(
        with_offline_fallback(outcome, Some((Vec::new(), 400)), 1_000),
        FetchOutcome::Stale {
            value: Vec::new(),
            age_ms: 600,
            reason: "offline: no network".to_owned(),
        }
    );
    let outcome = connector.fetch_open_changes("o", "r", 1_000);
    assert_eq!(with_offline_fallback(outcome, None, 1_000).kind(), "denied");
    let outcome = connector.fetch_open_changes("o", "r", 1_000);
    assert_eq!(
        with_offline_fallback(outcome, Some((Vec::new(), 400)), 1_000).kind(),
        "denied"
    );
}

fn check_rollup(name: &str, next_cursor: Option<&str>) -> serde_json::Value {
    serde_json::json!({
        "contexts": {
            "pageInfo": {"hasNextPage": next_cursor.is_some(), "endCursor": next_cursor},
            "nodes": [{"name": name, "status": "COMPLETED", "conclusion": "SUCCESS"}],
        }
    })
}

fn trunk_page(next_cursor: Option<&str>) -> String {
    serde_json::json!({"data": {"repository": {"ref": {"target": {
        "oid": "old-sha",
        "statusCheckRollup": check_rollup("first", next_cursor),
    }}}}})
    .to_string()
}

fn check_page(name: &str, next_cursor: Option<&str>) -> String {
    serde_json::json!({"data": {"repository": {"object": {
        "statusCheckRollup": check_rollup(name, next_cursor),
    }}}})
    .to_string()
}

fn pr_page(rollup: serde_json::Value, next_cursor: Option<&str>) -> serde_json::Value {
    serde_json::json!({"data": {"repository": {"pullRequests": {
        "pageInfo": {"hasNextPage": next_cursor.is_some(), "endCursor": next_cursor},
        "nodes": [{"number": 42, "commits": {"nodes": [{"commit": {
            "oid": "pr-head",
            "statusCheckRollup": rollup,
        }}]}}],
    }}}})
}

#[test]
fn a_failed_later_page_preserves_trunk_checks_and_pull_requests() {
    for failed_page in [
        Err(TransportError::Offline("network faded".to_owned())),
        Ok(serde_json::json!({"message": "API rate limit exceeded"}).to_string()),
    ] {
        let mut trunk = GitHubConnector::new(
            MockTransport::from_responses([Ok(trunk_page(Some("next"))), failed_page.clone()]),
            RateBudget::default_at(0),
        );
        let FetchOutcome::Partial { value, reason, .. } =
            trunk.fetch_trunk_tip("o", "r", "main", 0)
        else {
            panic!("expected a partial trunk tip");
        };
        assert!(!value.checks_complete);
        assert_eq!(value.checks[0].name, "first");
        assert!(!reason.is_empty());

        let page = pr_page(check_rollup("first", None), Some("next"));
        let mut changes = GitHubConnector::new(
            MockTransport::from_responses([Ok(page.to_string()), failed_page]),
            RateBudget::default_at(0),
        );
        let FetchOutcome::Partial { value, reason, .. } = changes.fetch_open_changes("o", "r", 0)
        else {
            panic!("expected partial pull requests");
        };
        assert_eq!(value[0].number, 42);
        assert!(!reason.is_empty());
    }
}

#[test]
fn a_failed_pr_check_page_preserves_checks_from_multiple_earlier_pages() {
    let page = pr_page(check_rollup("first", Some("next")), None);
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(page.to_string()),
            Ok(check_page("second", Some("last"))),
            Err(TransportError::Failed("third page failed".to_owned())),
        ]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 0)
    else {
        panic!("expected a partial pull request");
    };
    let proposal = &value[0];
    assert_eq!(proposal.checks.len(), 2);
    assert_eq!(proposal.checks[1].name, "second");
    assert_eq!(proposal.revisions[0].checks, proposal.checks);
    assert!(!proposal.checks_complete);
    assert!(!proposal.revisions[0].checks_complete);
    assert!(reason.contains("third page failed"));
}

#[test]
fn a_null_pr_check_rollup_is_incomplete_when_the_page_has_graphql_errors() {
    let empty = pr_page(serde_json::Value::Null, None);
    let mut partial = empty.clone();
    partial["errors"] = serde_json::json!([{
        "type": "INTERNAL",
        "message": "check rollup failed",
        "path": ["repository", "pullRequests", "nodes", 0, "commits", "nodes", 0, "commit", "statusCheckRollup"]
    }]);

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(partial.to_string()), Ok(empty.to_string())]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 0)
    else {
        panic!("expected partial pull requests");
    };
    assert!(reason.contains("check rollup failed"));
    assert!(value[0].checks.is_empty());
    assert!(!value[0].checks_complete);
    assert!(!value[0].revisions[0].checks_complete);

    let FetchOutcome::Complete { value, .. } = connector.fetch_open_changes("o", "r", 0) else {
        panic!("expected a complete PR with no checks");
    };
    assert!(value[0].checks.is_empty());
    assert!(value[0].checks_complete);
    assert!(value[0].revisions[0].checks_complete);
    assert_eq!(connector.into_inner().queries.len(), 2);
}

#[test]
fn trunk_pagination_queries_the_original_commit_not_the_branch() {
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(trunk_page(Some("next"))),
            Ok(check_page("second", None)),
        ]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Complete { value, .. } = connector.fetch_trunk_tip("o", "r", "main", 0)
    else {
        panic!("expected a complete trunk tip");
    };
    assert_eq!(value.oid, "old-sha");
    assert_eq!(value.checks[1].name, "second");
    let queries = connector.into_inner().queries;
    assert!(queries[0].contains("refs/heads/main"));
    assert!(queries[1].contains("object(expression:\"old-sha\")"));
    assert!(queries[1].contains("after:\"next\""));
    assert!(!queries[1].contains("refs/heads/main"));
}

#[test]
fn recorded_fixtures_classify_all_six_outcomes() {
    // 1. Empty
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("empty.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(out, FetchOutcome::Empty { .. }));

    // 2. Partial
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("partial.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(out, FetchOutcome::Partial { .. }));
    if let FetchOutcome::Partial { value, reason, .. } = out {
        assert_eq!(value.len(), 1);
        assert!(reason.contains("Something went wrong"));
    }

    // 3. Denied
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("denied.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(out, FetchOutcome::Denied { .. }));

    // 4. Deleted
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("deleted.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(out, FetchOutcome::Deleted { .. }));

    // 5. Rate-limited
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("rate_limited.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(
        out,
        FetchOutcome::RateLimited { remaining: 0, .. }
    ));

    // 6. Stale (offline cache with age)
    let stale = stale_from_cache(vec!["cached"], 10_000, 75_000, "network is unreachable");
    assert!(matches!(stale, FetchOutcome::Stale { age_ms: 65_000, .. }));
}

#[test]
fn preserves_unknown_future_github_statuses_verbatim() {
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("unknown_status.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000);
    let FetchOutcome::Complete { value, .. } = out else {
        panic!("expected Complete, got {out:?}");
    };
    assert_eq!(value[0].state, "AWAITING_AUTO_QUEUE");
    assert_eq!(value[0].checks[0].status.as_deref(), Some("WAITING_QUOTA"));
    assert_eq!(
        value[0].checks[0].conclusion.as_deref(),
        Some("SUPERSEDED_BY_NEWER")
    );
}

#[test]
fn follows_check_pagination_beyond_100_checks() {
    let first_100: Vec<serde_json::Value> = (0..100)
        .map(|i| {
            serde_json::json!({
                "__typename": "CheckRun",
                "name": format!("check-{i}"),
                "status": "COMPLETED",
                "conclusion": "SUCCESS"
            })
        })
        .collect();
    let page1 = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4999, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [{
                        "id": "PR_1",
                        "number": 1,
                        "title": "Many checks",
                        "state": "OPEN",
                        "url": "https://example/1",
                        "baseRefName": "main",
                        "updatedAt": "2026-12-30T00:00:00Z",
                        "commits": {
                            "nodes": [{
                                "commit": {
                                    "oid": "deadbeef",
                                    "committedDate": "2026-12-30T00:00:00Z",
                                    "statusCheckRollup": {
                                        "contexts": {
                                            "pageInfo": {"hasNextPage": true, "endCursor": "CUR_100"},
                                            "nodes": first_100
                                        }
                                    }
                                }
                            }]
                        }
                    }]
                }
            }
        }
    })
    .to_string();
    let page2 = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4998, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "object": {
                    "statusCheckRollup": {
                        "contexts": {
                            "pageInfo": {"hasNextPage": false, "endCursor": null},
                            "nodes": [{
                                "__typename": "CheckRun",
                                "name": "check-100",
                                "status": "COMPLETED",
                                "conclusion": "FAILURE"
                            }]
                        }
                    }
                }
            }
        }
    })
    .to_string();

    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(page1), Ok(page2)]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Complete { value, .. } =
        c.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000)
    else {
        panic!("expected Complete");
    };
    assert_eq!(value[0].checks.len(), 101);
    assert!(value[0].checks_complete);
    assert_eq!(value[0].checks[100].name, "check-100");
    assert_eq!(value[0].checks[100].conclusion.as_deref(), Some("FAILURE"));
}

#[test]
fn force_push_keeps_replaced_revision_and_its_checks() {
    let mut history = vec![RevisionRecord {
        oid: "old-sha".to_owned(),
        committed_at: Some("2026-12-30T01:00:00Z".to_owned()),
        replaced_by: None,
        checks: vec![CheckEntry {
            name: "check (linux)".to_owned(),
            title: None,
            status: Some("COMPLETED".to_owned()),
            conclusion: Some("FAILURE".to_owned()),
            created_at: None,
            started_at: None,
            completed_at: None,
        }],
        checks_complete: true,
    }];

    merge_revisions(
        &mut history,
        RevisionRecord {
            oid: "new-sha".to_owned(),
            committed_at: Some("2026-12-30T01:05:00Z".to_owned()),
            replaced_by: None,
            checks: vec![CheckEntry {
                name: "check (linux)".to_owned(),
                title: None,
                status: Some("COMPLETED".to_owned()),
                conclusion: Some("SUCCESS".to_owned()),
                created_at: None,
                started_at: None,
                completed_at: None,
            }],
            checks_complete: true,
        },
    );

    assert_eq!(history.len(), 2);
    assert_eq!(history[0].oid, "old-sha");
    assert_eq!(history[0].replaced_by.as_deref(), Some("new-sha"));
    assert_eq!(history[0].checks[0].conclusion.as_deref(), Some("FAILURE"));
    assert_eq!(history[1].oid, "new-sha");
    assert!(history[1].replaced_by.is_none());
}

#[test]
fn polling_200_open_changes_stays_under_1000_points_per_hour_and_backs_off() {
    let mut budget = RateBudget::default_at(0);
    assert_eq!(TRUNK_POLL_INTERVAL_MS, 30_000);
    assert_eq!(OPEN_CHANGES_POLL_INTERVAL_MS, 60_000);

    // 1 hour: 120 trunk reads (1 pt) + 60 open-changes sweeps (4 pages x 1 pt for 200 PRs).
    for minute in 0..60_i64 {
        let now_ms = minute * 60_000;
        for _ in 0..2 {
            assert!(budget.can_spend(1, now_ms));
            budget.record(
                &RateLimitSnapshot {
                    cost: 1,
                    remaining: 4_500,
                    limit: 5_000,
                    reset_at: None,
                },
                now_ms,
            );
        }
        for _ in 0..4 {
            assert!(budget.can_spend(1, now_ms));
            budget.record(
                &RateLimitSnapshot {
                    cost: 1,
                    remaining: 4_500,
                    limit: 5_000,
                    reset_at: None,
                },
                now_ms,
            );
        }
    }

    assert_eq!(budget.spent(), 360);
    assert!(budget.spent() < DEFAULT_HOURLY_BUDGET);
    assert_eq!(budget.slowdown_factor(), 1);

    // Simulate low remaining budget -> slowdown activates.
    budget.record(
        &RateLimitSnapshot {
            cost: 400,
            remaining: 4_000,
            limit: 5_000,
            reset_at: None,
        },
        3_500_000,
    );
    assert_eq!(budget.slowdown_factor(), 2);
    assert_eq!(budget.next_trunk_poll_ms(), 60_000);
    assert_eq!(budget.next_open_changes_poll_ms(), 120_000);
}

#[test]
fn queries_request_landing_timestamps_merge_commit_and_status_context_created_at() {
    let empty_prs = serde_json::json!({
        "data": {
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": []
                }
            }
        }
    })
    .to_string();
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(empty_prs.clone()),
            Ok(empty_prs),
            Ok(trunk_page(Some("cursor-1"))),
            Ok(check_page("second", None)),
        ]),
        RateBudget::default_at(0),
    );

    assert_eq!(connector.fetch_open_changes("o", "r", 0).kind(), "empty");
    assert_eq!(
        connector.fetch_closed_history("o", "r", 10, 0).kind(),
        "empty"
    );
    assert_eq!(
        connector.fetch_trunk_tip("o", "r", "main", 0).kind(),
        "complete"
    );

    let queries = connector.into_inner().queries;
    assert_eq!(queries.len(), 4);

    for pr_query in [&queries[0], &queries[1]] {
        assert!(pr_query.contains("createdAt"));
        assert!(pr_query.contains("updatedAt"));
        assert!(pr_query.contains("mergedAt"));
        assert!(pr_query.contains("closedAt"));
        assert!(pr_query.contains("mergeCommit{oid committedDate}"));
        assert!(pr_query.contains("... on StatusContext{context state createdAt}"));
    }

    assert!(queries[2].contains("... on StatusContext{context state createdAt}"));
    assert!(queries[3].contains("... on StatusContext{context state createdAt}"));
}

#[test]
fn parses_pr_lifecycle_timestamps_merge_commit_and_status_context_created_at() {
    let response = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4999, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [{
                        "id": "PR_merged_101",
                        "number": 101,
                        "title": "Land feature",
                        "state": "MERGED",
                        "url": "https://example/101",
                        "baseRefName": "main",
                        "createdAt": "2026-12-30T01:00:00Z",
                        "updatedAt": "2026-12-30T02:30:00Z",
                        "mergedAt": "2026-12-30T02:25:00Z",
                        "closedAt": "2026-12-30T02:25:00Z",
                        "mergeCommit": {
                            "oid": "merge-commit-oid",
                            "committedDate": "2026-12-30T02:25:01Z"
                        },
                        "commits": {
                            "nodes": [{
                                "commit": {
                                    "oid": "head-oid-101",
                                    "committedDate": "2026-12-30T01:05:00Z",
                                    "statusCheckRollup": {
                                        "contexts": {
                                            "pageInfo": {"hasNextPage": false, "endCursor": null},
                                            "nodes": [
                                                {
                                                    "__typename": "CheckRun",
                                                    "name": "ci/build",
                                                    "title": "Build passed",
                                                    "status": "COMPLETED",
                                                    "conclusion": "SUCCESS",
                                                    "startedAt": "2026-12-30T01:06:00Z",
                                                    "completedAt": "2026-12-30T01:12:00Z"
                                                },
                                                {
                                                    "__typename": "StatusContext",
                                                    "context": "deploy/preview",
                                                    "state": "SUCCESS",
                                                    "createdAt": "2026-12-30T01:15:00Z"
                                                }
                                            ]
                                        }
                                    }
                                }
                            }]
                        }
                    }]
                }
            }
        }
    })
    .to_string();

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(response)]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Complete { value, .. } =
        connector.fetch_closed_history("Ordinality-Labs", "ordinality", 10, 1_000)
    else {
        panic!("expected Complete");
    };

    assert_eq!(value.len(), 1);
    let pr = &value[0];
    assert_eq!(pr.number, 101);
    assert_eq!(pr.created_at.as_deref(), Some("2026-12-30T01:00:00Z"));
    assert_eq!(pr.updated_at, "2026-12-30T02:30:00Z");
    assert_eq!(pr.merged_at.as_deref(), Some("2026-12-30T02:25:00Z"));
    assert_eq!(pr.closed_at.as_deref(), Some("2026-12-30T02:25:00Z"));
    assert_eq!(pr.merge_commit_oid.as_deref(), Some("merge-commit-oid"));
    assert_eq!(
        pr.merge_commit_committed_at.as_deref(),
        Some("2026-12-30T02:25:01Z")
    );

    assert_eq!(pr.checks.len(), 2);
    assert_eq!(
        pr.checks[0],
        CheckEntry {
            name: "ci/build".to_owned(),
            title: Some("Build passed".to_owned()),
            status: Some("COMPLETED".to_owned()),
            conclusion: Some("SUCCESS".to_owned()),
            created_at: None,
            started_at: Some("2026-12-30T01:06:00Z".to_owned()),
            completed_at: Some("2026-12-30T01:12:00Z".to_owned()),
        }
    );
    assert_eq!(
        pr.checks[1],
        CheckEntry {
            name: "deploy/preview".to_owned(),
            title: None,
            status: Some("SUCCESS".to_owned()),
            conclusion: None,
            created_at: Some("2026-12-30T01:15:00Z".to_owned()),
            started_at: None,
            completed_at: None,
        }
    );
    assert_eq!(pr.revisions.len(), 1);
    assert_eq!(pr.revisions[0].checks, pr.checks);
}

#[test]
fn handles_null_and_missing_landing_timestamps_on_open_closed_and_partial_prs() {
    let response = serde_json::json!({
        "data": {
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [
                        {
                            "id": "PR_open_201",
                            "number": 201,
                            "title": "Still open",
                            "state": "OPEN",
                            "url": "https://example/201",
                            "baseRefName": "main",
                            "createdAt": "2026-12-30T03:00:00Z",
                            "updatedAt": "2026-12-30T03:10:00Z",
                            "mergedAt": null,
                            "closedAt": null,
                            "mergeCommit": null,
                            "commits": {
                                "nodes": [{
                                    "commit": {
                                        "oid": "head-oid-201",
                                        "committedDate": "2026-12-30T03:05:00Z",
                                        "statusCheckRollup": {
                                            "contexts": {
                                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                                "nodes": [{
                                                    "__typename": "StatusContext",
                                                    "context": "lint/status",
                                                    "state": "PENDING",
                                                    "createdAt": null
                                                }]
                                            }
                                        }
                                    }
                                }]
                            }
                        },
                        {
                            "id": "PR_closed_202",
                            "number": 202,
                            "title": "Abandoned",
                            "state": "CLOSED",
                            "url": "https://example/202",
                            "baseRefName": "main",
                            "createdAt": "2026-12-30T04:00:00Z",
                            "updatedAt": "2026-12-30T04:30:00Z",
                            "mergedAt": null,
                            "closedAt": "2026-12-30T04:30:00Z",
                            "mergeCommit": null,
                            "commits": {"nodes": []}
                        },
                        {
                            "number": 203,
                            "commits": {
                                "nodes": [{
                                    "commit": {
                                        "oid": "head-oid-203",
                                        "statusCheckRollup": {
                                            "contexts": {
                                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                                "nodes": [{
                                                    "__typename": "StatusContext",
                                                    "context": "legacy/status",
                                                    "state": "SUCCESS"
                                                }]
                                            }
                                        }
                                    }
                                }]
                            }
                        }
                    ]
                }
            }
        }
    })
    .to_string();

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(response)]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Complete { value, .. } = connector.fetch_open_changes("o", "r", 1_000) else {
        panic!("expected Complete");
    };
    assert_eq!(value.len(), 3);

    // Open PR with explicit nulls.
    let open = &value[0];
    assert_eq!(open.created_at.as_deref(), Some("2026-12-30T03:00:00Z"));
    assert!(open.merged_at.is_none());
    assert!(open.closed_at.is_none());
    assert!(open.merge_commit_oid.is_none());
    assert!(open.merge_commit_committed_at.is_none());
    assert_eq!(open.checks.len(), 1);
    assert!(open.checks[0].created_at.is_none());
    assert!(open.checks[0].started_at.is_none());
    assert!(open.checks[0].completed_at.is_none());

    // Closed unmerged PR.
    let closed = &value[1];
    assert_eq!(closed.created_at.as_deref(), Some("2026-12-30T04:00:00Z"));
    assert!(closed.merged_at.is_none());
    assert_eq!(closed.closed_at.as_deref(), Some("2026-12-30T04:30:00Z"));
    assert!(closed.merge_commit_oid.is_none());
    assert!(closed.merge_commit_committed_at.is_none());

    // Partial/legacy PR omitting all new fields.
    let partial = &value[2];
    assert_eq!(partial.number, 203);
    assert!(partial.created_at.is_none());
    assert!(partial.merged_at.is_none());
    assert!(partial.closed_at.is_none());
    assert!(partial.merge_commit_oid.is_none());
    assert!(partial.merge_commit_committed_at.is_none());
    assert_eq!(partial.checks.len(), 1);
    assert!(partial.checks[0].created_at.is_none());
}
