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
fn prs_query_and_parser_capture_review_draft_mergeable_and_labels() {
    let response = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4999, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [
                        {
                            "id": "PR_10",
                            "number": 10,
                            "title": "Needs review",
                            "state": "OPEN",
                            "url": "https://github.com/Ordinality-Labs/ordinality/pull/10",
                            "baseRefName": "main",
                            "updatedAt": "2026-12-30T22:00:00Z",
                            "isDraft": false,
                            "reviewDecision": "REVIEW_REQUIRED",
                            "mergeable": "MERGEABLE",
                            "mergeStateStatus": "BLOCKED",
                            "labels": {
                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                "nodes": [{"name": "hold"}, {"name": "area/core"}]
                            },
                            "commits": {
                                "nodes": [{
                                    "commit": {
                                        "oid": "aaa111",
                                        "committedDate": "2026-12-30T21:55:00Z",
                                        "statusCheckRollup": {
                                            "contexts": {
                                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                                "nodes": []
                                            }
                                        }
                                    }
                                }]
                            }
                        },
                        {
                            "id": "PR_11",
                            "number": 11,
                            "title": "Draft with conflict",
                            "state": "OPEN",
                            "url": "https://github.com/Ordinality-Labs/ordinality/pull/11",
                            "baseRefName": "main",
                            "updatedAt": "2026-12-30T22:01:00Z",
                            "isDraft": true,
                            "reviewDecision": null,
                            "mergeable": "CONFLICTING",
                            "mergeStateStatus": "DIRTY",
                            "labels": {
                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                "nodes": []
                            },
                            "commits": {
                                "nodes": [{
                                    "commit": {
                                        "oid": "bbb222",
                                        "committedDate": "2026-12-30T21:56:00Z",
                                        "statusCheckRollup": null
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
    let FetchOutcome::Complete { value, .. } =
        connector.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000)
    else {
        panic!("expected Complete");
    };

    assert_eq!(value.len(), 2);
    assert!(!value[0].is_draft);
    assert_eq!(value[0].review_decision.as_deref(), Some("REVIEW_REQUIRED"));
    assert_eq!(value[0].mergeable.as_deref(), Some("MERGEABLE"));
    assert_eq!(value[0].merge_state_status.as_deref(), Some("BLOCKED"));
    assert_eq!(value[0].labels, vec!["hold", "area/core"]);
    assert!(value[0].labels_complete);

    assert!(value[1].is_draft);
    assert_eq!(value[1].review_decision, None);
    assert_eq!(value[1].mergeable.as_deref(), Some("CONFLICTING"));
    assert_eq!(value[1].merge_state_status.as_deref(), Some("DIRTY"));
    assert!(value[1].labels.is_empty());
    assert!(value[1].labels_complete);

    let queries = connector.into_inner().queries;
    assert_eq!(queries.len(), 1);
    for field in [
        "isDraft",
        "reviewDecision",
        "mergeable",
        "mergeStateStatus",
        "labels(first:50)",
    ] {
        assert!(
            queries[0].contains(field),
            "prs_query missing expected field {field}: {}",
            queries[0]
        );
    }
}

#[test]
fn preserves_unfamiliar_review_mergeable_and_merge_state_strings_verbatim() {
    let response = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4998, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [
                        {
                            "id": "PR_20",
                            "number": 20,
                            "title": "Unfamiliar provider enums",
                            "state": "OPEN",
                            "url": "https://github.com/Ordinality-Labs/ordinality/pull/20",
                            "baseRefName": "main",
                            "updatedAt": "2026-12-30T22:02:00Z",
                            "isDraft": false,
                            "reviewDecision": "AWAITING_CODEOWNERS_QUORUM",
                            "mergeable": "COMPUTING_MERGEABILITY",
                            "mergeStateStatus": "AWAITING_DEPLOY_WINDOW",
                            "labels": {
                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                "nodes": [{"name": "custom-policy"}]
                            },
                            "commits": {"nodes": []}
                        },
                        {
                            "id": "PR_21",
                            "number": 21,
                            "title": "Pending mergeable computation",
                            "state": "OPEN",
                            "url": "https://github.com/Ordinality-Labs/ordinality/pull/21",
                            "baseRefName": "main",
                            "updatedAt": "2026-12-30T22:03:00Z",
                            "isDraft": false,
                            "reviewDecision": "APPROVED",
                            "mergeable": "UNKNOWN",
                            "mergeStateStatus": "UNKNOWN",
                            "labels": {
                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                "nodes": []
                            },
                            "commits": {"nodes": []}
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
    let FetchOutcome::Complete { value, .. } =
        connector.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000)
    else {
        panic!("expected Complete");
    };

    assert_eq!(
        value[0].review_decision.as_deref(),
        Some("AWAITING_CODEOWNERS_QUORUM")
    );
    assert_eq!(
        value[0].mergeable.as_deref(),
        Some("COMPUTING_MERGEABILITY")
    );
    assert_eq!(
        value[0].merge_state_status.as_deref(),
        Some("AWAITING_DEPLOY_WINDOW")
    );
    assert_eq!(value[1].mergeable.as_deref(), Some("UNKNOWN"));
    assert_eq!(value[1].merge_state_status.as_deref(), Some("UNKNOWN"));
}

#[test]
fn partial_labels_on_pagination_or_graphql_error_return_partial_outcome() {
    let paginated_labels = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4997, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [{
                        "id": "PR_30",
                        "number": 30,
                        "title": "Over 50 labels",
                        "state": "OPEN",
                        "url": "https://github.com/Ordinality-Labs/ordinality/pull/30",
                        "baseRefName": "main",
                        "updatedAt": "2026-12-30T22:04:00Z",
                        "isDraft": false,
                        "reviewDecision": "APPROVED",
                        "mergeable": "MERGEABLE",
                        "mergeStateStatus": "CLEAN",
                        "labels": {
                            "pageInfo": {"hasNextPage": true, "endCursor": "LBL_50"},
                            "nodes": [{"name": "label-1"}, {"name": "label-2"}]
                        },
                        "commits": {"nodes": []}
                    }]
                }
            }
        }
    })
    .to_string();

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(paginated_labels)]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } =
        connector.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000)
    else {
        panic!("expected Partial when labels span more than one page");
    };
    assert_eq!(value.len(), 1);
    assert_eq!(value[0].labels, vec!["label-1", "label-2"]);
    assert!(!value[0].labels_complete);
    assert!(reason.contains("PR #30"));
    assert!(reason.contains("labels"));

    let errored_labels = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4996, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [{
                        "id": "PR_31",
                        "number": 31,
                        "title": "GraphQL error on labels",
                        "state": "OPEN",
                        "url": "https://github.com/Ordinality-Labs/ordinality/pull/31",
                        "baseRefName": "main",
                        "updatedAt": "2026-12-30T22:05:00Z",
                        "isDraft": false,
                        "reviewDecision": "APPROVED",
                        "mergeable": "MERGEABLE",
                        "mergeStateStatus": "CLEAN",
                        "labels": null,
                        "commits": {"nodes": []}
                    }]
                }
            }
        },
        "errors": [{
            "type": "INTERNAL",
            "message": "failed to load labels",
            "path": ["repository", "pullRequests", "nodes", 0, "labels"]
        }]
    })
    .to_string();

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(errored_labels)]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } =
        connector.fetch_open_changes("Ordinality-Labs", "ordinality", 2_000)
    else {
        panic!("expected Partial when labels field has a GraphQL error");
    };
    assert_eq!(value.len(), 1);
    assert!(value[0].labels.is_empty());
    assert!(!value[0].labels_complete);
    assert!(reason.contains("failed to load labels"));
    assert!(reason.contains("PR #31"));
}

#[test]
fn fetch_open_changes_issues_one_query_per_50_item_page_for_200_prs() {
    let make_page = |page_idx: usize, next_cursor: Option<&str>| -> String {
        let start = page_idx * 50 + 1;
        let nodes: Vec<serde_json::Value> = (start..start + 50)
            .map(|n| {
                serde_json::json!({
                    "id": format!("PR_{n}"),
                    "number": n,
                    "title": format!("Open change #{n}"),
                    "state": "OPEN",
                    "url": format!("https://github.com/Ordinality-Labs/ordinality/pull/{n}"),
                    "baseRefName": "main",
                    "updatedAt": "2026-12-30T22:00:00Z",
                    "isDraft": false,
                    "reviewDecision": "APPROVED",
                    "mergeable": "MERGEABLE",
                    "mergeStateStatus": "CLEAN",
                    "labels": {
                        "pageInfo": {"hasNextPage": false, "endCursor": null},
                        "nodes": [{"name": "ready"}]
                    },
                    "commits": {
                        "nodes": [{
                            "commit": {
                                "oid": format!("oid-{n}"),
                                "committedDate": "2026-12-30T21:50:00Z",
                                "statusCheckRollup": {
                                    "contexts": {
                                        "pageInfo": {"hasNextPage": false, "endCursor": null},
                                        "nodes": [{
                                            "__typename": "CheckRun",
                                            "name": "check (linux)",
                                            "status": "COMPLETED",
                                            "conclusion": "SUCCESS"
                                        }]
                                    }
                                }
                            }
                        }]
                    }
                })
            })
            .collect();
        serde_json::json!({
            "data": {
                "rateLimit": {"cost": 1, "remaining": 4999 - page_idx, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
                "repository": {
                    "pullRequests": {
                        "pageInfo": {"hasNextPage": next_cursor.is_some(), "endCursor": next_cursor},
                        "nodes": nodes
                    }
                }
            }
        })
        .to_string()
    };

    let responses = [
        Ok(make_page(0, Some("CUR_50"))),
        Ok(make_page(1, Some("CUR_100"))),
        Ok(make_page(2, Some("CUR_150"))),
        Ok(make_page(3, None)),
    ];
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses(responses),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Complete { value, .. } =
        connector.fetch_open_changes("Ordinality-Labs", "ordinality", 1_000)
    else {
        panic!("expected Complete");
    };
    assert_eq!(value.len(), 200);
    assert_eq!(connector.budget.spent(), 4);
    assert!(connector.budget.spent() * 60 < DEFAULT_HOURLY_BUDGET);

    let queries = connector.into_inner().queries;
    assert_eq!(queries.len(), 4);
    assert!(queries.iter().all(|q| q.contains("pullRequests(first:50,")));
    assert!(queries[1].contains("after:\"CUR_50\""));
    assert!(queries[2].contains("after:\"CUR_100\""));
    assert!(queries[3].contains("after:\"CUR_150\""));
}
