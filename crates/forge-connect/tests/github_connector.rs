use std::collections::VecDeque;
use std::path::PathBuf;

use forge_connect::{
    CheckEntry, DEFAULT_HOURLY_BUDGET, FetchOutcome, GitHubConnector, GraphQlTransport,
    OPEN_CHANGES_POLL_INTERVAL_MS, REMOTE_LOW_THRESHOLD, RateBudget, RateLimitSnapshot,
    RequestPriority, RevisionRecord, TRUNK_POLL_INTERVAL_MS, TransportError, merge_revisions,
    stale_from_cache, with_offline_fallback,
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

fn rate_limit_json(cost: u32, remaining: u32) -> serde_json::Value {
    serde_json::json!({
        "cost": cost,
        "remaining": remaining,
        "limit": 5_000,
        "resetAt": "2026-12-31T04:00:00Z",
    })
}

fn trunk_page_with_rate(next_cursor: Option<&str>, cost: u32, remaining: u32) -> String {
    serde_json::json!({
        "data": {
            "rateLimit": rate_limit_json(cost, remaining),
            "repository": {
                "ref": {
                    "target": {
                        "oid": "trunk-sha",
                        "statusCheckRollup": check_rollup("trunk-ci", next_cursor),
                    }
                }
            }
        }
    })
    .to_string()
}

fn pr_page_with_rate(
    number: u64,
    rollup: serde_json::Value,
    next_cursor: Option<&str>,
    cost: u32,
    remaining: u32,
) -> String {
    serde_json::json!({
        "data": {
            "rateLimit": rate_limit_json(cost, remaining),
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": next_cursor.is_some(), "endCursor": next_cursor},
                    "nodes": [{
                        "number": number,
                        "commits": {
                            "nodes": [{
                                "commit": {
                                    "oid": format!("pr-head-{number}"),
                                    "statusCheckRollup": rollup,
                                }
                            }]
                        }
                    }],
                }
            }
        }
    })
    .to_string()
}

#[test]
fn rate_budget_default_floors_and_clamping_of_invalid_thresholds() {
    let default_budget = RateBudget::default_at(0);
    assert_eq!(default_budget.hourly_limit(), 1_000);
    assert_eq!(default_budget.foreground_reserve(), 200);
    assert_eq!(default_budget.history_floor(), 350);
    assert_eq!(default_budget.reserve_floor(RequestPriority::Foreground), 0);
    assert_eq!(
        default_budget.reserve_floor(RequestPriority::Background),
        200
    );
    assert_eq!(default_budget.reserve_floor(RequestPriority::History), 350);

    // Reserves larger than hourly_limit clamp to hourly_limit without panicking.
    let clamped_high = RateBudget::with_reserves(1_000, 0, 1_500, 2_000);
    assert_eq!(clamped_high.foreground_reserve(), 1_000);
    assert_eq!(clamped_high.history_floor(), 1_000);

    // History floor lower than foreground reserve clamps up to foreground reserve.
    let clamped_order = RateBudget::with_reserves(1_000, 0, 400, 150);
    assert_eq!(clamped_order.foreground_reserve(), 400);
    assert_eq!(clamped_order.history_floor(), 400);

    // Zero hourly limit clamps cleanly and denies all spends.
    let mut zero = RateBudget::with_reserves(0, 0, 200, 350);
    assert_eq!(zero.foreground_reserve(), 0);
    assert_eq!(zero.history_floor(), 0);
    assert!(!zero.can_spend_for(1, RequestPriority::Foreground, 0));
    assert!(!zero.can_spend_for(1, RequestPriority::Background, 0));
    assert!(!zero.can_spend_for(1, RequestPriority::History, 0));
}

#[test]
fn closed_history_stops_at_history_floor_leaving_350_points_untouched() {
    // 651 pages of cost 1: page 650 brings remaining to 350; page 651 must be blocked.
    let mut responses = Vec::new();
    for i in 1..=650_u64 {
        responses.push(Ok(pr_page_with_rate(
            i,
            check_rollup("ci", None),
            Some(&format!("cur-{i}")),
            1,
            4_500,
        )));
    }
    responses.push(Ok(pr_page_with_rate(
        651,
        check_rollup("ci", None),
        None,
        1,
        4_500,
    )));

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses(responses),
        RateBudget::default_at(0),
    );

    let outcome = connector.fetch_closed_history("o", "r", 1_000, 1_000);
    let FetchOutcome::Partial { value, reason, .. } = outcome else {
        panic!("expected Partial when History floor stops a later page, got {outcome:?}");
    };
    assert_eq!(value.len(), 650);
    assert!(
        reason.contains("reserved for higher-priority requests"),
        "unexpected partial reason: {reason}"
    );
    assert_eq!(connector.budget.spent(), 650);
    assert_eq!(connector.budget.remaining_budget(), 350);

    // A subsequent closed-history call is blocked on the first page with RateLimited.
    let second = connector.fetch_closed_history("o", "r", 10, 1_000);
    let FetchOutcome::RateLimited {
        remaining, message, ..
    } = second
    else {
        panic!("expected RateLimited on first page at History floor, got {second:?}");
    };
    assert_eq!(remaining, 350);
    assert!(
        message.contains("reserved for higher-priority requests"),
        "unexpected rate-limited message: {message}"
    );
}

#[test]
fn background_calls_stop_at_background_floor_and_foreground_still_succeeds() {
    let mut budget = RateBudget::default_at(0);
    budget.record(
        &RateLimitSnapshot {
            cost: 799,
            remaining: 4_000,
            limit: 5_000,
            reset_at: None,
        },
        0,
    );

    // 1) Background open-changes fetches page 1 (spending 1 -> 800), then stops before page 2.
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(pr_page_with_rate(
                10,
                check_rollup("ci", None),
                Some("next-pr"),
                1,
                3_999,
            )),
            Ok(trunk_page_with_rate(None, 1, 3_998)),
            Ok(pr_page_with_rate(
                11,
                check_rollup("ci", None),
                None,
                1,
                3_997,
            )),
        ]),
        budget,
    );

    let bg_open =
        connector.fetch_open_changes_with_priority("o", "r", RequestPriority::Background, 1_000);
    let FetchOutcome::Partial { value, reason, .. } = bg_open else {
        panic!("expected Partial for background open changes at floor, got {bg_open:?}");
    };
    assert_eq!(value.len(), 1);
    assert!(reason.contains("reserved for higher-priority requests"));
    assert_eq!(connector.budget.remaining_budget(), 200);

    // 2) Background trunk tip and background open changes are now blocked on first page.
    let bg_trunk = connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Background,
        1_000,
    );
    let FetchOutcome::RateLimited {
        remaining, message, ..
    } = bg_trunk
    else {
        panic!("expected RateLimited for background trunk tip, got {bg_trunk:?}");
    };
    assert_eq!(remaining, 200);
    assert!(message.contains("reserved for higher-priority requests"));

    let bg_open_blocked =
        connector.fetch_open_changes_with_priority("o", "r", RequestPriority::Background, 1_000);
    assert!(matches!(
        bg_open_blocked,
        FetchOutcome::RateLimited { remaining: 200, .. }
    ));

    // 3) Foreground trunk tip and open changes succeed immediately using reserved headroom.
    let fg_trunk = connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Foreground,
        1_000,
    );
    assert!(fg_trunk.is_complete(), "expected foreground trunk Complete");
    assert_eq!(connector.budget.remaining_budget(), 199);

    let fg_open =
        connector.fetch_open_changes_with_priority("o", "r", RequestPriority::Foreground, 1_000);
    assert!(fg_open.is_complete(), "expected foreground open Complete");
    assert_eq!(connector.budget.remaining_budget(), 198);

    // 4) Foreground never exceeds hourly_limit.
    connector.budget.record(
        &RateLimitSnapshot {
            cost: 198,
            remaining: 3_500,
            limit: 5_000,
            reset_at: None,
        },
        1_000,
    );
    assert_eq!(connector.budget.spent(), DEFAULT_HOURLY_BUDGET);
    let fg_exhausted = connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Foreground,
        1_000,
    );
    let FetchOutcome::RateLimited {
        remaining, message, ..
    } = fg_exhausted
    else {
        panic!("expected RateLimited when hourly cap exhausted, got {fg_exhausted:?}");
    };
    assert_eq!(remaining, 0);
    assert_eq!(message, "local hourly API budget exhausted");
}

#[test]
fn priority_propagates_to_remaining_checks_and_trunk_check_pages() {
    // At 799 spent, background open-changes spends 1 on the PR page (hitting 800),
    // then must stop before fetching remaining checks for the PR.
    let mut budget = RateBudget::default_at(0);
    budget.record(
        &RateLimitSnapshot {
            cost: 799,
            remaining: 4_000,
            limit: 5_000,
            reset_at: None,
        },
        0,
    );
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(pr_page_with_rate(
            7,
            check_rollup("first-check", Some("check-cur")),
            None,
            1,
            3_999,
        ))]),
        budget.clone(),
    );

    let outcome =
        connector.fetch_open_changes_with_priority("o", "r", RequestPriority::Background, 1_000);
    let FetchOutcome::Partial { value, reason, .. } = outcome else {
        panic!("expected Partial when remaining checks hit Background floor, got {outcome:?}");
    };
    assert_eq!(value.len(), 1);
    assert!(!value[0].checks_complete);
    assert!(
        reason.contains("reserved for higher-priority requests"),
        "unexpected reason: {reason}"
    );
    assert_eq!(connector.budget.remaining_budget(), 200);

    // Same for trunk tip second check page under Background priority.
    let mut trunk_connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_page_with_rate(Some("check-cur"), 1, 3_999))]),
        budget,
    );
    let trunk_outcome = trunk_connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Background,
        1_000,
    );
    let FetchOutcome::Partial { value, reason, .. } = trunk_outcome else {
        panic!(
            "expected Partial when trunk check page hits Background floor, got {trunk_outcome:?}"
        );
    };
    assert!(!value.checks_complete);
    assert!(reason.contains("reserved for higher-priority requests"));
    assert_eq!(trunk_connector.budget.remaining_budget(), 200);
}

#[test]
fn remote_low_blocks_background_and_history_while_foreground_proceeds() {
    let mut budget = RateBudget::default_at(0);
    // Exactly at REMOTE_LOW_THRESHOLD (500) is NOT remote-low yet.
    budget.record(
        &RateLimitSnapshot {
            cost: 10,
            remaining: REMOTE_LOW_THRESHOLD,
            limit: 5_000,
            reset_at: None,
        },
        0,
    );
    assert!(budget.can_spend_for(1, RequestPriority::Background, 0));
    assert!(budget.can_spend_for(1, RequestPriority::History, 0));

    // Page 1 returns remaining = 499 (< 500); page 2 of background open-changes must stop with Partial.
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(pr_page_with_rate(
                1,
                check_rollup("ci", None),
                Some("next-page"),
                1,
                REMOTE_LOW_THRESHOLD - 1,
            )),
            Ok(trunk_page_with_rate(None, 1, REMOTE_LOW_THRESHOLD - 2)),
        ]),
        budget,
    );

    let bg_partial =
        connector.fetch_open_changes_with_priority("o", "r", RequestPriority::Background, 1_000);
    let FetchOutcome::Partial { value, reason, .. } = bg_partial else {
        panic!("expected Partial when remote remaining drops below 500, got {bg_partial:?}");
    };
    assert_eq!(value.len(), 1);
    assert!(reason.contains("reserved for higher-priority requests"));

    // Subsequent Background and History calls are blocked on page 1 with RateLimited.
    let bg_blocked = connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Background,
        1_000,
    );
    let FetchOutcome::RateLimited { message, .. } = bg_blocked else {
        panic!("expected RateLimited for background under remote-low, got {bg_blocked:?}");
    };
    assert!(message.contains("reserved for higher-priority requests"));

    let history_blocked = connector.fetch_closed_history("o", "r", 50, 1_000);
    let FetchOutcome::RateLimited { message, .. } = history_blocked else {
        panic!("expected RateLimited for history under remote-low, got {history_blocked:?}");
    };
    assert!(message.contains("reserved for higher-priority requests"));

    // Foreground still succeeds while within local hourly_limit.
    let fg_ok = connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Foreground,
        1_000,
    );
    assert!(
        fg_ok.is_complete(),
        "expected foreground Complete under remote-low"
    );
}

#[test]
fn steady_state_background_polling_stays_above_reserve_floors() {
    let mut budget = RateBudget::default_at(0);
    for minute in 0..60_i64 {
        let now_ms = minute * 60_000;
        for _ in 0..6 {
            assert!(budget.can_spend_for(1, RequestPriority::Background, now_ms));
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
    assert_eq!(budget.remaining_budget(), 640);
    assert!(budget.can_spend_for(1, RequestPriority::Background, 3_540_000));
    assert!(budget.can_spend_for(1, RequestPriority::History, 3_540_000));
}
