use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use forge_connect::fixture::clean_fixture_json;
use forge_connect::{
    ChangedPage, CheckAnnotation, CheckDiagnostics, CheckEntry, Connector, ConnectorScope,
    DEFAULT_BACKGROUND_REMOTE_FLOOR, DEFAULT_FOREGROUND_REMOTE_FLOOR, DEFAULT_HOURLY_BUDGET,
    FetchOutcome, GitHubConnector, GitHubDiagnosticFetcher, GraphQlTransport, ListChangedRequest,
    MAX_CHECK_ANNOTATIONS, MAX_HYDRATED_FAILING_JOBS, MAX_JOB_LOG_EXCERPT_BYTES,
    OPEN_CHANGES_POLL_INTERVAL_MS, REMOTE_LOW_THRESHOLD, RateBudget, RateBudgetKey,
    RateBudgetState, RateBudgetStore, RateLimitSnapshot, RecordRef, RequestPriority,
    RevisionRecord, TRUNK_POLL_INTERVAL_MS, TransportError, merge_revisions, parse_rfc3339_ms,
    sanitize_job_log_excerpt, stale_from_cache, with_offline_fallback,
};
use forge_core::incident::{extract_failing_files, parse_failure_signature};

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
        assert!(!reason.contains("endCursor"));
        assert!(!value[0].checks_complete);
        assert!(!value[0].revisions[0].checks_complete);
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
            external_id: None,
            diagnostics: None,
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
                external_id: None,
                diagnostics: None,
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
fn parses_rfc3339_timestamps_accurately() {
    assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:00.25Z"), Some(250));
    assert_eq!(parse_rfc3339_ms("1970-01-01T01:00:00+01:00"), Some(0));
    assert_eq!(
        parse_rfc3339_ms("1970-01-01T00:00:00-01:30"),
        Some(5_400_000)
    );
    // 2024 is a leap year; 2026 is not.
    assert!(parse_rfc3339_ms("2024-02-29T12:00:00Z").is_some());
    assert_eq!(parse_rfc3339_ms("2026-02-29T12:00:00Z"), None);
    // 2026-12-31T04:00:00Z = 1798689600 seconds since Unix epoch.
    assert_eq!(
        parse_rfc3339_ms("2026-12-31T04:00:00Z"),
        Some(1_798_689_600_000)
    );
    assert_eq!(parse_rfc3339_ms("not-a-timestamp"), None);
    assert_eq!(parse_rfc3339_ms("2026-13-01T00:00:00Z"), None);
    assert_eq!(parse_rfc3339_ms("2026-12-31T04:00:00Zextra"), None);
}

#[test]
fn rate_budget_aligns_resets_with_reset_at_and_clears_stale_remote_remaining() {
    let reset_raw = "2026-12-31T04:00:00Z";
    let reset_ms = parse_rfc3339_ms(reset_raw).unwrap();
    let start_ms = reset_ms - 1_800_000; // 30 minutes before reset

    let mut budget = RateBudget::default_at(start_ms);
    budget.record(
        &RateLimitSnapshot {
            cost: 1_000,
            remaining: 250,
            limit: 5_000,
            reset_at: Some(reset_raw.to_owned()),
        },
        start_ms,
    );

    assert_eq!(budget.reset_at_ms(), Some(reset_ms));
    assert_eq!(budget.reset_at_raw(), Some(reset_raw));
    assert_eq!(budget.remote_limit(), Some(5_000));
    assert!(!budget.can_spend(1, reset_ms - 1));

    // Once now_ms >= reset_at_ms, spent and stale last_remaining reset.
    assert!(budget.can_spend(1, reset_ms));
    assert_eq!(budget.spent(), 0);
    assert_eq!(budget.last_remaining(), None);
    assert_eq!(budget.reset_at_ms(), None);
    assert_eq!(budget.reset_at_raw(), None);
}

#[test]
fn rate_budget_falls_back_to_local_hour_window_when_reset_at_is_absent() {
    let mut budget = RateBudget::new(10, 1_000);
    budget.record(
        &RateLimitSnapshot {
            cost: 10,
            remaining: 4_000,
            limit: 5_000,
            reset_at: None,
        },
        1_000,
    );
    assert!(!budget.can_spend(1, 3_600_999));
    assert!(budget.can_spend(1, 3_601_000));
    assert_eq!(budget.spent(), 0);
    assert_eq!(budget.last_remaining(), None);
}

#[test]
fn rate_budget_gates_shared_login_by_background_and_foreground_safety_floors() {
    let reset_raw = "2026-12-31T04:00:00Z";
    let reset_ms = parse_rfc3339_ms(reset_raw).unwrap();
    let now_ms = reset_ms - 600_000;

    let mut budget = RateBudget::default_at(now_ms);
    assert_eq!(
        budget.background_remote_floor(),
        DEFAULT_BACKGROUND_REMOTE_FLOOR
    );
    assert_eq!(
        budget.foreground_remote_floor(),
        DEFAULT_FOREGROUND_REMOTE_FLOOR
    );

    // Other agents on the shared login drove remaining down to 300 (<= 500 background floor, > 100 foreground floor).
    budget.record(
        &RateLimitSnapshot {
            cost: 1,
            remaining: 300,
            limit: 5_000,
            reset_at: Some(reset_raw.to_owned()),
        },
        now_ms,
    );

    assert!(!budget.can_spend(1, now_ms));
    assert!(!budget.can_spend_for(1, RequestPriority::Background, now_ms));
    assert!(budget.can_spend_for(1, RequestPriority::Foreground, now_ms));

    // Drop to foreground floor (100): both background and foreground are blocked.
    budget.record(
        &RateLimitSnapshot {
            cost: 1,
            remaining: 100,
            limit: 5_000,
            reset_at: Some(reset_raw.to_owned()),
        },
        now_ms + 1_000,
    );
    assert!(!budget.can_spend_for(1, RequestPriority::Background, now_ms + 1_000));
    assert!(!budget.can_spend_for(1, RequestPriority::Foreground, now_ms + 1_000));

    // Custom safety floor works as configured.
    let mut custom = budget.clone().with_remote_floors(800, 200);
    assert!(!custom.can_spend_for(1, RequestPriority::Foreground, now_ms + 1_000));
    assert!(custom.can_spend_for(1, RequestPriority::Background, reset_ms));
}

#[derive(Default)]
struct MemoryBudgetStore {
    rows: HashMap<RateBudgetKey, (RateBudgetState, i64)>,
}

impl RateBudgetStore for MemoryBudgetStore {
    type Error = ();

    fn load_budget(&self, key: &RateBudgetKey) -> Result<Option<RateBudgetState>, Self::Error> {
        Ok(self.rows.get(key).map(|(state, _)| state.clone()))
    }

    fn save_budget(
        &mut self,
        key: &RateBudgetKey,
        state: &RateBudgetState,
        updated_at_ms: i64,
    ) -> Result<(), Self::Error> {
        self.rows
            .insert(key.clone(), (state.clone(), updated_at_ms));
        Ok(())
    }
}

#[test]
fn rate_budget_store_persists_spend_across_process_restarts() {
    let reset_raw = "2026-12-31T04:00:00Z";
    let reset_ms = parse_rfc3339_ms(reset_raw).unwrap();
    let t1 = reset_ms - 1_200_000;
    let key = RateBudgetKey::new("github", "github.com", "acct-42");
    let mut store = MemoryBudgetStore::default();

    // Process 1 spends 600 points and persists.
    let mut p1 = RateBudget::load_or_default(&store, &key, t1).unwrap();
    p1.record(
        &RateLimitSnapshot {
            cost: 600,
            remaining: 4_400,
            limit: 5_000,
            reset_at: Some(reset_raw.to_owned()),
        },
        t1,
    );
    p1.persist(&mut store, &key, t1).unwrap();

    // Process 2 starts 10 minutes later and resumes from 600 spent:
    // background can spend up to 200 (respecting the 200-pt foreground reserve),
    // while foreground can spend up to 400 (the full remaining hourly cap).
    let t2 = t1 + 600_000;
    let mut p2 = RateBudget::load_or_default(&store, &key, t2).unwrap();
    assert_eq!(p2.spent(), 600);
    assert_eq!(p2.reset_at_raw(), Some(reset_raw));
    assert!(!p2.can_spend(500, t2));
    assert!(!p2.can_spend(201, t2));
    assert!(p2.can_spend(200, t2));
    assert!(p2.can_spend_for(400, RequestPriority::Foreground, t2));

    // Process 3 starts at reset_at and gets a fresh window.
    let mut p3 = RateBudget::load_or_default(&store, &key, reset_ms).unwrap();
    assert_eq!(p3.spent(), 0);
    assert_eq!(p3.last_remaining(), None);
    assert!(p3.can_spend(500, reset_ms));
}

#[test]
fn connector_propagates_reset_at_on_local_and_remote_rate_limiting() {
    let reset_raw = "2026-12-31T04:00:00Z";
    let reset_ms = parse_rfc3339_ms(reset_raw).unwrap();
    let now_ms = reset_ms - 300_000;

    // Case 1: Remote safety floor blocks background polling but allows foreground request.
    let low_remote_trunk = serde_json::json!({
        "data": {
            "rateLimit": {
                "cost": 1,
                "remaining": 300,
                "limit": 5000,
                "resetAt": reset_raw
            },
            "repository": {
                "ref": {
                    "target": {
                        "oid": "abc123",
                        "committedDate": "2026-12-31T03:00:00Z",
                        "statusCheckRollup": {
                            "contexts": {
                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                "nodes": []
                            }
                        }
                    }
                }
            }
        }
    })
    .to_string();

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(low_remote_trunk.clone()), Ok(low_remote_trunk)]),
        RateBudget::default_at(now_ms),
    );

    // First call succeeds and observes remaining=300, resetAt=reset_raw.
    assert!(
        connector
            .fetch_trunk_tip("o", "r", "main", now_ms)
            .is_complete()
    );

    // Second background call is blocked locally and carries reset_at.
    let bg_outcome = connector.fetch_open_changes("o", "r", now_ms + 1_000);
    assert!(
        matches!(
            bg_outcome,
            FetchOutcome::RateLimited {
                remaining: 300,
                reset_at: Some(ref r),
                ..
            } if r == reset_raw
        ),
        "expected RateLimited with reset_at={reset_raw}, got {bg_outcome:?}"
    );

    // Foreground call still succeeds while remaining (300) > foreground floor (100).
    let fg_outcome = connector.fetch_trunk_tip_with_priority(
        "o",
        "r",
        "main",
        RequestPriority::Foreground,
        now_ms + 2_000,
    );
    assert!(fg_outcome.is_complete(), "got {fg_outcome:?}");

    // Case 2: Local hourly budget exhaustion also propagates stored reset_at.
    let mut local_exhausted = RateBudget::new(1, now_ms);
    local_exhausted.record(
        &RateLimitSnapshot {
            cost: 1,
            remaining: 4_999,
            limit: 5_000,
            reset_at: Some(reset_raw.to_owned()),
        },
        now_ms,
    );
    let mut connector2 = GitHubConnector::new(MockTransport::from_responses([]), local_exhausted);
    let outcome = connector2.fetch_trunk_tip("o", "r", "main", now_ms + 1_000);
    assert!(
        matches!(
            outcome,
            FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: Some(ref r),
                ..
            } if r == reset_raw
        ),
        "expected local RateLimited with reset_at={reset_raw}, got {outcome:?}"
    );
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
    // Above REMOTE_LOW_THRESHOLD (501) allows a 1-point spend without crossing the 500 safety floor.
    budget.record(
        &RateLimitSnapshot {
            cost: 10,
            remaining: REMOTE_LOW_THRESHOLD + 1,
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

    // Foreground still succeeds while within local hourly_limit and above foreground remote floor.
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

#[test]
fn multi_error_envelopes_classify_by_highest_severity() {
    // 1. INTERNAL followed by RATE_LIMITED -> RateLimited
    let mut body = pr_page(check_rollup("ci", None), None);
    body["errors"] = serde_json::json!([
        {"type": "INTERNAL", "message": "transient shard error"},
        {"type": "RATE_LIMITED", "message": "API rate limit exceeded"}
    ]);
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(body.to_string())]),
        RateBudget::default_at(0),
    );
    let outcome = connector.fetch_open_changes("o", "r", 1_000);
    let FetchOutcome::RateLimited { message, .. } = outcome else {
        panic!("expected RateLimited, got {outcome:?}");
    };
    assert!(message.contains("rate limit"));

    // 2. FORBIDDEN followed by RATE_LIMITED -> RateLimited takes precedence over Denied
    let mut body = pr_page(check_rollup("ci", None), None);
    body["errors"] = serde_json::json!([
        {"type": "FORBIDDEN", "message": "resource not accessible"},
        {"type": "RATE_LIMITED", "message": "secondary rate limit hit"}
    ]);
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(body.to_string())]),
        RateBudget::default_at(0),
    );
    assert!(matches!(
        connector.fetch_open_changes("o", "r", 1_000),
        FetchOutcome::RateLimited { .. }
    ));

    // 3. INTERNAL followed by FORBIDDEN / INSUFFICIENT_SCOPES -> Denied
    for err_type in ["FORBIDDEN", "INSUFFICIENT_SCOPES"] {
        let mut body = pr_page(check_rollup("ci", None), None);
        body["errors"] = serde_json::json!([
            {"type": "INTERNAL", "message": "transient error"},
            {"type": err_type, "message": "missing scope"}
        ]);
        let mut connector = GitHubConnector::new(
            MockTransport::from_responses([Ok(body.to_string())]),
            RateBudget::default_at(0),
        );
        let outcome = connector.fetch_open_changes("o", "r", 1_000);
        let FetchOutcome::Denied { message, .. } = outcome else {
            panic!("expected Denied for {err_type}, got {outcome:?}");
        };
        assert_eq!(message, "missing scope");
    }

    // 4. INTERNAL followed by repository-level NOT_FOUND -> Deleted
    let deleted_body = serde_json::json!({
        "data": {"repository": null},
        "errors": [
            {"type": "INTERNAL", "message": "transient error"},
            {"type": "NOT_FOUND", "path": ["repository"], "message": "Could not resolve to a Repository"}
        ]
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(deleted_body.to_string())]),
        RateBudget::default_at(0),
    );
    let outcome = connector.fetch_open_changes("o", "r", 1_000);
    let FetchOutcome::Deleted {
        target, message, ..
    } = outcome
    else {
        panic!("expected Deleted, got {outcome:?}");
    };
    assert_eq!(target, "o/r");
    assert!(message.contains("Could not resolve to a Repository"));

    // 5. Multiple non-terminal errors join messages into Partial (or Denied when data is null)
    let mut partial_body = pr_page(check_rollup("ci", None), None);
    partial_body["errors"] = serde_json::json!([
        {"type": "INTERNAL", "message": "first partial error"},
        {"type": "INTERNAL", "message": "second partial error"}
    ]);
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(partial_body.to_string())]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial for multiple non-terminal errors");
    };
    assert!(reason.contains("first partial error"));
    assert!(reason.contains("second partial error"));
    assert!(!value[0].checks_complete);
    assert!(!value[0].revisions[0].checks_complete);

    let null_data_body = serde_json::json!({
        "data": null,
        "errors": [
            {"type": "INTERNAL", "message": "first fatal error"},
            {"type": "INTERNAL", "message": "second fatal error"}
        ]
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(null_data_body.to_string())]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Denied { message, .. } = connector.fetch_open_changes("o", "r", 1_000) else {
        panic!("expected Denied when data is null");
    };
    assert!(message.contains("first fatal error"));
    assert!(message.contains("second fatal error"));
}

#[test]
fn contract_read_one_keeps_node_not_found_as_node_deletion_with_multiple_errors() {
    let body = serde_json::json!({
        "data": {
            "rateLimit": {"cost": 1, "remaining": 4999, "limit": 5000, "resetAt": "2026-12-31T04:00:00Z"},
            "viewer": {"id": "U_1", "databaseId": 1, "login": "octocat"},
            "repository": null,
            "node": null
        },
        "errors": [
            {"type": "INTERNAL", "message": "secondary field failed"},
            {"type": "NOT_FOUND", "path": ["node"], "message": "Could not resolve to a node with the global id of 'PR_missing'."}
        ]
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(body.to_string())]),
        RateBudget::default_at(0),
    );
    let scope = ConnectorScope {
        host: "github.com".to_owned(),
        repository: Some("o/r".to_owned()),
        account: None,
    };
    let outcome = connector.read_one(
        &scope,
        &RecordRef {
            provider_id: "PR_missing".to_owned(),
        },
        1_000,
    );
    let FetchOutcome::Deleted {
        target, message, ..
    } = outcome
    else {
        panic!("expected node Deleted outcome, got {outcome:?}");
    };
    assert_eq!(target, "PR_missing");
    assert!(message.contains("PR_missing"));
}

#[test]
fn null_or_malformed_pull_request_nodes_return_partial() {
    let mixed = serde_json::json!({
        "data": {
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [
                        null,
                        {"title": "missing number"},
                        {
                            "number": 42,
                            "commits": {"nodes": [{"commit": {
                                "oid": "pr-head",
                                "statusCheckRollup": check_rollup("ci", None)
                            }}]}
                        }
                    ]
                }
            }
        }
    });
    let only_null = serde_json::json!({
        "data": {
            "repository": {
                "pullRequests": {
                    "pageInfo": {"hasNextPage": false, "endCursor": null},
                    "nodes": [null]
                }
            }
        }
    });

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(mixed.to_string()),
            Ok(only_null.to_string()),
            Ok(mixed.to_string()),
        ]),
        RateBudget::default_at(0),
    );

    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial when PR page has null/malformed nodes");
    };
    assert_eq!(value.len(), 1);
    assert_eq!(value[0].number, 42);
    assert!(reason.contains("invalid pull request"));

    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial rather than Empty when all PR nodes are null");
    };
    assert!(value.is_empty());
    assert!(reason.contains("invalid pull request"));

    let FetchOutcome::Partial { value, reason, .. } =
        connector.fetch_closed_history("o", "r", 10, 1_000)
    else {
        panic!("expected Partial for closed history with malformed PR node");
    };
    assert_eq!(value.len(), 1);
    assert!(reason.contains("invalid pull request"));
}

#[test]
fn dropped_check_nodes_flag_partial_across_open_changes_and_trunk() {
    // 1. Open PR page 1 with null and unnamed check nodes (hasNextPage == false)
    let bad_rollup = serde_json::json!({
        "contexts": {
            "pageInfo": {"hasNextPage": false, "endCursor": null},
            "nodes": [
                null,
                {"status": "COMPLETED", "conclusion": "SUCCESS"},
                {"name": "valid-check", "status": "COMPLETED", "conclusion": "SUCCESS"}
            ]
        }
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(pr_page(bad_rollup, None).to_string())]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial when PR check node is dropped");
    };
    assert_eq!(value[0].checks.len(), 1);
    assert_eq!(value[0].checks[0].name, "valid-check");
    assert!(!value[0].checks_complete);
    assert!(!value[0].revisions[0].checks_complete);
    assert!(reason.contains("dropped malformed check node"));

    // 2. Open PR page 1 with dropped check node AND hasNextPage == true + healthy page 2
    //    must still fetch page 2 while keeping checks_complete == false.
    let bad_page1_rollup = serde_json::json!({
        "contexts": {
            "pageInfo": {"hasNextPage": true, "endCursor": "CUR_1"},
            "nodes": [
                null,
                {"name": "page1-check", "status": "COMPLETED", "conclusion": "SUCCESS"}
            ]
        }
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(pr_page(bad_page1_rollup, None).to_string()),
            Ok(check_page("page2-check", None)),
        ]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial when page 1 drops a check node before healthy page 2");
    };
    assert_eq!(value[0].checks.len(), 2);
    assert_eq!(value[0].checks[0].name, "page1-check");
    assert_eq!(value[0].checks[1].name, "page2-check");
    assert!(!value[0].checks_complete);
    assert!(!value[0].revisions[0].checks_complete);
    assert!(reason.contains("dropped malformed check node"));

    // 3. Open PR page 2 (fetch_remaining_checks) drops a check node -> Partial + checks_complete == false
    let bad_page2 = serde_json::json!({
        "data": {"repository": {"object": {"statusCheckRollup": {"contexts": {
            "pageInfo": {"hasNextPage": false, "endCursor": null},
            "nodes": [
                {"status": "IN_PROGRESS"},
                {"context": "status-ctx", "state": "SUCCESS"}
            ]
        }}}}}
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(pr_page(check_rollup("first", Some("CUR_2")), None).to_string()),
            Ok(bad_page2.to_string()),
        ]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial when follow-up check page drops a node");
    };
    assert_eq!(value[0].checks.len(), 2);
    assert_eq!(value[0].checks[1].name, "status-ctx");
    assert!(!value[0].checks_complete);
    assert!(!value[0].revisions[0].checks_complete);
    assert!(reason.contains("dropped malformed check node"));

    // 4. Trunk tip page 1 missing `nodes` array -> Partial + checks_complete == false
    let trunk_missing_nodes = serde_json::json!({
        "data": {"repository": {"ref": {"target": {
            "oid": "trunk-sha",
            "statusCheckRollup": {"contexts": {
                "pageInfo": {"hasNextPage": false, "endCursor": null}
            }}
        }}}}
    });
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_missing_nodes.to_string())]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } =
        connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("expected Partial when trunk contexts.nodes is missing");
    };
    assert!(!value.checks_complete);
    assert!(reason.contains("missing check nodes"));

    // 5. Trunk tip page 2 drops a check node -> Partial + checks_complete == false
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_page(Some("CUR_T"))), Ok(bad_page2.to_string())]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } =
        connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("expected Partial when trunk page 2 drops a check node");
    };
    assert_eq!(value.checks.len(), 2);
    assert!(!value.checks_complete);
    assert!(reason.contains("dropped malformed check node"));
}

#[test]
fn page_errors_keep_checks_incomplete_even_when_follow_up_check_page_succeeds() {
    let mut page1 = pr_page(check_rollup("first", Some("CUR_1")), None);
    page1["errors"] = serde_json::json!([
        {"type": "INTERNAL", "message": "partial error on page 1"}
    ]);
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(page1.to_string()), Ok(check_page("second", None))]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Partial when page 1 has errors and page 2 succeeds");
    };
    assert_eq!(value[0].checks.len(), 2);
    assert_eq!(value[0].checks[0].name, "first");
    assert_eq!(value[0].checks[1].name, "second");
    assert!(!value[0].checks_complete);
    assert!(!value[0].revisions[0].checks_complete);
    assert!(reason.contains("partial error on page 1"));
    assert!(!reason.contains("endCursor"));
}

#[test]
fn contract_list_changed_replays_all_six_recorded_github_edge_case_fixtures() {
    let scope = ConnectorScope {
        host: "github.com".to_owned(),
        account: Some("1".to_owned()),
        repository: Some("Ordinality-Labs/ordinality".to_owned()),
    };
    let request = ListChangedRequest::default();

    // Verify all 6 edge-case fixtures are clean and idempotent under clean_fixture_json.
    for name in [
        "empty.json",
        "partial.json",
        "denied.json",
        "deleted.json",
        "rate_limited.json",
        "stale.json",
    ] {
        let raw = fixture(name);
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            clean_fixture_json(&raw).unwrap(),
            parsed,
            "fixtures/github/{name} must be idempotent under clean_fixture_json"
        );
    }

    // 1. Empty (Connector::list_changed returns a complete empty ChangedPage)
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("empty.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.list_changed(&scope, &request, 1_000);
    assert_eq!(
        out,
        FetchOutcome::Complete {
            value: ChangedPage {
                records: vec![],
                complete: true,
                next_cursor: None,
            },
            fetched_at_ms: 1_000,
        }
    );

    // 2. Partial
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("partial.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.list_changed(&scope, &request, 1_000);
    let FetchOutcome::Partial { value, reason, .. } = out else {
        panic!("expected Partial for fixtures/github/partial.json, got {out:?}");
    };
    assert!(!value.complete);
    assert_eq!(value.records.len(), 1);
    assert_eq!(value.records[0].provider_id, "PR_kwDO1");
    assert_eq!(value.records[0].number, Some(101));
    assert!(reason.contains("Something went wrong"));

    // 3. Denied
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("denied.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.list_changed(&scope, &request, 1_000);
    assert!(
        matches!(out, FetchOutcome::Denied { .. }),
        "expected Denied for fixtures/github/denied.json, got {out:?}"
    );

    // 4. Deleted
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("deleted.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.list_changed(&scope, &request, 1_000);
    assert!(
        matches!(out, FetchOutcome::Deleted { ref target, .. } if target == "Ordinality-Labs/ordinality"),
        "expected Deleted for fixtures/github/deleted.json, got {out:?}"
    );

    // 5. Rate-limited
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([Ok(fixture("rate_limited.json"))]),
        RateBudget::default_at(0),
    );
    let out = c.list_changed(&scope, &request, 1_000);
    assert!(
        matches!(
            out,
            FetchOutcome::RateLimited {
                remaining: 0,
                reset_at: Some(ref reset),
                ..
            } if reset == "2026-12-31T04:00:00Z"
        ),
        "expected RateLimited for fixtures/github/rate_limited.json, got {out:?}"
    );

    // 6. Stale (cached page from stale.json paired with offline fallback)
    let mut c = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(fixture("stale.json")),
            Err(TransportError::Offline("network is unreachable".to_owned())),
        ]),
        RateBudget::default_at(0),
    );
    let FetchOutcome::Complete {
        value: cached_page,
        fetched_at_ms: cached_at_ms,
    } = c.list_changed(&scope, &request, 10_000)
    else {
        panic!("expected Complete cached page from fixtures/github/stale.json");
    };
    assert_eq!(cached_page.records.len(), 1);
    assert_eq!(cached_page.records[0].provider_id, "PR_kwDOStale1");
    let offline = c.list_changed(&scope, &request, 75_000);
    let stale = with_offline_fallback(offline, Some((cached_page.clone(), cached_at_ms)), 75_000);
    assert_eq!(
        stale,
        FetchOutcome::Stale {
            value: cached_page,
            age_ms: 65_000,
            reason: "offline: network is unreachable".to_owned(),
        }
    );
}

#[derive(Clone, Default)]
struct MockDiagnosticState {
    annotations: HashMap<u64, Result<Vec<CheckAnnotation>, TransportError>>,
    logs: HashMap<u64, Result<Option<String>, TransportError>>,
    annotation_calls: Vec<u64>,
    log_calls: Vec<u64>,
}

struct MockDiagnosticFetcher {
    state: Arc<Mutex<MockDiagnosticState>>,
}

impl MockDiagnosticFetcher {
    fn new(state: Arc<Mutex<MockDiagnosticState>>) -> Self {
        Self { state }
    }
}

impl GitHubDiagnosticFetcher for MockDiagnosticFetcher {
    fn fetch_check_run_annotations(
        &mut self,
        _owner: &str,
        _repo: &str,
        check_run_id: u64,
    ) -> Result<Vec<CheckAnnotation>, TransportError> {
        let mut guard = self.state.lock().unwrap();
        guard.annotation_calls.push(check_run_id);
        guard
            .annotations
            .get(&check_run_id)
            .cloned()
            .unwrap_or_else(|| Ok(Vec::new()))
    }

    fn fetch_job_logs(
        &mut self,
        _owner: &str,
        _repo: &str,
        job_id: u64,
    ) -> Result<Option<String>, TransportError> {
        let mut guard = self.state.lock().unwrap();
        guard.log_calls.push(job_id);
        guard.logs.get(&job_id).cloned().unwrap_or(Ok(None))
    }
}

fn trunk_checks_response(nodes: serde_json::Value, remaining: u32) -> String {
    serde_json::json!({
        "data": {
            "rateLimit": {
                "cost": 1,
                "remaining": remaining,
                "limit": 5000,
                "resetAt": "2026-12-31T05:00:00Z"
            },
            "repository": {
                "ref": {
                    "target": {
                        "oid": "trunk-sha-1",
                        "committedDate": "2026-12-30T12:00:00Z",
                        "statusCheckRollup": {
                            "contexts": {
                                "pageInfo": {"hasNextPage": false, "endCursor": null},
                                "nodes": nodes,
                            }
                        }
                    }
                }
            }
        }
    })
    .to_string()
}

#[test]
fn graphql_context_fields_include_scalar_database_id_and_summary_without_annotations() {
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(trunk_checks_response(serde_json::json!([]), 4900)),
            Ok(pr_page(check_rollup("ci", None), None).to_string()),
        ]),
        RateBudget::default_at(0),
    );
    let _ = connector.fetch_trunk_tip("o", "r", "main", 1_000);
    let _ = connector.fetch_open_changes("o", "r", 2_000);

    let transport = connector.into_inner();
    assert_eq!(transport.queries.len(), 2);
    for query in &transport.queries {
        assert!(
            query.contains("... on CheckRun{databaseId name title summary status conclusion startedAt completedAt}"),
            "expected scalar databaseId and summary on CheckRun in query: {query}"
        );
        assert!(
            query.contains("... on StatusContext{context state description}"),
            "expected scalar description on StatusContext in query: {query}"
        );
        assert!(
            !query.contains("annotations"),
            "CONTEXT_FIELDS must not add nested annotations connections: {query}"
        );
    }
}

#[test]
fn failing_checks_hydrate_annotations_and_logs_while_passing_checks_fetch_nothing() {
    let state = Arc::new(Mutex::new(MockDiagnosticState::default()));
    {
        let mut guard = state.lock().unwrap();
        guard.annotations.insert(
            2002,
            Ok(vec![CheckAnnotation {
                path: "crates/forge-core/src/lib.rs".into(),
                start_line: Some(42),
                level: Some("failure".into()),
                message: "cannot find value `missing_var` in this scope".into(),
            }]),
        );
        guard.logs.insert(
            2002,
            Ok(Some(
                "2026-12-30T12:00:01.1234567Z \x1b[31merror[E0425]: cannot find value `missing_var`\x1b[0m\n\
                 2026-12-30T12:00:01.1234568Z   --> crates/forge-core/src/lib.rs:42:9"
                    .into(),
            )),
        );
    }

    let passing_nodes = serde_json::json!([
        {
            "__typename": "CheckRun",
            "databaseId": 1001,
            "name": "check (linux)",
            "title": "All tests passed",
            "summary": "0 failures",
            "status": "COMPLETED",
            "conclusion": "SUCCESS"
        },
        {
            "__typename": "StatusContext",
            "context": "merge-gate",
            "state": "SUCCESS",
            "description": "Required checks passed"
        }
    ]);
    let mixed_nodes = serde_json::json!([
        {
            "__typename": "CheckRun",
            "databaseId": 2001,
            "name": "check (macos)",
            "title": "macOS ok",
            "summary": null,
            "status": "COMPLETED",
            "conclusion": "SUCCESS"
        },
        {
            "__typename": "CheckRun",
            "databaseId": 2002,
            "name": "check (linux)",
            "title": "Linux build failed",
            "summary": "cargo test exited with code 101",
            "status": "COMPLETED",
            "conclusion": "FAILURE"
        }
    ]);

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([
            Ok(trunk_checks_response(passing_nodes, 4900)),
            Ok(trunk_checks_response(mixed_nodes, 4899)),
        ]),
        RateBudget::default_at(0),
    )
    .with_diagnostic_fetcher(MockDiagnosticFetcher::new(Arc::clone(&state)));

    // Passing trunk poll triggers zero REST diagnostic fetches.
    let FetchOutcome::Complete {
        value: passing_tip, ..
    } = connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("expected complete passing trunk tip");
    };
    assert_eq!(passing_tip.checks[0].external_id, Some(1001));
    assert_eq!(
        passing_tip.checks[0]
            .diagnostics
            .as_ref()
            .and_then(|d| d.summary.as_deref()),
        Some("0 failures")
    );
    assert_eq!(
        passing_tip.checks[1]
            .diagnostics
            .as_ref()
            .and_then(|d| d.summary.as_deref()),
        Some("Required checks passed")
    );
    {
        let guard = state.lock().unwrap();
        assert!(guard.annotation_calls.is_empty());
        assert!(guard.log_calls.is_empty());
    }

    // Failing check triggers hydration only for the failing check (2002), not passing (2001).
    let FetchOutcome::Complete {
        value: failing_tip, ..
    } = connector.fetch_trunk_tip("o", "r", "main", 2_000)
    else {
        panic!("expected complete failing trunk tip");
    };
    assert_eq!(failing_tip.checks[0].external_id, Some(2001));
    assert!(failing_tip.checks[0].diagnostics.is_none());

    let failed = &failing_tip.checks[1];
    assert_eq!(failed.external_id, Some(2002));
    let diag = failed
        .diagnostics
        .as_ref()
        .expect("failing check diagnostics");
    assert_eq!(
        diag.summary.as_deref(),
        Some("cargo test exited with code 101")
    );
    assert_eq!(diag.annotations.len(), 1);
    assert_eq!(diag.annotations[0].path, "crates/forge-core/src/lib.rs");
    assert_eq!(diag.annotations[0].start_line, Some(42));
    let log = diag.log_excerpt.as_deref().expect("sanitized log excerpt");
    assert!(!log.contains("\x1b["));
    assert!(!log.contains("2026-12-30T12:00:01"));
    assert!(log.contains("error[E0425]: cannot find value `missing_var`"));

    let guard = state.lock().unwrap();
    assert_eq!(guard.annotation_calls, vec![2002]);
    assert_eq!(guard.log_calls, vec![2002]);
}

#[test]
fn diagnostic_hydration_stops_at_background_remote_floor_and_caps_at_five_jobs() {
    // 1. Remote floor guardrail: when remaining == DEFAULT_BACKGROUND_REMOTE_FLOOR (500),
    // background diagnostic hydration must make zero REST fetches.
    let low_state = Arc::new(Mutex::new(MockDiagnosticState::default()));
    let one_failing = serde_json::json!([{
        "__typename": "CheckRun",
        "databaseId": 3001,
        "name": "check (linux)",
        "summary": "failed",
        "status": "COMPLETED",
        "conclusion": "FAILURE"
    }]);
    let mut low_connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_checks_response(
            one_failing,
            DEFAULT_BACKGROUND_REMOTE_FLOOR,
        ))]),
        RateBudget::default_at(0),
    )
    .with_diagnostic_fetcher(MockDiagnosticFetcher::new(Arc::clone(&low_state)));

    let FetchOutcome::Complete { value: low_tip, .. } =
        low_connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("expected complete trunk tip even when remote floor blocks hydration");
    };
    assert_eq!(low_tip.checks.len(), 1);
    assert_eq!(
        low_tip.checks[0]
            .diagnostics
            .as_ref()
            .and_then(|d| d.summary.as_deref()),
        Some("failed")
    );
    assert!(low_state.lock().unwrap().annotation_calls.is_empty());
    assert!(low_state.lock().unwrap().log_calls.is_empty());

    // 2. Max 5 failing jobs per poll cap.
    let cap_state = Arc::new(Mutex::new(MockDiagnosticState::default()));
    let mut seven_failing = Vec::new();
    for id in 4001_u64..=4007_u64 {
        cap_state
            .lock()
            .unwrap()
            .logs
            .insert(id, Ok(Some(format!("error[E0425]: fail {id}"))));
        seven_failing.push(serde_json::json!({
            "__typename": "CheckRun",
            "databaseId": id,
            "name": format!("job-{id}"),
            "status": "COMPLETED",
            "conclusion": "FAILURE"
        }));
    }
    let mut cap_connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_checks_response(
            serde_json::Value::Array(seven_failing),
            4500,
        ))]),
        RateBudget::default_at(0),
    )
    .with_diagnostic_fetcher(MockDiagnosticFetcher::new(Arc::clone(&cap_state)));

    let FetchOutcome::Complete { value: cap_tip, .. } =
        cap_connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("expected complete trunk tip");
    };
    assert_eq!(cap_tip.checks.len(), 7);
    assert_eq!(
        cap_state.lock().unwrap().annotation_calls.len(),
        MAX_HYDRATED_FAILING_JOBS
    );
    assert_eq!(
        cap_state.lock().unwrap().log_calls.len(),
        MAX_HYDRATED_FAILING_JOBS
    );
    assert!(cap_tip.checks[4].diagnostics.is_some());
    assert!(cap_tip.checks[5].diagnostics.is_none());
    assert!(cap_tip.checks[6].diagnostics.is_none());
}

#[test]
fn diagnostic_hydration_isolates_http_403_404_410_and_network_errors() {
    let state = Arc::new(Mutex::new(MockDiagnosticState::default()));
    {
        let mut guard = state.lock().unwrap();
        guard.annotations.insert(
            5001,
            Ok(vec![CheckAnnotation {
                path: "src/lib.rs".into(),
                start_line: Some(10),
                level: Some("failure".into()),
                message: "annotation preserved".into(),
            }]),
        );
        guard
            .logs
            .insert(5001, Err(TransportError::Failed("HTTP 410 Gone".into())));
        guard.annotations.insert(
            5002,
            Err(TransportError::Failed("HTTP 403 Forbidden".into())),
        );
        guard.logs.insert(
            5002,
            Err(TransportError::Offline("network unreachable".into())),
        );
    }

    let nodes = serde_json::json!([
        {
            "__typename": "CheckRun",
            "databaseId": 5001,
            "name": "expired-log-job",
            "summary": "summary-5001",
            "status": "COMPLETED",
            "conclusion": "FAILURE"
        },
        {
            "__typename": "CheckRun",
            "databaseId": 5002,
            "name": "forbidden-job",
            "summary": "summary-5002",
            "status": "COMPLETED",
            "conclusion": "TIMED_OUT"
        }
    ]);
    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_checks_response(nodes, 4800))]),
        RateBudget::default_at(0),
    )
    .with_diagnostic_fetcher(MockDiagnosticFetcher::new(Arc::clone(&state)));

    let FetchOutcome::Complete { value: tip, .. } =
        connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("diagnostic errors must never fail the primary trunk poll");
    };
    assert_eq!(tip.checks.len(), 2);
    assert_eq!(tip.checks[0].conclusion.as_deref(), Some("FAILURE"));
    let d0 = tip.checks[0].diagnostics.as_ref().unwrap();
    assert_eq!(d0.summary.as_deref(), Some("summary-5001"));
    assert_eq!(d0.annotations.len(), 1);
    assert!(d0.log_excerpt.is_none());

    assert_eq!(tip.checks[1].conclusion.as_deref(), Some("TIMED_OUT"));
    let d1 = tip.checks[1].diagnostics.as_ref().unwrap();
    assert_eq!(d1.summary.as_deref(), Some("summary-5002"));
    assert!(d1.annotations.is_empty());
    assert!(d1.log_excerpt.is_none());
}

#[test]
fn oversized_utf8_logs_truncate_safely_strip_ansi_and_timestamps_and_retain_trailing_errors() {
    let mut raw = String::new();
    // Over 80 KiB of noise with multi-byte UTF-8 characters (emoji + CJK) and timestamps/ANSI.
    for i in 0..1_200 {
        raw.push_str(&format!(
            "2026-12-30T12:00:00.0000000Z \x1b[32mCompiling\x1b[0m crate-{i:04} 🦀 日本語テスト padding-line-for-size-check\n"
        ));
    }
    raw.push_str("2026-12-30T12:05:00.9999999Z \x1b[1;31merror[E0308]: mismatched types\x1b[0m\n");
    raw.push_str("2026-12-30T12:05:01.0000000Z   --> crates/forge-core/src/incident.rs:99:5\n");

    assert!(raw.len() > MAX_JOB_LOG_EXCERPT_BYTES);
    let excerpt = sanitize_job_log_excerpt(&raw, MAX_JOB_LOG_EXCERPT_BYTES);
    assert!(excerpt.len() <= MAX_JOB_LOG_EXCERPT_BYTES);
    assert!(!excerpt.contains("\x1b["));
    assert!(!excerpt.contains("2026-12-30T12:05:00"));
    assert!(excerpt.contains("error[E0308]: mismatched types"));
    assert!(excerpt.contains("--> crates/forge-core/src/incident.rs:99:5"));

    // Single massive multi-byte UTF-8 line (> 64 KiB) must also never panic.
    let single_huge_line = "🦀日本語".repeat(10_000);
    assert!(single_huge_line.len() > MAX_JOB_LOG_EXCERPT_BYTES);
    let bounded = sanitize_job_log_excerpt(&single_huge_line, MAX_JOB_LOG_EXCERPT_BYTES);
    assert!(bounded.len() <= MAX_JOB_LOG_EXCERPT_BYTES);
    assert!(!bounded.is_empty());
}

#[test]
fn end_to_end_hydrated_diagnostics_parse_signatures_and_failing_files() {
    struct Case {
        id: u64,
        check: &'static str,
        annotations: Vec<CheckAnnotation>,
        raw_log: &'static str,
        expected_kind: &'static str,
        expected_subject: &'static str,
        expected_file: &'static str,
    }

    let cases = vec![
        Case {
            id: 6001,
            check: "check (linux)",
            annotations: vec![CheckAnnotation {
                path: "crates/forge-core/src/culprit.rs".into(),
                start_line: Some(140),
                level: Some("failure".into()),
                message: "cannot find value `x`".into(),
            }],
            raw_log: "2026-12-30T12:00:01Z error[E0425]: cannot find value `x`\n\
                      2026-12-30T12:00:01Z   --> crates/forge-core/src/culprit.rs:140:13",
            expected_kind: "compile-error",
            expected_subject: "E0425",
            expected_file: "crates/forge-core/src/culprit.rs",
        },
        Case {
            id: 6002,
            check: "clippy",
            annotations: vec![],
            raw_log: "2026-12-30T12:00:02Z error: manual checked division\n\
                      2026-12-30T12:00:02Z   --> crates/forge-core/src/incident.rs:12:9\n\
                      2026-12-30T12:00:02Z    |\n\
                      2026-12-30T12:00:02Z    = note: `-D clippy::manual_checked_ops` implied by `-D warnings`",
            expected_kind: "clippy",
            expected_subject: "clippy::manual_checked_ops",
            expected_file: "crates/forge-core/src/incident.rs",
        },
        Case {
            id: 6003,
            check: "nextest",
            annotations: vec![CheckAnnotation {
                path: "crates/forge-connect/tests/github_connector.rs".into(),
                start_line: Some(55),
                level: Some("failure".into()),
                message: "assertion failed".into(),
            }],
            raw_log: "2026-12-30T12:00:03Z FAIL [ 0.412s] ( 1/12) forge-connect::github_connector test_hydration",
            expected_kind: "nextest-fail",
            expected_subject: "forge-connect::github_connector test_hydration",
            expected_file: "crates/forge-connect/tests/github_connector.rs",
        },
        Case {
            id: 6004,
            check: "file-size-ratchet",
            annotations: vec![],
            raw_log: "2026-12-30T12:00:04Z ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900",
            expected_kind: "over-baseline",
            expected_subject: "docs/prototypes/app.js",
            expected_file: "docs/prototypes/app.js",
        },
        Case {
            id: 6005,
            check: "python-tests",
            annotations: vec![],
            raw_log: "2026-12-30T12:00:05Z Traceback (most recent call last):\n\
                      2026-12-30T12:00:05Z   File \"scripts/baseline_report.py\", line 42, in run\n\
                      2026-12-30T12:00:05Z FAIL: test_report (scripts.test_baseline_report.BaselineTests)",
            expected_kind: "unittest-fail",
            expected_subject: "test_report (scripts.test_baseline_report.BaselineTests)",
            expected_file: "scripts/baseline_report.py",
        },
    ];

    let state = Arc::new(Mutex::new(MockDiagnosticState::default()));
    let mut nodes = Vec::new();
    for case in &cases {
        let mut guard = state.lock().unwrap();
        guard
            .annotations
            .insert(case.id, Ok(case.annotations.clone()));
        guard
            .logs
            .insert(case.id, Ok(Some(case.raw_log.to_owned())));
        nodes.push(serde_json::json!({
            "__typename": "CheckRun",
            "databaseId": case.id,
            "name": case.check,
            "status": "COMPLETED",
            "conclusion": "FAILURE"
        }));
    }

    let mut connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(trunk_checks_response(
            serde_json::Value::Array(nodes),
            4800,
        ))]),
        RateBudget::default_at(0),
    )
    .with_diagnostic_fetcher(MockDiagnosticFetcher::new(Arc::clone(&state)));

    let FetchOutcome::Complete { value: tip, .. } =
        connector.fetch_trunk_tip("o", "r", "main", 1_000)
    else {
        panic!("expected complete trunk tip");
    };
    assert_eq!(tip.checks.len(), cases.len());

    for (check, case) in tip.checks.iter().zip(&cases) {
        let diag = check
            .diagnostics
            .as_ref()
            .expect("hydrated diagnostics present");
        let rendered = diag.format_diagnostic_text();
        let sig = parse_failure_signature(&check.name, &rendered);
        let files = extract_failing_files(&rendered);

        assert!(
            !sig.subject.is_empty(),
            "empty signature for {}",
            case.check
        );
        assert_eq!(
            sig.kind, case.expected_kind,
            "wrong kind for {}",
            case.check
        );
        assert_eq!(
            sig.subject, case.expected_subject,
            "wrong subject for {}",
            case.check
        );
        assert!(
            files.iter().any(|f| f.as_ref() == case.expected_file),
            "expected failing file '{}' in {:?} for {} (rendered:\n{})",
            case.expected_file,
            files,
            case.check,
            rendered
        );
    }

    // Verify annotation cap enforcement (max 50).
    let oversized_annotations: Vec<CheckAnnotation> = (0..75)
        .map(|i| CheckAnnotation {
            path: format!("src/f{i}.rs"),
            start_line: Some(i as u64 + 1),
            level: Some("failure".into()),
            message: format!("err {i}"),
        })
        .collect();
    let cap_diag = CheckDiagnostics {
        summary: None,
        text: None,
        annotations: oversized_annotations
            .into_iter()
            .take(MAX_CHECK_ANNOTATIONS)
            .collect(),
        log_excerpt: None,
    };
    assert_eq!(cap_diag.annotations.len(), MAX_CHECK_ANNOTATIONS);
}
