use std::collections::VecDeque;
use std::path::PathBuf;

use forge_connect::fixture::{FixtureError, record_mergify_fixture};
use forge_connect::{
    BatchOutcome, CheckEntry, ConnectorRegistry, ConnectorScope, DEFAULT_MERGIFY_API_VERSION,
    FetchOutcome, ListChangedRequest, MERGIFY_CHECK_NAME, MergifyConnector, MergifyHttpResponse,
    MergifyHttpTransport, QueueAttemptRecord, RecordRef, TransportError, classify_batch_jobs,
    parse_attempt_from_check, parse_batch_members_and_stack, parse_live_status_json,
    summarize_dequeue_reasons,
};
use serde_json::{Value, json};

fn http_ok(body: impl Into<String>) -> MergifyHttpResponse {
    MergifyHttpResponse {
        status: 200,
        body: body.into(),
        retry_after_seconds: None,
        rate_limit_remaining: None,
        rate_limit_reset: None,
    }
}

fn http_status(status: u16, body: impl Into<String>) -> MergifyHttpResponse {
    MergifyHttpResponse {
        status,
        body: body.into(),
        retry_after_seconds: None,
        rate_limit_remaining: None,
        rate_limit_reset: None,
    }
}

struct MockMergify {
    expected_url: String,
    response: String,
    seen_version: Option<String>,
}

impl MergifyHttpTransport for MockMergify {
    fn get(
        &mut self,
        url: &str,
        mergify_version: &str,
    ) -> Result<MergifyHttpResponse, TransportError> {
        assert_eq!(url, self.expected_url);
        assert_eq!(mergify_version, "2026-11-16");
        self.seen_version = Some(mergify_version.to_owned());
        Ok(http_ok(self.response.clone()))
    }
}

struct NoTransport;
impl MergifyHttpTransport for NoTransport {
    fn get(
        &mut self,
        _url: &str,
        _mergify_version: &str,
    ) -> Result<MergifyHttpResponse, TransportError> {
        unreachable!("history-only mode must never call HTTP")
    }
}

struct ScriptedMergify {
    responses: VecDeque<Result<MergifyHttpResponse, TransportError>>,
}

impl ScriptedMergify {
    fn new(responses: impl Into<Vec<Result<MergifyHttpResponse, TransportError>>>) -> Self {
        Self {
            responses: responses.into().into(),
        }
    }
}

impl MergifyHttpTransport for ScriptedMergify {
    fn get(
        &mut self,
        _url: &str,
        mergify_version: &str,
    ) -> Result<MergifyHttpResponse, TransportError> {
        assert_eq!(mergify_version, DEFAULT_MERGIFY_API_VERSION);
        self.responses
            .pop_front()
            .expect("unexpected Mergify transport call")
    }
}

fn fixture(dir: &str, name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(dir)
        .join(name);
    std::fs::read_to_string(path).unwrap()
}

#[test]
fn live_status_sends_pinned_version_and_preserves_unknown_batch_status() {
    let mut connector = MergifyConnector::with_transport(MockMergify {
        expected_url:
            "https://api.mergify.com/v1/repos/Ordinality-Labs/ordinality/merge-queue/status"
                .to_owned(),
        response: fixture("mergify", "live_status.json"),
        seen_version: None,
    });
    assert_eq!(connector.api_version(), DEFAULT_MERGIFY_API_VERSION);

    let FetchOutcome::Complete { value, .. } =
        connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000)
    else {
        panic!("expected Complete live status");
    };
    assert!(!value.paused);
    assert_eq!(value.batches.len(), 2);
    assert_eq!(value.batches[0].number, Some(5011));
    assert_eq!(value.batches[0].members, vec![4918, 4884]);
    assert_eq!(
        value.batches[1].outcome,
        BatchOutcome::Unknown("future_queue_state".to_owned())
    );
}

#[test]
fn live_batches_keep_uuid_identities_and_parent_ids() {
    let first_id = "550e8400-e29b-41d4-a716-446655440001";
    let second_id = "550e8400-e29b-41d4-a716-446655440002";
    let raw = serde_json::json!({"batches": [
        {"id": first_id, "parent_ids": []},
        {"id": second_id, "parent_ids": [first_id]},
        {"number": 7, "parent_ids": [5]},
    ]});
    let status = parse_live_status_json(&raw.to_string(), DEFAULT_MERGIFY_API_VERSION).unwrap();
    assert_eq!(status.batches[0].number, None);
    assert_eq!(status.batches[0].id.as_deref(), Some(first_id));
    assert!(status.batches[0].parent_ids.is_empty());
    assert_eq!(status.batches[1].number, None);
    assert_eq!(status.batches[1].id.as_deref(), Some(second_id));
    assert_eq!(status.batches[1].parent_ids, vec![first_id]);
    assert_eq!(status.batches[2].number, Some(7));
    assert_eq!(status.batches[2].stacked_on, vec![5]);
}

#[test]
fn live_batches_classify_status_codes_and_preserve_unknown_codes() {
    let raw = serde_json::json!({"batches": [
        {"id": 1, "status": {"code": "merged"}},
        {"id": 2, "status": {"code": "failed"}},
        {"id": 3, "status": {"code": "running"}},
        {"id": 4, "status": {"code": "future_queue_state"}},
        {"id": 5},
    ]});
    let status = parse_live_status_json(&raw.to_string(), DEFAULT_MERGIFY_API_VERSION).unwrap();
    let outcomes: Vec<_> = status
        .batches
        .into_iter()
        .map(|batch| batch.outcome)
        .collect();
    assert_eq!(
        outcomes,
        vec![
            BatchOutcome::Passed,
            BatchOutcome::Failed,
            BatchOutcome::Pending,
            BatchOutcome::Unknown("future_queue_state".to_owned()),
            BatchOutcome::Pending,
        ]
    );
}

#[test]
fn history_only_mode_reports_missing_live_state_explicitly() {
    let mut connector = MergifyConnector::<NoTransport>::history_only();
    let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(out, FetchOutcome::Denied { .. }));
    if let FetchOutcome::Denied { message, .. } = out {
        assert!(message.contains("live state is missing"));
    }

    let snap = connector.snapshot_from_history(Vec::new(), Vec::new(), 1_000);
    assert!(snap.live.is_none());
    assert!(
        snap.live_missing_reason
            .as_deref()
            .is_some_and(|r| r.contains("live state is missing"))
    );
}

#[test]
fn breaking_batches_show_linux_static_and_automation_skipped() {
    let rows: Vec<Value> =
        serde_json::from_str(&fixture("mergify", "breaking_batches.json")).unwrap();
    assert_eq!(rows.len(), 3);
    for (row, expected_num) in rows.iter().zip([4631_u64, 5011, 5178]) {
        assert_eq!(row["number"].as_u64(), Some(expected_num));
        let checks: Vec<CheckEntry> = row["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| CheckEntry {
                name: c["name"].as_str().unwrap().to_owned(),
                title: None,
                status: Some("COMPLETED".to_owned()),
                conclusion: c["conclusion"].as_str().map(ToOwned::to_owned),
                started_at: None,
                completed_at: None,
            })
            .collect();
        let (_ran, failed, skipped, outcome) = classify_batch_jobs(&checks);
        assert!(skipped.contains(&"check (linux static)".to_owned()));
        assert!(skipped.contains(&"check (linux automation)".to_owned()));
        assert!(failed.is_empty());
        assert_eq!(outcome, BatchOutcome::Passed);
    }
}

fn check_entry(name: &str, conclusion: Option<&str>) -> CheckEntry {
    CheckEntry {
        name: name.to_owned(),
        title: None,
        status: Some(if conclusion.is_some() {
            "COMPLETED".to_owned()
        } else {
            "IN_PROGRESS".to_owned()
        }),
        conclusion: conclusion.map(ToOwned::to_owned),
        started_at: None,
        completed_at: None,
    }
}

#[test]
fn cancelled_jobs_are_excluded_from_ran_and_yield_unknown() {
    let cancelled = check_entry("cancelled", Some("CANCELLED"));
    let (ran, failed, skipped, outcome) =
        classify_batch_jobs(&[cancelled.clone(), check_entry("passed", Some("SUCCESS"))]);
    assert_eq!(ran, vec!["passed"]);
    assert!(failed.is_empty());
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Unknown("CANCELLED".to_owned()));

    let (ran, failed, skipped, outcome) =
        classify_batch_jobs(&[cancelled, check_entry("timed out", Some("TIMED_OUT"))]);
    assert_eq!(ran, vec!["timed out"]);
    assert_eq!(failed, vec!["timed out"]);
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Failed);
}

#[test]
fn non_pass_conclusions_are_excluded_from_ran_and_never_pass() {
    for conclusion in ["NEUTRAL", "STALE", "CUSTOM_FUTURE_CONCLUSION"] {
        let (ran, failed, skipped, outcome) = classify_batch_jobs(&[
            check_entry("passed", Some("SUCCESS")),
            check_entry("non-pass", Some(conclusion)),
        ]);
        assert_eq!(ran, vec!["passed"]);
        assert!(failed.is_empty());
        assert!(skipped.is_empty());
        assert_eq!(outcome, BatchOutcome::Unknown(conclusion.to_owned()));
    }
}

#[test]
fn startup_failure_counts_as_batch_failure_and_precedes_non_pass() {
    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[
        check_entry("neutral", Some("NEUTRAL")),
        check_entry("startup", Some("STARTUP_FAILURE")),
    ]);
    assert_eq!(ran, vec!["startup"]);
    assert_eq!(failed, vec!["startup"]);
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Failed);
}

#[test]
fn pending_checks_take_precedence_over_non_pass_conclusions() {
    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[
        check_entry("cancelled", Some("CANCELLED")),
        check_entry("in-flight", None),
    ]);
    assert!(ran.is_empty());
    assert!(failed.is_empty());
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Pending);
}

#[test]
fn all_skipped_empty_and_mixed_batches_classify_strictly() {
    // All non-Mergify checks skipped must never pass.
    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[
        check_entry(MERGIFY_CHECK_NAME, Some("SUCCESS")),
        check_entry("check (linux static)", Some("SKIPPED")),
        check_entry("check (linux automation)", Some("SKIPPED")),
    ]);
    assert!(ran.is_empty());
    assert!(failed.is_empty());
    assert_eq!(
        skipped,
        vec!["check (linux static)", "check (linux automation)"]
    );
    assert_eq!(outcome, BatchOutcome::Unknown("SKIPPED".to_owned()));

    // Empty and Mergify-only check lists remain Pending.
    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[]);
    assert!(ran.is_empty());
    assert!(failed.is_empty());
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Pending);

    let (ran, failed, skipped, outcome) =
        classify_batch_jobs(&[check_entry(MERGIFY_CHECK_NAME, Some("SUCCESS"))]);
    assert!(ran.is_empty());
    assert!(failed.is_empty());
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Pending);

    // Mixed SUCCESS + SKIPPED passes while listing skipped checks.
    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[
        check_entry("check (linux static)", Some("SKIPPED")),
        check_entry("check (linux)", Some("SUCCESS")),
    ]);
    assert_eq!(ran, vec!["check (linux)"]);
    assert!(failed.is_empty());
    assert_eq!(skipped, vec!["check (linux static)"]);
    assert_eq!(outcome, BatchOutcome::Passed);
}

#[test]
fn parses_batch_members_and_stack_and_preserves_unknown_dequeue_reasons() {
    let (members, stacked) =
        parse_batch_members_and_stack("merge queue: embarking #4568, #4493 stacked on #4600");
    assert_eq!(members, vec![4568, 4493]);
    assert_eq!(stacked, vec![4600]);

    let manual = parse_attempt_from_check(
        4568,
        &CheckEntry {
            name: MERGIFY_CHECK_NAME.to_owned(),
            title: Some("Pull request manually updated".to_owned()),
            status: Some("COMPLETED".to_owned()),
            conclusion: Some("NEUTRAL".to_owned()),
            started_at: Some("2026-12-30T01:00:00Z".to_owned()),
            completed_at: Some("2026-12-30T01:10:00Z".to_owned()),
        },
        Some(4631),
    )
    .unwrap();
    let custom = QueueAttemptRecord {
        pr_number: 5000,
        entered_at: None,
        left_at: None,
        reason_raw: "custom vendor reason from future Mergify".to_owned(),
        batch_number: None,
    };
    let counts = summarize_dequeue_reasons(&[manual, custom]);
    assert_eq!(counts.get("Pull request manually updated"), Some(&1));
    assert_eq!(
        counts.get("custom vendor reason from future Mergify"),
        Some(&1)
    );
}

#[test]
fn recorded_window_reference_has_941_batches_and_659_failed() {
    let expected: Value =
        serde_json::from_str(&fixture("ordinality-2026-12-28", "expected.json")).unwrap();
    assert_eq!(expected["queue"]["batches"].as_u64(), Some(941));
    assert_eq!(expected["queue"]["failed"].as_u64(), Some(659));
}

#[test]
fn parse_live_status_json_rejects_non_objects_error_envelopes_and_missing_batches() {
    for invalid in [
        "null",
        "[]",
        "42",
        "\"ok\"",
        "true",
        "{}",
        r#"{"paused":false}"#,
        r#"{"batches":null}"#,
        r#"{"batches":{}}"#,
        r#"{"batches":"not-an-array"}"#,
    ] {
        assert!(
            parse_live_status_json(invalid, DEFAULT_MERGIFY_API_VERSION).is_err(),
            "expected error for payload: {invalid}"
        );
    }

    let not_found =
        parse_live_status_json(r#"{"message":"Not Found"}"#, DEFAULT_MERGIFY_API_VERSION)
            .unwrap_err();
    assert_eq!(not_found, "Not Found");

    let forbidden =
        parse_live_status_json(r#"{"detail":"Forbidden"}"#, DEFAULT_MERGIFY_API_VERSION)
            .unwrap_err();
    assert_eq!(forbidden, "Forbidden");
}

#[test]
fn classifies_401_403_404_410_429_and_stale_fallback_with_cache_eviction() {
    let live_body = json!({
        "paused": false,
        "batches": [{"id": 5011, "status": {"code": "running"}}]
    })
    .to_string();

    let mut connector = MergifyConnector::with_transport(ScriptedMergify::new(vec![
        // Cold cache + offline => Denied
        Err(TransportError::Offline("network down".to_owned())),
        // 401 and 403 => Denied
        Ok(http_status(401, r#"{"message":"Unauthorized"}"#)),
        Ok(http_status(403, r#"{"detail":"Forbidden"}"#)),
        // 429 => RateLimited with header metadata
        Ok(MergifyHttpResponse {
            status: 429,
            body: r#"{"message":"Too Many Requests"}"#.to_owned(),
            retry_after_seconds: Some(30),
            rate_limit_remaining: Some(0),
            rate_limit_reset: Some("2027-01-01T00:05:00Z".to_owned()),
        }),
        // 200 populates cache
        Ok(http_ok(live_body)),
        // Offline => Stale with age_ms
        Err(TransportError::Offline("timeout".to_owned())),
        // 503 => Stale with age_ms
        Ok(http_status(503, r#"{"message":"Service Unavailable"}"#)),
        // 404 => Deleted and evicts cache
        Ok(http_status(404, r#"{"message":"Not Found"}"#)),
        // Offline after 404 eviction => Denied (not Stale)
        Err(TransportError::Offline("still offline".to_owned())),
        // 410 => Deleted
        Ok(http_status(410, r#"{"detail":"Gone"}"#)),
    ]));

    assert!(matches!(
        connector.fetch_live_status("org", "repo", 1_000),
        FetchOutcome::Denied { message, fetched_at_ms: 1_000 } if message.contains("offline")
    ));
    assert!(matches!(
        connector.fetch_live_status("org", "repo", 1_100),
        FetchOutcome::Denied { message, fetched_at_ms: 1_100 } if message.contains("401")
    ));
    assert!(matches!(
        connector.fetch_live_status("org", "repo", 1_200),
        FetchOutcome::Denied { message, fetched_at_ms: 1_200 } if message.contains("403")
    ));
    match connector.fetch_live_status("org", "repo", 1_300) {
        FetchOutcome::RateLimited {
            remaining,
            reset_at,
            message,
            fetched_at_ms,
        } => {
            assert_eq!(remaining, 0);
            assert_eq!(reset_at.as_deref(), Some("2027-01-01T00:05:00Z"));
            assert!(message.contains("30s"));
            assert_eq!(fetched_at_ms, 1_300);
        }
        other => panic!("expected RateLimited, got {other:?}"),
    }

    assert!(matches!(
        connector.fetch_live_status("org", "repo", 2_000),
        FetchOutcome::Complete { value, fetched_at_ms: 2_000 } if value.batches.len() == 1
    ));
    match connector.fetch_live_status("org", "repo", 2_500) {
        FetchOutcome::Stale {
            value,
            age_ms,
            reason,
        } => {
            assert_eq!(value.batches[0].number, Some(5011));
            assert_eq!(age_ms, 500);
            assert!(reason.contains("timeout"));
        }
        other => panic!("expected Stale on offline, got {other:?}"),
    }
    match connector.fetch_live_status("org", "repo", 3_000) {
        FetchOutcome::Stale {
            value,
            age_ms,
            reason,
        } => {
            assert_eq!(value.batches[0].number, Some(5011));
            assert_eq!(age_ms, 1_000);
            assert!(reason.contains("503"));
        }
        other => panic!("expected Stale on 503, got {other:?}"),
    }
    assert!(matches!(
        connector.fetch_live_status("org", "repo", 3_500),
        FetchOutcome::Deleted { target, fetched_at_ms: 3_500, .. } if target == "org/repo"
    ));
    assert!(matches!(
        connector.fetch_live_status("org", "repo", 4_000),
        FetchOutcome::Denied {
            fetched_at_ms: 4_000,
            ..
        }
    ));
    assert!(matches!(
        connector.fetch_live_status("org", "repo", 4_500),
        FetchOutcome::Deleted { target, fetched_at_ms: 4_500, .. } if target == "org/repo"
    ));
}

#[test]
fn read_one_and_registry_propagate_deleted_rate_limited_and_stale() {
    let scope = ConnectorScope {
        host: "api.mergify.com".to_owned(),
        account: Some("ACCOUNT".to_owned()),
        repository: Some("org/repo".to_owned()),
    };
    let target = RecordRef {
        provider_id: "123".to_owned(),
    };
    let snapshot = json!({
        "paused": false,
        "batches": [{"id": 123, "status": {"code": "running"}}]
    })
    .to_string();

    let mut registry = ConnectorRegistry::default();
    registry
        .register(MergifyConnector::with_transport(ScriptedMergify::new(
            vec![
                // 1. identify succeeds and caches
                Ok(http_ok(snapshot.clone())),
                // 2. identify offline -> Stale
                Err(TransportError::Offline("offline".to_owned())),
                // 3. read_one succeeds (populates changes + record caches)
                Ok(http_ok(snapshot)),
                // 4. read_one 500 -> Stale
                Ok(http_status(500, r#"{"message":"Internal Server Error"}"#)),
                // 5. read_one 429 -> RateLimited
                Ok(MergifyHttpResponse {
                    status: 429,
                    body: String::new(),
                    retry_after_seconds: Some(15),
                    rate_limit_remaining: Some(0),
                    rate_limit_reset: Some("2027-01-01T00:10:00Z".to_owned()),
                }),
                // 6. read_one 410 -> Deleted (evicts caches)
                Ok(http_status(410, r#"{"message":"Queue disabled"}"#)),
                // 7. read_one offline after 410 eviction -> Denied
                Err(TransportError::Offline("offline".to_owned())),
                // 8. list_changed 404 -> Deleted
                Ok(http_status(404, r#"{"message":"Not Found"}"#)),
            ],
        )))
        .unwrap();

    assert!(matches!(
        registry.identify("mergify", &scope, 1_000).unwrap(),
        FetchOutcome::Complete { .. }
    ));
    assert!(matches!(
        registry.identify("mergify", &scope, 1_250).unwrap(),
        FetchOutcome::Stale { age_ms: 250, .. }
    ));

    assert!(matches!(
        registry.read_one("mergify", &scope, &target, 2_000).unwrap(),
        FetchOutcome::Complete { value, fetched_at_ms: 2_000 } if value.provider_id == "123"
    ));
    assert!(matches!(
        registry.read_one("mergify", &scope, &target, 2_400).unwrap(),
        FetchOutcome::Stale { value, age_ms: 400, .. } if value.provider_id == "123"
    ));
    assert!(matches!(
        registry.read_one("mergify", &scope, &target, 2_600).unwrap(),
        FetchOutcome::RateLimited {
            remaining: 0,
            reset_at: Some(reset),
            fetched_at_ms: 2_600,
            ..
        } if reset == "2027-01-01T00:10:00Z"
    ));
    assert!(matches!(
        registry.read_one("mergify", &scope, &target, 2_800).unwrap(),
        FetchOutcome::Deleted { target, fetched_at_ms: 2_800, .. } if target == "org/repo"
    ));
    assert!(matches!(
        registry
            .read_one("mergify", &scope, &target, 3_000)
            .unwrap(),
        FetchOutcome::Denied {
            fetched_at_ms: 3_000,
            ..
        }
    ));
    assert!(matches!(
        registry
            .list_changed("mergify", &scope, &ListChangedRequest::default(), 3_200)
            .unwrap(),
        FetchOutcome::Deleted { target, fetched_at_ms: 3_200, .. } if target == "org/repo"
    ));
}

#[test]
fn record_mergify_fixture_rejects_non_2xx_responses() {
    let scope = ConnectorScope {
        host: "api.mergify.com".to_owned(),
        account: None,
        repository: Some("org/repo".to_owned()),
    };
    let mut transport = ScriptedMergify::new(vec![
        Ok(http_status(403, r#"{"message":"Forbidden"}"#)),
        Ok(http_status(500, r#"{"batches":[]}"#)),
    ]);
    assert_eq!(
        record_mergify_fixture(&mut transport, &scope),
        Err(FixtureError::Transport("Mergify"))
    );
    assert_eq!(
        record_mergify_fixture(&mut transport, &scope),
        Err(FixtureError::Transport("Mergify"))
    );
}
