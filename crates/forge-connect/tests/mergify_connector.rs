use std::collections::VecDeque;
use std::path::PathBuf;

use forge_connect::{
    BatchOutcome, CheckEntry, Connector, ConnectorScope, DEFAULT_MERGIFY_API_VERSION, FetchOutcome,
    ListChangedRequest, MERGIFY_CHECK_NAME, MergifyConnector, MergifyHttpResponse,
    MergifyHttpTransport, QueueAttemptRecord, RecordRef, TransportError, classify_batch_jobs,
    parse_attempt_from_check, parse_batch_members_and_stack, parse_live_status_json,
    summarize_dequeue_reasons,
};
use serde_json::Value;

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
        Ok(ok_response(self.response.clone()))
    }
}

struct SequenceMergify {
    responses: VecDeque<Result<MergifyHttpResponse, TransportError>>,
}

impl SequenceMergify {
    fn new(
        responses: impl IntoIterator<Item = Result<MergifyHttpResponse, TransportError>>,
    ) -> Self {
        Self {
            responses: responses.into_iter().collect(),
        }
    }
}

impl MergifyHttpTransport for SequenceMergify {
    fn get(
        &mut self,
        _url: &str,
        mergify_version: &str,
    ) -> Result<MergifyHttpResponse, TransportError> {
        assert_eq!(mergify_version, DEFAULT_MERGIFY_API_VERSION);
        self.responses
            .pop_front()
            .expect("unexpected Mergify HTTP call")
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

fn ok_response(body: String) -> MergifyHttpResponse {
    MergifyHttpResponse {
        status: 200,
        body,
        retry_after_seconds: None,
        rate_limit_remaining: None,
        rate_limit_reset: None,
    }
}

fn response_from_fixture(name: &str) -> MergifyHttpResponse {
    let value: Value = serde_json::from_str(&fixture("mergify", name)).unwrap();
    MergifyHttpResponse {
        status: value["status"].as_u64().unwrap() as u16,
        body: value["body"].to_string(),
        retry_after_seconds: value["retry_after_seconds"].as_u64(),
        rate_limit_remaining: value["rate_limit_remaining"].as_u64().map(|n| n as u32),
        rate_limit_reset: value["rate_limit_reset"].as_str().map(ToOwned::to_owned),
    }
}

fn scope(repo: &str) -> ConnectorScope {
    ConnectorScope {
        host: "api.mergify.com".to_owned(),
        account: Some("ACCOUNT".to_owned()),
        repository: Some(repo.to_owned()),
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

#[test]
fn cancelled_jobs_count_as_run_but_not_as_batch_failures() {
    let check = |name: &str, conclusion: &str| CheckEntry {
        name: name.to_owned(),
        title: None,
        status: Some("COMPLETED".to_owned()),
        conclusion: Some(conclusion.to_owned()),
        started_at: None,
        completed_at: None,
    };
    let cancelled = check("cancelled", "CANCELLED");
    let (ran, failed, _, outcome) =
        classify_batch_jobs(&[cancelled.clone(), check("passed", "SUCCESS")]);
    assert_eq!(ran, vec!["cancelled", "passed"]);
    assert!(failed.is_empty());
    assert_eq!(outcome, BatchOutcome::Passed);

    let (_, failed, _, outcome) =
        classify_batch_jobs(&[cancelled, check("timed out", "TIMED_OUT")]);
    assert_eq!(failed, vec!["timed out"]);
    assert_eq!(outcome, BatchOutcome::Failed);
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
fn recorded_fixtures_classify_all_six_outcomes() {
    // 1. Empty
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([Ok(ok_response(
        fixture("mergify", "empty.json"),
    ))]));
    let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(
        out,
        FetchOutcome::Empty {
            fetched_at_ms: 1_000
        }
    ));

    // 2. Partial
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([Ok(ok_response(
        fixture("mergify", "partial.json"),
    ))]));
    let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000);
    let FetchOutcome::Partial {
        value,
        reason,
        fetched_at_ms: 1_000,
    } = out
    else {
        panic!("expected Partial outcome, got {}", out.kind());
    };
    assert_eq!(value.batches.len(), 1);
    assert_eq!(value.batches[0].number, Some(5201));
    assert!(reason.contains("missing valid batch data"));

    // 3. Denied
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([Ok(
        response_from_fixture("denied.json"),
    )]));
    let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(
        out,
        FetchOutcome::Denied { message, fetched_at_ms: 1_000 }
            if message.contains("not accessible")
    ));

    // 4. Deleted
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([Ok(
        response_from_fixture("deleted.json"),
    )]));
    let out = connector.fetch_live_status("Ordinality-Labs", "removed", 1_000);
    assert!(matches!(
        out,
        FetchOutcome::Deleted { target, fetched_at_ms: 1_000, .. }
            if target == "Ordinality-Labs/removed"
    ));

    // 5. Rate-limited
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([Ok(
        response_from_fixture("rate_limited.json"),
    )]));
    let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000);
    assert!(matches!(
        out,
        FetchOutcome::RateLimited {
            remaining: 0,
            reset_at: Some(ref reset),
            ref message,
            fetched_at_ms: 1_000,
        } if reset == "2026-12-31T04:00:00Z" && message.contains("60s")
    ));

    // 6. Stale
    let stale_fixture: Value = serde_json::from_str(&fixture("mergify", "stale.json")).unwrap();
    let cached_at_ms = stale_fixture["cached_at_ms"].as_i64().unwrap();
    let now_ms = stale_fixture["now_ms"].as_i64().unwrap();
    let offline_reason = stale_fixture["offline_reason"].as_str().unwrap().to_owned();
    let snapshot_body = stale_fixture["snapshot"].to_string();
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([
        Ok(ok_response(snapshot_body)),
        Err(TransportError::Offline(offline_reason)),
    ]));
    assert!(
        connector
            .fetch_live_status("Ordinality-Labs", "ordinality", cached_at_ms)
            .is_complete()
    );
    let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", now_ms);
    let FetchOutcome::Stale {
        value,
        age_ms,
        reason,
    } = out
    else {
        panic!("expected Stale outcome, got {}", out.kind());
    };
    assert_eq!(age_ms, now_ms - cached_at_ms);
    assert_eq!(value.batches.len(), 1);
    assert_eq!(value.batches[0].number, Some(5300));
    assert!(reason.contains("network is unreachable"));
}

#[test]
fn http_status_codes_classify_outcomes_across_all_read_methods() {
    let repo_scope = scope("Ordinality-Labs/ordinality");
    let target = RecordRef {
        provider_id: "5011".to_owned(),
    };
    let req = ListChangedRequest::default();

    // 401, 403, 500, 503 -> Denied across fetch_live_status, identify, list_changed, read_one
    for status in [401_u16, 403, 500, 503] {
        let make = || MergifyHttpResponse {
            status,
            body: serde_json::json!({"message": format!("HTTP {status} error")}).to_string(),
            retry_after_seconds: None,
            rate_limit_remaining: None,
            rate_limit_reset: None,
        };
        let mut connector = MergifyConnector::with_transport(SequenceMergify::new([
            Ok(make()),
            Ok(make()),
            Ok(make()),
            Ok(make()),
        ]));
        assert!(matches!(
            connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000),
            FetchOutcome::Denied { .. }
        ));
        assert!(matches!(
            connector.identify(&repo_scope, 1_000),
            FetchOutcome::Denied { .. }
        ));
        assert!(matches!(
            connector.list_changed(&repo_scope, &req, 1_000),
            FetchOutcome::Denied { .. }
        ));
        assert!(matches!(
            connector.read_one(&repo_scope, &target, 1_000),
            FetchOutcome::Denied { .. }
        ));
    }

    // 404 and 410 -> Deleted with repository target across all read methods
    for status in [404_u16, 410] {
        let make = || MergifyHttpResponse {
            status,
            body: serde_json::json!({"detail": "Gone"}).to_string(),
            retry_after_seconds: None,
            rate_limit_remaining: None,
            rate_limit_reset: None,
        };
        let mut connector = MergifyConnector::with_transport(SequenceMergify::new([
            Ok(make()),
            Ok(make()),
            Ok(make()),
            Ok(make()),
        ]));
        assert!(matches!(
            connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000),
            FetchOutcome::Deleted { target, .. } if target == "Ordinality-Labs/ordinality"
        ));
        assert!(matches!(
            connector.identify(&repo_scope, 1_000),
            FetchOutcome::Deleted { target, .. } if target == "Ordinality-Labs/ordinality"
        ));
        assert!(matches!(
            connector.list_changed(&repo_scope, &req, 1_000),
            FetchOutcome::Deleted { target, .. } if target == "Ordinality-Labs/ordinality"
        ));
        assert!(matches!(
            connector.read_one(&repo_scope, &target, 1_000),
            FetchOutcome::Deleted { target, .. } if target == "Ordinality-Labs/ordinality"
        ));
    }

    // 429 -> RateLimited with remaining 0 and reset/Retry-After across all read methods
    let make_429 = || MergifyHttpResponse {
        status: 429,
        body: serde_json::json!({"message": "Too Many Requests"}).to_string(),
        retry_after_seconds: Some(30),
        rate_limit_remaining: Some(0),
        rate_limit_reset: Some("2026-12-31T05:00:00Z".to_owned()),
    };
    let mut connector = MergifyConnector::with_transport(SequenceMergify::new([
        Ok(make_429()),
        Ok(make_429()),
        Ok(make_429()),
        Ok(make_429()),
    ]));
    assert!(matches!(
        connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000),
        FetchOutcome::RateLimited {
            remaining: 0,
            reset_at: Some(ref reset),
            ref message,
            ..
        } if reset == "2026-12-31T05:00:00Z" && message.contains("30s")
    ));
    assert!(matches!(
        connector.identify(&repo_scope, 1_000),
        FetchOutcome::RateLimited { remaining: 0, .. }
    ));
    assert!(matches!(
        connector.list_changed(&repo_scope, &req, 1_000),
        FetchOutcome::RateLimited { remaining: 0, .. }
    ));
    assert!(matches!(
        connector.read_one(&repo_scope, &target, 1_000),
        FetchOutcome::RateLimited { remaining: 0, .. }
    ));
}

#[test]
fn parse_live_status_json_rejects_error_envelopes_and_missing_batches() {
    let invalid_payloads = [
        r#"{"message": "Rate limit exceeded"}"#,
        r#"{"detail": "Not Found"}"#,
        r#"{}"#,
        r#"[]"#,
        r#"null"#,
        r#"{"paused": false, "batches": "not-an-array"}"#,
    ];
    for payload in invalid_payloads {
        assert!(
            parse_live_status_json(payload, DEFAULT_MERGIFY_API_VERSION).is_err(),
            "expected parse_live_status_json to reject: {payload}"
        );
        let mut connector = MergifyConnector::with_transport(SequenceMergify::new([Ok(
            ok_response(payload.to_owned()),
        )]));
        let out = connector.fetch_live_status("Ordinality-Labs", "ordinality", 1_000);
        assert!(
            matches!(out, FetchOutcome::Denied { .. }),
            "expected Denied for HTTP 200 payload {payload}, got {}",
            out.kind()
        );
    }
}

#[test]
fn offline_fallback_returns_stale_with_age_when_cached_and_denied_otherwise() {
    let live_body = fixture("mergify", "live_status.json");
    let repo_a = scope("Ordinality-Labs/ordinality");
    let repo_b = scope("Ordinality-Labs/other");
    let req = ListChangedRequest::default();
    let batch_5011 = RecordRef {
        provider_id: "5011".to_owned(),
    };
    let batch_missing = RecordRef {
        provider_id: "9999".to_owned(),
    };

    // Offline without prior cache -> Denied
    let mut uncached = MergifyConnector::with_transport(SequenceMergify::new([
        Err(TransportError::Offline("dns failed".to_owned())),
        Err(TransportError::Offline("dns failed".to_owned())),
        Err(TransportError::Offline("dns failed".to_owned())),
        Err(TransportError::Offline("dns failed".to_owned())),
    ]));
    assert!(matches!(
        uncached.fetch_live_status("Ordinality-Labs", "ordinality", 5_000),
        FetchOutcome::Denied { .. }
    ));
    assert!(matches!(
        uncached.identify(&repo_a, 5_000),
        FetchOutcome::Denied { .. }
    ));
    assert!(matches!(
        uncached.list_changed(&repo_a, &req, 5_000),
        FetchOutcome::Denied { .. }
    ));
    assert!(matches!(
        uncached.read_one(&repo_a, &batch_5011, 5_000),
        FetchOutcome::Denied { .. }
    ));

    // Seed cache for repo_a, then go offline across all read methods + another scope
    let mut cached = MergifyConnector::with_transport(SequenceMergify::new([
        Ok(ok_response(live_body)),
        Err(TransportError::Offline("connection reset".to_owned())),
        Err(TransportError::Offline("connection reset".to_owned())),
        Err(TransportError::Offline("connection reset".to_owned())),
        Err(TransportError::Offline("connection reset".to_owned())),
        Err(TransportError::Offline("connection reset".to_owned())),
        Err(TransportError::Offline("connection reset".to_owned())),
        Ok(MergifyHttpResponse {
            status: 404,
            body: r#"{"detail":"not found"}"#.to_owned(),
            retry_after_seconds: None,
            rate_limit_remaining: None,
            rate_limit_reset: None,
        }),
        Err(TransportError::Offline("connection reset".to_owned())),
    ]));
    assert!(
        cached
            .fetch_live_status("Ordinality-Labs", "ordinality", 10_000)
            .is_complete()
    );
    assert!(matches!(
        cached.fetch_live_status("Ordinality-Labs", "ordinality", 12_500),
        FetchOutcome::Stale { age_ms: 2_500, .. }
    ));
    assert!(matches!(
        cached.identify(&repo_a, 15_000),
        FetchOutcome::Stale { age_ms: 5_000, .. }
    ));
    assert!(matches!(
        cached.list_changed(&repo_a, &req, 16_000),
        FetchOutcome::Stale { age_ms: 6_000, .. }
    ));
    assert!(matches!(
        cached.read_one(&repo_a, &batch_5011, 17_000),
        FetchOutcome::Stale {
            ref value,
            age_ms: 7_000,
            ..
        } if value.provider_id == "5011"
    ));
    // Missing batch ID while offline cannot claim Empty; returns Denied
    assert!(matches!(
        cached.read_one(&repo_a, &batch_missing, 18_000),
        FetchOutcome::Denied { .. }
    ));
    // Different repository scope is not served repo_a's cached snapshot
    assert!(matches!(
        cached.list_changed(&repo_b, &req, 19_000),
        FetchOutcome::Denied { .. }
    ));
    // 404 evicts the cache so subsequent offline read returns Denied
    assert!(matches!(
        cached.fetch_live_status("Ordinality-Labs", "ordinality", 20_000),
        FetchOutcome::Deleted { .. }
    ));
    assert!(matches!(
        cached.fetch_live_status("Ordinality-Labs", "ordinality", 21_000),
        FetchOutcome::Denied { .. }
    ));
}
