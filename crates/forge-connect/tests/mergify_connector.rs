use std::path::PathBuf;

use forge_connect::{
    BatchOutcome, CheckEntry, DEFAULT_MERGIFY_API_VERSION, FetchOutcome, LiveQueueStatus,
    MERGIFY_CHECK_NAME, MergifyConnector, MergifyHttpTransport, QueueAttemptRecord, QueueSnapshot,
    TransportError, classify_batch_jobs, parse_attempt_from_check, parse_batch_members_and_stack,
    parse_live_status_json, summarize_dequeue_reasons, with_offline_fallback,
};
use serde_json::Value;

struct MockMergify {
    expected_url: String,
    response: String,
    seen_version: Option<String>,
}

impl MergifyHttpTransport for MockMergify {
    fn get(&mut self, url: &str, mergify_version: &str) -> Result<String, TransportError> {
        assert_eq!(url, self.expected_url);
        assert_eq!(mergify_version, "2026-11-16");
        self.seen_version = Some(mergify_version.to_owned());
        Ok(self.response.clone())
    }
}

struct NoTransport;
impl MergifyHttpTransport for NoTransport {
    fn get(&mut self, _url: &str, _mergify_version: &str) -> Result<String, TransportError> {
        unreachable!("history-only mode must never call HTTP")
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
    assert!(!snap.is_stale);
    assert_eq!(snap.live_age_ms, None);
    assert!(
        snap.live_missing_reason
            .as_deref()
            .is_some_and(|r| r.contains("live state is missing"))
    );
}

struct ResultMergify(Result<String, TransportError>);

impl MergifyHttpTransport for ResultMergify {
    fn get(&mut self, _url: &str, _mergify_version: &str) -> Result<String, TransportError> {
        self.0.clone()
    }
}

#[test]
fn offline_live_status_and_cached_fallback_populate_queue_snapshot() {
    let mut offline_connector = MergifyConnector::with_transport(ResultMergify(Err(
        TransportError::Offline("dns lookup failed".to_owned()),
    )));
    let outcome = offline_connector.fetch_live_status("Ordinality-Labs", "ordinality", 5_000);
    assert_eq!(
        outcome,
        FetchOutcome::Offline {
            message: "dns lookup failed".to_owned(),
            fetched_at_ms: 5_000,
        }
    );
    assert_eq!(outcome.kind(), "offline");

    // Without cached data, offline stays Offline and QueueSnapshot marks live as missing.
    let uncached = with_offline_fallback(outcome.clone(), None, 5_000);
    assert_eq!(uncached.kind(), "offline");
    let offline_snap = QueueSnapshot::from_live_outcome(uncached, Vec::new(), Vec::new(), 5_000);
    assert!(offline_snap.live.is_none());
    assert_eq!(
        offline_snap.live_missing_reason.as_deref(),
        Some("dns lookup failed")
    );
    assert!(!offline_snap.is_stale);
    assert_eq!(offline_snap.live_age_ms, None);
    assert_eq!(offline_snap.fetched_at_ms, 5_000);

    // With cached live status, offline falls back to Stale with age metadata.
    let cached_live = LiveQueueStatus {
        paused: true,
        api_version: DEFAULT_MERGIFY_API_VERSION.to_owned(),
        batches: Vec::new(),
    };
    let stale = with_offline_fallback(outcome, Some((cached_live.clone(), 3_500)), 5_000);
    assert_eq!(
        stale,
        FetchOutcome::Stale {
            value: cached_live.clone(),
            age_ms: 1_500,
            reason: "dns lookup failed".to_owned(),
        }
    );
    let stale_snap = QueueSnapshot::from_live_outcome(stale, Vec::new(), Vec::new(), 5_000);
    assert_eq!(stale_snap.live, Some(cached_live.clone()));
    assert_eq!(
        stale_snap.live_missing_reason.as_deref(),
        Some("dns lookup failed")
    );
    assert!(stale_snap.is_stale);
    assert_eq!(stale_snap.live_age_ms, Some(1_500));
    assert_eq!(stale_snap.fetched_at_ms, 5_000);

    // Complete live status sets is_stale = false and live_age_ms = Some(0).
    let complete_snap = QueueSnapshot::from_live_outcome(
        FetchOutcome::Complete {
            value: cached_live.clone(),
            fetched_at_ms: 5_000,
        },
        Vec::new(),
        Vec::new(),
        5_000,
    );
    assert_eq!(complete_snap.live, Some(cached_live.clone()));
    assert_eq!(complete_snap.live_missing_reason, None);
    assert!(!complete_snap.is_stale);
    assert_eq!(complete_snap.live_age_ms, Some(0));
    assert_eq!(complete_snap.fetched_at_ms, 5_000);

    // Denied live status (even with an "offline: " prefix) does not trigger fallback.
    let mut denied_connector = MergifyConnector::with_transport(ResultMergify(Err(
        TransportError::Failed("offline: forbidden".to_owned()),
    )));
    let denied = denied_connector.fetch_live_status("Ordinality-Labs", "ordinality", 5_000);
    let denied_after_fallback = with_offline_fallback(denied, Some((cached_live, 3_500)), 5_000);
    assert_eq!(denied_after_fallback.kind(), "denied");
    let denied_snap =
        QueueSnapshot::from_live_outcome(denied_after_fallback, Vec::new(), Vec::new(), 5_000);
    assert!(denied_snap.live.is_none());
    assert_eq!(
        denied_snap.live_missing_reason.as_deref(),
        Some("offline: forbidden")
    );
    assert!(!denied_snap.is_stale);
    assert_eq!(denied_snap.live_age_ms, None);
    assert_eq!(denied_snap.fetched_at_ms, 5_000);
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
