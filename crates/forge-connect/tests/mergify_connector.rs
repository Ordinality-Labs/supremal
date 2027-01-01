use std::path::PathBuf;

use forge_connect::{
    BatchOutcome, CheckEntry, DEFAULT_MERGIFY_API_VERSION, FetchOutcome, MERGIFY_CHECK_NAME,
    MergifyConnector, MergifyHttpTransport, QueueAttemptRecord, TransportError,
    classify_batch_jobs, parse_attempt_from_check, parse_batch_members_and_stack,
    parse_live_status_json, summarize_dequeue_reasons,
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
fn live_status_parses_partitions_queue_rules_priorities_and_computes_eta() {
    use forge_connect::estimate_live_placement;
    use forge_core::queue_config::{EtaUnknownReason, QueueEta};

    let raw = serde_json::json!({
        "pause": {
            "paused": true,
            "reason": "Supremal act-1 [freeze:weekend-freeze]: Weekend merge freeze"
        },
        "batches": [
            {
                "id": 6001,
                "partition": "core-solo",
                "queue_rule": {"name": "core-solo"},
                "priority_rule": "urgent",
                "priority_score": 3000,
                "queued_at": "2027-01-01T10:00:00Z",
                "started_at": "2027-01-01T10:01:00Z",
                "status": "running",
                "pull_requests": [
                    { "number": 701, "priority": { "alias": "urgent", "score": 3000 } }
                ]
            },
            {
                "id": 6002,
                "partition": "core-solo",
                "queue_rule": "core-solo",
                "status": "queued",
                "pull_requests": [
                    { "number": 702, "priority_tier": "custom_future_tier" }
                ]
            },
            {
                "id": 6003,
                "queue_rule": "default",
                "status": "queued",
                "pull_requests": [
                    { "number": 703, "priority": 1000 }
                ]
            }
        ]
    });

    let status = parse_live_status_json(&raw.to_string(), DEFAULT_MERGIFY_API_VERSION).unwrap();
    assert!(status.paused);
    assert_eq!(status.batches[0].partition.as_deref(), Some("core-solo"));
    assert_eq!(status.batches[0].queue_rule.as_deref(), Some("core-solo"));
    assert_eq!(status.batches[0].priority.as_deref(), Some("urgent"));
    assert_eq!(status.batches[0].priority_score, Some(3000));
    assert_eq!(
        status.batches[0].queued_at.as_deref(),
        Some("2027-01-01T10:00:00Z")
    );
    // Unknown priority strings are preserved safely.
    assert_eq!(
        status.queued_pull_requests[1].priority.as_deref(),
        Some("custom_future_tier")
    );
    assert_eq!(status.queued_pull_requests[2].priority_score, Some(1000));

    let history_raw = serde_json::json!({
        "batches": [
            {
                "id": 5990,
                "partition": "core-solo",
                "status": "merged",
                "started_at": "2027-01-01T09:00:00Z",
                "ended_at": "2027-01-01T09:04:00Z",
                "pull_requests": [{ "number": 690 }]
            },
            {
                "id": 5991,
                "partition": "core-solo",
                "status": "merged",
                "started_at": "2027-01-01T09:10:00Z",
                "ended_at": "2027-01-01T09:16:00Z",
                "pull_requests": [{ "number": 691 }]
            }
        ]
    });
    let history =
        parse_live_status_json(&history_raw.to_string(), DEFAULT_MERGIFY_API_VERSION).unwrap();
    let now_ms = forge_connect::parse_rfc3339_ms("2027-01-01T10:05:00Z").unwrap();
    let fetched_at_ms = forge_connect::parse_rfc3339_ms("2027-01-01T10:04:55Z").unwrap();

    // PR 702 is 2nd of 2 in core-solo; median of [4m, 6m] = 5m -> 2 * 5m = 10m (600_000ms).
    let placed = estimate_live_placement(
        &status,
        &history.batches,
        702,
        now_ms,
        fetched_at_ms,
        3_600_000 * 24,
        None,
    )
    .unwrap();
    assert_eq!(placed.partition, "core-solo");
    assert_eq!(placed.position, 2);
    assert_eq!(placed.queue_depth, 2);
    assert_eq!(placed.priority_tier.as_deref(), Some("custom_future_tier"));
    assert!(placed.freeze_active);
    assert_eq!(placed.freeze_window.as_deref(), Some("weekend-freeze"));
    assert_eq!(placed.eta.estimated_wait_ms(), Some(600_000));
    assert_eq!(placed.data_source, "mergify_live+local_history");
    assert_eq!(placed.evidence_age_ms, 5_000);

    // PR 703 is in default partition with no history -> explicit Unknown ETA (never 0ms).
    let no_history = estimate_live_placement(
        &status,
        &history.batches,
        703,
        now_ms,
        fetched_at_ms,
        3_600_000 * 24,
        None,
    )
    .unwrap();
    assert_eq!(no_history.partition, "default");
    assert_eq!(no_history.position, 1);
    assert_eq!(no_history.queue_depth, 1);
    assert_eq!(
        no_history.eta,
        QueueEta::Unknown {
            reason: EtaUnknownReason::MissingHistory,
            sample_count: 0,
            newest_sample_age_ms: None,
        }
    );
    assert_eq!(no_history.data_source, "mergify_live");
}
