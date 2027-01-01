use std::path::PathBuf;

use forge_connect::{
    BatchOutcome, CheckEntry, CheckKind, DEFAULT_MERGIFY_API_VERSION, FetchOutcome,
    MERGIFY_CHECK_NAME, MergifyConnector, MergifyHttpTransport, QueueAttemptRecord, TransportError,
    classify_batch_jobs, parse_attempt_from_check, parse_batch_members_and_stack,
    parse_live_status_json, summarize_dequeue_reasons,
};
use serde_json::{Value, json};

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
        .iter()
        .map(|batch| batch.outcome.clone())
        .collect();
    assert_eq!(
        outcomes,
        vec![
            BatchOutcome::Passed,
            BatchOutcome::Failed,
            BatchOutcome::Pending,
            BatchOutcome::Unknown("future_queue_state".to_owned()),
            BatchOutcome::Missing,
        ]
    );
    assert_eq!(status.parse_warnings.len(), 1);
    assert!(status.parse_warnings[0].contains("missing status"));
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
                kind: CheckKind::CheckRun,
                name: c["name"].as_str().unwrap().to_owned(),
                title: None,
                description: None,
                target_url: None,
                status: Some("COMPLETED".to_owned()),
                conclusion: c["conclusion"].as_str().map(ToOwned::to_owned),
                created_at: None,
                started_at: None,
                completed_at: None,
                raw_provider: c.clone(),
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
        kind: CheckKind::CheckRun,
        name: name.to_owned(),
        title: None,
        description: None,
        target_url: None,
        status: Some("COMPLETED".to_owned()),
        conclusion: Some(conclusion.to_owned()),
        created_at: None,
        started_at: None,
        completed_at: None,
        raw_provider: Value::Null,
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

    let check_raw = json!({
        "__typename": "CheckRun",
        "name": MERGIFY_CHECK_NAME,
        "title": "Pull request manually updated",
        "status": "COMPLETED",
        "conclusion": "NEUTRAL"
    });
    let manual = parse_attempt_from_check(
        4568,
        &CheckEntry {
            kind: CheckKind::CheckRun,
            name: MERGIFY_CHECK_NAME.to_owned(),
            title: Some("Pull request manually updated".to_owned()),
            description: None,
            target_url: None,
            status: Some("COMPLETED".to_owned()),
            conclusion: Some("NEUTRAL".to_owned()),
            created_at: None,
            started_at: Some("2026-12-30T01:00:00Z".to_owned()),
            completed_at: Some("2026-12-30T01:10:00Z".to_owned()),
            raw_provider: check_raw.clone(),
        },
        Some(4631),
    )
    .unwrap();
    assert_eq!(manual.raw_provider, check_raw);
    let custom = QueueAttemptRecord {
        pr_number: 5000,
        entered_at: None,
        left_at: None,
        reason_raw: "custom vendor reason from future Mergify".to_owned(),
        batch_number: None,
        raw_provider: Value::Null,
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
fn classify_batch_jobs_evaluates_status_context_native_states() {
    let status_ctx = |name: &str, state: &str| CheckEntry {
        kind: CheckKind::StatusContext,
        name: name.to_owned(),
        title: None,
        description: Some(format!("{name} status")),
        target_url: Some("https://ci.example/status".to_owned()),
        status: Some(state.to_owned()),
        conclusion: None,
        created_at: Some("2026-12-31T00:00:00Z".to_owned()),
        started_at: None,
        completed_at: None,
        raw_provider: json!({"__typename": "StatusContext", "context": name, "state": state}),
    };
    let check_run = |name: &str, conclusion: Option<&str>| CheckEntry {
        kind: CheckKind::CheckRun,
        name: name.to_owned(),
        title: None,
        description: None,
        target_url: None,
        status: Some(if conclusion.is_some() {
            "COMPLETED".to_owned()
        } else {
            "IN_PROGRESS".to_owned()
        }),
        conclusion: conclusion.map(ToOwned::to_owned),
        created_at: None,
        started_at: None,
        completed_at: None,
        raw_provider: Value::Null,
    };

    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[
        check_run("unit", Some("SUCCESS")),
        status_ctx("ci/lint", "SUCCESS"),
    ]);
    assert_eq!(ran, vec!["unit", "ci/lint"]);
    assert!(failed.is_empty());
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Passed);

    for fail_state in ["FAILURE", "ERROR"] {
        let (ran, failed, _, outcome) = classify_batch_jobs(&[
            check_run("unit", Some("SUCCESS")),
            status_ctx("ci/gate", fail_state),
        ]);
        assert_eq!(ran, vec!["unit", "ci/gate"]);
        assert_eq!(failed, vec!["ci/gate"]);
        assert_eq!(outcome, BatchOutcome::Failed);
    }

    for wait_state in ["PENDING", "EXPECTED"] {
        let (ran, failed, _, outcome) = classify_batch_jobs(&[
            check_run("unit", Some("SUCCESS")),
            status_ctx("ci/wait", wait_state),
        ]);
        assert_eq!(ran, vec!["unit"]);
        assert!(failed.is_empty());
        assert_eq!(outcome, BatchOutcome::Pending);
    }
}

#[test]
fn live_status_preserves_raw_provider_status_detail_and_reports_partial_on_loss() {
    let payload = json!({
        "paused": false,
        "extra_root_field": "kept",
        "batches": [
            {
                "id": 101,
                "status": {
                    "code": "failed",
                    "detail": "Checks timed out after 30m",
                    "extra_status_field": true
                },
                "pull_requests": [
                    {"number": 12},
                    "malformed-pr-entry"
                ]
            },
            "malformed-batch-entry",
            {
                "id": 102,
                "pull_requests": [{"number": 13}]
            }
        ]
    });

    let mut connector = MergifyConnector::with_transport(MockMergify {
        expected_url:
            "https://api.mergify.com/v1/repos/Ordinality-Labs/supremal/merge-queue/status"
                .to_owned(),
        response: payload.to_string(),
        seen_version: None,
    });

    let FetchOutcome::Partial { value, reason, .. } =
        connector.fetch_live_status("Ordinality-Labs", "supremal", 2_000)
    else {
        panic!("expected Partial outcome when malformed entries or missing status occur");
    };

    assert_eq!(value.raw_provider, payload);
    assert_eq!(value.raw_provider["extra_root_field"], "kept");
    assert_eq!(value.batches.len(), 2);

    assert_eq!(value.batches[0].number, Some(101));
    assert_eq!(value.batches[0].members, vec![12]);
    assert_eq!(value.batches[0].outcome, BatchOutcome::Failed);
    assert_eq!(
        value.batches[0].status_detail.as_deref(),
        Some("Checks timed out after 30m")
    );
    assert_eq!(value.batches[0].raw_provider, payload["batches"][0]);

    assert_eq!(value.batches[1].number, Some(102));
    assert_eq!(value.batches[1].outcome, BatchOutcome::Missing);
    assert_eq!(value.batches[1].status_detail, None);
    assert_eq!(value.batches[1].raw_provider, payload["batches"][2]);

    assert_eq!(value.parse_warnings.len(), 3);
    assert!(reason.contains("non-object pull_request"));
    assert!(reason.contains("non-object batch"));
    assert!(reason.contains("missing status"));
}
