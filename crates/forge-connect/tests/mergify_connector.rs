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
            BatchOutcome::Unknown("missing".to_owned()),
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
        raw_provider: serde_json::json!({"name": name, "conclusion": conclusion}),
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

    let manual_raw = serde_json::json!({
        "name": MERGIFY_CHECK_NAME,
        "title": "Pull request manually updated",
        "status": "COMPLETED",
        "conclusion": "NEUTRAL",
    });
    let manual = parse_attempt_from_check(
        4568,
        &CheckEntry {
            name: MERGIFY_CHECK_NAME.to_owned(),
            title: Some("Pull request manually updated".to_owned()),
            status: Some("COMPLETED".to_owned()),
            conclusion: Some("NEUTRAL".to_owned()),
            started_at: Some("2026-12-30T01:00:00Z".to_owned()),
            completed_at: Some("2026-12-30T01:10:00Z".to_owned()),
            raw_provider: manual_raw.clone(),
        },
        Some(4631),
    )
    .unwrap();
    assert_eq!(manual.raw_provider, manual_raw);
    let custom = QueueAttemptRecord {
        pr_number: 5000,
        entered_at: None,
        left_at: None,
        reason_raw: "custom vendor reason from future Mergify".to_owned(),
        batch_number: None,
        raw_provider: serde_json::json!({"reason": "custom vendor reason from future Mergify"}),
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
fn classify_batch_jobs_handles_status_context_checks_without_conclusion() {
    let status_ctx = |name: &str, state: &str| CheckEntry {
        name: name.to_owned(),
        title: Some(format!("{name} description")),
        status: Some(state.to_owned()),
        conclusion: None,
        started_at: Some("2026-12-30T01:00:00Z".to_owned()),
        completed_at: None,
        raw_provider: serde_json::json!({
            "__typename": "StatusContext",
            "context": name,
            "state": state,
        }),
    };

    let (ran, failed, skipped, outcome) = classify_batch_jobs(&[status_ctx("ci/lint", "SUCCESS")]);
    assert_eq!(ran, vec!["ci/lint"]);
    assert!(failed.is_empty());
    assert!(skipped.is_empty());
    assert_eq!(outcome, BatchOutcome::Passed);

    let (ran, failed, _, outcome) = classify_batch_jobs(&[
        status_ctx("ci/lint", "SUCCESS"),
        status_ctx("ci/unit", "FAILURE"),
    ]);
    assert_eq!(ran, vec!["ci/lint", "ci/unit"]);
    assert_eq!(failed, vec!["ci/unit"]);
    assert_eq!(outcome, BatchOutcome::Failed);

    let (ran, failed, _, outcome) = classify_batch_jobs(&[status_ctx("ci/deploy", "ERROR")]);
    assert_eq!(ran, vec!["ci/deploy"]);
    assert_eq!(failed, vec!["ci/deploy"]);
    assert_eq!(outcome, BatchOutcome::Failed);

    for state in ["PENDING", "EXPECTED"] {
        let (ran, failed, _, outcome) = classify_batch_jobs(&[
            status_ctx("ci/lint", "SUCCESS"),
            status_ctx("ci/build", state),
        ]);
        assert_eq!(ran, vec!["ci/lint"]);
        assert!(failed.is_empty());
        assert_eq!(outcome, BatchOutcome::Pending);
    }
}

#[test]
fn parse_live_status_preserves_status_detail_and_raw_provider() {
    let raw = serde_json::json!({
        "paused": false,
        "extra_root": "kept",
        "batches": [
            {
                "id": 99,
                "status": {
                    "code": "failed",
                    "detail": "Required check ci/test failed"
                },
                "pull_requests": [{"number": 42}],
                "extra_batch": true
            },
            {
                "id": 100,
                "pull_requests": [{"number": 43}]
            }
        ]
    });
    let status = parse_live_status_json(&raw.to_string(), DEFAULT_MERGIFY_API_VERSION).unwrap();
    assert_eq!(status.raw_provider, raw);
    assert_eq!(status.batches.len(), 2);
    assert_eq!(status.batches[0].outcome, BatchOutcome::Failed);
    assert_eq!(
        status.batches[0].status_detail.as_deref(),
        Some("Required check ci/test failed")
    );
    assert_eq!(status.batches[0].raw_provider["extra_batch"], true);
    assert_eq!(
        status.batches[1].outcome,
        BatchOutcome::Unknown("missing".to_owned())
    );
    assert_eq!(status.batches[1].status_detail, None);
    assert_ne!(status.batches[1].outcome, BatchOutcome::Pending);
}

#[test]
fn fetch_live_status_returns_partial_on_malformed_batch_or_pr_entries() {
    let malformed_batch_payload = serde_json::json!({
        "paused": false,
        "batches": [
            "not-an-object",
            {"status": "running"},
            {
                "id": 10,
                "status": {"code": "running", "detail": "Waiting for CI"},
                "pull_requests": [{"number": 101}]
            }
        ]
    });
    let mut connector = MergifyConnector::with_transport(MockMergify {
        expected_url: "https://api.mergify.com/v1/repos/o/r/merge-queue/status".to_owned(),
        response: malformed_batch_payload.to_string(),
        seen_version: None,
    });
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_live_status("o", "r", 1_000)
    else {
        panic!("expected Partial when malformed batch entries are skipped");
    };
    assert_eq!(value.batches.len(), 1);
    assert_eq!(value.batches[0].number, Some(10));
    assert_eq!(
        value.batches[0].status_detail.as_deref(),
        Some("Waiting for CI")
    );
    assert_eq!(value.raw_provider, malformed_batch_payload);
    assert!(reason.contains("malformed batch"));

    let malformed_pr_payload = serde_json::json!({
        "paused": false,
        "batches": [
            {
                "id": 11,
                "status": "running",
                "pull_requests": [
                    {"number": 201},
                    {"title": "missing number"},
                    "not-an-object"
                ]
            }
        ]
    });
    let mut connector = MergifyConnector::with_transport(MockMergify {
        expected_url: "https://api.mergify.com/v1/repos/o/r/merge-queue/status".to_owned(),
        response: malformed_pr_payload.to_string(),
        seen_version: None,
    });
    let FetchOutcome::Partial { value, reason, .. } = connector.fetch_live_status("o", "r", 1_000)
    else {
        panic!("expected Partial when malformed pull_request entries are skipped");
    };
    assert_eq!(value.batches.len(), 1);
    assert_eq!(value.batches[0].members, vec![201]);
    assert!(reason.contains("malformed pull_request"));
}
