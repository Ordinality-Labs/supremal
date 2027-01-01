use std::fmt::Write as _;
use std::io::Cursor;
use std::path::Path;
use std::time::{Duration, Instant};

use forge_core::next_step::NextStep;
use forge_core::why::{RevisionStatus, TimelineKind};
use forge_server::why::{
    WhyReplay, render_change_json, render_change_page_html, render_change_text,
};
use serde_json::Value;

#[test]
fn recorded_4791_and_3879_have_distinct_landing_histories() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/ordinality-2026-12-28/events.jsonl.gz");
    let replay = WhyReplay::load(&fixture).unwrap();
    let fast_ci = replay.explain("#4791");
    assert_eq!(fast_ci.reason_code, "landed");
    assert!(!fast_ci.do_not_push);
    assert_eq!(
        fast_ci.first_green_ms.unwrap() - fast_ci.opened_ms.unwrap(),
        72_000
    );
    assert_eq!(
        fast_ci.landed_ms.unwrap() - fast_ci.opened_ms.unwrap(),
        39_835_000
    );
    assert_eq!(fast_ci.revisions.len(), 3);
    assert!(fast_ci.state_durations.waiting_on_broken_trunk_secs > 10_000);
    assert_eq!(
        fast_ci.links.latest_batch_url.as_deref(),
        Some("https://github.com/Ordinality-Labs/ordinality/pull/5187")
    );
    assert!(fast_ci.links.latest_job_url.is_none());
    let page = render_change_page_html(&fast_ci);
    for expected in [
        "First green in 72 seconds",
        "Waiting on broken trunk",
        "Old revision",
        "Batch #5181",
        "Batch #5186",
        "Batch #5187",
        "Trunk ratchet broke",
    ] {
        assert!(page.contains(expected), "{expected}");
    }

    let rewrites = replay.explain("3879");
    assert_eq!(rewrites.reason_code, "landed");
    assert!(rewrites.summary.contains("no action"));
    assert_eq!(rewrites.revisions.len(), 18);
    assert_eq!(
        rewrites
            .revisions
            .iter()
            .filter(|r| r.status == RevisionStatus::Replaced)
            .count(),
        17
    );
    assert_eq!(rewrites.state_durations.waiting_on_broken_trunk_secs, 0);
    assert_eq!(
        rewrites
            .timeline
            .iter()
            .filter(|entry| entry.kind == TimelineKind::QueueAttempt)
            .count(),
        6
    );
    assert!(
        rewrites
            .timeline
            .iter()
            .any(|entry| entry.kind == TimelineKind::Check
                && entry.is_old_revision
                && entry.detail == "FAILURE")
    );
    assert!(render_change_page_html(&rewrites).contains("pull/4449"));
}

#[test]
fn exact_evidence_is_linked_and_untrusted_text_cannot_execute() {
    let events = r#"
{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}
{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"old","index":0}
{"kind":"batch_opened","number":51,"members":[42],"timestamp_ms":2000,"sequence":2}
{"kind":"revision","number":42,"timestamp_ms":3000,"sequence":3,"oid":"now","index":1}
{"kind":"batch_check","number":51,"timestamp_ms":4000,"sequence":4,"name":"check","conclusion":"FAILURE"}
{"kind":"pr_check","number":42,"index":0,"timestamp_ms":5000,"sequence":5,"name":"check","conclusion":"FAILURE","trunk_passes":true}
{"kind":"pr_review","number":42,"index":1,"timestamp_ms":6000,"sequence":6,"review_required":true,"detail":"<script>alert(1)</script> ghp_mockValue","url":"javascript:alert(1)"}
{"kind":"pr_check","number":42,"index":1,"timestamp_ms":7000,"sequence":7,"name":"good","conclusion":"SUCCESS","detailsUrl":"https://github.com/Ordinality-Labs/ordinality/actions/runs/5/job/10"}
{"kind":"pr_action","number":42,"timestamp_ms":8000,"sequence":8,"detail":"Rehearsal requested"}
"#;
    let replay = WhyReplay::read(Cursor::new(events)).unwrap();
    let change = replay.explain("#42");
    assert_eq!(change.step, NextStep::Decide);
    assert_eq!(change.reason_code, "needs_decision");
    assert_eq!(change.state_durations.review_secs, 2);
    assert!(
        change
            .timeline
            .iter()
            .filter(|entry| entry.detail == "FAILURE")
            .all(|entry| entry.is_old_revision)
    );
    assert!(change.links.latest_batch_url.is_none());
    let json = render_change_json(&change);
    let parsed: Value = serde_json::from_str(&json).unwrap();
    let review = parsed["data"]["timeline"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["kind"] == "review")
        .unwrap();
    let context = parsed["data"]["untrusted_context"].as_array().unwrap();
    let text = |reference: &Value| &context[reference.as_u64().unwrap() as usize];
    assert_eq!(text(&review["detail"])["trust"], "untrusted");
    assert_eq!(
        text(&review["detail"])["text"],
        "<script>alert(1)</script> [REDACTED]"
    );
    let timeline = parsed["data"]["timeline"].as_array().unwrap();
    for entry in timeline {
        assert_eq!(text(&entry["title"])["source"], "event_title");
        assert_eq!(text(&entry["detail"])["source"], "event_detail");
        if !entry["revision_oid"].is_null() {
            assert_eq!(text(&entry["revision_oid"])["source"], "revision_oid");
        }
    }
    assert_eq!(text(&parsed["data"]["current_revision"])["text"], "now");
    assert!(review["url"].is_null());
    assert!(!json.contains("ghp_mockValue"));
    let page = render_change_page_html(&change);
    assert!(page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(page.contains("actions/runs/5/job/10"));
    assert!(!page.contains("javascript:"));
    assert!(!page.contains("ghp_mockValue"));
    assert!(!page.contains("<script>"));
}

#[test]
fn missing_evidence_is_unknown_and_malformed_input_is_an_error() {
    let replay = WhyReplay::read(Cursor::new("")).unwrap();
    let change = replay.explain("42");
    assert_eq!(change.step, NextStep::Unknown);
    assert_eq!(change.reason_text, "unknown");
    assert!(render_change_page_html(&change).contains("No events recorded."));

    let error = WhyReplay::read(Cursor::new("not an event")).err().unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert_eq!(error.to_string(), "invalid event at line 1");
}

#[test]
fn completion_only_pr_checks_do_not_measure_ci_time() {
    let events = r#"
{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}
{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"head","index":0}
{"kind":"pr_check","number":42,"index":0,"timestamp_ms":7000,"sequence":2,"name":"check (linux)","completed_at":7,"conclusion":"SUCCESS"}
{"kind":"pr_check","number":42,"index":0,"timestamp_ms":11000,"sequence":3,"name":"check (windows)","started_at":9,"completed_at":11,"conclusion":"SUCCESS"}
{"kind":"pr_landed","number":42,"timestamp_ms":13000,"sequence":4}
"#;
    let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    assert_eq!(change.state_durations.ci_secs, 2);
    assert_eq!(change.state_durations.unknown_secs, 10);
}

#[test]
fn partial_batch_results_do_not_clear_the_queue_wait() {
    let events = r#"
{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":0,"oid":"head","index":0}
{"kind":"batch_opened","number":51,"members":[42],"timestamp_ms":2000,"sequence":1}
{"kind":"batch_check","number":51,"timestamp_ms":4000,"sequence":2,"name":"check","conclusion":"SUCCESS","completed_at":4}
"#;
    let open = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    assert_eq!(open.step, NextStep::Wait);
    assert!(open.do_not_push);
    for terminal in [
        r#"{"kind":"batch_closed","number":51,"timestamp_ms":5000,"sequence":3}"#,
        r#"{"kind":"batch_check","number":51,"timestamp_ms":5000,"sequence":3,"checks_complete":true}"#,
    ] {
        let closed = WhyReplay::read(Cursor::new(format!("{events}{terminal}")))
            .unwrap()
            .explain("42");
        assert_eq!(closed.step, NextStep::Unknown);
        assert!(!closed.do_not_push);
    }
}

#[test]
fn failed_batch_can_clear_queue_wait_without_an_explicit_terminal_event() {
    let prefix = r#"
{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}
{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"head","index":0}
{"kind":"batch_opened","number":51,"members":[42],"timestamp_ms":2000,"sequence":2}
"#;
    for conclusion in ["FAILURE", "TIMED_OUT", "CANCELLED", "ACTION_REQUIRED"] {
        let events = format!(
            "{prefix}{{\"kind\":\"batch_check\",\"number\":51,\"timestamp_ms\":4000,\"sequence\":3,\"conclusion\":\"{conclusion}\"}}\n{{\"kind\":\"main\",\"timestamp_ms\":5000,\"sequence\":4}}"
        );
        let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
        assert_eq!(change.step, NextStep::Unknown, "{conclusion}");
        assert!(!change.do_not_push, "{conclusion}");
        assert_eq!(change.state_durations.queue_secs, 2, "{conclusion}");
    }
}

#[test]
fn only_a_reproduced_conflict_on_the_current_revision_requires_repair() {
    let prefix = r#"
{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}
{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"old","index":0}
{"kind":"revision","number":42,"timestamp_ms":2000,"sequence":2,"oid":"head","index":1}
"#;
    for (head, breaker_at, expected) in [
        ("head", "null", NextStep::Unknown),
        ("old", "2", NextStep::Unknown),
        ("head", "2", NextStep::Repair),
    ] {
        let events = format!(
            "{prefix}{{\"kind\":\"conflict_replay\",\"number\":42,\"head\":\"{head}\",\"timestamp_ms\":3000,\"sequence\":3,\"breaker_at\":{breaker_at}}}\n{{\"kind\":\"main\",\"timestamp_ms\":5000,\"sequence\":4}}"
        );
        let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
        assert_eq!(change.step, expected);
        assert_eq!(
            change.state_durations.repair_secs,
            if expected == NextStep::Repair { 2 } else { 0 }
        );
        if breaker_at == "null" {
            assert_eq!(
                change.timeline.last().unwrap().title,
                "Conflict with trunk not reproduced"
            );
        }
    }
}

#[test]
fn a_45_revision_change_opens_within_budget() {
    let mut events = String::new();
    for index in 0..45_u64 {
        let timestamp_ms = index * 1000;
        writeln!(events, r#"{{"kind":"revision","number":42,"index":{index},"oid":"revision{index}","sequence":{index},"timestamp_ms":{timestamp_ms}}}"#).unwrap();
    }
    let start = Instant::now();
    let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    let json = render_change_json(&change);
    let json_elapsed = start.elapsed();
    let page = render_change_page_html(&change);
    let page_elapsed = start.elapsed();
    assert_eq!(change.revisions.len(), 45);
    assert_eq!(change.current_revision.as_deref(), Some("revision44"));
    assert!(json.contains("revision44"));
    assert_eq!(page.matches("Old revision").count(), 44);
    assert!(
        json_elapsed < Duration::from_millis(200),
        "JSON/core: {json_elapsed:?}"
    );
    assert!(
        page_elapsed < Duration::from_secs(1),
        "HTML: {page_elapsed:?}"
    );
    println!("45 revisions: JSON/core {json_elapsed:?}; HTML {page_elapsed:?}");
}

#[test]
fn single_change_loader_matches_full_replay_and_handles_edge_cases() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/ordinality-2026-12-28/events.jsonl.gz");
    let full = WhyReplay::load(&fixture).unwrap();
    for change in ["#4791", "3879"] {
        let filtered = WhyReplay::load_change(&fixture, change).unwrap();
        assert_eq!(
            render_change_json(&filtered.explain(change)),
            render_change_json(&full.explain(change)),
            "single-change replay differed for {change}"
        );
    }

    // Out-of-order batch events, global as_of_ms from another change, url priority, and null arrays.
    let events = concat!(
        r#"{"kind":"batch_check","number":51,"timestamp_ms":4000,"sequence":4,"name":"check","conclusion":"FAILURE","url":"https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/1","details_url":"https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/2"}"#,
        "\n",
        r#"{"kind":"batch_closed","number":51,"timestamp_ms":4500,"sequence":5}"#,
        "\n",
        r#"{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0,"paths":null,"ratchet_files":null,"members":null}"#,
        "\n",
        r#"{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"head","index":0}"#,
        "\n",
        r#"{"kind":"batch_opened","number":51,"members":[42,99],"timestamp_ms":2000,"sequence":2}"#,
        "\n",
        r#"{"kind":"pr_check","number":42,"index":0,"timestamp_ms":3000,"sequence":3,"name":"explicit-null-url","conclusion":"SUCCESS","url":null,"details_url":"https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/3"}"#,
        "\n",
        r#"{"kind":"pr_check","number":42,"index":0,"timestamp_ms":3500,"sequence":3,"name":"details-url-wins","conclusion":"SUCCESS","details_url":"https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/4","detailsUrl":"https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/5"}"#,
        "\n",
        r#"{"kind":"pr_opened","number":999,"timestamp_ms":9000,"sequence":9}"#,
        "\n",
    );
    let full = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    let filtered = WhyReplay::read_change(Cursor::new(events), "42")
        .unwrap()
        .explain("42");
    assert_eq!(render_change_json(&filtered), render_change_json(&full));
    assert_eq!(filtered.state_durations.queue_secs, 2);
    assert_eq!(filtered.state_durations.total_secs, 8);
    assert!(
        filtered
            .timeline
            .iter()
            .any(|e| e.title == "Batch #51 ended")
    );
    let check_url = |title: &str| {
        filtered
            .timeline
            .iter()
            .find(|e| e.title == title)
            .and_then(|e| e.url.as_deref())
    };
    assert_eq!(
        check_url("Batch #51: check"),
        Some("https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/1")
    );
    assert_eq!(check_url("explicit-null-url"), None);
    assert_eq!(
        check_url("details-url-wins"),
        Some("https://github.com/Ordinality-Labs/ordinality/actions/runs/1/job/4")
    );

    // Invalid JSON or empty kind on unrelated lines must still fail even when filtering.
    let bad_json = concat!(
        r#"{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}"#,
        "\n",
        "not json\n",
    );
    let err = WhyReplay::read_change(Cursor::new(bad_json), "42")
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "invalid event at line 2");

    let empty_kind = concat!(
        r#"{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}"#,
        "\n",
        r#"{"kind":"","number":99,"timestamp_ms":2000,"sequence":1}"#,
        "\n",
    );
    let err = WhyReplay::read_change(Cursor::new(empty_kind), "42")
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "missing event kind at line 2");
}

#[test]
fn review_stop_spans_handle_clear_revision_and_same_order_events() {
    let events = concat!(
        r#"{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}"#,
        "\n",
        r#"{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"r1","index":0}"#,
        "\n",
        // Same-order review_required=false must NOT stop review_required=true.
        r#"{"kind":"pr_review","number":42,"index":0,"timestamp_ms":2000,"sequence":2,"review_required":true}"#,
        "\n",
        r#"{"kind":"pr_review","number":42,"index":0,"timestamp_ms":2000,"sequence":2,"review_required":false}"#,
        "\n",
        // Later clear on r1 stops the first review span at 5000 (3s).
        r#"{"kind":"pr_review","number":42,"index":0,"timestamp_ms":5000,"sequence":3,"review_required":false}"#,
        "\n",
        // Second review on r1 stopped by new revision r2 at 8000 (2s).
        r#"{"kind":"pr_review","number":42,"index":0,"timestamp_ms":6000,"sequence":4,"review_required":true}"#,
        "\n",
        r#"{"kind":"revision","number":42,"timestamp_ms":8000,"sequence":5,"oid":"r2","index":1}"#,
        "\n",
        // Review on r2 remains open until as_of_ms = 12000 (3s).
        r#"{"kind":"pr_review","number":42,"head":"r2","timestamp_ms":9000,"sequence":6,"review_required":true}"#,
        "\n",
        r#"{"kind":"main","timestamp_ms":12000,"sequence":7}"#,
        "\n",
    );
    let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    assert_eq!(change.state_durations.review_secs, 3 + 2 + 3);
}

#[test]
fn actively_queued_change_with_uncompared_failed_check_keeps_push_hold() {
    let events = r#"
{"kind":"pr_opened","number":42,"timestamp_ms":1000,"sequence":0}
{"kind":"revision","number":42,"timestamp_ms":1000,"sequence":1,"oid":"head","index":0}
{"kind":"batch_opened","number":51,"members":[42],"timestamp_ms":2000,"sequence":2}
{"kind":"pr_check","number":42,"index":0,"timestamp_ms":3000,"sequence":3,"name":"check (linux)","conclusion":"FAILURE"}
"#;
    let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    assert_eq!(change.step, NextStep::Unknown);
    assert_eq!(change.reason_code, "data_missing_or_stale");
    assert!(change.do_not_push);
    assert!(change.summary.contains("Do not push"));

    let json: Value = serde_json::from_str(&render_change_json(&change)).unwrap();
    assert_eq!(json["data"]["step"], "unknown");
    assert_eq!(json["data"]["do_not_push"], true);
    assert!(
        json["data"]["summary"]
            .as_str()
            .unwrap()
            .contains("Do not push")
    );
    assert!(render_change_text(&change).contains("Do not push"));
    assert!(render_change_page_html(&change).contains("Do not push"));
}

#[test]
fn open_ratchet_broken_incident_is_flagged_even_without_pr_opened() {
    let events = r#"
{"kind":"main","timestamp_ms":1000,"sequence":0,"ratchet_broken":true,"ratchet_files":["old.rs"]}
{"kind":"main","timestamp_ms":2000,"sequence":1,"ratchet_broken":false}
{"kind":"revision","number":42,"timestamp_ms":3000,"sequence":2,"oid":"head","index":0}
{"kind":"main","timestamp_ms":4000,"sequence":3,"ratchet_broken":true,"ratchet_files":["broken.rs"]}
"#;
    let change = WhyReplay::read(Cursor::new(events)).unwrap().explain("42");
    assert_eq!(change.opened_ms, None);
    assert_eq!(change.step, NextStep::Wait);
    assert_eq!(change.reason_code, "open_incident");
    assert!(change.do_not_push);
    let incidents: Vec<_> = change
        .timeline
        .iter()
        .filter(|entry| entry.kind == TimelineKind::Incident)
        .collect();
    assert_eq!(incidents.len(), 1);
    assert_eq!(incidents[0].title, "Trunk ratchet broke");
    assert_eq!(incidents[0].detail, "broken.rs");

    let empty_timeline_events = r#"
{"kind":"main","timestamp_ms":1000,"sequence":0,"ratchet_broken":true,"ratchet_files":["old.rs"]}
{"kind":"main","timestamp_ms":2000,"sequence":1,"ratchet_broken":false}
{"kind":"unrecognized_event","number":42,"timestamp_ms":3000,"sequence":2}
{"kind":"main","timestamp_ms":4000,"sequence":3,"ratchet_broken":true,"ratchet_files":["broken.rs"]}
"#;
    let empty_timeline = WhyReplay::read(Cursor::new(empty_timeline_events))
        .unwrap()
        .explain("42");
    let empty_incidents: Vec<_> = empty_timeline
        .timeline
        .iter()
        .filter(|entry| entry.kind == TimelineKind::Incident)
        .collect();
    assert_eq!(empty_incidents.len(), 1);
    assert_eq!(empty_incidents[0].detail, "broken.rs");

    let landed_events = format!(
        "{events}{{\"kind\":\"pr_landed\",\"number\":42,\"timestamp_ms\":5000,\"sequence\":4}}\n"
    );
    let landed = WhyReplay::read(Cursor::new(landed_events))
        .unwrap()
        .explain("42");
    assert_eq!(landed.reason_code, "landed");
    assert!(!landed.do_not_push);
}
