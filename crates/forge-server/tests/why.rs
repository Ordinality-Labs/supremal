use std::fmt::Write as _;
use std::io::Cursor;
use std::path::Path;
use std::time::{Duration, Instant};

use forge_core::next_step::NextStep;
use forge_core::why::{RevisionStatus, TimelineKind};
use forge_server::why::{WhyReplay, render_change_json, render_change_page_html};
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
fn safe_link_accepts_any_https_repository_and_rejects_unsafe_urls() {
    use forge_server::why::{host_url_for, safe_link};

    assert_eq!(
        safe_link("https://github.com/acme/service/pull/42").as_deref(),
        Some("https://github.com/acme/service/pull/42")
    );
    assert_eq!(
        safe_link("https://codeberg.org/org/repo/actions/runs/9?tab=1#job").as_deref(),
        Some("https://codeberg.org/org/repo/actions/runs/9?tab=1#job")
    );
    assert_eq!(
        safe_link("https://forge.internal:8443/team/app/pull/7").as_deref(),
        Some("https://forge.internal:8443/team/app/pull/7")
    );
    assert_eq!(
        host_url_for("codeberg.org", "acme/service", 42).as_deref(),
        Some("https://codeberg.org/acme/service/pull/42")
    );
    assert_eq!(
        host_url_for("github.com", "acme/service", 42).as_deref(),
        Some("https://github.com/acme/service/pull/42")
    );
    assert_eq!(host_url_for("", "acme/service", 42), None);
    assert_eq!(host_url_for("github.com", "", 42), None);

    let token_url = format!(
        "https://github.com/acme/service/pull/42?token={}",
        concat!("ghp_", "TestCredentialValue0123456789")
    );
    for rejected in [
        "http://github.com/acme/service/pull/42",
        "javascript:alert(1)",
        "https://user:pass@github.com/acme/service/pull/42",
        "https://github.com/acme/../secret",
        "https://github.com/acme/service/pull/42\nEvil: 1",
        "https://github.com/acme/service/pull/42?a=<script>",
        "https:///missing-host",
        &token_url,
    ] {
        assert_eq!(safe_link(rejected), None, "should reject {rejected}");
    }
}

#[test]
fn explain_from_store_and_render_text_include_checks_and_repo_urls() {
    use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
    use forge_server::why::{explain_from_store, render_change_text};
    use forge_store::ci_evidence::CiScope;
    use forge_store::{DerivedRecord, ObservationInput, RecordKind, SqliteStore};

    let dir = std::env::temp_dir().join(format!("sup-why-store-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("supremal.db");
    let mut store = SqliteStore::open(&db).unwrap();

    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "alice".into(),
            native_id: "acme/service#42:opened".into(),
            observed_at_ms: 1_000,
            occurred_at_ms: 1_000,
            payload_digest: "d1".into(),
            payload: serde_json::json!({
                "kind": "pr_opened",
                "repository": "acme/service",
                "number": 42,
                "timestamp_ms": 1_000
            })
            .to_string(),
        })
        .unwrap();
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "alice".into(),
            native_id: "acme/service#42:rev".into(),
            observed_at_ms: 2_000,
            occurred_at_ms: 2_000,
            payload_digest: "d2".into(),
            payload: serde_json::json!({
                "kind": "revision",
                "repository": "acme/service",
                "number": 42,
                "index": 0,
                "oid": "abc1234",
                "timestamp_ms": 2_000
            })
            .to_string(),
        })
        .unwrap();
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "alice".into(),
            native_id: "acme/service#42:check".into(),
            observed_at_ms: 5_000,
            occurred_at_ms: 5_000,
            payload_digest: "d3".into(),
            payload: serde_json::json!({
                "kind": "pr_check",
                "repository": "acme/service",
                "number": 42,
                "index": 0,
                "oid": "abc1234",
                "name": "cargo test",
                "conclusion": "FAILURE",
                "trunk_passes": true,
                "started_at": 3,
                "completed_at": 5,
                "detailsUrl": "https://github.com/acme/service/actions/runs/99/job/7"
            })
            .to_string(),
        })
        .unwrap();

    store
        .rebuild_views(1, |obs| {
            if obs.native_id.ends_with(":rev") {
                vec![DerivedRecord {
                    kind: RecordKind::Change,
                    id: "acme/service#42".into(),
                    source_seq: obs.seq,
                    payload: serde_json::json!({
                        "repository": "acme/service",
                        "number": 42,
                        "current_revision": "abc1234",
                        "opened_ms": 1_000
                    })
                    .to_string(),
                }]
            } else {
                vec![]
            }
        })
        .unwrap();

    store
        .append_ci_result(
            CiScope {
                provider: "github",
                instance: "github.com",
                repository: "acme/service",
            },
            &CiResult {
                binding: CheckBinding {
                    tree: Some("tree1".into()),
                    commit: Some("abc1234".into()),
                    base: Some("main0".into()),
                    check: Some("clippy".into()),
                    workflow_digest: None,
                    environment: None,
                    reporter: Some("github-actions".into()),
                },
                reporter_trust: ReporterTrust::Trusted,
                attempt: Some(1),
                conclusion: Some("SUCCESS".into()),
            },
        )
        .unwrap();

    let explanation = explain_from_store(&store, "acme/service#42").unwrap();
    assert_eq!(explanation.step, NextStep::Repair);
    assert_eq!(explanation.reason_code, "own_check_failed");
    assert_eq!(
        explanation.links.host_url.as_deref(),
        Some("https://github.com/acme/service/pull/42")
    );
    assert_eq!(
        explanation.links.latest_job_url.as_deref(),
        Some("https://github.com/acme/service/actions/runs/99/job/7")
    );
    assert!(
        explanation
            .timeline
            .iter()
            .any(|entry| entry.kind == TimelineKind::Check && entry.title == "cargo test")
    );
    assert!(
        explanation
            .timeline
            .iter()
            .any(|entry| entry.kind == TimelineKind::Check && entry.title == "clippy")
    );

    let text = render_change_text(&explanation);
    assert!(text.contains("cargo test"), "{text}");
    assert!(text.contains("FAILURE"), "{text}");
    assert!(
        text.contains("https://github.com/acme/service/pull/42"),
        "{text}"
    );
    assert!(
        text.contains("https://github.com/acme/service/actions/runs/99/job/7"),
        "{text}"
    );

    let missing = explain_from_store(&store, "other/repo#42").unwrap();
    assert_eq!(missing.step, NextStep::Unknown);

    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
