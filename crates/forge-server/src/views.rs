//! JSON responses shared by the CLI and the local API.

use forge_store::StoreError;
use serde_json::{Value, json};

use crate::SCHEMA;
use crate::query::{NextQueryResult, WhyQueryResult, actor_str, next_step_str};

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({"schema": SCHEMA, "command": command, "ok": ok, "data": data})
}

pub fn trunk() -> Value {
    envelope(
        "trunk",
        true,
        json!({
            "health": "unknown", "host_gate": "unknown", "checks": [], "reason": "no_observations"
        }),
    )
}

pub fn next(limit: Option<usize>) -> Value {
    let total = 0;
    let shown = limit.map_or(total, |limit| total.min(limit));
    let partial = shown < total;
    envelope(
        "next",
        !partial,
        json!({
            "items": [], "total": total, "shown": shown, "partial": partial,
            "next_cursor": null, "has_more": false
        }),
    )
}

pub fn next_from_result(result: &NextQueryResult) -> Value {
    let items: Vec<Value> = result
        .items
        .iter()
        .map(|item| {
            json!({
                "change": redact_secrets(&item.change_id),
                "rule_order": item.decision.rule_order,
                "step": next_step_str(item.decision.step),
                "reason_code": item.decision.reason_code,
                "actor": actor_str(item.decision.actor),
                "evidence_age_ms": item.decision.evidence_age_ms,
                "do_not_push": item.decision.do_not_push,
                "message": item.decision.message,
            })
        })
        .collect();
    envelope(
        "next",
        !result.partial,
        json!({
            "items": items,
            "total": result.total,
            "shown": result.shown,
            "partial": result.partial,
            "next_cursor": null,
            "has_more": result.partial,
        }),
    )
}

pub fn why(change: &str) -> Value {
    envelope(
        "why",
        true,
        json!({
            "change": redact_secrets(change), "step": "unknown",
            "reason_code": "data_missing_or_stale", "do_not_push": false
        }),
    )
}

pub fn why_from_result(raw_change: &str, result: &WhyQueryResult) -> Value {
    let d = &result.decision;
    envelope(
        "why",
        true,
        json!({
            "change": redact_secrets(raw_change),
            "rule_order": d.rule_order,
            "step": next_step_str(d.step),
            "reason_code": d.reason_code,
            "actor": actor_str(d.actor),
            "evidence_age_ms": d.evidence_age_ms,
            "do_not_push": d.do_not_push,
            "message": d.message,
        }),
    )
}

pub fn incidents() -> Value {
    envelope(
        "incident",
        true,
        json!({
            "open_incidents": [], "items": [], "next_cursor": null, "has_more": false
        }),
    )
}

pub fn doctor(warnings: Result<Vec<String>, StoreError>) -> Value {
    let mut findings = vec![
        json!({"check":"stalled_reads","status":"ok","value":"0","next_step":"none"}),
        json!({"check":"unevaluated_checks","status":"ok","value":"0","next_step":"none"}),
        json!({"check":"disk_use","status":"ok","value":"0B","next_step":"none"}),
        json!({"check":"api_allowance_left","status":"unknown","value":"not_connected","next_step":"run sup init to configure a repository"}),
        json!({"check":"endpoints_contacted","status":"ok","value":"none","next_step":"none"}),
    ];
    let (warnings, next_step) = match warnings {
        Ok(warnings) => (warnings, "check the Mergify queue with the operator"),
        Err(_) => (
            vec!["could not read local queue pause state".to_owned()],
            "check access to the Supremal store",
        ),
    };
    findings.extend(warnings.into_iter().map(|warning| {
        json!({
            "check":"queue_pause","status":"warning",
            "value":redact_secrets(&warning),"next_step":next_step
        })
    }));
    envelope(
        "doctor",
        true,
        json!({
            "telemetry": false, "endpoints_contacted": [], "findings": findings
        }),
    )
}

pub const LANDING_REPORT_DATA: &str = concat!(
    r#"{"merged":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""open":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""abandoned":{"count":0,"median_minutes":null,"p90_minutes":null},"#,
    r#""breakdown":{"broken_trunk_secs":0,"queue_secs":0,"ci_secs":0,"repair_secs":0,"review_secs":0},"#,
    r#""largest_cause":"none","#,
    r#""caveat":"Concurrent waiting overlaps across changes and must not be read as working hours or proven savings.","#,
    r#""data_limits":["Does not show when an agent started working before first publication.","#,
    r#""Commit timestamps stand in for push times when push events are absent.","#,
    r#""Review timing is unmeasured when review events are absent."]}"#,
);

pub fn landing_report() -> Value {
    envelope(
        "report landing",
        true,
        serde_json::from_str(LANDING_REPORT_DATA).expect("valid landing report"),
    )
}

pub use forge_core::packet::redact_secrets;
