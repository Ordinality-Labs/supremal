//! JSON responses shared by the CLI and the local API.

use forge_store::StoreError;
use serde_json::{Value, json};

use crate::SCHEMA;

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
    r#"{"merged":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"#,
    r#""open":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"#,
    r#""abandoned":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"#,
    r#""window":{"from":null,"to":null,"days":0.0,"main_commits":0,"main_span_hours":0.0},"#,
    r#""volume":{"landed_prs":0,"landings_per_day_window":0.0,"landings_per_day_active_span":0.0,"active_landing_span_days":0.0,"queue_batches":0,"failed_queue_batches":0,"failed_batch_percent":null},"#,
    r#""trunk":{"ratchet_broken_percent":null,"linux_gate_red_percent":null,"either_broken_percent":null,"broken_but_not_red_hours":0.0},"#,
    r#""time_to_verified_landing":{"publication_to_merge":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"publication_to_ratchet_verified":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"publication_to_strict_verified":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"first_green_to_merge":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"first_green_to_ratchet_verified":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"unverified_at_end_ratchet":0,"unverified_at_end_strict":0},"#,
    r#""breakdown":{"broken_trunk_secs":0,"queue_secs":0,"ci_secs":0,"repair_secs":0,"review_secs":0,"broken_trunk_ratchet_total":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"broken_trunk_either_total":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"broken_trunk_ratchet_after_green":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"broken_trunk_either_after_green":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"broken_trunk_ratchet_share_of_green_to_merge_percent":null,"broken_trunk_either_share_of_green_to_merge_percent":null,"queue_wall_time":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"batch_ci_wall_time":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"batch_ci_job_time":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"repair_post_anchor":{"count":0,"median_minutes":null,"p90_minutes":null,"max_minutes":null},"review_events":0},"#,
    r#""largest_cause":"none","#,
    r#""d2_evaluation":{"target_median_green_to_merge_minutes":60.0,"target_landings_per_day":80.0,"measured_median_green_to_merge_minutes":null,"measured_landings_per_day_window":0.0,"meets_time_target":false,"meets_volume_target":false,"meets_d2":false},"#,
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

pub fn redact_secrets(input: &str) -> String {
    const PREFIXES: [&str; 7] = [
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
    ];
    let mut out = input.to_owned();
    for prefix in PREFIXES {
        while let Some(start) = out.find(prefix) {
            let end = out[start..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .map_or(out.len(), |offset| start + offset);
            out.replace_range(start..end, "[REDACTED]");
        }
    }
    out
}
