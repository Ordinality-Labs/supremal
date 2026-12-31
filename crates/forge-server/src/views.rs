//! JSON responses shared by the CLI and the local API.

use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{StorageConfig, StoreError};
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

pub fn doctor(
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
) -> Value {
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
    let ok = config.is_ok();
    let storage: Vec<_> = match config {
        Ok(config) => config.role_statuses().into_iter().map(|status| {
            let authority = if status.authoritative { "authoritative" } else { "rebuildable" };
            findings.push(json!({
                "check": format!("storage_{}", status.role), "status": "ok",
                "value": format!("{} ({authority})", status.backend), "next_step": "none",
            }));
            json!({
                "role": status.role.as_str(), "backend": status.backend,
                "authoritative": status.authoritative,
                "guarantees": status.guarantees.iter().map(ToString::to_string).collect::<Vec<_>>(),
            })
        }).collect(),
        Err(err) => {
            findings.push(json!({
                "check": "storage_config", "status": "error",
                "value": redact_secrets(&err.to_string()), "next_step": "check the Supremal storage configuration",
            }));
            Vec::new()
        }
    };
    let backup_json = match backup {
        Ok(Some(state)) => {
            let tested = match (
                state.last_tested_restore_at_ms,
                state.last_tested_restore_ok,
            ) {
                (Some(ts), Some(true)) => {
                    format!("last tested restore: {} (ok)", format_utc_timestamp(ts))
                }
                (Some(ts), Some(false)) => {
                    format!("last tested restore: {} (failed)", format_utc_timestamp(ts))
                }
                _ => "last tested restore: never".to_owned(),
            };
            let sched = match &state.schedule {
                Some(s) => format!("every {}", format_interval(s.interval_secs)),
                None => "unscheduled".to_owned(),
            };
            let last = match state.last_backup_at_ms {
                Some(ts) => format!("last backup: {}", format_utc_timestamp(ts)),
                None => "last backup: never".to_owned(),
            };
            let (status, next_step) = match state.last_tested_restore_ok {
                Some(true) => ("ok", "none"),
                Some(false) => (
                    "warning",
                    "investigate backup and run sup backup test-restore",
                ),
                None => ("warning", "run sup backup test-restore to verify a restore"),
            };
            findings.push(json!({
                "check": "backups",
                "status": status,
                "value": format!("{sched}, {last}, {tested}"),
                "next_step": next_step,
            }));
            state.to_json_value()
        }
        Ok(None) => {
            findings.push(json!({
                "check": "backups",
                "status": "unknown",
                "value": "not configured, last tested restore: never",
                "next_step": "run sup backup schedule --interval 24h --destination <dir>",
            }));
            Value::Null
        }
        Err(err) => {
            findings.push(json!({
                "check": "backups",
                "status": "error",
                "value": redact_secrets(&err.to_string()),
                "next_step": "check backup.json in the Supremal data directory",
            }));
            Value::Null
        }
    };
    envelope(
        "doctor",
        ok,
        json!({
            "telemetry": false, "endpoints_contacted": [], "findings": findings,
            "storage": storage, "backup": backup_json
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

pub use forge_core::packet::redact_secrets;
