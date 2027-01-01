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

/// Maximum age of a tested restore before `doctor` emits a freshness warning (30 days).
pub const RESTORE_FRESHNESS_THRESHOLD_MS: i64 = 30 * 86_400 * 1000;

pub fn doctor(
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
    now_ms: i64,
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
    let config_ok = config.is_ok();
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
    let (backup_ok, backup_json) = match backup {
        Ok(Some(state)) => {
            let last_backup_failed = state.last_backup_ok == Some(false);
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
            let (status, value, next_step) = if last_backup_failed {
                let err_detail = state
                    .last_backup_error
                    .as_deref()
                    .map(redact_secrets)
                    .unwrap_or_else(|| "unknown error".to_owned());
                (
                    "error",
                    format!("{sched}, {last}, last backup failed: {err_detail}, {tested}"),
                    "investigate backup failure and run sup backup run --force",
                )
            } else {
                let (status, next_step) = match state.last_tested_restore_ok {
                    Some(true) => ("ok", "none"),
                    Some(false) => (
                        "warning",
                        "investigate backup and run sup backup test-restore",
                    ),
                    None => ("warning", "run sup backup test-restore to verify a restore"),
                };
                (status, format!("{sched}, {last}, {tested}"), next_step)
            };
            findings.push(json!({
                "check": "backups",
                "status": status,
                "value": value,
                "next_step": next_step,
            }));
            if let Some(next_due) = state.next_due_at_ms()
                && now_ms > next_due
            {
                findings.push(json!({
                    "check": "backup_overdue",
                    "status": "warning",
                    "value": format!("scheduled backup overdue since {}", format_utc_timestamp(next_due)),
                    "next_step": "run sup backup run or check sup serve",
                }));
            }
            if let Some(tested_at) = state.last_tested_restore_at_ms {
                if let Some(last_backup) = state.last_backup_at_ms
                    && tested_at < last_backup
                {
                    findings.push(json!({
                        "check": "backup_restore_freshness",
                        "status": "warning",
                        "value": format!(
                            "last tested restore ({}) is older than last backup ({})",
                            format_utc_timestamp(tested_at),
                            format_utc_timestamp(last_backup)
                        ),
                        "next_step": "run sup backup test-restore to verify the latest backup",
                    }));
                } else if now_ms.saturating_sub(tested_at) > RESTORE_FRESHNESS_THRESHOLD_MS {
                    findings.push(json!({
                        "check": "backup_restore_freshness",
                        "status": "warning",
                        "value": format!(
                            "last tested restore ({}) is older than 30 days",
                            format_utc_timestamp(tested_at)
                        ),
                        "next_step": "run sup backup test-restore to verify a recent restore",
                    }));
                }
            }
            (!last_backup_failed, state.to_json_value())
        }
        Ok(None) => {
            findings.push(json!({
                "check": "backups",
                "status": "unknown",
                "value": "not configured, last tested restore: never",
                "next_step": "run sup backup schedule --interval 24h --destination <dir>",
            }));
            (true, Value::Null)
        }
        Err(err) => {
            findings.push(json!({
                "check": "backups",
                "status": "error",
                "value": redact_secrets(&err.to_string()),
                "next_step": "check backup.json in the Supremal data directory",
            }));
            (false, Value::Null)
        }
    };
    let ok = config_ok && backup_ok;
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
