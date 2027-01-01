//! JSON responses shared by the CLI and the local API.

use std::time::Duration;

use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{DoctorMetrics, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;

/// Design §19 performance budgets (p95 targets in milliseconds).
pub const NEXT_BUDGET_MS: u64 = 200;
pub const REHEARSE_SINGLE_BUDGET_MS: u64 = 2_000;
pub const REHEARSE_FULL_BUDGET_MS: u64 = 45_000;
pub const API_VIEW_BUDGET_MS: u64 = 1_000;

const DISK_USE_WARNING_BYTES: u64 = 1024 * 1024 * 1024;
const API_ALLOWANCE_LOW_THRESHOLD: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetReport {
    pub elapsed_ms: u64,
    pub budget_ms: u64,
    pub budget_missed: bool,
}

impl BudgetReport {
    pub fn measure(elapsed: Duration, budget_ms: u64) -> Self {
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        Self {
            elapsed_ms,
            budget_ms,
            budget_missed: elapsed_ms > budget_ms,
        }
    }

    pub fn apply_to_data(self, data: &mut Value) {
        if let Some(obj) = data.as_object_mut() {
            obj.insert("elapsed_ms".into(), json!(self.elapsed_ms));
            obj.insert("budget_ms".into(), json!(self.budget_ms));
            obj.insert("budget_missed".into(), json!(self.budget_missed));
        }
    }

    pub fn apply_to_envelope(self, response: &mut Value) {
        if let Some(obj) = response.as_object_mut() {
            if let Some(data) = obj.get_mut("data") {
                self.apply_to_data(data);
            }
            if self.budget_missed {
                obj.insert("ok".into(), json!(false));
            }
        }
    }
}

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

fn format_bytes(bytes: u64) -> String {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * KIB;
    const GIB: u64 = 1024 * MIB;
    if bytes < KIB {
        format!("{bytes}B")
    } else if bytes < MIB {
        format!("{:.1}KiB", bytes as f64 / KIB as f64)
    } else if bytes < GIB {
        format!("{:.1}MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{:.1}GiB", bytes as f64 / GIB as f64)
    }
}

pub fn doctor(
    warnings: Result<Vec<String>, StoreError>,
    metrics: Result<DoctorMetrics, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
) -> Value {
    let mut findings = match metrics {
        Ok(metrics) => {
            let (stalled_status, stalled_next) = if metrics.stalled_reads == 0 {
                ("ok", "none")
            } else {
                (
                    "warning",
                    "check host connectivity and sync bound repositories",
                )
            };
            let (unevaluated_status, unevaluated_next) = if metrics.unevaluated_checks == 0 {
                ("ok", "none")
            } else {
                (
                    "warning",
                    "inspect pending or untrusted checks with sup trunk",
                )
            };
            let (disk_status, disk_next) = if metrics.disk_use_bytes >= DISK_USE_WARNING_BYTES {
                ("warning", "run sup backup and prune old cache data")
            } else {
                ("ok", "none")
            };
            let (allowance_status, allowance_value, allowance_next) =
                match metrics.api_allowance_left {
                    Some(0) => (
                        "warning",
                        "0".to_owned(),
                        "wait for the host API rate limit window to reset",
                    ),
                    Some(left) if left < API_ALLOWANCE_LOW_THRESHOLD => (
                        "warning",
                        left.to_string(),
                        "reduce host polling until the API rate limit resets",
                    ),
                    Some(left) => ("ok", left.to_string(), "none"),
                    None if metrics.connected_repositories > 0 => (
                        "unknown",
                        "unmeasured".to_owned(),
                        "sync a connected repository to record API allowance",
                    ),
                    None => (
                        "unknown",
                        "not_connected".to_owned(),
                        "run sup init to configure a repository",
                    ),
                };
            vec![
                json!({
                    "check": "stalled_reads",
                    "status": stalled_status,
                    "value": metrics.stalled_reads.to_string(),
                    "next_step": stalled_next,
                }),
                json!({
                    "check": "unevaluated_checks",
                    "status": unevaluated_status,
                    "value": metrics.unevaluated_checks.to_string(),
                    "next_step": unevaluated_next,
                }),
                json!({
                    "check": "disk_use",
                    "status": disk_status,
                    "value": format_bytes(metrics.disk_use_bytes),
                    "next_step": disk_next,
                }),
                json!({
                    "check": "api_allowance_left",
                    "status": allowance_status,
                    "value": allowance_value,
                    "next_step": allowance_next,
                }),
                json!({
                    "check": "endpoints_contacted",
                    "status": "ok",
                    "value": "none",
                    "next_step": "none",
                }),
            ]
        }
        Err(err) => {
            let reason = redact_secrets(&err.to_string());
            vec![
                json!({"check":"stalled_reads","status":"error","value":reason,"next_step":"check access to the Supremal store"}),
                json!({"check":"unevaluated_checks","status":"error","value":"unknown","next_step":"check access to the Supremal store"}),
                json!({"check":"disk_use","status":"error","value":"0B","next_step":"check access to the Supremal store"}),
                json!({"check":"api_allowance_left","status":"unknown","value":"not_connected","next_step":"run sup init to configure a repository"}),
                json!({"check":"endpoints_contacted","status":"ok","value":"none","next_step":"none"}),
            ]
        }
    };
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
    let ok = !findings.iter().any(|finding| finding["status"] == "error");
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
