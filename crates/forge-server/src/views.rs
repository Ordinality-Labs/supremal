//! JSON responses shared by the CLI and the local API.

use std::path::Path;

use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{SqliteStore, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;
use crate::materialize;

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

pub fn trunk_from_store(store: &SqliteStore) -> Result<Value, StoreError> {
    materialize::trunk_from_store(store)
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

pub fn next_from_store(
    store: &SqliteStore,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Result<Value, StoreError> {
    materialize::next_from_store(store, limit, cursor)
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

pub fn why_from_store(store: &SqliteStore, change: &str) -> Result<Value, StoreError> {
    materialize::why_from_store(store, change)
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

pub fn incidents_from_store(
    store: &SqliteStore,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Result<Value, StoreError> {
    materialize::incidents_from_store(store, limit, cursor)
}

pub fn landing_report_from_store(store: &SqliteStore) -> Result<Value, StoreError> {
    materialize::landing_report_from_store(store)
}

pub fn doctor_from_store(
    db_path: Option<&Path>,
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
) -> Value {
    let mut base = doctor(warnings, config, backup);
    let Some(path) = db_path.filter(|p| p.exists()) else {
        return base;
    };
    let Ok(store) = SqliteStore::open_readonly(path) else {
        return base;
    };

    let disk_bytes = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let disk_label = format_bytes(disk_bytes);

    let checkpoint = store.load_service_checkpoint().ok().flatten();
    let budgets = store.list_rate_budgets().unwrap_or_default();
    let obs_count = store.observation_count().unwrap_or(0);

    let endpoints_contacted: Vec<String> = checkpoint
        .as_ref()
        .map(|cp| cp.endpoints_contacted.clone())
        .unwrap_or_default();

    let (allowance_status, allowance_value, allowance_next) = if budgets.is_empty() {
        (
            "unknown",
            "not_connected".to_owned(),
            "run sup init to configure a repository",
        )
    } else {
        let summaries: Vec<String> = budgets
            .iter()
            .map(|b| {
                let rem = b
                    .last_remaining
                    .unwrap_or_else(|| b.hourly_limit.saturating_sub(b.spent));
                let lim = b.remote_limit.unwrap_or(b.hourly_limit);
                format!("{rem}/{lim} ({}/{})", b.provider, b.instance)
            })
            .collect();
        let low = budgets.iter().any(|b| {
            let rem = b
                .last_remaining
                .unwrap_or_else(|| b.hourly_limit.saturating_sub(b.spent));
            rem <= 500
        });
        if low {
            (
                "warning",
                summaries.join(", "),
                "background polling slowed down to preserve API allowance",
            )
        } else {
            ("ok", summaries.join(", "), "none")
        }
    };

    let endpoints_value = if endpoints_contacted.is_empty() {
        "none".to_owned()
    } else {
        endpoints_contacted.join(", ")
    };

    if let Some(findings) = base["data"]["findings"].as_array_mut() {
        for finding in findings.iter_mut() {
            match finding["check"].as_str() {
                Some("disk_use") => {
                    finding["value"] = json!(disk_label);
                }
                Some("api_allowance_left") => {
                    finding["status"] = json!(allowance_status);
                    finding["value"] = json!(allowance_value);
                    finding["next_step"] = json!(allowance_next);
                }
                Some("endpoints_contacted") => {
                    finding["value"] = json!(endpoints_value);
                }
                _ => {}
            }
        }

        let (ingest_status, ingest_value, ingest_next) = match &checkpoint {
            Some(cp) => {
                let last_poll = if cp.last_poll_ms > 0 {
                    format_utc_timestamp(cp.last_poll_ms)
                } else {
                    "never".to_owned()
                };
                let status_str = match cp.status.as_str() {
                    "healthy" | "idle" => "ok",
                    "partial" | "rate_limited" => "warning",
                    _ => "error",
                };
                let detail = match &cp.last_error {
                    Some(err) => format!(
                        "{}, last poll: {last_poll}, observations: {obs_count} ({})",
                        cp.status,
                        redact_secrets(err)
                    ),
                    None => format!(
                        "{}, last poll: {last_poll}, observations: {obs_count}",
                        cp.status
                    ),
                };
                let next = match cp.status.as_str() {
                    "healthy" | "idle" => "none",
                    "rate_limited" => "wait for API rate-limit reset; polling is backed off",
                    _ => "check network connectivity and connector credentials",
                };
                (status_str, detail, next)
            }
            None => (
                "unknown",
                format!("not started, observations: {obs_count}"),
                "run sup serve to start live background ingestion",
            ),
        };
        findings.push(json!({
            "check": "ingestion_health",
            "status": ingest_status,
            "value": ingest_value,
            "next_step": ingest_next,
        }));
    }

    base["data"]["endpoints_contacted"] = json!(endpoints_contacted);
    base
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    if bytes >= MB {
        format!("{:.1}MB", (bytes as f64) / (MB as f64))
    } else if bytes >= KB {
        format!("{:.1}KB", (bytes as f64) / (KB as f64))
    } else {
        format!("{bytes}B")
    }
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
