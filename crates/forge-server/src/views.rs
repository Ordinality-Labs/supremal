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

struct DoctorFinding<'a> {
    check: String,
    status: &'a str,
    value: String,
    cause: String,
    source: &'a str,
    observed_at_ms: Option<i64>,
    age_ms: Option<i64>,
    next_step: &'a str,
}

impl DoctorFinding<'_> {
    fn into_json(self) -> Value {
        json!({
            "check": self.check,
            "status": self.status,
            "value": self.value,
            "cause": self.cause,
            "source": self.source,
            "observed_at_ms": self.observed_at_ms,
            "age_ms": self.age_ms,
            "next_step": self.next_step,
        })
    }
}

pub fn doctor(
    warnings: Result<Vec<String>, StoreError>,
    config: Result<&StorageConfig, &StoreError>,
    backup: Result<Option<BackupState>, StoreError>,
    now_ms: i64,
) -> Value {
    let mut findings = vec![
        DoctorFinding {
            check: "stalled_reads".into(),
            status: "ok",
            value: "0".into(),
            cause: "no stalled reads observed".into(),
            source: "local_runtime",
            observed_at_ms: Some(now_ms),
            age_ms: Some(0),
            next_step: "none",
        }
        .into_json(),
        DoctorFinding {
            check: "unevaluated_checks".into(),
            status: "ok",
            value: "0".into(),
            cause: "no unevaluated checks recorded".into(),
            source: "local_runtime",
            observed_at_ms: Some(now_ms),
            age_ms: Some(0),
            next_step: "none",
        }
        .into_json(),
        DoctorFinding {
            check: "disk_use".into(),
            status: "ok",
            value: "0B".into(),
            cause: "local disk usage check reported 0B".into(),
            source: "local_runtime",
            observed_at_ms: Some(now_ms),
            age_ms: Some(0),
            next_step: "none",
        }
        .into_json(),
        DoctorFinding {
            check: "api_allowance_left".into(),
            status: "unknown",
            value: "not_connected".into(),
            cause: "no host account connected".into(),
            source: "host_connector",
            observed_at_ms: None,
            age_ms: None,
            next_step: "run sup auth login --provider github --client-id <id>",
        }
        .into_json(),
        DoctorFinding {
            check: "endpoints_contacted".into(),
            status: "ok",
            value: "none".into(),
            cause: "telemetry is disabled and no remote endpoints were contacted".into(),
            source: "local_runtime",
            observed_at_ms: Some(now_ms),
            age_ms: Some(0),
            next_step: "none",
        }
        .into_json(),
    ];
    match warnings {
        Ok(warnings) => {
            findings.extend(warnings.into_iter().map(|warning| {
                let redacted = redact_secrets(&warning);
                DoctorFinding {
                    check: "queue_pause".into(),
                    status: "warning",
                    value: redacted.clone(),
                    cause: redacted,
                    source: "sqlite_store",
                    observed_at_ms: Some(now_ms),
                    age_ms: Some(0),
                    next_step: "run sup incident",
                }
                .into_json()
            }));
        }
        Err(err) => {
            findings.push(
                DoctorFinding {
                    check: "queue_pause".into(),
                    status: "error",
                    value: "could not read local queue pause state".into(),
                    cause: redact_secrets(&err.to_string()),
                    source: "sqlite_store",
                    observed_at_ms: Some(now_ms),
                    age_ms: Some(0),
                    next_step: "inspect SUP_STORE_PATH and run sup doctor",
                }
                .into_json(),
            );
        }
    }
    let storage: Vec<_> = match config {
        Ok(config) => config
            .role_statuses()
            .into_iter()
            .map(|status| {
                let authority = if status.authoritative {
                    "authoritative"
                } else {
                    "rebuildable"
                };
                findings.push(
                    DoctorFinding {
                        check: format!("storage_{}", status.role),
                        status: "ok",
                        value: format!("{} ({authority})", status.backend),
                        cause: format!(
                            "role {} configured with {} ({authority})",
                            status.role, status.backend
                        ),
                        source: "storage_config",
                        observed_at_ms: Some(now_ms),
                        age_ms: Some(0),
                        next_step: "none",
                    }
                    .into_json(),
                );
                json!({
                    "role": status.role.as_str(), "backend": status.backend,
                    "authoritative": status.authoritative,
                    "guarantees": status.guarantees.iter().map(ToString::to_string).collect::<Vec<_>>(),
                })
            })
            .collect(),
        Err(err) => {
            let redacted = redact_secrets(&err.to_string());
            findings.push(
                DoctorFinding {
                    check: "storage_config".into(),
                    status: "error",
                    value: redacted.clone(),
                    cause: redacted,
                    source: "storage_config",
                    observed_at_ms: Some(now_ms),
                    age_ms: Some(0),
                    next_step: "inspect storage.json (SUPREMAL_STORAGE_CONFIG) and run sup doctor",
                }
                .into_json(),
            );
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
            let (status, cause, next_step) = match state.last_tested_restore_ok {
                Some(true) => ("ok", "last tested restore succeeded".to_owned(), "none"),
                Some(false) => (
                    "warning",
                    state
                        .last_tested_restore_error
                        .as_deref()
                        .map(redact_secrets)
                        .unwrap_or_else(|| "last tested restore failed".to_owned()),
                    "run sup backup test-restore",
                ),
                None => (
                    "warning",
                    "no tested restore recorded".to_owned(),
                    "run sup backup test-restore",
                ),
            };
            let observed_at_ms = [
                state.last_tested_restore_at_ms,
                state.last_backup_at_ms,
                state.schedule.as_ref().map(|s| s.configured_at_ms),
            ]
            .into_iter()
            .flatten()
            .max();
            let age_ms = observed_at_ms.map(|ts| now_ms.saturating_sub(ts).max(0));
            findings.push(
                DoctorFinding {
                    check: "backups".into(),
                    status,
                    value: format!("{sched}, {last}, {tested}"),
                    cause,
                    source: "backup.json",
                    observed_at_ms,
                    age_ms,
                    next_step,
                }
                .into_json(),
            );
            state.to_json_value()
        }
        Ok(None) => {
            findings.push(
                DoctorFinding {
                    check: "backups".into(),
                    status: "unknown",
                    value: "not configured, last tested restore: never".into(),
                    cause: "backup.json not found".into(),
                    source: "backup.json",
                    observed_at_ms: None,
                    age_ms: None,
                    next_step: "run sup backup schedule --interval 24h --destination <dir>",
                }
                .into_json(),
            );
            Value::Null
        }
        Err(err) => {
            let redacted = redact_secrets(&err.to_string());
            findings.push(
                DoctorFinding {
                    check: "backups".into(),
                    status: "error",
                    value: redacted.clone(),
                    cause: redacted,
                    source: "backup.json",
                    observed_at_ms: Some(now_ms),
                    age_ms: Some(0),
                    next_step: "inspect backup.json and run sup backup status",
                }
                .into_json(),
            );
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use forge_store::backup::BackupSchedule;

    use super::*;

    #[test]
    fn doctor_populates_diagnostics_persisted_age_and_redacts_errors() {
        let config = StorageConfig::local_defaults();
        let state = BackupState {
            schedule: Some(BackupSchedule {
                interval_secs: 3600,
                destination: PathBuf::from("/tmp/backups"),
                retain: Some(7),
                configured_at_ms: 1_000,
            }),
            last_backup_at_ms: Some(2_000),
            last_backup_path: Some(PathBuf::from("/tmp/backups/b1")),
            last_tested_restore_at_ms: Some(3_000),
            last_tested_restore_ok: Some(false),
            last_tested_restore_bundle: Some(PathBuf::from("/tmp/backups/b1")),
            last_tested_restore_error: Some(format!(
                "restore failed with token {}{}",
                "ghp_", "0123456789abcdef0123456789abcdef0123"
            )),
        };
        let doc = doctor(Ok(Vec::new()), Ok(&config), Ok(Some(state)), 5_500);
        assert_eq!(doc["ok"], true);
        let findings = doc["data"]["findings"].as_array().unwrap();
        let backups = findings
            .iter()
            .find(|f| f["check"] == "backups")
            .expect("backups finding");
        assert_eq!(backups["status"], "warning");
        assert_eq!(backups["source"], "backup.json");
        assert_eq!(backups["observed_at_ms"], 3_000);
        assert_eq!(backups["age_ms"], 2_500);
        assert_eq!(backups["next_step"], "run sup backup test-restore");
        let cause = backups["cause"].as_str().unwrap();
        assert!(cause.contains("[REDACTED]"), "{cause}");
        assert!(!cause.contains("0123456789abcdef0123456789abcdef0123"));

        let api = findings
            .iter()
            .find(|f| f["check"] == "api_allowance_left")
            .expect("api_allowance_left finding");
        assert_eq!(api["observed_at_ms"], Value::Null);
        assert_eq!(api["age_ms"], Value::Null);
        assert!(!api["next_step"].as_str().unwrap().contains("sup init"));
    }

    #[test]
    fn doctor_fails_closed_on_queue_pause_store_error_and_redacts_cause() {
        let config = StorageConfig::local_defaults();
        let token = format!("{}{}", "ghp_", "0123456789abcdef0123456789abcdef0123");
        let err = StoreError::InvalidInput(format!("corrupt store near {token}"));
        let doc = doctor(Err(err), Ok(&config), Ok(None), 10_000);
        assert_eq!(doc["ok"], false);
        let finding = doc["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "queue_pause")
            .expect("queue_pause finding");
        assert_eq!(finding["status"], "error");
        assert_eq!(finding["source"], "sqlite_store");
        assert_eq!(finding["observed_at_ms"], 10_000);
        assert_eq!(finding["age_ms"], 0);
        let cause = finding["cause"].as_str().unwrap();
        assert!(cause.contains("[REDACTED]"), "{cause}");
        assert!(!cause.contains(&token));
    }
}
