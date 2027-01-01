//! JSON responses shared by the CLI and the local API.

use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{StorageConfig, StoreError};
use serde_json::{Map, Value, json};

use crate::SCHEMA;

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({
        "schema": SCHEMA,
        "command": command,
        "ok": ok,
        "data": redact_json_value(data),
    })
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

/// Recursively scrub matched credentials from all strings and object keys in a JSON value
/// while preserving ordinary keys, numbers, booleans, and nulls.
pub fn redact_json_value(value: Value) -> Value {
    match value {
        Value::String(text) => Value::String(redact_secrets(&text)),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_json_value).collect()),
        Value::Object(items) => {
            let mut output = Map::new();
            // Preserve all values even when different sensitive keys collapse
            // to the same redacted spelling. Reserve ordinary keys first.
            let mut sensitive = Vec::new();
            for (key, value) in items {
                let safe = redact_secrets(&key);
                if safe == key {
                    output.insert(key, redact_json_value(value));
                } else {
                    sensitive.push((safe, redact_json_value(value)));
                }
            }
            for (key, value) in sensitive {
                let mut unique = key.clone();
                let mut suffix = 1;
                while output.contains_key(&unique) {
                    unique = format!("{key}#{suffix}");
                    suffix += 1;
                }
                output.insert(unique, value);
            }
            Value::Object(output)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_json_value_scrubs_nested_strings_and_preserves_types() {
        let token_a = concat!("ghp_", "nestedObjectToken0123456789");
        let token_b = concat!("xoxb-", "nestedArrayToken0123456789");
        let input = json!({
            "repository": format!("https://{token_a}@example.test/org/repo"),
            "items": [
                {"note": format!("Authorization: Bearer {token_b}"), "count": 42, "active": true},
                null,
                false,
                3.5,
                [format!("prefix-{token_a} suffix")]
            ],
            "empty": []
        });
        let redacted = redact_json_value(input);
        let serialized = redacted.to_string();
        assert!(!serialized.contains(token_a));
        assert!(!serialized.contains(token_b));
        assert_eq!(
            redacted["repository"],
            "https://[REDACTED]@example.test/org/repo"
        );
        assert_eq!(redacted["items"][0]["note"], "Authorization: [REDACTED]");
        assert_eq!(redacted["items"][0]["count"], 42);
        assert_eq!(redacted["items"][0]["active"], true);
        assert!(redacted["items"][1].is_null());
        assert_eq!(redacted["items"][2], false);
        assert_eq!(redacted["items"][3], 3.5);
        assert_eq!(redacted["items"][4][0], "prefix-[REDACTED] suffix");
        assert_eq!(redacted["empty"], json!([]));
    }

    #[test]
    fn doctor_redacts_backup_state_errors_through_envelope() {
        let token = concat!("ghp_", "doctorBackupErrorToken0123456789");
        let state = BackupState {
            last_tested_restore_ok: Some(false),
            last_tested_restore_at_ms: Some(1_700_000_000_000),
            last_tested_restore_error: Some(format!("restore failed with {token}")),
            ..Default::default()
        };
        let cfg = StorageConfig::local_defaults();
        let output = doctor(Ok(Vec::new()), Ok(&cfg), Ok(Some(state)));
        let serialized = output.to_string();
        assert!(!serialized.contains(token), "{serialized}");
        assert_eq!(
            output["data"]["backup"]["last_tested_restore_error"],
            "restore failed with [REDACTED]"
        );
    }
}
