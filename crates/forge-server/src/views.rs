//! JSON responses shared by the CLI and the local API.

use forge_core::next_step::{
    Actor, ChangeState, NextStep, NextStepDecision, NextStepEvidence, decide_next_step,
};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{RecordKind, SqliteStore, StorageConfig, StoreError};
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

/// Evaluate open changes stored in `view_changes` through `forge_core::next_step::decide_next_step`
/// and return a `sup next --json` response conforming to `docs/schemas/next.schema.json`.
pub fn next_from_store(store: &SqliteStore, limit: Option<usize>) -> Result<Value, StoreError> {
    let records = store.list_view_records(RecordKind::Change)?;
    let mut evaluated: Vec<(u8, String, Value)> = Vec::with_capacity(records.len());

    for record in records {
        let parsed: Value = serde_json::from_str(&record.payload).unwrap_or(Value::Null);
        let change_name = parsed
            .get("change")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or(&record.id);
        let commit = parsed
            .get("commit")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let trunk_paths_owned = string_array(&parsed, "trunk_conflict_paths");
        let trunk_paths: Vec<&str> = trunk_paths_owned.iter().map(String::as_str).collect();
        let sibling_paths_owned = string_array(&parsed, "sibling_conflict_paths");
        let sibling_paths: Vec<&str> = sibling_paths_owned.iter().map(String::as_str).collect();

        let state = ChangeState {
            data_missing_or_stale: bool_field(&parsed, "data_missing_or_stale"),
            missing_source: str_field(&parsed, "missing_source"),
            missing_since: str_field(&parsed, "missing_since"),
            own_check_failed_while_trunk_passes: bool_field(
                &parsed,
                "own_check_failed_while_trunk_passes",
            ),
            failing_job: str_field(&parsed, "failing_job"),
            failing_summary: str_field(&parsed, "failing_summary"),
            repro_command: str_field(&parsed, "repro_command"),
            conflicts_with_trunk: bool_field(&parsed, "conflicts_with_trunk"),
            trunk_conflict_paths: &trunk_paths,
            trunk_conflict_landing: str_field(&parsed, "trunk_conflict_landing"),
            incident_open: bool_field(&parsed, "incident_open"),
            repairs_open_incident: bool_field(&parsed, "repairs_open_incident"),
            incident_id: str_field(&parsed, "incident_id"),
            needs_decision: bool_field(&parsed, "needs_decision"),
            decision_owner: str_field(&parsed, "decision_owner"),
            conflicts_with_change_ahead: bool_field(&parsed, "conflicts_with_change_ahead"),
            blocking_change: str_field(&parsed, "blocking_change"),
            sibling_conflict_paths: &sibling_paths,
            repair_needed_when: str_field(&parsed, "repair_needed_when"),
            queued: bool_field(&parsed, "queued"),
            queue_position: u32_field(&parsed, "queue_position"),
            normal_duration_ms: u64_field(&parsed, "normal_duration_ms"),
            evidence_age_ms: u64_field(&parsed, "evidence_age_ms").unwrap_or(0),
        };

        let decision = decide_next_step(&state);
        let item = decision_item_json(change_name, commit.as_deref(), &decision);
        evaluated.push((decision.rule_order, change_name.to_owned(), item));
    }

    evaluated.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let total = evaluated.len();
    let shown = limit.map_or(total, |limit| total.min(limit));
    let partial = shown < total;
    let items: Vec<Value> = evaluated
        .into_iter()
        .take(shown)
        .map(|(_, _, item)| item)
        .collect();

    Ok(envelope(
        "next",
        !partial,
        json!({
            "items": items,
            "total": total,
            "shown": shown,
            "partial": partial,
            "next_cursor": null,
            "has_more": partial,
        }),
    ))
}

fn bool_field(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn str_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

fn u32_field(value: &Value, key: &str) -> Option<u32> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
}

fn u64_field(value: &Value, key: &str) -> Option<u64> {
    value.get(key).and_then(Value::as_u64)
}

fn string_array(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(redact_secrets)
                .collect()
        })
        .unwrap_or_default()
}

fn decision_item_json(
    change: &str,
    commit: Option<&str>,
    decision: &NextStepDecision<'_>,
) -> Value {
    let step = match decision.step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    };
    let actor = match decision.actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    };
    let evidence = match decision.evidence {
        NextStepEvidence::MissingOrStale { source, since } => json!({
            "kind": "missing_or_stale",
            "source": source.map(redact_secrets),
            "since": since.map(redact_secrets),
        }),
        NextStepEvidence::OwnCheckFailed {
            job,
            failure,
            repro_command,
        } => json!({
            "kind": "own_check_failed",
            "job": job.map(redact_secrets),
            "failure": failure.map(redact_secrets),
            "repro_command": repro_command.map(redact_secrets),
        }),
        NextStepEvidence::ConflictsWithTrunk { paths, landing } => json!({
            "kind": "conflicts_with_trunk",
            "paths": paths,
            "landing": landing.map(redact_secrets),
        }),
        NextStepEvidence::RepairsOpenIncident { incident_id } => json!({
            "kind": "repairs_open_incident",
            "incident_id": incident_id.map(redact_secrets),
        }),
        NextStepEvidence::OpenIncident { incident_id } => json!({
            "kind": "open_incident",
            "incident_id": incident_id.map(redact_secrets),
        }),
        NextStepEvidence::NeedsDecision { decision_owner } => json!({
            "kind": "needs_decision",
            "decision_owner": decision_owner.map(redact_secrets),
        }),
        NextStepEvidence::QueuedSiblingConflict {
            blocking_change,
            paths,
            repair_needed_when,
        } => json!({
            "kind": "queued_sibling_conflict",
            "blocking_change": blocking_change.map(redact_secrets),
            "paths": paths,
            "repair_needed_when": repair_needed_when.map(redact_secrets),
        }),
        NextStepEvidence::QueuedOrRunning {
            queue_position,
            normal_duration_ms,
        } => json!({
            "kind": "queued_or_running",
            "queue_position": queue_position,
            "normal_duration_ms": normal_duration_ms,
        }),
    };
    json!({
        "change": redact_secrets(change),
        "commit": commit.map(redact_secrets),
        "rule_order": decision.rule_order,
        "step": step,
        "reason_code": decision.reason_code,
        "message": decision.message,
        "actor": actor,
        "do_not_push": decision.do_not_push,
        "evidence_age_ms": decision.evidence_age_ms,
        "evidence": evidence,
    })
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
