//! JSON responses shared by the CLI and the local API.

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepEvidence, decide_next_step};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{DerivedRecord, RecordKind, SqliteStore, StorageConfig, StoreError};
use serde_json::{Map, Value, json};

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

fn opt_str<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn opt_bool(obj: &Map<String, Value>, key: &str) -> Option<bool> {
    obj.get(key).and_then(Value::as_bool)
}

fn flag(obj: &Map<String, Value>, key: &str) -> bool {
    opt_bool(obj, key).unwrap_or(false)
}

fn str_list(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(redact_secrets)
                .collect()
        })
        .unwrap_or_default()
}

fn change_is_open(obj: &Map<String, Value>) -> bool {
    let status = opt_str(obj, "status").or_else(|| opt_str(obj, "state"));
    !status.is_some_and(|s| {
        s.eq_ignore_ascii_case("closed")
            || s.eq_ignore_ascii_case("merged")
            || s.eq_ignore_ascii_case("abandoned")
    })
}

fn first_open_incident(incidents: &[DerivedRecord]) -> Option<String> {
    for record in incidents {
        let value = serde_json::from_str::<Value>(&record.payload).ok();
        let obj = value.as_ref().and_then(Value::as_object);
        let status = obj.and_then(|o| opt_str(o, "status").or_else(|| opt_str(o, "state")));
        let closed_by_status = status.is_some_and(|s| {
            s.eq_ignore_ascii_case("closed") || s.eq_ignore_ascii_case("resolved")
        });
        let open_flag = obj.and_then(|o| opt_bool(o, "open"));
        let resolved_at = obj
            .and_then(|o| o.get("resolved_at_ms"))
            .is_some_and(|v| !v.is_null());
        let is_open = !closed_by_status && open_flag != Some(false) && !resolved_at;
        if is_open {
            let id = obj
                .and_then(|o| opt_str(o, "id"))
                .filter(|s| !s.is_empty())
                .unwrap_or(&record.id);
            return Some(redact_secrets(id));
        }
    }
    None
}

fn evidence_json(evidence: NextStepEvidence<'_>) -> Value {
    match evidence {
        NextStepEvidence::MissingOrStale { source, since } => json!({
            "kind": "missing_or_stale",
            "source": source,
            "since": since,
        }),
        NextStepEvidence::OwnCheckFailed {
            job,
            failure,
            repro_command,
        } => json!({
            "kind": "own_check_failed",
            "job": job,
            "failure": failure,
            "repro_command": repro_command,
        }),
        NextStepEvidence::ConflictsWithTrunk { paths, landing } => json!({
            "kind": "conflicts_with_trunk",
            "paths": paths,
            "landing": landing,
        }),
        NextStepEvidence::RepairsOpenIncident { incident_id } => json!({
            "kind": "repairs_open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::OpenIncident { incident_id } => json!({
            "kind": "open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::NeedsDecision { decision_owner } => json!({
            "kind": "needs_decision",
            "decision_owner": decision_owner,
        }),
        NextStepEvidence::QueuedSiblingConflict {
            blocking_change,
            paths,
            repair_needed_when,
        } => json!({
            "kind": "queued_sibling_conflict",
            "blocking_change": blocking_change,
            "paths": paths,
            "repair_needed_when": repair_needed_when,
        }),
        NextStepEvidence::QueuedOrRunning {
            queue_position,
            normal_duration_ms,
        } => json!({
            "kind": "queued_or_running",
            "queue_position": queue_position,
            "normal_duration_ms": normal_duration_ms,
        }),
    }
}

fn evaluate_change_record(
    record: &DerivedRecord,
    payload: Option<&Map<String, Value>>,
    open_incident_id: Option<&str>,
) -> Value {
    let empty = Map::new();
    let (obj, malformed) = match payload {
        Some(obj) => (obj, false),
        None => (&empty, true),
    };
    let change = redact_secrets(
        opt_str(obj, "change")
            .filter(|s| !s.is_empty())
            .unwrap_or(&record.id),
    );
    let commit = opt_str(obj, "commit")
        .or_else(|| opt_str(obj, "head_oid"))
        .map(redact_secrets);
    let missing_source = if malformed {
        Some("view_changes".to_owned())
    } else {
        opt_str(obj, "missing_source").map(redact_secrets)
    };
    let missing_since = opt_str(obj, "missing_since").map(redact_secrets);
    let failing_job = opt_str(obj, "failing_job").map(redact_secrets);
    let failing_summary = opt_str(obj, "failing_summary").map(redact_secrets);
    let repro_command = opt_str(obj, "repro_command").map(redact_secrets);
    let trunk_paths_owned = str_list(obj, "trunk_conflict_paths");
    let trunk_paths: Vec<&str> = trunk_paths_owned.iter().map(String::as_str).collect();
    let trunk_conflict_landing = opt_str(obj, "trunk_conflict_landing").map(redact_secrets);
    let incident_id_owned = opt_str(obj, "incident_id").map(redact_secrets);
    let incident_id = incident_id_owned.as_deref().or(open_incident_id);
    let incident_open = flag(obj, "incident_open") || open_incident_id.is_some();
    let decision_owner = opt_str(obj, "decision_owner").map(redact_secrets);
    let blocking_change = opt_str(obj, "blocking_change").map(redact_secrets);
    let sibling_paths_owned = str_list(obj, "sibling_conflict_paths");
    let sibling_paths: Vec<&str> = sibling_paths_owned.iter().map(String::as_str).collect();
    let repair_needed_when = opt_str(obj, "repair_needed_when").map(redact_secrets);
    let queue_position = obj
        .get("queue_position")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok());
    let normal_duration_ms = obj.get("normal_duration_ms").and_then(Value::as_u64);
    let evidence_age_ms = obj
        .get("evidence_age_ms")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let decision = decide_next_step(&ChangeState {
        data_missing_or_stale: malformed || flag(obj, "data_missing_or_stale"),
        missing_source: missing_source.as_deref(),
        missing_since: missing_since.as_deref(),
        own_check_failed_while_trunk_passes: flag(obj, "own_check_failed_while_trunk_passes")
            || flag(obj, "own_check_failed"),
        failing_job: failing_job.as_deref(),
        failing_summary: failing_summary.as_deref(),
        repro_command: repro_command.as_deref(),
        conflicts_with_trunk: flag(obj, "conflicts_with_trunk"),
        trunk_conflict_paths: &trunk_paths,
        trunk_conflict_landing: trunk_conflict_landing.as_deref(),
        incident_open,
        repairs_open_incident: flag(obj, "repairs_open_incident"),
        incident_id,
        needs_decision: flag(obj, "needs_decision"),
        decision_owner: decision_owner.as_deref(),
        conflicts_with_change_ahead: flag(obj, "conflicts_with_change_ahead"),
        blocking_change: blocking_change.as_deref(),
        sibling_conflict_paths: &sibling_paths,
        repair_needed_when: repair_needed_when.as_deref(),
        queued: flag(obj, "queued"),
        queue_position,
        normal_duration_ms,
        evidence_age_ms,
    });

    json!({
        "change": change,
        "commit": commit,
        "rule_order": decision.rule_order,
        "step": match decision.step {
            NextStep::Wait => "wait",
            NextStep::Repair => "repair",
            NextStep::Decide => "decide",
            NextStep::Unknown => "unknown",
        },
        "actor": match decision.actor {
            Actor::Agent => "agent",
            Actor::Maintainer => "maintainer",
            Actor::None => "none",
        },
        "reason_code": decision.reason_code,
        "message": decision.message,
        "do_not_push": decision.do_not_push,
        "evidence_age_ms": decision.evidence_age_ms,
        "evidence": evidence_json(decision.evidence),
    })
}

pub fn next(store: Option<&SqliteStore>, limit: Option<usize>) -> Result<Value, StoreError> {
    let Some(store) = store else {
        return Ok(envelope(
            "next",
            true,
            json!({
                "items": [], "total": 0, "shown": 0, "partial": false,
                "next_cursor": null, "has_more": false
            }),
        ));
    };

    let change_records = store.list_view_records(RecordKind::Change)?;
    let incident_records = store.list_view_records(RecordKind::Incident)?;
    let open_incident_id = first_open_incident(&incident_records);

    let open_changes: Vec<(&DerivedRecord, Option<Map<String, Value>>)> = change_records
        .iter()
        .filter_map(|record| {
            let parsed = serde_json::from_str::<Value>(&record.payload)
                .ok()
                .and_then(|v| match v {
                    Value::Object(map) => Some(map),
                    _ => None,
                });
            match parsed {
                Some(map) => change_is_open(&map).then_some((record, Some(map))),
                None => Some((record, None)),
            }
        })
        .collect();

    let total = open_changes.len();
    let shown = limit.map_or(total, |limit| total.min(limit));
    let partial = shown < total;
    let items: Vec<Value> = open_changes
        .into_iter()
        .take(shown)
        .map(|(record, payload)| {
            evaluate_change_record(record, payload.as_ref(), open_incident_id.as_deref())
        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use forge_store::ObservationInput;
    use forge_store::roles::RecordsStore;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DB: AtomicU64 = AtomicU64::new(0);

    fn temp_db(label: &str) -> std::path::PathBuf {
        let id = NEXT_DB.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "supremal-views-{label}-{}-{id}.db",
            std::process::id()
        ))
    }

    fn cleanup(path: &std::path::Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(format!("{}-wal", path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", path.display()));
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let _ = std::fs::remove_file(path.with_file_name(format!("{name}.writer.lock")));
        }
    }

    #[test]
    fn next_without_store_returns_empty_ok_envelope() {
        let response = next(None, None).unwrap();
        assert_eq!(response["command"], "next");
        assert_eq!(response["ok"], true);
        assert_eq!(response["data"]["total"], 0);
        assert_eq!(response["data"]["shown"], 0);
        assert_eq!(response["data"]["partial"], false);
        assert_eq!(response["data"]["has_more"], false);
        assert_eq!(response["data"]["items"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn next_evaluates_200_changes_and_open_incidents_from_store() {
        let db = temp_db("next-200");
        let mut store = SqliteStore::open(&db).unwrap();
        let seq = store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct".into(),
                native_id: "seed".into(),
                observed_at_ms: 1_700_000_000_000,
                occurred_at_ms: 1_700_000_000_000,
                payload_digest: "digest-1".into(),
                payload: "{}".into(),
            })
            .unwrap()
            .unwrap();

        // Insert one closed incident and one open incident.
        store
            .upsert_view(&DerivedRecord {
                kind: RecordKind::Incident,
                id: "inc-000-closed".into(),
                source_seq: seq,
                payload:
                    r#"{"id":"inc-000-closed","status":"closed","resolved_at_ms":1700000001000}"#
                        .into(),
            })
            .unwrap();
        store
            .upsert_view(&DerivedRecord {
                kind: RecordKind::Incident,
                id: "inc-001-open".into(),
                source_seq: seq,
                payload: r#"{"id":"inc-001-open","status":"open"}"#.into(),
            })
            .unwrap();

        // Insert 200 open changes + 1 merged change that should be ignored.
        for i in 0..200u32 {
            let payload = match i {
                0 => json!({
                    "change": format!("pr-{i:03}"),
                    "commit": "a".repeat(40),
                    "own_check_failed_while_trunk_passes": true,
                    "failing_job": "check (linux)",
                    "queued": true,
                    "evidence_age_ms": 500
                }),
                1 => json!({
                    "change": format!("pr-{i:03}"),
                    "repairs_open_incident": true,
                    "queued": true,
                    "evidence_age_ms": 500
                }),
                _ => json!({
                    "change": format!("pr-{i:03}"),
                    "queued": true,
                    "queue_position": i + 1,
                    "evidence_age_ms": 500
                }),
            };
            store
                .upsert_view(&DerivedRecord {
                    kind: RecordKind::Change,
                    id: format!("chg-{i:03}"),
                    source_seq: seq,
                    payload: payload.to_string(),
                })
                .unwrap();
        }
        store
            .upsert_view(&DerivedRecord {
                kind: RecordKind::Change,
                id: "chg-999-merged".into(),
                source_seq: seq,
                payload: r#"{"change":"pr-999","status":"merged"}"#.into(),
            })
            .unwrap();
        drop(store);

        let reader = SqliteStore::open_readonly(&db).unwrap();
        let full = next(Some(&reader), None).unwrap();
        assert_eq!(full["ok"], true);
        assert_eq!(full["data"]["total"], 200);
        assert_eq!(full["data"]["shown"], 200);
        assert_eq!(full["data"]["partial"], false);
        assert_eq!(full["data"]["has_more"], false);
        let items = full["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 200);

        // Rule 2: own check failed overrides open incident.
        assert_eq!(items[0]["change"], "pr-000");
        assert_eq!(items[0]["step"], "repair");
        assert_eq!(items[0]["reason_code"], "own_check_failed");
        assert_eq!(items[0]["do_not_push"], false);

        // Rule 4: repairs open incident.
        assert_eq!(items[1]["change"], "pr-001");
        assert_eq!(items[1]["step"], "decide");
        assert_eq!(items[1]["reason_code"], "repairs_open_incident");
        assert_eq!(items[1]["evidence"]["incident_id"], "inc-001-open");

        // Rule 5: open incident blocks remaining queued changes.
        assert_eq!(items[2]["change"], "pr-002");
        assert_eq!(items[2]["step"], "wait");
        assert_eq!(items[2]["reason_code"], "open_incident");
        assert_eq!(items[2]["do_not_push"], true);
        assert_eq!(items[2]["evidence"]["incident_id"], "inc-001-open");

        // Verify limit sets partial=true, ok=false, has_more=true.
        let limited = next(Some(&reader), Some(10)).unwrap();
        assert_eq!(limited["ok"], false);
        assert_eq!(limited["data"]["total"], 200);
        assert_eq!(limited["data"]["shown"], 10);
        assert_eq!(limited["data"]["partial"], true);
        assert_eq!(limited["data"]["has_more"], true);
        assert_eq!(limited["data"]["items"].as_array().unwrap().len(), 10);

        drop(reader);
        cleanup(&db);
    }
}
