//! JSON responses shared by the CLI and the local API.

use std::fmt::Write as _;

use forge_core::rehearsal::{RehearsalAdvice, RehearsalConfig};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{
    RehearsalSnapshot, SnapshotComparison, SnapshotNextItem, StorageConfig, StoreError,
};
use serde_json::{Value, json};

use crate::SCHEMA;
use crate::rehearsal::snapshot_to_advice;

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
    next_from_snapshot(None, limit, None)
}

pub fn next_from_snapshot(
    snapshot: Option<&RehearsalSnapshot>,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Value {
    let Some(snapshot) = snapshot else {
        let total = 0;
        let shown = limit.map_or(total, |limit| total.min(limit));
        let partial = shown < total;
        return envelope(
            "next",
            !partial,
            json!({
                "items": [], "total": total, "shown": shown, "partial": partial,
                "next_cursor": null, "has_more": false
            }),
        );
    };

    let total = snapshot.next_items.len();
    let mut keyed: Vec<(String, Value)> = snapshot
        .next_items
        .iter()
        .enumerate()
        .map(|(i, item)| (format!("{i:010}"), next_item_json(item)))
        .filter(|(key, _)| cursor.is_none_or(|c| key.as_str() > c))
        .collect();
    let effective_limit = limit.unwrap_or(total);
    let has_more = keyed.len() > effective_limit;
    keyed.truncate(effective_limit);
    let next_cursor = has_more.then(|| encode_hex_cursor(&keyed.last().expect("nonempty page").0));
    let shown = keyed.len();
    let partial = !snapshot.complete || has_more || shown < total;
    let items: Vec<Value> = keyed.into_iter().map(|(_, value)| value).collect();

    envelope(
        "next",
        !partial,
        json!({
            "trunk_commit": snapshot.trunk_commit,
            "computed_at_ms": snapshot.computed_at_ms,
            "items": items,
            "total": total,
            "shown": shown,
            "partial": partial,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    )
}

pub fn rehearse(snapshot: Option<&RehearsalSnapshot>) -> Value {
    let Some(snapshot) = snapshot else {
        let empty = forge_core::rehearsal::advise_rehearsal(
            &[],
            &forge_core::rehearsal::ConflictGraph::default(),
            &RehearsalConfig::default(),
        );
        return envelope(
            "rehearse",
            true,
            json!({
                "status": "no_snapshot",
                "trunk_commit": null,
                "computed_at_ms": null,
                "coverage": {
                    "heads_total": 0,
                    "heads_checked": 0,
                    "pairs_total": 0,
                    "pairs_checked": 0,
                    "hit_head_limit": false,
                    "hit_time_limit": false,
                    "complete": false,
                },
                "trunk": [],
                "pairs": [],
                "advice": advice_json(&empty),
            }),
        );
    };

    let conflicts = snapshot
        .trunk_comparisons
        .iter()
        .chain(&snapshot.pair_comparisons)
        .filter(|row| !row.clean)
        .count();
    let status = if !snapshot.complete {
        "incomplete"
    } else if conflicts > 0 {
        "conflicts"
    } else {
        "clean_text_merge"
    };
    let advice = snapshot_to_advice(snapshot, &RehearsalConfig::default());

    envelope(
        "rehearse",
        snapshot.complete,
        json!({
            "status": status,
            "trunk_commit": snapshot.trunk_commit,
            "computed_at_ms": snapshot.computed_at_ms,
            "coverage": {
                "heads_total": snapshot.coverage.heads_total,
                "heads_checked": snapshot.coverage.heads_checked,
                "pairs_total": snapshot.coverage.pairs_total,
                "pairs_checked": snapshot.coverage.pairs_checked,
                "hit_head_limit": snapshot.coverage.hit_head_limit,
                "hit_time_limit": snapshot.coverage.hit_time_limit,
                "complete": snapshot.complete,
            },
            "trunk": snapshot.trunk_comparisons.iter().map(comparison_json).collect::<Vec<_>>(),
            "pairs": snapshot.pair_comparisons.iter().map(comparison_json).collect::<Vec<_>>(),
            "advice": advice_json(&advice),
        }),
    )
}

fn encode_hex_cursor(key: &str) -> String {
    key.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("write to String");
        encoded
    })
}

fn next_item_json(item: &SnapshotNextItem) -> Value {
    json!({
        "change": redact_secrets(&item.change),
        "commit": item.commit,
        "rule_order": item.rule_order,
        "step": item.step,
        "actor": item.actor,
        "reason_code": item.reason_code,
        "message": redact_secrets(&item.message),
        "do_not_push": item.do_not_push,
        "evidence_age_ms": item.evidence_age_ms,
        "evidence": redact_json_strings(&item.evidence),
    })
}

fn comparison_json(row: &SnapshotComparison) -> Value {
    json!({
        "left_commit": row.left_commit,
        "right_commit": row.right_commit,
        "left": row.left.as_deref().map(redact_secrets),
        "right": row.right.as_deref().map(redact_secrets),
        "clean": row.clean,
        "tree_oid": row.tree_oid,
        "conflict_paths": row.conflict_paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
    })
}

fn advice_json(advice: &RehearsalAdvice) -> Value {
    json!({
        "advisory": advice.advisory,
        "notice": advice.notice,
        "incomplete": advice.incomplete,
        "independent": advice.independent.iter().map(|row| json!({
            "change_id": redact_secrets(&row.id),
            "delay": row.delay,
            "reason": row.reason,
            "advisory": row.advisory,
        })).collect::<Vec<_>>(),
        "ordered": advice.ordered.iter().map(|row| json!({
            "change_id": redact_secrets(&row.id),
            "active_blocks": row.active_blocks,
            "avoided_paths": row.avoided_paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
            "avoided_checks": row.avoided_checks.iter().map(|c| redact_secrets(c)).collect::<Vec<_>>(),
            "reason": redact_secrets(&row.reason),
            "advisory": row.advisory,
        })).collect::<Vec<_>>(),
        "derived_file_suggestions": advice.derived_file_suggestions.iter().map(|row| json!({
            "change_a": redact_secrets(&row.change_a),
            "change_b": redact_secrets(&row.change_b),
            "paths": row.paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
            "rules": row.rules.iter().map(|r| redact_secrets(r)).collect::<Vec<_>>(),
            "reason": redact_secrets(&row.reason),
            "advisory": row.advisory,
        })).collect::<Vec<_>>(),
        "combine_suggestions": advice.combine_suggestions.iter().map(|row| json!({
            "change_a": redact_secrets(&row.change_a),
            "change_b": redact_secrets(&row.change_b),
            "agent": redact_secrets(&row.agent),
            "combined_diff_size": row.combined_diff_size,
            "shared_paths": row.shared_paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
            "shared_checks": row.shared_checks.iter().map(|c| redact_secrets(c)).collect::<Vec<_>>(),
            "reason": redact_secrets(&row.reason),
            "advisory": row.advisory,
        })).collect::<Vec<_>>(),
        "unrehearsed": advice.unrehearsed.iter().map(|row| json!({
            "change_id": redact_secrets(&row.id),
            "reason_code": row.reason.code(),
            "reason": redact_secrets(&row.reason_text),
        })).collect::<Vec<_>>(),
    })
}

fn redact_json_strings(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact_secrets(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_json_strings).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), redact_json_strings(v)))
                .collect(),
        ),
        other => other.clone(),
    }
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
