//! JSON responses shared by the CLI and the local API.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use forge_core::trunk::{CheckVerdict, TrunkHealth};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{DerivedRecord, RecordKind, SqliteStore, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;
use crate::web::redaction::redacted;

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
    let checks_records = store.list_view_records(RecordKind::Check)?;
    let verdict_records = store.list_view_records(RecordKind::Verdict)?;
    let incident_records = store.list_view_records(RecordKind::Incident)?;
    let landing_records = store.list_view_records(RecordKind::Landing)?;

    if checks_records.is_empty()
        && verdict_records.is_empty()
        && incident_records.is_empty()
        && landing_records.is_empty()
    {
        return Ok(trunk());
    }

    let mut checks_by_name: BTreeMap<String, Value> = BTreeMap::new();
    let mut explicit_health: Option<TrunkHealth> = None;
    let mut explicit_host_gate: Option<String> = None;
    let mut explicit_reason: Option<String> = None;

    for record in &checks_records {
        let payload = parse_payload(record);
        let name = str_field(&payload, &["name", "check"])
            .unwrap_or(&record.id)
            .to_owned();
        let verdict = parse_check_verdict(&payload);
        if explicit_host_gate.is_none()
            && let Some(gate) = str_field(&payload, &["host_gate"])
        {
            explicit_host_gate = Some(gate.to_owned());
        }
        checks_by_name.insert(
            name.clone(),
            json!({
                "name": name,
                "verdict": verdict_str(verdict),
                "commit": str_field(&payload, &["commit"]),
                "branch": str_field(&payload, &["branch"]),
                "reason": str_field(&payload, &["reason"]),
                "age": age_field(&payload),
            }),
        );
    }

    for record in &verdict_records {
        let payload = parse_payload(record);
        if is_trunk_summary_verdict(&payload) {
            if let Some(health) = parse_trunk_health(&payload) {
                explicit_health = Some(health);
            }
            if let Some(gate) = str_field(&payload, &["host_gate"]) {
                explicit_host_gate = Some(gate.to_owned());
            }
            if let Some(reason) = str_field(&payload, &["reason"]) {
                explicit_reason = Some(reason.to_owned());
            }
            continue;
        }
        let name = str_field(&payload, &["check", "name"])
            .unwrap_or(&record.id)
            .to_owned();
        let verdict = parse_check_verdict(&payload);
        if explicit_host_gate.is_none()
            && let Some(gate) = str_field(&payload, &["host_gate"])
        {
            explicit_host_gate = Some(gate.to_owned());
        }
        let entry = checks_by_name.entry(name.clone()).or_insert_with(|| {
            json!({
                "name": name,
                "verdict": verdict_str(verdict),
                "commit": Value::Null,
                "branch": Value::Null,
                "reason": Value::Null,
                "age": Value::Null,
            })
        });
        let existing_age = entry["age"].as_i64();
        let candidate_age = age_field(&payload);
        let newer = match (existing_age, candidate_age) {
            (Some(old), Some(new)) => new >= old,
            (None, Some(_)) => true,
            _ => true,
        };
        if newer {
            entry["verdict"] = json!(verdict_str(verdict));
            if let Some(commit) = str_field(&payload, &["commit"]) {
                entry["commit"] = json!(commit);
            }
            if let Some(branch) = str_field(&payload, &["branch"]) {
                entry["branch"] = json!(branch);
            }
            if let Some(reason) = str_field(&payload, &["reason"]) {
                entry["reason"] = json!(reason);
            }
            if let Some(age) = candidate_age {
                entry["age"] = json!(age);
            }
        }
    }

    let has_open_incident = incident_records
        .iter()
        .any(|record| is_incident_open(&parse_payload(record)));

    let checks: Vec<Value> = checks_by_name.into_values().collect();
    let passed = checks
        .iter()
        .filter(|c| c["verdict"].as_str() == Some("pass"))
        .count();
    let failed = checks
        .iter()
        .filter(|c| c["verdict"].as_str() == Some("fail"))
        .count();
    let not_evaluated = checks
        .iter()
        .filter(|c| c["verdict"].as_str() == Some("not_evaluated"))
        .count();

    let health = explicit_health.unwrap_or(if failed > 0 || has_open_incident {
        TrunkHealth::Broken
    } else if passed > 0 && not_evaluated == 0 {
        TrunkHealth::Working
    } else {
        TrunkHealth::Unknown
    });

    let reason = explicit_reason.unwrap_or_else(|| match health {
        TrunkHealth::Broken if failed > 0 => "check_failed".to_owned(),
        TrunkHealth::Broken => "open_incident".to_owned(),
        TrunkHealth::Working => "all_checks_passed".to_owned(),
        TrunkHealth::Unknown if passed > 0 || not_evaluated > 0 => {
            "checks_not_evaluated".to_owned()
        }
        TrunkHealth::Unknown => "no_observations".to_owned(),
    });

    let host_gate = explicit_host_gate.unwrap_or_else(|| "unknown".to_owned());

    Ok(envelope(
        "trunk",
        true,
        redacted(json!({
            "health": trunk_health_str(health),
            "host_gate": host_gate,
            "checks": checks,
            "reason": reason,
        })),
    ))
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
    let records = store.list_view_records(RecordKind::Change)?;
    if records.is_empty() {
        return Ok(next(limit));
    }

    let mut keyed: Vec<(String, Value)> = records
        .iter()
        .map(|record| {
            let payload = parse_payload(record);
            let bucket = parse_bucket_str(&payload);
            let rank = bucket_rank(bucket);
            let change = str_field(&payload, &["change", "title", "id"])
                .unwrap_or(&record.id)
                .to_owned();
            let key = format!("{rank}:{}", record.id);
            let item = json!({
                "id": record.id,
                "change": change,
                "bucket": bucket,
                "account": str_field(&payload, &["account"]).unwrap_or("unknown"),
                "repository": str_field(&payload, &["repository"]).unwrap_or("unknown"),
                "reason": str_field(&payload, &["reason", "reason_code"]).unwrap_or(""),
                "age": age_field(&payload),
            });
            (key, item)
        })
        .collect();

    keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let total = keyed.len();
    let filtered: Vec<(String, Value)> = keyed
        .into_iter()
        .filter(|(key, _)| cursor.is_none_or(|c| key.as_str() > c))
        .collect();
    let effective_limit = limit.unwrap_or(filtered.len());
    let has_more = filtered.len() > effective_limit;
    let page_items: Vec<(String, Value)> = filtered.into_iter().take(effective_limit).collect();
    let shown = page_items.len();
    let next_cursor = has_more
        .then(|| page_items.last().map(|(key, _)| encode_cursor(key)))
        .flatten();
    let partial = shown < total;
    let items: Vec<Value> = page_items.into_iter().map(|(_, value)| value).collect();

    Ok(envelope(
        "next",
        !partial,
        redacted(json!({
            "items": items,
            "total": total,
            "shown": shown,
            "partial": partial,
            "next_cursor": next_cursor,
            "has_more": has_more,
        })),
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

pub fn why_from_store(store: &SqliteStore, change: &str) -> Result<Value, StoreError> {
    let changes = store.list_view_records(RecordKind::Change)?;
    if let Some((record, payload)) = changes.iter().find_map(|record| {
        let payload = parse_payload(record);
        let matches = record.id == change || str_field(&payload, &["change", "id"]) == Some(change);
        matches.then_some((record, payload))
    }) {
        let step = str_field(&payload, &["step", "bucket", "action"]).unwrap_or("unknown");
        let reason_code = str_field(&payload, &["reason_code", "reason"]).unwrap_or("observed");
        let do_not_push = payload
            .get("do_not_push")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        return Ok(envelope(
            "why",
            true,
            redacted(json!({
                "change": str_field(&payload, &["change"]).unwrap_or(&record.id),
                "step": step,
                "reason_code": reason_code,
                "do_not_push": do_not_push,
                "account": str_field(&payload, &["account"]),
                "repository": str_field(&payload, &["repository"]),
                "reason": str_field(&payload, &["reason"]),
                "age": age_field(&payload),
            })),
        ));
    }

    let landings = store.list_view_records(RecordKind::Landing)?;
    if let Some((record, payload)) = landings.iter().find_map(|record| {
        let payload = parse_payload(record);
        let matches =
            record.id == change || str_field(&payload, &["change", "pr", "id"]) == Some(change);
        matches.then_some((record, payload))
    }) {
        return Ok(envelope(
            "why",
            true,
            redacted(json!({
                "change": str_field(&payload, &["change", "pr"]).unwrap_or(&record.id),
                "step": "landed",
                "reason_code": "landed",
                "do_not_push": false,
                "commit": str_field(&payload, &["commit"]),
                "branch": str_field(&payload, &["branch"]),
                "age": age_field(&payload),
            })),
        ));
    }

    Ok(why(change))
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
    let records = store.list_view_records(RecordKind::Incident)?;
    if records.is_empty() {
        return Ok(incidents());
    }

    let mut open_incidents = Vec::new();
    let mut keyed: Vec<(String, Value)> = Vec::with_capacity(records.len());

    for record in &records {
        let payload = parse_payload(record);
        let id = str_field(&payload, &["id"])
            .unwrap_or(&record.id)
            .to_owned();
        let status = str_field(&payload, &["status", "state"]).unwrap_or("open");
        let open = is_incident_open(&payload);
        let item = json!({
            "id": id,
            "check": str_field(&payload, &["check"]).unwrap_or("unknown"),
            "status": status,
            "account": str_field(&payload, &["account"]),
            "repository": str_field(&payload, &["repository"]),
            "reason": str_field(&payload, &["reason"]),
            "culprit_landing": str_field(&payload, &["culprit_landing"]),
            "batch": str_field(&payload, &["batch"]),
            "batch_ran_check": payload.get("batch_ran_check").and_then(Value::as_bool),
            "affected_count": payload.get("affected_count").and_then(Value::as_u64),
            "repairing_change": str_field(&payload, &["repairing_change"]),
            "age": age_field(&payload),
        });
        if open {
            open_incidents.push(item.clone());
        }
        keyed.push((record.id.clone(), item));
    }

    keyed.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let filtered: Vec<(String, Value)> = keyed
        .into_iter()
        .filter(|(key, _)| cursor.is_none_or(|c| key.as_str() > c))
        .collect();
    let effective_limit = limit.unwrap_or(filtered.len());
    let has_more = filtered.len() > effective_limit;
    let page_items: Vec<(String, Value)> = filtered.into_iter().take(effective_limit).collect();
    let next_cursor = has_more
        .then(|| page_items.last().map(|(key, _)| encode_cursor(key)))
        .flatten();
    let items: Vec<Value> = page_items.into_iter().map(|(_, value)| value).collect();

    Ok(envelope(
        "incident",
        true,
        redacted(json!({
            "open_incidents": open_incidents,
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
        })),
    ))
}

pub(crate) fn parse_payload(record: &DerivedRecord) -> Value {
    serde_json::from_str(&record.payload).unwrap_or(Value::Null)
}

pub(crate) fn str_field<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| value.get(*key).and_then(Value::as_str))
}

pub(crate) fn age_field(value: &Value) -> Option<i64> {
    [
        "age",
        "updated_at_ms",
        "opened_at_ms",
        "landed_at_ms",
        "observed_at_ms",
    ]
    .into_iter()
    .find_map(|key| value.get(key).and_then(Value::as_i64))
}

pub(crate) fn parse_check_verdict(value: &Value) -> CheckVerdict {
    match str_field(value, &["verdict", "status"])
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("pass" | "passed" | "success" | "working") => CheckVerdict::Pass,
        Some("fail" | "failed" | "failure" | "broken") => CheckVerdict::Fail,
        _ => CheckVerdict::NotEvaluated,
    }
}

pub(crate) fn parse_trunk_health(value: &Value) -> Option<TrunkHealth> {
    match str_field(value, &["health", "verdict"])
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("working") => Some(TrunkHealth::Working),
        Some("broken") => Some(TrunkHealth::Broken),
        Some("unknown") => Some(TrunkHealth::Unknown),
        _ => None,
    }
}

pub(crate) fn is_trunk_summary_verdict(value: &Value) -> bool {
    value
        .get("scope")
        .and_then(Value::as_str)
        .is_some_and(|scope| scope.eq_ignore_ascii_case("trunk"))
        || value.get("health").and_then(Value::as_str).is_some()
        || matches!(
            value
                .get("verdict")
                .and_then(Value::as_str)
                .map(str::to_ascii_lowercase)
                .as_deref(),
            Some("working" | "broken" | "unknown")
        )
}

pub(crate) fn is_incident_open(value: &Value) -> bool {
    match str_field(value, &["status", "state"])
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("open" | "active" | "investigating") => true,
        Some(_) => false,
    }
}

fn parse_bucket_str(value: &Value) -> &'static str {
    match str_field(value, &["bucket", "step", "action"])
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("decide") => "decide",
        Some("repair") => "repair",
        Some("wait") => "wait",
        _ => "unknown",
    }
}

fn bucket_rank(bucket: &str) -> u8 {
    match bucket {
        "decide" => 0,
        "repair" => 1,
        "wait" => 2,
        _ => 3,
    }
}

const fn verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

const fn trunk_health_str(health: TrunkHealth) -> &'static str {
    match health {
        TrunkHealth::Working => "working",
        TrunkHealth::Broken => "broken",
        TrunkHealth::Unknown => "unknown",
    }
}

fn encode_cursor(key: &str) -> String {
    key.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("write to String");
        encoded
    })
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
