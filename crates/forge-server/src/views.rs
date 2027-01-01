//! JSON responses shared by the CLI, local API, and MCP tools.

use std::path::Path;

use forge_core::culprit::{SearchStrategy, find_first_bad};
use forge_core::next_step::{
    Actor, ChangeState, NextStep, NextStepDecision, NextStepEvidence, decide_next_step,
};
use forge_core::report::{
    CONCURRENT_WAIT_CAVEAT, DEFAULT_DATA_LIMITS, WaitingBreakdown, largest_wait_cause,
    summarize_sorted,
};
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, ObservedConclusion, ObservedRun, judge_check,
};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{DerivedRecord, RecordKind, SqliteStore, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({"schema": SCHEMA, "command": command, "ok": ok, "data": data})
}

fn open_readonly_optional(path: Option<&Path>) -> Option<SqliteStore> {
    let path = path?;
    if !path.is_file() {
        return None;
    }
    SqliteStore::open_readonly(path).ok()
}

pub fn trunk() -> Value {
    trunk_from_store(None)
}

pub fn trunk_at(path: Option<&Path>) -> Value {
    let store = open_readonly_optional(path);
    trunk_from_store(store.as_ref())
}

pub fn trunk_from_store(store: Option<&SqliteStore>) -> Value {
    let Some(store) = store else {
        return empty_trunk();
    };
    let verdicts = store
        .list_view_records(RecordKind::Verdict)
        .unwrap_or_default();
    let check_records = store
        .list_view_records(RecordKind::Check)
        .unwrap_or_default();
    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();

    if verdicts.is_empty() && check_records.is_empty() && incidents.is_empty() {
        return empty_trunk();
    }

    let mut checks_json = Vec::new();
    let mut any_fail = false;
    let mut any_pass = false;
    let mut any_unevaluated = false;

    for record in &check_records {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let name = payload["name"].as_str().unwrap_or(&record.id).to_owned();
        let conclusion = parse_conclusion(
            payload["conclusion"]
                .as_str()
                .or_else(|| payload["verdict"].as_str())
                .unwrap_or("other"),
        );
        let trusted = payload["trusted_reporter"].as_bool().unwrap_or(true);
        let decision = judge_check(&CheckJudgmentInput {
            observed: Some(ObservedRun {
                conclusion,
                trusted_reporter: trusted,
            }),
            evaluated: None,
            previous_verdict: None,
            declares_inputs: false,
            inputs_unchanged: false,
            change_edits_checker: false,
        });
        let verdict_str = match decision.verdict {
            CheckVerdict::Pass => {
                any_pass = true;
                "pass"
            }
            CheckVerdict::Fail => {
                any_fail = true;
                "fail"
            }
            CheckVerdict::NotEvaluated => {
                any_unevaluated = true;
                "not_evaluated"
            }
        };
        checks_json.push(json!({
            "name": redact_secrets(&name),
            "verdict": verdict_str,
            "commit": payload.get("commit").and_then(Value::as_str),
        }));
    }

    let latest_verdict = verdicts
        .iter()
        .filter_map(|r| {
            let v: Value = serde_json::from_str(&r.payload).ok()?;
            Some((r.source_seq, v))
        })
        .max_by_key(|(seq, _)| *seq);

    let open_incident_count = incidents
        .iter()
        .filter_map(|r| serde_json::from_str::<Value>(&r.payload).ok())
        .filter(|v| v["status"].as_str().unwrap_or("open") == "open")
        .count();

    if let Some((_, ref latest)) = latest_verdict {
        match latest["verdict"]
            .as_str()
            .or_else(|| latest["health"].as_str())
        {
            Some("fail" | "broken") => any_fail = true,
            Some("pass" | "working") => any_pass = true,
            _ => {}
        }
    }

    let health = if any_fail || open_incident_count > 0 {
        "broken"
    } else if any_pass && !any_unevaluated {
        "working"
    } else {
        "unknown"
    };

    let host_gate = latest_verdict
        .as_ref()
        .and_then(|(_, v)| v["host_gate"].as_str())
        .unwrap_or(match health {
            "working" => "pass",
            "broken" => "fail",
            _ => "unknown",
        });

    let reason = if open_incident_count > 0 {
        format!("{open_incident_count}_open_incidents")
    } else if health == "broken" {
        "check_failed".to_owned()
    } else if health == "working" {
        "observed_pass".to_owned()
    } else {
        "unevaluated".to_owned()
    };

    let mut data = json!({
        "health": health,
        "host_gate": host_gate,
        "checks": checks_json,
        "reason": reason,
    });
    if let Some(commit) = latest_verdict
        .as_ref()
        .and_then(|(_, v)| v["commit"].as_str())
    {
        data["commit"] = json!(commit);
    }
    envelope("trunk", true, data)
}

fn empty_trunk() -> Value {
    envelope(
        "trunk",
        true,
        json!({
            "health": "unknown", "host_gate": "unknown", "checks": [], "reason": "no_observations"
        }),
    )
}

pub fn next(limit: Option<usize>) -> Value {
    next_from_store(None, limit)
}

pub fn next_at(path: Option<&Path>, limit: Option<usize>) -> Value {
    let store = open_readonly_optional(path);
    next_from_store(store.as_ref(), limit)
}

pub fn next_from_store(store: Option<&SqliteStore>, limit: Option<usize>) -> Value {
    let Some(store) = store else {
        return empty_next(limit);
    };
    let changes = store
        .list_view_records(RecordKind::Change)
        .unwrap_or_default();
    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();
    let open_incident_id = first_open_incident_id(&incidents);

    let mut items = Vec::new();
    for record in &changes {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let state_str = payload["state"].as_str().unwrap_or("OPEN");
        if !state_str.eq_ignore_ascii_case("OPEN") {
            continue;
        }
        let change_id = payload["change"].as_str().unwrap_or(&record.id).to_owned();
        let item = build_next_item(&change_id, &payload, open_incident_id.as_deref());
        items.push(item);
    }

    let total = items.len();
    let shown = limit.map_or(total, |limit| total.min(limit));
    let partial = shown < total;
    items.truncate(shown);
    let has_more = partial;
    let next_cursor = if has_more {
        items
            .last()
            .and_then(|item| item["change"].as_str())
            .map(str::to_owned)
    } else {
        None
    };

    envelope(
        "next",
        !partial,
        json!({
            "items": items,
            "total": total,
            "shown": shown,
            "partial": partial,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    )
}

fn empty_next(limit: Option<usize>) -> Value {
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
    why_from_store(None, change)
}

pub fn why_at(path: Option<&Path>, change: &str) -> Value {
    let store = open_readonly_optional(path);
    why_from_store(store.as_ref(), change)
}

pub fn why_from_store(store: Option<&SqliteStore>, change: &str) -> Value {
    if let Some(store) = store
        && let Some(found) = lookup_why_in_store(store, change)
    {
        return found;
    }
    envelope(
        "why",
        true,
        json!({
            "change": redact_secrets(change), "step": "unknown",
            "reason_code": "data_missing_or_stale", "do_not_push": false
        }),
    )
}

/// Look up a specific change in `SqliteStore` and return its live `why` envelope if found.
pub fn lookup_why_in_store(store: &SqliteStore, change: &str) -> Option<Value> {
    let changes = store
        .list_view_records(RecordKind::Change)
        .unwrap_or_default();
    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();
    let open_incident_id = first_open_incident_id(&incidents);

    let normalized = change.trim().trim_start_matches('#');
    for record in &changes {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let rec_change = payload["change"].as_str().unwrap_or(&record.id);
        let rec_number = payload["number"].as_u64().map(|n| n.to_string());
        let matches = record.id == change
            || rec_change == change
            || rec_change.trim_start_matches('#') == normalized
            || rec_number.as_deref() == Some(normalized)
            || rec_change
                .rsplit_once('#')
                .is_some_and(|(_, num)| num == normalized);
        if !matches {
            continue;
        }
        let state_str = payload["state"].as_str().unwrap_or("OPEN");
        if state_str.eq_ignore_ascii_case("MERGED") {
            return Some(envelope(
                "why",
                true,
                json!({
                    "change": redact_secrets(rec_change),
                    "step": "wait",
                    "reason_code": "landed",
                    "do_not_push": false,
                    "commit": payload.get("commit").and_then(Value::as_str),
                    "message": "Change has already landed on trunk.",
                }),
            ));
        }
        if state_str.eq_ignore_ascii_case("CLOSED") {
            return Some(envelope(
                "why",
                true,
                json!({
                    "change": redact_secrets(rec_change),
                    "step": "unknown",
                    "reason_code": "closed",
                    "do_not_push": false,
                    "commit": payload.get("commit").and_then(Value::as_str),
                    "message": "Change was closed without landing.",
                }),
            ));
        }
        let item = build_next_item(rec_change, &payload, open_incident_id.as_deref());
        return Some(envelope(
            "why",
            true,
            json!({
                "change": item["change"],
                "step": item["step"],
                "reason_code": item["reason_code"],
                "do_not_push": item["do_not_push"],
                "commit": item["commit"],
                "message": item["message"],
                "actor": item["actor"],
                "evidence": item["evidence"],
            }),
        ));
    }
    None
}

pub fn incidents() -> Value {
    incidents_from_store(None)
}

pub fn incidents_at(path: Option<&Path>) -> Value {
    let store = open_readonly_optional(path);
    incidents_from_store(store.as_ref())
}

pub fn incidents_from_store(store: Option<&SqliteStore>) -> Value {
    let Some(store) = store else {
        return empty_incidents();
    };
    let incident_records = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();
    let verdict_records = store
        .list_view_records(RecordKind::Verdict)
        .unwrap_or_default();

    let mut ordered_verdicts: Vec<(i64, Value)> = verdict_records
        .iter()
        .filter_map(|r| {
            let v: Value = serde_json::from_str(&r.payload).ok()?;
            let order = v["index"].as_i64().unwrap_or(r.source_seq);
            Some((order, v))
        })
        .collect();
    ordered_verdicts.sort_by_key(|(order, _)| *order);

    let mut open_incidents = Vec::new();
    let mut items = Vec::new();

    for record in &incident_records {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let status = payload["status"].as_str().unwrap_or("open");
        if status != "open" {
            continue;
        }
        let check = payload["check"].as_str().unwrap_or("trunk");
        let id = payload["id"].as_str().unwrap_or(&record.id);

        // Filter verdicts for this check (or all trunk verdicts if check-specific ones are absent).
        let matching_verdicts: Vec<&Value> = {
            let specific: Vec<&Value> = ordered_verdicts
                .iter()
                .map(|(_, v)| v)
                .filter(|v| v["check"].as_str() == Some(check))
                .collect();
            if specific.is_empty() {
                ordered_verdicts.iter().map(|(_, v)| v).collect()
            } else {
                specific
            }
        };

        let search = find_first_bad(matching_verdicts.len(), |idx| {
            match matching_verdicts[idx]["verdict"]
                .as_str()
                .or_else(|| matching_verdicts[idx]["health"].as_str())
            {
                Some("fail" | "broken") => Some(true),
                Some("pass" | "working") => Some(false),
                _ => None,
            }
        });

        let culprit_commit = search
            .first_bad_index
            .and_then(|idx| matching_verdicts[idx]["commit"].as_str())
            .or_else(|| payload["commit"].as_str())
            .map(redact_secrets);

        let strategy = match search.strategy {
            SearchStrategy::Linear => "linear",
            SearchStrategy::Bisect => "bisect",
        };

        let summary = payload["summary"]
            .as_str()
            .or_else(|| payload["subject"].as_str())
            .unwrap_or("trunk check failed");

        let item = json!({
            "id": redact_secrets(id),
            "check": redact_secrets(check),
            "status": status,
            "culprit_commit": culprit_commit,
            "search_strategy": strategy,
            "probes": search.probes,
            "summary": redact_secrets(summary),
        });
        open_incidents.push(item.clone());
        items.push(item);
    }

    envelope(
        "incident",
        true,
        json!({
            "open_incidents": open_incidents,
            "items": items,
            "next_cursor": null,
            "has_more": false,
        }),
    )
}

fn empty_incidents() -> Value {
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
    landing_report_from_store(None)
}

pub fn landing_report_at(path: Option<&Path>) -> Value {
    let store = open_readonly_optional(path);
    landing_report_from_store(store.as_ref())
}

pub fn landing_report_from_store(store: Option<&SqliteStore>) -> Value {
    let Some(store) = store else {
        return envelope("report landing", true, empty_landing_data());
    };
    let landings = store
        .list_view_records(RecordKind::Landing)
        .unwrap_or_default();

    let mut merged_secs = Vec::new();
    let mut open_secs = Vec::new();
    let mut abandoned_secs = Vec::new();
    let mut breakdown = WaitingBreakdown {
        broken_trunk_secs: 0,
        queue_secs: 0,
        ci_secs: 0,
        repair_secs: 0,
        review_secs: 0,
    };

    for record in &landings {
        let Ok(payload) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let duration = payload["duration_secs"].as_u64().unwrap_or(0);
        match payload["status"].as_str().unwrap_or("open") {
            "merged" => merged_secs.push(duration),
            "abandoned" | "closed" => abandoned_secs.push(duration),
            _ => open_secs.push(duration),
        }
        breakdown.broken_trunk_secs = breakdown
            .broken_trunk_secs
            .saturating_add(payload["broken_trunk_secs"].as_u64().unwrap_or(0));
        breakdown.queue_secs = breakdown
            .queue_secs
            .saturating_add(payload["queue_secs"].as_u64().unwrap_or(0));
        breakdown.ci_secs = breakdown
            .ci_secs
            .saturating_add(payload["ci_secs"].as_u64().unwrap_or(0));
        breakdown.repair_secs = breakdown
            .repair_secs
            .saturating_add(payload["repair_secs"].as_u64().unwrap_or(0));
        breakdown.review_secs = breakdown
            .review_secs
            .saturating_add(payload["review_secs"].as_u64().unwrap_or(0));
    }

    merged_secs.sort_unstable();
    open_secs.sort_unstable();
    abandoned_secs.sort_unstable();

    let merged = summarize_sorted(&merged_secs);
    let open = summarize_sorted(&open_secs);
    let abandoned = summarize_sorted(&abandoned_secs);
    let largest = largest_wait_cause(&breakdown);

    let group_json = |summary: forge_core::report::GroupSummary| {
        json!({
            "count": summary.count,
            "median_minutes": summary.median_secs.map(secs_to_minutes),
            "p90_minutes": summary.p90_secs.map(secs_to_minutes),
        })
    };

    envelope(
        "report landing",
        true,
        json!({
            "merged": group_json(merged),
            "open": group_json(open),
            "abandoned": group_json(abandoned),
            "breakdown": {
                "broken_trunk_secs": breakdown.broken_trunk_secs,
                "queue_secs": breakdown.queue_secs,
                "ci_secs": breakdown.ci_secs,
                "repair_secs": breakdown.repair_secs,
                "review_secs": breakdown.review_secs,
            },
            "largest_cause": largest.as_str(),
            "caveat": CONCURRENT_WAIT_CAVEAT,
            "data_limits": DEFAULT_DATA_LIMITS,
        }),
    )
}

fn empty_landing_data() -> Value {
    let breakdown = WaitingBreakdown {
        broken_trunk_secs: 0,
        queue_secs: 0,
        ci_secs: 0,
        repair_secs: 0,
        review_secs: 0,
    };
    let merged = summarize_sorted(&[]);
    let open = summarize_sorted(&[]);
    let abandoned = summarize_sorted(&[]);
    let largest = largest_wait_cause(&breakdown);
    json!({
        "merged": {"count": merged.count, "median_minutes": Value::Null, "p90_minutes": Value::Null},
        "open": {"count": open.count, "median_minutes": Value::Null, "p90_minutes": Value::Null},
        "abandoned": {"count": abandoned.count, "median_minutes": Value::Null, "p90_minutes": Value::Null},
        "breakdown": {
            "broken_trunk_secs": breakdown.broken_trunk_secs,
            "queue_secs": breakdown.queue_secs,
            "ci_secs": breakdown.ci_secs,
            "repair_secs": breakdown.repair_secs,
            "review_secs": breakdown.review_secs,
        },
        "largest_cause": largest.as_str(),
        "caveat": CONCURRENT_WAIT_CAVEAT,
        "data_limits": DEFAULT_DATA_LIMITS,
    })
}

fn secs_to_minutes(secs: u64) -> f64 {
    ((secs as f64 / 60.0) * 10.0).round() / 10.0
}

fn parse_conclusion(raw: &str) -> ObservedConclusion {
    match raw.to_ascii_lowercase().as_str() {
        "success" | "pass" | "working" => ObservedConclusion::Success,
        "failure" | "fail" | "broken" | "error" => ObservedConclusion::Failure,
        "skipped" => ObservedConclusion::Skipped,
        "neutral" => ObservedConclusion::Neutral,
        "cancelled" | "canceled" => ObservedConclusion::Cancelled,
        "timed_out" | "timeout" => ObservedConclusion::TimedOut,
        _ => ObservedConclusion::Other,
    }
}

fn first_open_incident_id(incidents: &[DerivedRecord]) -> Option<String> {
    incidents.iter().find_map(|record| {
        let payload: Value = serde_json::from_str(&record.payload).ok()?;
        (payload["status"].as_str().unwrap_or("open") == "open")
            .then(|| payload["id"].as_str().unwrap_or(&record.id).to_owned())
    })
}

fn build_next_item(change_id: &str, payload: &Value, open_incident_id: Option<&str>) -> Value {
    let failing_job = payload["failing_job"].as_str();
    let failing_summary = payload["failing_summary"].as_str();
    let repro_command = payload["repro_command"].as_str();
    let own_check_failed =
        payload["own_check_failed"].as_bool().unwrap_or(false) || failing_job.is_some();
    let conflicts_with_trunk = payload["conflicts_with_trunk"].as_bool().unwrap_or(false);
    let repairs_open_incident = payload["repairs_open_incident"].as_bool().unwrap_or(false);
    let needs_decision = payload["needs_decision"].as_bool().unwrap_or(false);
    let decision_owner = payload["decision_owner"].as_str();
    let queue_position = payload["queue_position"]
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0);
    let normal_duration_ms = payload["normal_duration_ms"].as_u64();
    let evidence_age_ms = payload["evidence_age_ms"].as_u64().unwrap_or(0);
    let data_missing_or_stale = payload["data_missing_or_stale"].as_bool().unwrap_or(false);
    let queued = payload["queued"]
        .as_bool()
        .unwrap_or(queue_position.is_some());

    let state = ChangeState {
        data_missing_or_stale,
        missing_source: payload["missing_source"].as_str(),
        missing_since: payload["missing_since"].as_str(),
        own_check_failed_while_trunk_passes: own_check_failed,
        failing_job,
        failing_summary,
        repro_command,
        conflicts_with_trunk,
        trunk_conflict_paths: &[],
        trunk_conflict_landing: payload["trunk_conflict_landing"].as_str(),
        incident_open: open_incident_id.is_some(),
        repairs_open_incident,
        incident_id: open_incident_id,
        needs_decision,
        decision_owner,
        conflicts_with_change_ahead: false,
        blocking_change: None,
        sibling_conflict_paths: &[],
        repair_needed_when: None,
        queued,
        queue_position,
        normal_duration_ms,
        evidence_age_ms,
    };

    let decision = decide_next_step(&state);
    decision_to_json(change_id, payload["commit"].as_str(), &decision)
}

fn decision_to_json(
    change_id: &str,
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
    };
    json!({
        "change": redact_secrets(change_id),
        "commit": commit,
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

pub use forge_core::packet::redact_secrets;
