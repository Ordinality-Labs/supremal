use std::collections::{HashMap, HashSet};
use std::path::Path;

use forge_core::next_step::{Actor, ChangeState, NextStep, NextStepDecision, decide_next_step};
use forge_core::trunk::{
    CheckVerdict, HostGateStatus, NotEvaluatedReason, TrunkHealth, VerdictBasis, VerdictDecision,
    classify_trunk,
};
use forge_store::{RecordKind, SqliteStore, StoreError};
use serde_json::{Map, Value, json};

use crate::redact_secrets;

pub struct NextItem {
    pub change: String,
    pub decision: NextStepDecision,
}

pub struct NextReport {
    pub items: Vec<NextItem>,
    pub total: usize,
    pub shown: usize,
    pub partial: bool,
}

pub const fn step_str(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

pub const fn actor_str(actor: Actor) -> &'static str {
    match actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    }
}

/// Evaluate all open changes in `store_path` read-only using `forge-core`.
///
/// If `store_path` does not exist yet, returns an empty report without creating
/// or modifying any files.
pub fn evaluate_store(
    store_path: &Path,
    now_ms_override: Option<i64>,
    limit: Option<usize>,
) -> Result<NextReport, StoreError> {
    if !store_path.exists() {
        return Ok(NextReport {
            items: Vec::new(),
            total: 0,
            shown: 0,
            partial: false,
        });
    }

    let store = SqliteStore::open_readonly(store_path)?;
    let observations = store.list_observations()?;
    let verdict_records = store.list_view_records(RecordKind::Verdict)?;
    let incident_records = store.list_view_records(RecordKind::Incident)?;
    let change_records = store.list_view_records(RecordKind::Change)?;

    let mut obs_time_by_seq: HashMap<i64, i64> = HashMap::with_capacity(observations.len());
    let mut max_observed_at_ms: Option<i64> = None;
    for obs in &observations {
        obs_time_by_seq.insert(obs.seq, obs.observed_at_ms);
        max_observed_at_ms = Some(
            max_observed_at_ms.map_or(obs.observed_at_ms, |prev| prev.max(obs.observed_at_ms)),
        );
    }

    let mut trunk_verdicts_by_check: HashMap<String, CheckVerdict> = HashMap::new();
    let mut trunk_decisions: Vec<VerdictDecision> = Vec::new();
    for record in &verdict_records {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        if let Some(ts) = obj.get("observed_at_ms").and_then(Value::as_i64) {
            max_observed_at_ms = Some(max_observed_at_ms.map_or(ts, |prev| prev.max(ts)));
        }
        let scope = obj.get("scope").and_then(Value::as_str).unwrap_or("trunk");
        if scope != "trunk" {
            continue;
        }
        let check_name = obj
            .get("check")
            .or_else(|| obj.get("name"))
            .and_then(Value::as_str)
            .unwrap_or(&record.id);
        let verdict = parse_verdict(obj.get("verdict").and_then(Value::as_str));
        trunk_verdicts_by_check.insert(check_name.to_owned(), verdict);
        trunk_decisions.push(verdict_to_decision(verdict));
    }

    let trunk_status = classify_trunk(&trunk_decisions, HostGateStatus::Unknown);
    let trunk_evidence_incomplete =
        !trunk_decisions.is_empty() && trunk_status.health == TrunkHealth::Unknown;

    let mut open_incident_ids: HashSet<String> = HashSet::new();
    let mut incident_repair_changes: HashSet<String> = HashSet::new();
    for record in &incident_records {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&record.payload) else {
            continue;
        };
        let is_open = obj
            .get("state")
            .or_else(|| obj.get("status"))
            .and_then(Value::as_str)
            .is_some_and(|s| s == "open")
            || obj.get("open").and_then(Value::as_bool).unwrap_or(false);
        if !is_open {
            continue;
        }
        open_incident_ids.insert(record.id.clone());
        if let Some(id) = obj.get("id").and_then(Value::as_str) {
            open_incident_ids.insert(id.to_owned());
        }
        for key in ["repair_changes", "repaired_by"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                for entry in arr {
                    if let Some(change_id) = entry.as_str() {
                        incident_repair_changes.insert(change_id.to_owned());
                    }
                }
            }
        }
    }
    let any_open_incident = !open_incident_ids.is_empty();

    struct ParsedChange<'a> {
        id: &'a str,
        source_seq: i64,
        obj: Option<Map<String, Value>>,
    }

    // Also include change payload timestamps when determining reference time.
    let parsed_changes: Vec<ParsedChange<'_>> = change_records
        .iter()
        .map(|record| {
            let obj = serde_json::from_str::<Value>(&record.payload)
                .ok()
                .and_then(|v| match v {
                    Value::Object(map) => {
                        if let Some(ts) = map.get("observed_at_ms").and_then(Value::as_i64) {
                            max_observed_at_ms =
                                Some(max_observed_at_ms.map_or(ts, |prev| prev.max(ts)));
                        }
                        Some(map)
                    }
                    _ => None,
                });
            ParsedChange {
                id: record.id.as_str(),
                source_seq: record.source_seq,
                obj,
            }
        })
        .collect();

    let reference_now_ms = now_ms_override.or(max_observed_at_ms);

    let mut items: Vec<NextItem> = Vec::new();
    for ParsedChange {
        id,
        source_seq,
        obj: maybe_obj,
    } in parsed_changes
    {
        let Some(obj) = maybe_obj else {
            let decision = decide_next_step(&ChangeState {
                data_missing_or_stale: true,
                own_check_failed_while_trunk_passes: false,
                conflicts_with_trunk: false,
                incident_open: any_open_incident,
                repairs_open_incident: false,
                needs_decision: false,
                conflicts_with_change_ahead: false,
                queued: false,
                evidence_age_ms: 0,
            });
            items.push(NextItem {
                change: redact_secrets(id),
                decision,
            });
            continue;
        };

        if let Some(state) = obj.get("state").and_then(Value::as_str)
            && state != "open"
        {
            continue;
        }

        let (evidence_age_ms, has_evidence) =
            resolve_evidence_age(&obj, source_seq, &obs_time_by_seq, reference_now_ms);

        let mut failing_checks: Vec<&str> = Vec::new();
        let mut has_unevaluated_check = false;
        if let Some(checks) = obj.get("checks").and_then(Value::as_array) {
            for check in checks {
                let Some(check_obj) = check.as_object() else {
                    has_unevaluated_check = true;
                    continue;
                };
                let verdict = parse_verdict(
                    check_obj
                        .get("verdict")
                        .or_else(|| check_obj.get("conclusion"))
                        .and_then(Value::as_str),
                );
                match verdict {
                    CheckVerdict::Pass => {}
                    CheckVerdict::Fail => {
                        if let Some(name) = check_obj
                            .get("name")
                            .or_else(|| check_obj.get("check"))
                            .and_then(Value::as_str)
                        {
                            failing_checks.push(name);
                        }
                    }
                    CheckVerdict::NotEvaluated => {
                        has_unevaluated_check = true;
                    }
                }
            }
        }
        if let Some(arr) = obj.get("failing_checks").and_then(Value::as_array) {
            for entry in arr {
                if let Some(name) = entry.as_str() {
                    failing_checks.push(name);
                }
            }
        }

        let own_check_failed_while_trunk_passes =
            bool_field(&obj, "own_check_failed_while_trunk_passes")
                || failing_checks
                    .iter()
                    .any(|check| trunk_verdicts_by_check.get(*check) == Some(&CheckVerdict::Pass));

        let data_missing_or_stale = bool_field(&obj, "data_missing_or_stale")
            || bool_field(&obj, "stale")
            || !has_evidence
            || has_unevaluated_check
            || trunk_evidence_incomplete;

        let repairs_open_incident = bool_field(&obj, "repairs_open_incident")
            || incident_repair_changes.contains(id)
            || obj
                .get("repairs_incident")
                .and_then(Value::as_str)
                .is_some_and(|inc_id| open_incident_ids.contains(inc_id));

        let state = ChangeState {
            data_missing_or_stale,
            own_check_failed_while_trunk_passes,
            conflicts_with_trunk: bool_field(&obj, "conflicts_with_trunk"),
            incident_open: any_open_incident || bool_field(&obj, "incident_open"),
            repairs_open_incident,
            needs_decision: bool_field(&obj, "needs_decision"),
            conflicts_with_change_ahead: bool_field(&obj, "conflicts_with_change_ahead"),
            queued: bool_field(&obj, "queued"),
            evidence_age_ms,
        };

        items.push(NextItem {
            change: redact_secrets(id),
            decision: decide_next_step(&state),
        });
    }

    let total = items.len();
    let partial = limit.is_some_and(|n| total > n);
    let shown = limit.map_or(total, |n| n.min(total));
    items.truncate(shown);

    Ok(NextReport {
        items,
        total,
        shown,
        partial,
    })
}

pub fn report_to_data_json(report: &NextReport) -> String {
    let items: Vec<Value> = report
        .items
        .iter()
        .map(|item| {
            json!({
                "change": item.change,
                "step": step_str(item.decision.step),
                "reason_code": item.decision.reason_code,
                "message": item.decision.message,
                "actor": actor_str(item.decision.actor),
                "evidence_age_ms": item.decision.evidence_age_ms,
                "do_not_push": item.decision.do_not_push,
            })
        })
        .collect();

    json!({
        "items": items,
        "total": report.total,
        "shown": report.shown,
        "partial": report.partial,
        "next_cursor": Value::Null,
        "has_more": report.partial,
    })
    .to_string()
}

fn parse_verdict(raw: Option<&str>) -> CheckVerdict {
    match raw {
        Some("pass") => CheckVerdict::Pass,
        Some("fail") => CheckVerdict::Fail,
        // Missing, skipped, neutral, cancelled, or unknown never become Pass.
        _ => CheckVerdict::NotEvaluated,
    }
}

const fn verdict_to_decision(verdict: CheckVerdict) -> VerdictDecision {
    match verdict {
        CheckVerdict::Pass => VerdictDecision {
            verdict: CheckVerdict::Pass,
            basis: VerdictBasis::Observed,
            reason: None,
            ran_in_sandbox: false,
        },
        CheckVerdict::Fail => VerdictDecision {
            verdict: CheckVerdict::Fail,
            basis: VerdictBasis::Observed,
            reason: None,
            ran_in_sandbox: false,
        },
        CheckVerdict::NotEvaluated => VerdictDecision {
            verdict: CheckVerdict::NotEvaluated,
            basis: VerdictBasis::NotEvaluated,
            reason: Some(NotEvaluatedReason::Absent),
            ran_in_sandbox: false,
        },
    }
}

fn bool_field(obj: &Map<String, Value>, key: &str) -> bool {
    obj.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn resolve_evidence_age(
    obj: &Map<String, Value>,
    source_seq: i64,
    obs_time_by_seq: &HashMap<i64, i64>,
    reference_now_ms: Option<i64>,
) -> (u64, bool) {
    if let Some(age) = obj.get("evidence_age_ms").and_then(Value::as_u64) {
        return (age, true);
    }
    let observed_at_ms = obj
        .get("observed_at_ms")
        .and_then(Value::as_i64)
        .or_else(|| obs_time_by_seq.get(&source_seq).copied());
    match (observed_at_ms, reference_now_ms) {
        (Some(obs_ms), Some(now_ms)) => {
            let age = now_ms.saturating_sub(obs_ms).max(0) as u64;
            (age, true)
        }
        _ => (0, false),
    }
}
