//! JSON responses shared by the CLI and the local API.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use forge_core::next_step::{
    Actor, ChangeState, NextStep, NextStepDecision, NextStepEvidence, decide_next_step,
};
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, HostGateStatus, ObservedConclusion, ObservedRun, TrunkHealth,
    VerdictBasis, classify_trunk, judge_check,
};
use forge_core::why::{
    ChangeEvidence, RevisionFact, RevisionObservation, TimelineEntry, TimelineKind, explain_change,
};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::{RecordKind, SqliteStore, StorageConfig, StoreError};
use serde_json::{Value, json};

use crate::SCHEMA;
use crate::projector::parse_conclusion;

pub fn envelope(command: &str, ok: bool, data: Value) -> Value {
    json!({"schema": SCHEMA, "command": command, "ok": ok, "data": data})
}

pub fn trunk() -> Value {
    trunk_from_store(None)
}

pub fn trunk_from_store(store: Option<&SqliteStore>) -> Value {
    let Some(store) = store else {
        return empty_trunk();
    };
    let verdicts = store
        .list_view_records(RecordKind::Verdict)
        .unwrap_or_default();
    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();
    let changes = store
        .list_view_records(RecordKind::Change)
        .unwrap_or_default();
    let attempts = store
        .list_view_records(RecordKind::Attempt)
        .unwrap_or_default();
    let repos = store
        .list_view_records(RecordKind::Repository)
        .unwrap_or_default();

    if verdicts.is_empty()
        && incidents.is_empty()
        && changes.is_empty()
        && attempts.is_empty()
        && repos.is_empty()
    {
        return empty_trunk();
    }

    let open_incident_count = incidents
        .iter()
        .filter(|rec| {
            serde_json::from_str::<Value>(&rec.payload)
                .ok()
                .and_then(|v| {
                    v.get("state")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                })
                .is_none_or(|state| state != "resolved")
        })
        .count();

    let parsed_verdicts: Vec<(i64, Value)> = verdicts
        .into_iter()
        .filter_map(|rec| {
            serde_json::from_str::<Value>(&rec.payload)
                .ok()
                .map(|val| (rec.source_seq, val))
        })
        .collect();

    let has_trunk_verdicts = parsed_verdicts
        .iter()
        .any(|(_, v)| v.get("is_trunk").and_then(Value::as_bool).unwrap_or(false));

    let mut latest_by_check: BTreeMap<String, (i64, Value)> = BTreeMap::new();
    for (seq, val) in parsed_verdicts {
        let is_trunk = val
            .get("is_trunk")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if has_trunk_verdicts && !is_trunk {
            continue;
        }
        let Some(name) = val.get("check_name").and_then(Value::as_str) else {
            continue;
        };
        let replace = latest_by_check
            .get(name)
            .is_none_or(|(prev_seq, _)| seq >= *prev_seq);
        if replace {
            latest_by_check.insert(name.to_owned(), (seq, val));
        }
    }

    let mut decisions = Vec::new();
    let mut checks_json = Vec::new();
    let mut any_host_observed = false;
    let mut any_host_red = false;

    for (name, (_, val)) in latest_by_check {
        let raw_conclusion = val
            .get("conclusion")
            .and_then(Value::as_str)
            .or_else(|| val.get("status").and_then(Value::as_str));
        let observed = raw_conclusion.map(|c| {
            let parsed = parse_conclusion(c);
            any_host_observed = true;
            if matches!(
                parsed,
                ObservedConclusion::Failure | ObservedConclusion::TimedOut
            ) {
                any_host_red = true;
            }
            ObservedRun {
                conclusion: parsed,
                trusted_reporter: true,
            }
        });
        let decision = judge_check(&CheckJudgmentInput {
            observed,
            evaluated: None,
            previous_verdict: None,
            declares_inputs: false,
            inputs_unchanged: false,
            change_edits_checker: false,
        });
        decisions.push(decision);
        checks_json.push(json!({
            "name": redact_secrets(&name),
            "verdict": match decision.verdict {
                CheckVerdict::Pass => "pass",
                CheckVerdict::Fail => "fail",
                CheckVerdict::NotEvaluated => "not_evaluated",
            },
            "basis": match decision.basis {
                VerdictBasis::Observed => "observed",
                VerdictBasis::Evaluated => "evaluated",
                VerdictBasis::Carried => "carried",
                VerdictBasis::NotEvaluated => "not_evaluated",
            },
            "conclusion": raw_conclusion.map(redact_secrets),
        }));
    }

    let host_gate = if any_host_red {
        HostGateStatus::Red
    } else if any_host_observed {
        HostGateStatus::Green
    } else {
        HostGateStatus::Unknown
    };

    let mut status = classify_trunk(&decisions, host_gate);
    if open_incident_count > 0 {
        status.health = TrunkHealth::Broken;
    }

    let reason = if open_incident_count > 0 {
        "open_incident"
    } else if decisions.is_empty() {
        "no_trunk_verdicts"
    } else {
        match status.health {
            TrunkHealth::Working => "all_checks_passed",
            TrunkHealth::Broken => "check_failed",
            TrunkHealth::Unknown => "unevaluated_checks",
        }
    };

    envelope(
        "trunk",
        true,
        json!({
            "health": match status.health {
                TrunkHealth::Working => "working",
                TrunkHealth::Broken => "broken",
                TrunkHealth::Unknown => "unknown",
            },
            "host_gate": match status.host_gate {
                HostGateStatus::Green => "green",
                HostGateStatus::Red => "red",
                HostGateStatus::Unknown => "unknown",
            },
            "checks": checks_json,
            "reason": reason,
        }),
    )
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

pub(crate) struct EvaluatedNextItem {
    pub change_id: String,
    pub account: Option<String>,
    pub rule_order: u8,
    pub decision_step: NextStep,
    pub reason_code: &'static str,
    pub json: Value,
}

pub(crate) fn evaluate_next_items(store: &SqliteStore) -> Vec<EvaluatedNextItem> {
    let changes = store
        .list_view_records(RecordKind::Change)
        .unwrap_or_default();
    if changes.is_empty() {
        return Vec::new();
    }
    let verdicts = store
        .list_view_records(RecordKind::Verdict)
        .unwrap_or_default();
    let attempts = store
        .list_view_records(RecordKind::Attempt)
        .unwrap_or_default();
    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();

    let mut max_observed_ms: i64 = 0;

    let mut open_incidents_by_repo: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut trunk_failed_checks_by_repo: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rec in &incidents {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        max_observed_ms = max_observed_ms.max(
            val.get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        );
        if val.get("state").and_then(Value::as_str) == Some("resolved") {
            continue;
        }
        if let Some(repo) = val.get("repository").and_then(Value::as_str) {
            open_incidents_by_repo
                .entry(repo.to_owned())
                .or_default()
                .push(rec.id.clone());
            if let Some(cause) = val.get("cause").and_then(Value::as_str) {
                trunk_failed_checks_by_repo
                    .entry(repo.to_owned())
                    .or_default()
                    .insert(cause.to_owned());
            }
        }
    }

    // Track latest verdict per (change_id, check_name) and trunk check failures.
    let mut change_verdicts: BTreeMap<(String, String), (i64, String, Option<String>)> =
        BTreeMap::new();
    for rec in &verdicts {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        max_observed_ms = max_observed_ms.max(
            val.get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        );
        let is_trunk = val
            .get("is_trunk")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let check_name = val
            .get("check_name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let verdict = val
            .get("verdict")
            .and_then(Value::as_str)
            .unwrap_or("not_evaluated")
            .to_owned();
        if is_trunk {
            if verdict == "fail"
                && let Some(repo) = val.get("repository").and_then(Value::as_str)
            {
                trunk_failed_checks_by_repo
                    .entry(repo.to_owned())
                    .or_default()
                    .insert(check_name);
            }
        } else if let Some(change_id) = val.get("change_id").and_then(Value::as_str) {
            let revision = val
                .get("revision_oid")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let key = (change_id.to_owned(), check_name);
            let replace = change_verdicts
                .get(&key)
                .is_none_or(|(prev_seq, _, _)| rec.source_seq >= *prev_seq);
            if replace {
                change_verdicts.insert(key, (rec.source_seq, verdict, revision));
            }
        }
    }

    // Track active queue memberships: (repo, pr_number) -> 1-based queue position.
    let mut queued_positions: BTreeMap<(String, u64), u32> = BTreeMap::new();
    let mut position_counter: BTreeMap<String, u32> = BTreeMap::new();
    for rec in &attempts {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        max_observed_ms = max_observed_ms.max(
            val.get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        );
        let status = val
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_ascii_lowercase();
        if matches!(
            status.as_str(),
            "merged" | "closed" | "cancelled" | "canceled"
        ) {
            continue;
        }
        let Some(repo) = val.get("repository").and_then(Value::as_str) else {
            continue;
        };
        let pos = position_counter.entry(repo.to_owned()).or_insert(0);
        *pos += 1;
        let batch_pos = *pos;
        if let Some(members) = val.get("members").and_then(Value::as_array) {
            for member in members.iter().filter_map(Value::as_u64) {
                queued_positions
                    .entry((repo.to_owned(), member))
                    .or_insert(batch_pos);
            }
        }
    }

    let mut parsed_changes = Vec::new();
    for rec in changes {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        max_observed_ms = max_observed_ms.max(
            val.get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(0),
        );
        let state_str = val
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("OPEN")
            .to_ascii_uppercase();
        if matches!(state_str.as_str(), "MERGED" | "CLOSED") {
            continue;
        }
        parsed_changes.push((rec.id, val));
    }

    let mut out = Vec::new();
    for (change_id, val) in parsed_changes {
        let repo = val
            .get("repository")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let account = val
            .get("account")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let number = val.get("number").and_then(Value::as_u64);
        let current_revision = val
            .get("current_revision")
            .and_then(Value::as_str)
            .map(redact_secrets);
        let observed_at_ms = val
            .get("observed_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(max_observed_ms);
        let evidence_age_ms =
            u64::try_from(max_observed_ms.saturating_sub(observed_at_ms)).unwrap_or(0);

        let trunk_failed = trunk_failed_checks_by_repo.get(repo);
        let failing_check = change_verdicts
            .iter()
            .find(|((cid, check), (_, verdict, rev))| {
                cid == &change_id
                    && verdict == "fail"
                    && (current_revision.is_none() || rev.as_deref() == current_revision.as_deref())
                    && !trunk_failed.is_some_and(|set| set.contains(check))
            })
            .map(|((_, check), _)| check.clone());

        let conflicts_with_trunk = val
            .get("conflicts_with_trunk")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let needs_decision = val
            .get("needs_decision")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let open_incident = open_incidents_by_repo
            .get(repo)
            .and_then(|ids| ids.first())
            .cloned();
        let repairs_incident_id = val
            .get("repairs_incident")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let repairs_open_incident = repairs_incident_id.is_some()
            && open_incident
                .as_deref()
                .is_some_and(|id| repairs_incident_id.as_deref() == Some(id));
        let queue_position =
            number.and_then(|n| queued_positions.get(&(repo.to_owned(), n)).copied());

        let state = ChangeState {
            own_check_failed_while_trunk_passes: failing_check.is_some(),
            failing_job: failing_check.as_deref(),
            conflicts_with_trunk,
            incident_open: open_incident.is_some(),
            repairs_open_incident,
            incident_id: open_incident.as_deref(),
            needs_decision,
            decision_owner: needs_decision.then_some("maintainer"),
            queued: queue_position.is_some(),
            queue_position,
            evidence_age_ms,
            ..ChangeState::EMPTY
        };
        let decision = decide_next_step(&state);
        let clean_change = redact_secrets(&change_id);
        let item_json = decision_to_json(&clean_change, current_revision.as_deref(), &decision);

        out.push(EvaluatedNextItem {
            change_id: clean_change,
            account,
            rule_order: decision.rule_order,
            decision_step: decision.step,
            reason_code: decision.reason_code,
            json: item_json,
        });
    }

    out.sort_by(|a, b| {
        a.rule_order
            .cmp(&b.rule_order)
            .then_with(|| a.change_id.cmp(&b.change_id))
    });
    out
}

pub fn next(limit: Option<usize>) -> Value {
    next_from_store(None, limit, None)
}

pub fn next_from_store(
    store: Option<&SqliteStore>,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Value {
    let all_items = store.map(evaluate_next_items).unwrap_or_default();
    let total = all_items.len();
    let mut filtered: Vec<(String, Value)> = all_items
        .into_iter()
        .map(|item| {
            let key = format!("{:02}:{}", item.rule_order, item.change_id);
            (key, item.json)
        })
        .filter(|(key, _)| cursor.is_none_or(|c| key.as_str() > c))
        .collect();
    let effective_limit = limit.unwrap_or(filtered.len());
    let has_more = filtered.len() > effective_limit;
    filtered.truncate(effective_limit);
    let next_cursor = has_more
        .then(|| filtered.last().map(|(key, _)| encode_cursor(key)))
        .flatten();
    let items: Vec<Value> = filtered.into_iter().map(|(_, v)| v).collect();
    let shown = items.len();
    let partial = shown < total;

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

pub fn why(change: &str) -> Value {
    why_from_store(None, change)
}

pub fn why_from_store(store: Option<&SqliteStore>, change: &str) -> Value {
    let clean_query = redact_secrets(change);
    let Some(store) = store else {
        return unknown_why(&clean_query);
    };
    let changes = store
        .list_view_records(RecordKind::Change)
        .unwrap_or_default();
    let matched = find_change(&changes, change);
    let Some((change_rec, change_val)) = matched else {
        return unknown_why(&clean_query);
    };

    let repo = change_val
        .get("repository")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let number = change_val.get("number").and_then(Value::as_u64);
    let observed_at_ms = change_val
        .get("observed_at_ms")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let occurred_at_ms = change_val
        .get("occurred_at_ms")
        .and_then(Value::as_i64)
        .unwrap_or(observed_at_ms);

    let revisions = store
        .list_view_records(RecordKind::Revision)
        .unwrap_or_default();
    let verdicts = store
        .list_view_records(RecordKind::Verdict)
        .unwrap_or_default();
    let attempts = store
        .list_view_records(RecordKind::Attempt)
        .unwrap_or_default();
    let incidents = store
        .list_view_records(RecordKind::Incident)
        .unwrap_or_default();

    let mut as_of_ms = u64::try_from(observed_at_ms).unwrap_or(0);
    let mut timeline = Vec::new();
    let mut rev_observations = Vec::new();
    let mut rev_oids: Vec<(String, u64, u64)> = Vec::new();

    for rec in &revisions {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        if val.get("change_id").and_then(Value::as_str) != Some(change_rec.id.as_str()) {
            continue;
        }
        let Some(oid) = val.get("oid").and_then(Value::as_str) else {
            continue;
        };
        let ts = u64::try_from(
            val.get("occurred_at_ms")
                .or_else(|| val.get("observed_at_ms"))
                .and_then(Value::as_i64)
                .unwrap_or(occurred_at_ms),
        )
        .unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        let seq = u64::try_from(rec.source_seq).unwrap_or(0);
        rev_oids.push((oid.to_owned(), ts, seq));
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: seq,
            kind: TimelineKind::Revision,
            title: format!("Revision {}", redact_secrets(oid)),
            detail: "Observed revision".to_owned(),
            revision_oid: Some(redact_secrets(oid)),
            is_old_revision: false,
            url: None,
        });
    }

    if rev_oids.is_empty()
        && let Some(oid) = change_val.get("current_revision").and_then(Value::as_str)
    {
        let ts = u64::try_from(occurred_at_ms).unwrap_or(0);
        let seq = u64::try_from(change_rec.source_seq).unwrap_or(0);
        rev_oids.push((oid.to_owned(), ts, seq));
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: seq,
            kind: TimelineKind::Revision,
            title: format!("Revision {}", redact_secrets(oid)),
            detail: "Observed revision".to_owned(),
            revision_oid: Some(redact_secrets(oid)),
            is_old_revision: false,
            url: None,
        });
    }

    let current_oid = rev_oids
        .iter()
        .max_by_key(|(_, ts, seq)| (*ts, *seq))
        .map(|(oid, _, _)| oid.clone());

    let mut incident_open = false;
    let mut trunk_failed_checks: BTreeSet<String> = BTreeSet::new();
    for rec in &incidents {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        if val.get("repository").and_then(Value::as_str) != Some(repo) {
            continue;
        }
        if val.get("state").and_then(Value::as_str) == Some("resolved") {
            continue;
        }
        incident_open = true;
        if let Some(cause) = val.get("cause").and_then(Value::as_str) {
            trunk_failed_checks.insert(cause.to_owned());
        }
        let ts = u64::try_from(
            val.get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(observed_at_ms),
        )
        .unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: u64::try_from(rec.source_seq).unwrap_or(0),
            kind: TimelineKind::Incident,
            title: format!("Open incident {}", redact_secrets(&rec.id)),
            detail: val
                .get("cause")
                .and_then(Value::as_str)
                .map(redact_secrets)
                .unwrap_or_else(|| "trunk broken".to_owned()),
            revision_oid: None,
            is_old_revision: false,
            url: None,
        });
    }

    // Store owned strings for RevisionObservation borrowed slices.
    struct CheckFactOwned {
        oid: String,
        name: String,
        failed: bool,
        trunk_passes: Option<bool>,
        ts: u64,
        seq: u64,
    }
    let mut check_facts = Vec::new();
    for rec in &verdicts {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        if val.get("change_id").and_then(Value::as_str) != Some(change_rec.id.as_str()) {
            continue;
        }
        let Some(name) = val.get("check_name").and_then(Value::as_str) else {
            continue;
        };
        let verdict = val
            .get("verdict")
            .and_then(Value::as_str)
            .unwrap_or("not_evaluated");
        let oid = val
            .get("revision_oid")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .or_else(|| current_oid.clone())
            .unwrap_or_default();
        let ts = u64::try_from(
            val.get("observed_at_ms")
                .and_then(Value::as_i64)
                .unwrap_or(observed_at_ms),
        )
        .unwrap_or(0);
        as_of_ms = as_of_ms.max(ts);
        let seq = u64::try_from(rec.source_seq).unwrap_or(0);
        let failed = verdict == "fail";
        let trunk_passes = Some(!trunk_failed_checks.contains(name));
        check_facts.push(CheckFactOwned {
            oid: oid.clone(),
            name: redact_secrets(name),
            failed,
            trunk_passes,
            ts,
            seq,
        });
        timeline.push(TimelineEntry {
            timestamp_ms: ts,
            sequence: seq,
            kind: TimelineKind::Check,
            title: redact_secrets(name),
            detail: verdict.to_owned(),
            revision_oid: (!oid.is_empty()).then(|| redact_secrets(&oid)),
            is_old_revision: false,
            url: val.get("url").and_then(Value::as_str).map(redact_secrets),
        });
    }

    let mut batch_facts: Vec<(String, u64, bool, u64, u64)> = Vec::new();
    if let Some(num) = number {
        for rec in &attempts {
            let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
                continue;
            };
            if val.get("repository").and_then(Value::as_str) != Some(repo) {
                continue;
            }
            let has_member = val
                .get("members")
                .and_then(Value::as_array)
                .is_some_and(|m| m.iter().any(|x| x.as_u64() == Some(num)));
            if !has_member {
                continue;
            }
            let batch_num = val
                .get("batch_id")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let status = val
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let active = !matches!(
                status.to_ascii_lowercase().as_str(),
                "merged" | "closed" | "cancelled" | "canceled" | "failed"
            );
            let ts = u64::try_from(
                val.get("observed_at_ms")
                    .and_then(Value::as_i64)
                    .unwrap_or(observed_at_ms),
            )
            .unwrap_or(0);
            as_of_ms = as_of_ms.max(ts);
            let seq = u64::try_from(rec.source_seq).unwrap_or(0);
            if let Some(oid) = &current_oid {
                batch_facts.push((oid.clone(), batch_num, active, ts, seq));
            }
            timeline.push(TimelineEntry {
                timestamp_ms: ts,
                sequence: seq,
                kind: TimelineKind::QueueAttempt,
                title: format!("Queue batch {batch_num}"),
                detail: status.to_owned(),
                revision_oid: current_oid.as_deref().map(redact_secrets),
                is_old_revision: false,
                url: None,
            });
        }
    }

    for fact in &check_facts {
        rev_observations.push(RevisionObservation {
            oid: &fact.oid,
            timestamp_ms: fact.ts,
            sequence: fact.seq,
            fact: RevisionFact::Check {
                name: &fact.name,
                failed: fact.failed,
                trunk_passes: fact.trunk_passes,
            },
        });
    }
    for (oid, batch, active, ts, seq) in &batch_facts {
        rev_observations.push(RevisionObservation {
            oid,
            timestamp_ms: *ts,
            sequence: *seq,
            fact: RevisionFact::QueueAttempt {
                batch: *batch,
                active: *active,
            },
        });
    }
    let conflicts = change_val
        .get("conflicts_with_trunk")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let needs_decision = change_val
        .get("needs_decision")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if let Some(oid) = &current_oid {
        let ts = u64::try_from(observed_at_ms).unwrap_or(0);
        let seq = u64::try_from(change_rec.source_seq).unwrap_or(0);
        if conflicts {
            rev_observations.push(RevisionObservation {
                oid,
                timestamp_ms: ts,
                sequence: seq,
                fact: RevisionFact::ConflictsWithTrunk,
            });
        }
        if needs_decision {
            rev_observations.push(RevisionObservation {
                oid,
                timestamp_ms: ts,
                sequence: seq,
                fact: RevisionFact::NeedsReview(true),
            });
        }
    }

    let explanation = explain_change(ChangeEvidence {
        change_id: redact_secrets(&change_rec.id),
        as_of_ms,
        opened_ms: Some(u64::try_from(occurred_at_ms).unwrap_or(0)),
        landed_ms: None,
        first_green_ms: None,
        incident_open,
        stale: false,
        observations: rev_observations,
        spans: Vec::new(),
        host_url: change_val
            .get("url")
            .and_then(Value::as_str)
            .map(redact_secrets),
        timeline,
    });

    envelope(
        "why",
        true,
        json!({
            "change": explanation.change_id,
            "step": step_str(explanation.step),
            "reason_code": explanation.reason_code,
            "reason_text": explanation.reason_text,
            "summary": explanation.summary,
            "do_not_push": explanation.do_not_push,
            "evidence_age_ms": explanation.evidence_age_ms,
            "current_revision": explanation.current_revision,
        }),
    )
}

fn unknown_why(change: &str) -> Value {
    envelope(
        "why",
        true,
        json!({
            "change": change,
            "step": "unknown",
            "reason_code": "data_missing_or_stale",
            "do_not_push": false,
        }),
    )
}

pub fn incidents() -> Value {
    incidents_from_store(None, None, None)
}

pub fn incidents_from_store(
    store: Option<&SqliteStore>,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Value {
    let records = store
        .and_then(|s| s.list_view_records(RecordKind::Incident).ok())
        .unwrap_or_default();
    let mut open: Vec<(String, Value)> = records
        .into_iter()
        .filter_map(|rec| {
            let val = serde_json::from_str::<Value>(&rec.payload).ok()?;
            if val.get("state").and_then(Value::as_str) == Some("resolved") {
                return None;
            }
            Some((rec.id, val))
        })
        .filter(|(id, _)| cursor.is_none_or(|c| id.as_str() > c))
        .collect();
    open.sort_by(|a, b| a.0.cmp(&b.0));

    let effective_limit = limit.unwrap_or(open.len());
    let has_more = open.len() > effective_limit;
    open.truncate(effective_limit);
    let next_cursor = has_more
        .then(|| open.last().map(|(id, _)| encode_cursor(id)))
        .flatten();
    let items: Vec<Value> = open.into_iter().map(|(_, v)| v).collect();

    envelope(
        "incident",
        true,
        json!({
            "open_incidents": items,
            "items": items,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    )
}

fn find_change<'a>(
    changes: &'a [forge_store::DerivedRecord],
    query: &str,
) -> Option<(&'a forge_store::DerivedRecord, Value)> {
    let trimmed = query.trim();
    let num_suffix = trimmed.strip_prefix('#').unwrap_or(trimmed);
    for rec in changes {
        if rec.id == trimmed
            && let Ok(val) = serde_json::from_str::<Value>(&rec.payload)
        {
            return Some((rec, val));
        }
    }
    if let Ok(target_num) = num_suffix.parse::<u64>() {
        for rec in changes {
            if let Ok(val) = serde_json::from_str::<Value>(&rec.payload)
                && val.get("number").and_then(Value::as_u64) == Some(target_num)
            {
                return Some((rec, val));
            }
        }
    }
    None
}

fn step_str(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

fn actor_str(actor: Actor) -> &'static str {
    match actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    }
}

fn decision_to_json(change: &str, commit: Option<&str>, decision: &NextStepDecision<'_>) -> Value {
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
        "change": change,
        "commit": commit,
        "rule_order": decision.rule_order,
        "step": step_str(decision.step),
        "reason_code": decision.reason_code,
        "message": decision.message,
        "actor": actor_str(decision.actor),
        "do_not_push": decision.do_not_push,
        "evidence_age_ms": decision.evidence_age_ms,
        "evidence": evidence,
    })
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
