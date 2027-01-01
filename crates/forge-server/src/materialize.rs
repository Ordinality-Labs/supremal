//! Materializes derived views from SQLite observations using `forge-core` domain engines
//! and queries live store-backed views for CLI, HTTP API, MCP, and web surfaces.

use std::collections::BTreeMap;

use forge_connect::model::{CheckEntry, ProposalRecord, TrunkTip, parse_rfc3339_ms};
use forge_core::incident::{
    IncidentThresholds, parse_failure_signature, should_close_incident, should_open_incident,
};
use forge_core::next_step::{Actor, ChangeState, NextStep, decide_next_step};
use forge_core::packet::redact_secrets;
use forge_core::report::{
    CONCURRENT_WAIT_CAVEAT, DEFAULT_DATA_LIMITS, WaitingBreakdown, build_landing_report,
    summarize_sorted,
};
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, HostGateStatus, NotEvaluatedReason, ObservedConclusion,
    ObservedRun, TrunkHealth, VerdictBasis, VerdictDecision, classify_trunk, judge_check,
};
use forge_core::why::{
    ChangeEvidence, RevisionFact, RevisionObservation, TimelineEntry, TimelineKind, explain_change,
};
use forge_store::{
    DerivedRecord, Observation, ObservationInput, RecordKind, SqliteStore, StoreError, ViewMeta,
    sha256_hex,
};
use serde_json::{Value, json};

use crate::views;
use crate::why::render_change_json;

/// Current version of the derived view projection schema.
pub const VIEW_VERSION: u32 = 1;

/// Build a redacted `ObservationInput` from a live [`TrunkTip`] poll result.
pub fn trunk_tip_observation(
    provider: &str,
    instance: &str,
    account: &str,
    repository: &str,
    tip: &TrunkTip,
    observed_at_ms: i64,
) -> ObservationInput {
    let occurred_at_ms = tip
        .committed_at
        .as_deref()
        .and_then(parse_rfc3339_ms)
        .unwrap_or(observed_at_ms);
    let checks: Vec<Value> = tip.checks.iter().map(serialize_check).collect();
    let payload_value = json!({
        "kind": "trunk_tip",
        "repository": redact_secrets(repository),
        "branch": redact_secrets(&tip.branch),
        "commit_oid": redact_secrets(&tip.oid),
        "committed_at_ms": occurred_at_ms,
        "checks_complete": tip.checks_complete,
        "checks": checks,
    });
    let payload = payload_value.to_string();
    let payload_digest = sha256_hex(payload.as_bytes());
    ObservationInput {
        provider: provider.to_owned(),
        instance: instance.to_owned(),
        account: account.to_owned(),
        native_id: format!("trunk:{repository}:{}", tip.branch),
        observed_at_ms,
        occurred_at_ms,
        payload_digest,
        payload,
    }
}

/// Build a redacted `ObservationInput` from a live [`ProposalRecord`] poll result.
pub fn proposal_observation(
    provider: &str,
    instance: &str,
    account: &str,
    repository: &str,
    proposal: &ProposalRecord,
    observed_at_ms: i64,
) -> ObservationInput {
    let occurred_at_ms = parse_rfc3339_ms(&proposal.updated_at).unwrap_or(observed_at_ms);
    let checks: Vec<Value> = proposal.checks.iter().map(serialize_check).collect();
    let payload_value = json!({
        "kind": "proposal",
        "repository": redact_secrets(repository),
        "provider_id": redact_secrets(&proposal.provider_id),
        "number": proposal.number,
        "title": redact_secrets(&proposal.title),
        "state": proposal.state.to_ascii_lowercase(),
        "url": redact_secrets(&proposal.url),
        "head_oid": proposal.head_oid.as_deref().map(redact_secrets),
        "base_ref": redact_secrets(&proposal.base_ref),
        "updated_at_ms": occurred_at_ms,
        "checks_complete": proposal.checks_complete,
        "checks": checks,
    });
    let payload = payload_value.to_string();
    let payload_digest = sha256_hex(payload.as_bytes());
    ObservationInput {
        provider: provider.to_owned(),
        instance: instance.to_owned(),
        account: account.to_owned(),
        native_id: format!("proposal:{repository}#{}", proposal.number),
        observed_at_ms,
        occurred_at_ms,
        payload_digest,
        payload,
    }
}

fn serialize_check(check: &CheckEntry) -> Value {
    json!({
        "name": redact_secrets(&check.name),
        "title": check.title.as_deref().map(redact_secrets),
        "status": check.status.as_deref().map(redact_secrets),
        "conclusion": check.conclusion.as_deref().map(redact_secrets),
        "started_at_ms": check.started_at.as_deref().and_then(parse_rfc3339_ms),
        "completed_at_ms": check.completed_at.as_deref().and_then(parse_rfc3339_ms),
        "trusted_reporter": true,
    })
}

/// Rebuild all derived view tables in `store` from the append-only observation log.
pub fn materialize_views(store: &mut SqliteStore) -> Result<ViewMeta, StoreError> {
    store.rebuild_views(VIEW_VERSION, project_observation)
}

/// Project one observation log entry into derived view records.
pub fn project_observation(obs: &Observation) -> Vec<DerivedRecord> {
    let Ok(payload) = serde_json::from_str::<Value>(&obs.payload) else {
        return Vec::new();
    };
    match payload.get("kind").and_then(Value::as_str) {
        Some("trunk_tip") => project_trunk_tip(obs, &payload),
        Some("proposal") => project_proposal(obs, &payload),
        Some("incident") => project_explicit_incident(obs, &payload),
        _ => Vec::new(),
    }
}

fn project_trunk_tip(obs: &Observation, payload: &Value) -> Vec<DerivedRecord> {
    let repository = payload
        .get("repository")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let branch = payload
        .get("branch")
        .and_then(Value::as_str)
        .unwrap_or("main");
    let commit_oid = payload
        .get("commit_oid")
        .and_then(Value::as_str)
        .unwrap_or("");
    let checks_raw = payload
        .get("checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut records = Vec::new();
    let mut decisions = Vec::new();
    let mut judged_checks = Vec::new();

    for check in &checks_raw {
        let name = check
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let conclusion_str = check.get("conclusion").and_then(Value::as_str);
        let status_str = check.get("status").and_then(Value::as_str);
        let trusted = check
            .get("trusted_reporter")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let decision = judge_observed_check(conclusion_str, status_str, trusted);
        decisions.push(decision);

        let verdict_str = check_verdict_str(decision.verdict);
        let basis_str = verdict_basis_str(decision.basis);
        let reason_str = decision.reason.map(not_evaluated_reason_str);
        let check_age = check
            .get("completed_at_ms")
            .or_else(|| check.get("started_at_ms"))
            .and_then(Value::as_i64)
            .unwrap_or(obs.observed_at_ms);

        let check_json = json!({
            "name": name,
            "verdict": verdict_str,
            "basis": basis_str,
            "reason": reason_str,
            "conclusion": conclusion_str,
            "status": status_str,
            "commit": commit_oid,
            "repository": repository,
            "account": obs.account,
            "age": check_age,
        });
        judged_checks.push(check_json.clone());

        records.push(DerivedRecord {
            kind: RecordKind::Verdict,
            id: format!("{repository}:{name}"),
            source_seq: obs.seq,
            payload: check_json.to_string(),
        });

        let incident_id = format!("trunk:{repository}:{name}");
        if decision.verdict == CheckVerdict::Fail
            && should_open_incident(true, 1, false, IncidentThresholds::DEFAULT)
        {
            let diag = check
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or("check failed on trunk");
            let sig = parse_failure_signature(name, diag);
            records.push(DerivedRecord {
                kind: RecordKind::Incident,
                id: incident_id.clone(),
                source_seq: obs.seq,
                payload: json!({
                    "id": incident_id,
                    "check": name,
                    "status": "open",
                    "repository": repository,
                    "account": obs.account,
                    "culprit_landing": commit_oid,
                    "batch": Value::Null,
                    "batch_ran_check": Value::Null,
                    "repairing_change": Value::Null,
                    "signature_kind": sig.kind,
                    "signature_subject": sig.subject,
                    "reason": format!("{} failed on trunk commit {}", name, short_oid(commit_oid)),
                    "age": obs.occurred_at_ms,
                })
                .to_string(),
            });
        } else if should_close_incident(decision.verdict) {
            records.push(DerivedRecord {
                kind: RecordKind::Incident,
                id: incident_id.clone(),
                source_seq: obs.seq,
                payload: json!({
                    "id": incident_id,
                    "check": name,
                    "status": "resolved",
                    "repository": repository,
                    "account": obs.account,
                    "culprit_landing": commit_oid,
                    "batch": Value::Null,
                    "batch_ran_check": Value::Null,
                    "repairing_change": Value::Null,
                    "reason": format!("{} passed on trunk commit {}", name, short_oid(commit_oid)),
                    "age": obs.occurred_at_ms,
                })
                .to_string(),
            });
        }
    }

    let host_gate = infer_host_gate(&decisions);
    let trunk_status = classify_trunk(&decisions, host_gate);
    let passed = decisions
        .iter()
        .filter(|d| d.verdict == CheckVerdict::Pass)
        .count();
    let failed = decisions
        .iter()
        .filter(|d| d.verdict == CheckVerdict::Fail)
        .count();
    let not_evaluated = decisions
        .iter()
        .filter(|d| d.verdict == CheckVerdict::NotEvaluated)
        .count();

    records.push(DerivedRecord {
        kind: RecordKind::Repository,
        id: repository.to_owned(),
        source_seq: obs.seq,
        payload: json!({
            "repository": repository,
            "provider": obs.provider,
            "instance": obs.instance,
            "account": obs.account,
            "branch": branch,
            "commit": commit_oid,
            "health": trunk_health_str(trunk_status.health),
            "host_gate": host_gate_str(trunk_status.host_gate),
            "passed": passed,
            "failed": failed,
            "not_evaluated": not_evaluated,
            "checks_complete": payload.get("checks_complete").and_then(Value::as_bool).unwrap_or(true),
            "checks": judged_checks,
            "age": obs.observed_at_ms,
            "committed_at_ms": obs.occurred_at_ms,
        })
        .to_string(),
    });

    records
}

fn project_proposal(obs: &Observation, payload: &Value) -> Vec<DerivedRecord> {
    let repository = payload
        .get("repository")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let number = payload.get("number").and_then(Value::as_u64).unwrap_or(0);
    let change_id = if number > 0 {
        format!("{repository}#{number}")
    } else {
        obs.native_id.clone()
    };
    let state = payload
        .get("state")
        .and_then(Value::as_str)
        .unwrap_or("open")
        .to_ascii_lowercase();
    let title = payload.get("title").and_then(Value::as_str).unwrap_or("");
    let url = payload.get("url").and_then(Value::as_str).unwrap_or("");
    let head_oid = payload.get("head_oid").and_then(Value::as_str);
    let base_ref = payload
        .get("base_ref")
        .and_then(Value::as_str)
        .unwrap_or("main");
    let checks_raw = payload
        .get("checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let judged_checks: Vec<Value> = checks_raw
        .iter()
        .map(|check| {
            let name = check
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let conclusion = check.get("conclusion").and_then(Value::as_str);
            let status = check.get("status").and_then(Value::as_str);
            let trusted = check
                .get("trusted_reporter")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let decision = judge_observed_check(conclusion, status, trusted);
            json!({
                "name": name,
                "verdict": check_verdict_str(decision.verdict),
                "conclusion": conclusion,
                "status": status,
                "title": check.get("title").and_then(Value::as_str),
            })
        })
        .collect();

    let opened_ms = payload
        .get("created_at_ms")
        .and_then(Value::as_i64)
        .unwrap_or(obs.occurred_at_ms);
    let merged_at_ms = payload.get("merged_at_ms").and_then(Value::as_i64);
    let closed_at_ms = payload.get("closed_at_ms").and_then(Value::as_i64);

    let change_payload = json!({
        "id": change_id,
        "number": number,
        "repository": repository,
        "account": obs.account,
        "title": title,
        "state": state,
        "url": url,
        "head_oid": head_oid,
        "base_ref": base_ref,
        "checks": judged_checks,
        "checks_complete": payload.get("checks_complete").and_then(Value::as_bool).unwrap_or(true),
        "conflicts_with_trunk": payload.get("conflicts_with_trunk").and_then(Value::as_bool).unwrap_or(false),
        "queued": payload.get("queued").and_then(Value::as_bool).unwrap_or(false),
        "queue_position": payload.get("queue_position").and_then(Value::as_u64),
        "needs_decision": payload.get("needs_decision").and_then(Value::as_bool).unwrap_or(false),
        "repairs_open_incident": payload.get("repairs_open_incident").and_then(Value::as_bool).unwrap_or(false),
        "opened_ms": opened_ms,
        "updated_at_ms": obs.occurred_at_ms,
        "observed_at_ms": obs.observed_at_ms,
        "merged_at_ms": merged_at_ms,
        "closed_at_ms": closed_at_ms,
    });

    let landing_payload = json!({
        "id": change_id,
        "state": state,
        "opened_ms": opened_ms,
        "updated_at_ms": obs.occurred_at_ms,
        "merged_at_ms": merged_at_ms,
        "closed_at_ms": closed_at_ms,
        "broken_trunk_secs": payload.get("broken_trunk_secs").and_then(Value::as_u64).unwrap_or(0),
        "queue_secs": payload.get("queue_secs").and_then(Value::as_u64).unwrap_or(0),
        "ci_secs": payload.get("ci_secs").and_then(Value::as_u64).unwrap_or(0),
        "repair_secs": payload.get("repair_secs").and_then(Value::as_u64).unwrap_or(0),
        "review_secs": payload.get("review_secs").and_then(Value::as_u64).unwrap_or(0),
    });

    vec![
        DerivedRecord {
            kind: RecordKind::Change,
            id: change_id.clone(),
            source_seq: obs.seq,
            payload: change_payload.to_string(),
        },
        DerivedRecord {
            kind: RecordKind::Landing,
            id: change_id,
            source_seq: obs.seq,
            payload: landing_payload.to_string(),
        },
    ]
}

fn project_explicit_incident(obs: &Observation, payload: &Value) -> Vec<DerivedRecord> {
    let id = payload
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&obs.native_id);
    vec![DerivedRecord {
        kind: RecordKind::Incident,
        id: id.to_owned(),
        source_seq: obs.seq,
        payload: payload.to_string(),
    }]
}

/// Query the live store-backed `trunk` view.
pub fn trunk_from_store(store: &SqliteStore) -> Result<Value, StoreError> {
    let repos = store.list_view_records(RecordKind::Repository)?;
    if repos.is_empty() {
        return Ok(views::trunk());
    }

    let checkpoint = store.load_service_checkpoint()?;
    let (data_status, missing_sources) = checkpoint_data_status(checkpoint.as_ref());

    // Prefer the most recently observed repository record as the primary summary.
    let parsed_repos: Vec<Value> = repos
        .iter()
        .filter_map(|r| serde_json::from_str::<Value>(&r.payload).ok())
        .collect();
    let primary = parsed_repos
        .iter()
        .max_by_key(|r| r.get("age").and_then(Value::as_i64).unwrap_or(0));

    let Some(primary) = primary else {
        return Ok(views::trunk());
    };

    let verdicts = store.list_view_records(RecordKind::Verdict)?;
    let checks: Vec<Value> = verdicts
        .iter()
        .filter_map(|v| serde_json::from_str::<Value>(&v.payload).ok())
        .collect();

    let health = primary
        .get("health")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let host_gate = primary
        .get("host_gate")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let reason = match health {
        "working" => "all_checks_passed",
        "broken" => "trunk_check_failed",
        _ => "checks_incomplete_or_not_evaluated",
    };

    Ok(views::envelope(
        "trunk",
        true,
        json!({
            "health": health,
            "host_gate": host_gate,
            "repository": primary.get("repository").cloned().unwrap_or(Value::Null),
            "branch": primary.get("branch").cloned().unwrap_or(Value::Null),
            "commit": primary.get("commit").cloned().unwrap_or(Value::Null),
            "passed": primary.get("passed").and_then(Value::as_u64).unwrap_or(0),
            "failed": primary.get("failed").and_then(Value::as_u64).unwrap_or(0),
            "not_evaluated": primary.get("not_evaluated").and_then(Value::as_u64).unwrap_or(0),
            "age": primary.get("age").cloned().unwrap_or(Value::Null),
            "checks": checks,
            "reason": reason,
            "data_status": data_status,
            "missing_sources": missing_sources,
        }),
    ))
}

/// Query the live store-backed `next` view using `forge_core::next_step::decide_next_step`.
pub fn next_from_store(
    store: &SqliteStore,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Result<Value, StoreError> {
    let change_records = store.list_view_records(RecordKind::Change)?;
    if change_records.is_empty() {
        return Ok(views::next(limit));
    }

    let checkpoint = store.load_service_checkpoint()?;
    let is_stale = checkpoint
        .as_ref()
        .is_some_and(|cp| matches!(cp.status.as_str(), "offline" | "rate_limited"));

    let trunk_verdicts = load_trunk_verdict_map(store)?;
    let open_incidents = load_open_incidents(store)?;

    let mut items: Vec<(String, Value)> = Vec::new();
    for rec in &change_records {
        let Ok(change) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        let state = change
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open");
        if state != "open" {
            continue;
        }
        let repo = change
            .get("repository")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let account = change
            .get("account")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let number = change.get("number").and_then(Value::as_u64).unwrap_or(0);
        let display_change = if number > 0 {
            format!("#{number}")
        } else {
            rec.id.clone()
        };

        let matching_incident = open_incidents
            .iter()
            .find(|inc| inc.get("repository").and_then(Value::as_str) == Some(repo));
        let incident_open = matching_incident.is_some();
        let incident_id = matching_incident.and_then(|inc| inc.get("id").and_then(Value::as_str));

        let failing_own_check = find_own_failing_check(&change, repo, &trunk_verdicts);
        let conflicts_with_trunk = change
            .get("conflicts_with_trunk")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let repairs_open_incident = change
            .get("repairs_open_incident")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let needs_decision = change
            .get("needs_decision")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let queued = change
            .get("queued")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let queue_position = change
            .get("queue_position")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        let checks_complete = change
            .get("checks_complete")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let decision = decide_next_step(&ChangeState {
            data_missing_or_stale: is_stale || !checks_complete,
            missing_source: if is_stale { Some("connector") } else { None },
            own_check_failed_while_trunk_passes: failing_own_check.is_some(),
            failing_job: failing_own_check.as_deref(),
            conflicts_with_trunk,
            incident_open,
            repairs_open_incident,
            incident_id,
            needs_decision,
            queued,
            queue_position,
            ..ChangeState::EMPTY
        });

        let sort_key = format!("{:02}:{}", decision.rule_order, rec.id);
        let item = json!({
            "id": rec.id,
            "change": display_change,
            "number": number,
            "repository": repo,
            "account": account,
            "title": change.get("title").and_then(Value::as_str).unwrap_or(""),
            "url": change.get("url").and_then(Value::as_str).unwrap_or(""),
            "step": next_step_str(decision.step),
            "reason_code": decision.reason_code,
            "reason": decision.message,
            "actor": actor_str(decision.actor),
            "do_not_push": decision.do_not_push,
            "age": change.get("updated_at_ms").cloned().unwrap_or(Value::Null),
        });
        items.push((sort_key, item));
    }

    items.sort_by(|a, b| a.0.cmp(&b.0));
    let total = items.len();
    let filtered: Vec<(String, Value)> = items
        .into_iter()
        .filter(|(key, _)| cursor.is_none_or(|c| key.as_str() > c))
        .collect();
    let has_more = limit.is_some_and(|l| filtered.len() > l);
    let page_items: Vec<(String, Value)> = match limit {
        Some(l) => filtered.into_iter().take(l).collect(),
        None => filtered,
    };
    let next_cursor = has_more.then(|| encode_hex(&page_items.last().expect("nonempty").0));
    let shown = page_items.len();
    let partial = shown < total;

    Ok(views::envelope(
        "next",
        !partial,
        json!({
            "items": page_items.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            "total": total,
            "shown": shown,
            "partial": partial,
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    ))
}

/// Query the live store-backed `why` view for a specific change identifier.
pub fn why_from_store(store: &SqliteStore, change_query: &str) -> Result<Value, StoreError> {
    let change_records = store.list_view_records(RecordKind::Change)?;
    let normalized = change_query.trim().trim_start_matches('#');
    let matched = change_records.iter().find_map(|rec| {
        let val = serde_json::from_str::<Value>(&rec.payload).ok()?;
        let num_match = val
            .get("number")
            .and_then(Value::as_u64)
            .is_some_and(|n| n.to_string() == normalized);
        let id_match = rec.id.eq_ignore_ascii_case(change_query.trim())
            || rec.id.eq_ignore_ascii_case(normalized);
        (num_match || id_match).then_some((rec, val))
    });

    let Some((rec, change)) = matched else {
        return Ok(views::why(change_query));
    };

    let repo = change
        .get("repository")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let head_oid = change
        .get("head_oid")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let opened_ms = change
        .get("opened_ms")
        .and_then(Value::as_i64)
        .map(|v| v.max(0).cast_unsigned());
    let updated_ms = change
        .get("updated_at_ms")
        .and_then(Value::as_i64)
        .unwrap_or(0)
        .max(0)
        .cast_unsigned();
    let landed_ms = change
        .get("merged_at_ms")
        .and_then(Value::as_i64)
        .map(|v| v.max(0).cast_unsigned());
    let host_url = change
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| !u.is_empty())
        .map(str::to_owned);

    let trunk_verdicts = load_trunk_verdict_map(store)?;
    let open_incidents = load_open_incidents(store)?;
    let incident_open = open_incidents
        .iter()
        .any(|inc| inc.get("repository").and_then(Value::as_str) == Some(repo));

    let mut timeline = Vec::new();
    timeline.push(TimelineEntry {
        timestamp_ms: opened_ms.unwrap_or(updated_ms),
        sequence: 1,
        kind: TimelineKind::Revision,
        title: format!("Revision {}", short_oid(&head_oid)),
        detail: change
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned(),
        revision_oid: Some(head_oid.clone()),
        is_old_revision: false,
        url: host_url.clone(),
    });

    let checks = change
        .get("checks")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let mut check_names: Vec<(String, bool, Option<bool>)> = Vec::new();
    for (idx, check) in checks.iter().enumerate() {
        let name = check
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let verdict = check
            .get("verdict")
            .and_then(Value::as_str)
            .unwrap_or("not_evaluated");
        let failed = verdict == "fail";
        let trunk_passes = trunk_verdicts
            .get(&(repo.to_owned(), name.clone()))
            .map(|v| *v == CheckVerdict::Pass);
        timeline.push(TimelineEntry {
            timestamp_ms: updated_ms,
            sequence: (idx as u64) + 2,
            kind: TimelineKind::Check,
            title: format!("{name}: {verdict}"),
            detail: check
                .get("conclusion")
                .and_then(Value::as_str)
                .unwrap_or(verdict)
                .to_owned(),
            revision_oid: Some(head_oid.clone()),
            is_old_revision: false,
            url: None,
        });
        check_names.push((name, failed, trunk_passes));
    }

    let observations: Vec<RevisionObservation<'_>> = check_names
        .iter()
        .enumerate()
        .map(|(idx, (name, failed, trunk_passes))| RevisionObservation {
            oid: &head_oid,
            timestamp_ms: updated_ms,
            sequence: (idx as u64) + 2,
            fact: RevisionFact::Check {
                name: name.as_str(),
                failed: *failed,
                trunk_passes: *trunk_passes,
            },
        })
        .collect();

    let explanation = explain_change(ChangeEvidence {
        change_id: rec.id.clone(),
        as_of_ms: updated_ms.max(opened_ms.unwrap_or(0)),
        opened_ms,
        landed_ms,
        first_green_ms: None,
        incident_open,
        stale: false,
        observations,
        spans: Vec::new(),
        host_url,
        timeline,
    });

    let rendered = render_change_json(&explanation);
    let mut parsed: Value = serde_json::from_str(&rendered).expect("valid why JSON");
    parsed["data"]["change"] = json!(redact_secrets(change_query));
    Ok(parsed)
}

/// Query the live store-backed `incidents` view.
pub fn incidents_from_store(
    store: &SqliteStore,
    limit: Option<usize>,
    cursor: Option<&str>,
) -> Result<Value, StoreError> {
    let records = store.list_view_records(RecordKind::Incident)?;
    if records.is_empty() {
        return Ok(views::incidents());
    }

    let mut all_items: Vec<(String, Value)> = Vec::new();
    let mut open_incidents: Vec<Value> = Vec::new();

    for rec in &records {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        if val.get("status").and_then(Value::as_str) == Some("open") {
            open_incidents.push(val.clone());
        }
        all_items.push((rec.id.clone(), val));
    }

    all_items.sort_by(|a, b| a.0.cmp(&b.0));
    let filtered: Vec<(String, Value)> = all_items
        .into_iter()
        .filter(|(key, _)| cursor.is_none_or(|c| key.as_str() > c))
        .collect();
    let has_more = limit.is_some_and(|l| filtered.len() > l);
    let page_items: Vec<(String, Value)> = match limit {
        Some(l) => filtered.into_iter().take(l).collect(),
        None => filtered,
    };
    let next_cursor = has_more.then(|| encode_hex(&page_items.last().expect("nonempty").0));

    Ok(views::envelope(
        "incident",
        true,
        json!({
            "open_incidents": open_incidents,
            "items": page_items.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
            "next_cursor": next_cursor,
            "has_more": has_more,
        }),
    ))
}

/// Query the live store-backed `report landing` view using `forge_core::report`.
pub fn landing_report_from_store(store: &SqliteStore) -> Result<Value, StoreError> {
    let landings = store.list_view_records(RecordKind::Landing)?;
    if landings.is_empty() {
        return Ok(views::landing_report());
    }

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

    for rec in &landings {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        let state = val.get("state").and_then(Value::as_str).unwrap_or("open");
        let opened = val.get("opened_ms").and_then(Value::as_i64).unwrap_or(0);
        let updated = val
            .get("updated_at_ms")
            .and_then(Value::as_i64)
            .unwrap_or(opened);
        let merged = val.get("merged_at_ms").and_then(Value::as_i64);
        let closed = val.get("closed_at_ms").and_then(Value::as_i64);

        let duration_secs =
            |end_ms: i64| -> u64 { end_ms.saturating_sub(opened).max(0).cast_unsigned() / 1_000 };

        match state {
            "merged" => merged_secs.push(duration_secs(merged.unwrap_or(updated))),
            "closed" => abandoned_secs.push(duration_secs(closed.unwrap_or(updated))),
            _ => open_secs.push(duration_secs(updated)),
        }

        breakdown.broken_trunk_secs = breakdown.broken_trunk_secs.saturating_add(
            val.get("broken_trunk_secs")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        );
        breakdown.queue_secs = breakdown
            .queue_secs
            .saturating_add(val.get("queue_secs").and_then(Value::as_u64).unwrap_or(0));
        breakdown.ci_secs = breakdown
            .ci_secs
            .saturating_add(val.get("ci_secs").and_then(Value::as_u64).unwrap_or(0));
        breakdown.repair_secs = breakdown
            .repair_secs
            .saturating_add(val.get("repair_secs").and_then(Value::as_u64).unwrap_or(0));
        breakdown.review_secs = breakdown
            .review_secs
            .saturating_add(val.get("review_secs").and_then(Value::as_u64).unwrap_or(0));
    }

    merged_secs.sort_unstable();
    open_secs.sort_unstable();
    abandoned_secs.sort_unstable();

    let report = build_landing_report(
        summarize_sorted(&merged_secs),
        summarize_sorted(&open_secs),
        summarize_sorted(&abandoned_secs),
        breakdown,
    );

    let to_minutes = |secs: Option<u64>| secs.map(|s| (s as f64) / 60.0);

    Ok(views::envelope(
        "report landing",
        true,
        json!({
            "merged": {
                "count": report.merged.count,
                "median_minutes": to_minutes(report.merged.median_secs),
                "p90_minutes": to_minutes(report.merged.p90_secs),
            },
            "open": {
                "count": report.open.count,
                "median_minutes": to_minutes(report.open.median_secs),
                "p90_minutes": to_minutes(report.open.p90_secs),
            },
            "abandoned": {
                "count": report.abandoned.count,
                "median_minutes": to_minutes(report.abandoned.median_secs),
                "p90_minutes": to_minutes(report.abandoned.p90_secs),
            },
            "breakdown": {
                "broken_trunk_secs": report.breakdown.broken_trunk_secs,
                "queue_secs": report.breakdown.queue_secs,
                "ci_secs": report.breakdown.ci_secs,
                "repair_secs": report.breakdown.repair_secs,
                "review_secs": report.breakdown.review_secs,
            },
            "largest_cause": report.largest_cause.as_str(),
            "caveat": CONCURRENT_WAIT_CAVEAT,
            "data_limits": DEFAULT_DATA_LIMITS,
        }),
    ))
}

fn load_trunk_verdict_map(
    store: &SqliteStore,
) -> Result<BTreeMap<(String, String), CheckVerdict>, StoreError> {
    let mut map = BTreeMap::new();
    for rec in store.list_view_records(RecordKind::Verdict)? {
        let Ok(val) = serde_json::from_str::<Value>(&rec.payload) else {
            continue;
        };
        let Some(repo) = val.get("repository").and_then(Value::as_str) else {
            continue;
        };
        let Some(name) = val.get("name").and_then(Value::as_str) else {
            continue;
        };
        let verdict = match val.get("verdict").and_then(Value::as_str) {
            Some("pass") => CheckVerdict::Pass,
            Some("fail") => CheckVerdict::Fail,
            _ => CheckVerdict::NotEvaluated,
        };
        map.insert((repo.to_owned(), name.to_owned()), verdict);
    }
    Ok(map)
}

fn load_open_incidents(store: &SqliteStore) -> Result<Vec<Value>, StoreError> {
    Ok(store
        .list_view_records(RecordKind::Incident)?
        .into_iter()
        .filter_map(|rec| serde_json::from_str::<Value>(&rec.payload).ok())
        .filter(|val| val.get("status").and_then(Value::as_str) == Some("open"))
        .collect())
}

fn find_own_failing_check(
    change: &Value,
    repo: &str,
    trunk_verdicts: &BTreeMap<(String, String), CheckVerdict>,
) -> Option<String> {
    let checks = change.get("checks").and_then(Value::as_array)?;
    for check in checks {
        if check.get("verdict").and_then(Value::as_str) != Some("fail") {
            continue;
        }
        let name = check.get("name").and_then(Value::as_str)?;
        // Own check fails while trunk passes (or trunk has no failing verdict for it).
        let trunk_verdict = trunk_verdicts.get(&(repo.to_owned(), name.to_owned()));
        if trunk_verdict != Some(&CheckVerdict::Fail) {
            return Some(name.to_owned());
        }
    }
    None
}

fn checkpoint_data_status(
    checkpoint: Option<&forge_store::ServiceCheckpointRecord>,
) -> (&'static str, Vec<String>) {
    match checkpoint.map(|cp| cp.status.as_str()) {
        Some("offline") => (
            "offline",
            vec![
                checkpoint
                    .and_then(|cp| cp.last_error.clone())
                    .unwrap_or_else(|| "connector offline".to_owned()),
            ],
        ),
        Some("partial" | "rate_limited") => (
            "partial",
            vec![
                checkpoint
                    .and_then(|cp| cp.last_error.clone())
                    .unwrap_or_else(|| "connector rate-limited or partial".to_owned()),
            ],
        ),
        _ => ("ready", Vec::new()),
    }
}

fn judge_observed_check(
    conclusion: Option<&str>,
    status: Option<&str>,
    trusted_reporter: bool,
) -> VerdictDecision {
    let observed = conclusion.map(|raw| ObservedRun {
        conclusion: match raw.to_ascii_uppercase().as_str() {
            "SUCCESS" => ObservedConclusion::Success,
            "FAILURE" | "ERROR" | "ACTION_REQUIRED" | "STARTUP_FAILURE" => {
                ObservedConclusion::Failure
            }
            "SKIPPED" => ObservedConclusion::Skipped,
            "NEUTRAL" => ObservedConclusion::Neutral,
            "CANCELLED" | "CANCELED" => ObservedConclusion::Cancelled,
            "TIMED_OUT" => ObservedConclusion::TimedOut,
            _ => ObservedConclusion::Other,
        },
        trusted_reporter,
    });
    let observed = observed.or_else(|| {
        status.and_then(|s| match s.to_ascii_uppercase().as_str() {
            "SUCCESS" => Some(ObservedRun {
                conclusion: ObservedConclusion::Success,
                trusted_reporter,
            }),
            "FAILURE" | "ERROR" => Some(ObservedRun {
                conclusion: ObservedConclusion::Failure,
                trusted_reporter,
            }),
            _ => None,
        })
    });
    judge_check(&CheckJudgmentInput {
        observed,
        evaluated: None,
        previous_verdict: None,
        declares_inputs: false,
        inputs_unchanged: false,
        change_edits_checker: false,
    })
}

fn infer_host_gate(decisions: &[VerdictDecision]) -> HostGateStatus {
    if decisions.is_empty() {
        return HostGateStatus::Unknown;
    }
    if decisions.iter().any(|d| d.verdict == CheckVerdict::Fail) {
        HostGateStatus::Red
    } else if decisions.iter().all(|d| d.verdict == CheckVerdict::Pass) {
        HostGateStatus::Green
    } else {
        HostGateStatus::Unknown
    }
}

const fn check_verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

const fn verdict_basis_str(basis: VerdictBasis) -> &'static str {
    match basis {
        VerdictBasis::Observed => "observed",
        VerdictBasis::Evaluated => "evaluated",
        VerdictBasis::Carried => "carried",
        VerdictBasis::NotEvaluated => "not_evaluated",
    }
}

const fn not_evaluated_reason_str(reason: NotEvaluatedReason) -> &'static str {
    match reason {
        NotEvaluatedReason::Skipped => "skipped",
        NotEvaluatedReason::Neutral => "neutral",
        NotEvaluatedReason::Cancelled => "cancelled",
        NotEvaluatedReason::Absent => "absent",
        NotEvaluatedReason::TimedOut => "timed_out",
        NotEvaluatedReason::MemoryLimit => "memory_limit",
        NotEvaluatedReason::DiskLimit => "disk_limit",
        NotEvaluatedReason::ProcessLimit => "process_limit",
        NotEvaluatedReason::NetworkBlocked => "network_blocked",
        NotEvaluatedReason::SandboxUnavailable => "sandbox_unavailable",
        NotEvaluatedReason::CheckerModifiedByChange => "checker_modified_by_change",
        NotEvaluatedReason::UntrustedTool => "untrusted_tool",
        NotEvaluatedReason::InputsChanged => "inputs_changed",
        NotEvaluatedReason::UntrustedReporter => "untrusted_reporter",
        NotEvaluatedReason::UnknownConclusion => "unknown_conclusion",
    }
}

const fn trunk_health_str(health: TrunkHealth) -> &'static str {
    match health {
        TrunkHealth::Working => "working",
        TrunkHealth::Broken => "broken",
        TrunkHealth::Unknown => "unknown",
    }
}

const fn host_gate_str(gate: HostGateStatus) -> &'static str {
    match gate {
        HostGateStatus::Green => "green",
        HostGateStatus::Red => "red",
        HostGateStatus::Unknown => "unknown",
    }
}

const fn next_step_str(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

const fn actor_str(actor: Actor) -> &'static str {
    match actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    }
}

fn short_oid(oid: &str) -> &str {
    oid.get(..12).unwrap_or(oid)
}

fn encode_hex(key: &str) -> String {
    use std::fmt::Write as _;
    key.bytes().fold(String::new(), |mut encoded, byte| {
        write!(encoded, "{byte:02x}").expect("write to String");
        encoded
    })
}
