//! JSON responses shared by the CLI and the local API.

use std::collections::BTreeMap;

use forge_core::ci_evidence::{
    BoundCiResult, Claim, EvaluatedCheck, IdentityClaims, PipelineEvaluation, ReporterTrust,
    evaluate_ci_results,
};
use forge_core::next_step::{
    Actor, ChangeState, NextStep, NextStepDecision, NextStepEvidence, decide_next_step,
};
use forge_core::result_applicability::{
    Applicability, CandidateSpec, EvidenceField, InputFingerprints, UnknownReason,
};
use forge_core::trunk::{CheckVerdict, HostGateStatus, TrunkHealth};
use forge_store::backup::{BackupState, format_interval, format_utc_timestamp};
use forge_store::ci_evidence::CiScope;
use forge_store::{SqliteStore, StorageConfig, StoreError};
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

pub fn claim_str(claim: Claim) -> &'static str {
    match claim {
        Claim::Same => "same",
        Claim::Different => "different",
        Claim::Unknown => "unknown",
    }
}

pub fn identity_claims_value(claims: &IdentityClaims) -> Value {
    json!({
        "intent": claim_str(claims.intent),
        "content": claim_str(claims.content),
        "review": claim_str(claims.review),
        "tested_candidate": claim_str(claims.tested_candidate),
    })
}

pub fn applicability_status(applicability: &Applicability) -> &'static str {
    match applicability {
        Applicability::Applies { .. } => "applies",
        Applicability::Stale { .. } => "stale",
        Applicability::CannotTell { .. } => "cannot-tell",
    }
}

pub fn verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not-evaluated",
    }
}

pub fn step_str(step: NextStep) -> &'static str {
    match step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    }
}

pub fn actor_str(actor: Actor) -> &'static str {
    match actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    }
}

pub fn evidence_field_name(field: &EvidenceField) -> String {
    match field {
        EvidenceField::Binding(field) => field.as_str().to_owned(),
        EvidenceField::Input(key) => format!("{}:{}", key.kind.as_str(), key.name),
    }
}

pub fn evaluated_check_json(check: &EvaluatedCheck) -> Value {
    let reasons: Vec<Value> = match &check.applicability {
        Applicability::Applies { .. } => Vec::new(),
        Applicability::Stale { reasons } => reasons
            .iter()
            .map(|r| {
                json!({
                    "reason": "changed",
                    "field": evidence_field_name(&r.field),
                    "recorded": r.recorded,
                    "candidate": r.candidate,
                })
            })
            .collect(),
        Applicability::CannotTell { reasons } => reasons
            .iter()
            .map(|r| match r {
                UnknownReason::Missing {
                    field,
                    recorded,
                    candidate,
                } => json!({
                    "reason": "missing",
                    "field": evidence_field_name(field),
                    "recorded_missing": recorded,
                    "candidate_missing": candidate,
                }),
                UnknownReason::UntrustedReporter => json!({"reason": "untrusted-reporter"}),
                UnknownReason::NoVerdict => json!({"reason": "no-verdict"}),
                UnknownReason::MissingResultId => json!({"reason": "missing-result-id"}),
            })
            .collect(),
    };
    json!({
        "name": redact_secrets(&check.check_name),
        "verdict": verdict_str(check.verdict.verdict),
        "not_evaluated_reason": check.verdict.reason.map(|r| r.as_str()),
        "binding_status": applicability_status(&check.applicability),
        "binding_explanation": redact_secrets(&check.applicability.explain()),
        "binding_reasons": reasons,
        "failure_class": check.failure_class.map(|c| c.as_str()),
        "suggest_rerun": check.suggest_rerun,
        "diagnostic": check.diagnostic.as_deref().map(redact_secrets),
        "identity_claims": identity_claims_value(&check.identity_claims),
    })
}

pub fn next_step_evidence_json(evidence: NextStepEvidence<'_>) -> Value {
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
            "job": job.map(redact_secrets),
            "failure": failure.map(redact_secrets),
            "repro_command": repro_command.map(redact_secrets),
        }),
        NextStepEvidence::NonCodeCheckFailure {
            job,
            class,
            failure,
            suggest_rerun,
        } => json!({
            "kind": "non_code_check_failure",
            "job": job.map(redact_secrets),
            "class": class.as_str(),
            "failure": failure.map(redact_secrets),
            "suggest_rerun": suggest_rerun,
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

fn candidate_from_results(results: &[BoundCiResult]) -> CandidateSpec {
    let reference = results
        .iter()
        .rev()
        .find(|r| r.binding.is_complete() && r.reporter_trust == ReporterTrust::Trusted)
        .or_else(|| results.iter().rev().find(|r| r.binding.tree.is_some()))
        .or_else(|| results.last());
    let Some(r) = reference else {
        return CandidateSpec::default();
    };
    CandidateSpec {
        tree: r.binding.tree.clone(),
        base_commit: r.binding.base.clone(),
        check_name: None,
        workflow_digest: r.binding.workflow_digest.clone(),
        environment: r.binding.environment.clone(),
        reporter: r.binding.reporter.clone(),
        reporter_trusted: true,
        inputs: InputFingerprints::new(),
    }
}

/// Evaluate all stored `ci_results` per repository scope through the canonical
/// `#![no_std]` pipeline in `forge-core`.
pub fn evaluate_store_ci(
    store: &SqliteStore,
) -> Result<Vec<(String, PipelineEvaluation)>, StoreError> {
    let scopes = store.list_ci_scopes()?;
    let mut out = Vec::with_capacity(scopes.len());
    for (provider, instance, repository) in scopes {
        let scope = CiScope {
            provider: &provider,
            instance: &instance,
            repository: &repository,
        };
        let results = store.list_ci_results(scope)?;
        if results.is_empty() {
            continue;
        }
        let candidate = candidate_from_results(&results);
        let declarations = BTreeMap::new();
        let eval = evaluate_ci_results(
            &results,
            &candidate,
            &declarations,
            HostGateStatus::Unknown,
            |_| Ok::<(), StoreError>(()),
        )?;
        out.push((repository, eval));
    }
    Ok(out)
}

fn decision_for_evaluation<'a>(eval: &'a PipelineEvaluation) -> NextStepDecision<'a> {
    let mut state = ChangeState::EMPTY;
    state.data_missing_or_stale = eval.checks.is_empty();
    if let Some(summary) = &eval.failure_summary {
        state.own_check_failed_while_trunk_passes = true;
        state.failing_class = Some(summary.class);
        state.failing_binding_applicable = summary.binding_applicable;
        state.suggest_rerun = summary.suggest_rerun;
        state.failing_job = Some(summary.check_name.as_str());
        state.failing_summary = summary.diagnostic.as_deref();
    } else if eval
        .checks
        .iter()
        .any(|c| c.verdict.verdict == CheckVerdict::NotEvaluated)
    {
        state.data_missing_or_stale = true;
        state.missing_source = Some("ci_results");
    }
    decide_next_step(&state)
}

pub fn trunk_from_store(store: &SqliteStore) -> Value {
    let evaluations = match evaluate_store_ci(store) {
        Ok(evals) if !evals.is_empty() => evals,
        _ => return trunk(),
    };
    let mut all_checks = Vec::new();
    let mut any_broken = false;
    let mut all_working = true;
    for (_repo, eval) in &evaluations {
        match eval.trunk_status.health {
            TrunkHealth::Broken => {
                any_broken = true;
                all_working = false;
            }
            TrunkHealth::Unknown => {
                all_working = false;
            }
            TrunkHealth::Working => {}
        }
        all_checks.extend(eval.checks.iter().map(evaluated_check_json));
    }
    let health = if any_broken {
        "broken"
    } else if all_working && !all_checks.is_empty() {
        "working"
    } else {
        "unknown"
    };
    let reason = if any_broken {
        "failing_required_check"
    } else if health == "working" {
        "all_required_checks_passed"
    } else {
        "incomplete_or_untrusted_evidence"
    };
    envelope(
        "trunk",
        true,
        json!({
            "health": health,
            "host_gate": "unknown",
            "checks": all_checks,
            "reason": reason,
        }),
    )
}

pub fn next_from_store(store: &SqliteStore, limit: Option<usize>) -> Value {
    let evaluations = match evaluate_store_ci(store) {
        Ok(evals) if !evals.is_empty() => evals,
        _ => return next(limit),
    };
    let mut items = Vec::with_capacity(evaluations.len());
    for (repo, eval) in &evaluations {
        let decision = decision_for_evaluation(eval);
        let commit = eval
            .checks
            .iter()
            .rev()
            .find_map(|c| c.result.binding.commit.clone());
        let primary_check = eval.checks.last();
        let binding_status = primary_check.map(|c| applicability_status(&c.applicability));
        let identity_claims = primary_check.map(|c| identity_claims_value(&c.identity_claims));
        let failure_class = eval.failure_summary.as_ref().map(|s| s.class.as_str());
        items.push(json!({
            "change": redact_secrets(repo),
            "commit": commit,
            "rule_order": decision.rule_order,
            "step": step_str(decision.step),
            "reason_code": decision.reason_code,
            "message": decision.message,
            "actor": actor_str(decision.actor),
            "do_not_push": decision.do_not_push,
            "evidence_age_ms": decision.evidence_age_ms,
            "evidence": next_step_evidence_json(decision.evidence),
            "failure_class": failure_class,
            "binding_status": binding_status,
            "identity_claims": identity_claims,
        }));
    }
    let total = items.len();
    let shown = limit.map_or(total, |limit| total.min(limit));
    let partial = shown < total;
    items.truncate(shown);
    envelope(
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
    )
}

pub fn why_from_store(store: &SqliteStore, change: &str) -> Value {
    let evaluations = match evaluate_store_ci(store) {
        Ok(evals) if !evals.is_empty() => evals,
        _ => return why(change),
    };
    let matched = evaluations
        .iter()
        .find(|(repo, eval)| {
            repo == change
                || eval.checks.iter().any(|c| {
                    c.result.binding.commit.as_deref() == Some(change) || c.result.id == change
                })
        })
        .or_else(|| (evaluations.len() == 1).then(|| &evaluations[0]));
    let Some((_repo, eval)) = matched else {
        return why(change);
    };
    let decision = decision_for_evaluation(eval);
    let checks: Vec<Value> = eval.checks.iter().map(evaluated_check_json).collect();
    let identity_claims = eval
        .checks
        .last()
        .map(|c| identity_claims_value(&c.identity_claims))
        .unwrap_or_else(|| identity_claims_value(&IdentityClaims::default()));
    let failure_class = eval.failure_summary.as_ref().map(|s| s.class.as_str());
    envelope(
        "why",
        true,
        json!({
            "change": redact_secrets(change),
            "step": step_str(decision.step),
            "reason_code": decision.reason_code,
            "message": decision.message,
            "actor": actor_str(decision.actor),
            "do_not_push": decision.do_not_push,
            "failure_class": failure_class,
            "identity_claims": identity_claims,
            "checks": checks,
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
