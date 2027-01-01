//! Deterministic, versioned view projector from the observation log to derived views.
//!
//! [`project_observation`] is a pure function of a single [`Observation`] so
//! incremental projection and full [`SqliteStore::rebuild_views`] produce
//! identical derived view rows without reading or mutating the action ledger.

use forge_core::packet::redact_secrets;
use forge_core::trunk::{
    CheckJudgmentInput, CheckVerdict, ObservedConclusion, ObservedRun, VerdictBasis, judge_check,
};
use forge_store::roles::RecordsStore;
use forge_store::{DerivedRecord, Observation, RecordKind, SqliteStore, StoreError, ViewMeta};
use serde_json::{Value, json};

/// Current derived view projector version.
///
/// Bumping this constant triggers an atomic [`SqliteStore::rebuild_views`] on
/// the next projection pass.
pub const VIEW_VERSION: u32 = 1;

/// Translate one observation log entry into its derived view records.
///
/// This function is pure and deterministic: replaying every observation in
/// ascending `seq` order through `SqliteStore::rebuild_views` yields the exact
/// same derived rows as incremental updates.
pub fn project_observation(obs: &Observation) -> Vec<DerivedRecord> {
    let Ok(payload) = serde_json::from_str::<Value>(&obs.payload) else {
        return Vec::new();
    };

    let (summary, raw) = match (payload.get("summary"), payload.get("raw_provider")) {
        (Some(summary), Some(raw)) if summary.is_object() => (summary, raw),
        (None, Some(raw)) if raw.is_object() => (&payload, raw),
        _ => (&payload, &payload),
    };

    let kind = summary
        .get("kind")
        .and_then(Value::as_str)
        .or_else(|| obs.native_id.split_once(':').map(|(k, _)| k))
        .unwrap_or("unknown");

    let provider_id = summary
        .get("provider_id")
        .and_then(Value::as_str)
        .or_else(|| raw.get("id").and_then(Value::as_str))
        .unwrap_or(obs.native_id.as_str());

    let repository = summary
        .get("repository")
        .and_then(Value::as_str)
        .or_else(|| {
            raw.get("repository")
                .and_then(|r| r.get("nameWithOwner"))
                .and_then(Value::as_str)
        })
        .or_else(|| raw.get("repository").and_then(Value::as_str))
        .map(redact_secrets);

    let mut records = Vec::new();

    if let Some(repo) = &repository {
        let repo_id = format!("{}:{}:{repo}", obs.provider, obs.instance);
        let repo_payload = json!({
            "provider": obs.provider,
            "instance": obs.instance,
            "account": obs.account,
            "repository": repo,
            "renamed_from": summary.get("renamed_from").and_then(Value::as_str).map(redact_secrets),
            "transferred_from": summary.get("transferred_from").and_then(Value::as_str).map(redact_secrets),
            "observed_at_ms": obs.observed_at_ms,
        });
        records.push(DerivedRecord {
            kind: RecordKind::Repository,
            id: repo_id,
            source_seq: obs.seq,
            payload: repo_payload.to_string(),
        });
    }

    match kind {
        "pull_request" | "merge_request" => {
            project_pull_request(
                obs,
                summary,
                raw,
                provider_id,
                repository.as_deref(),
                &mut records,
            );
        }
        "queue_batch" | "merge_train" => {
            project_queue_batch(
                obs,
                summary,
                raw,
                provider_id,
                repository.as_deref(),
                &mut records,
            );
        }
        "trunk_commit" | "trunk_check" | "check_run" => {
            project_trunk_observation(
                obs,
                summary,
                raw,
                provider_id,
                repository.as_deref(),
                &mut records,
            );
        }
        _ => {}
    }

    records
}

/// Synchronize derived views to the latest observation log sequence.
///
/// - When `view_meta` is absent or `view_meta.view_version != view_version`,
///   performs an atomic [`SqliteStore::rebuild_views`].
/// - Otherwise projects only observations with `seq > last_observation_seq`
///   and commits them atomically via [`RecordsStore::commit_derived_if_revision`].
pub fn sync_views(store: &mut SqliteStore, view_version: u32) -> Result<ViewMeta, StoreError> {
    let current = store.view_meta()?;
    match current {
        None => store.rebuild_views(view_version, project_observation),
        Some(meta) if meta.view_version != view_version => {
            store.rebuild_views(view_version, project_observation)
        }
        Some(meta) => {
            let new_observations = store.observations_after(meta.last_observation_seq)?;
            if new_observations.is_empty() {
                return Ok(meta);
            }
            let last_seq = new_observations
                .last()
                .map_or(meta.last_observation_seq, |obs| obs.seq);
            let mut records = Vec::new();
            for obs in &new_observations {
                records.extend(project_observation(obs));
            }
            let next = ViewMeta {
                view_version,
                last_observation_seq: last_seq,
            };
            let committed = store.commit_derived_if_revision(Some(&meta), &next, &records)?;
            if committed {
                Ok(next)
            } else {
                store.rebuild_views(view_version, project_observation)
            }
        }
    }
}

fn project_pull_request(
    obs: &Observation,
    summary: &Value,
    raw: &Value,
    provider_id: &str,
    repository: Option<&str>,
    records: &mut Vec<DerivedRecord>,
) {
    let number = summary
        .get("number")
        .and_then(Value::as_u64)
        .or_else(|| raw.get("number").and_then(Value::as_u64))
        .or_else(|| raw.get("iid").and_then(Value::as_u64));
    let repo_label = repository.unwrap_or(obs.instance.as_str());
    let change_id = match number {
        Some(num) => format!("{repo_label}#{num}"),
        None => format!("{repo_label}:{provider_id}"),
    };
    let proposal_id = format!("{}:{}:{change_id}", obs.provider, obs.instance);

    let title = summary
        .get("title")
        .and_then(Value::as_str)
        .or_else(|| raw.get("title").and_then(Value::as_str))
        .map(redact_secrets);
    let state = summary
        .get("state")
        .and_then(Value::as_str)
        .or_else(|| raw.get("state").and_then(Value::as_str))
        .unwrap_or("UNKNOWN")
        .to_owned();
    let url = summary
        .get("url")
        .and_then(Value::as_str)
        .or_else(|| raw.get("url").and_then(Value::as_str))
        .map(redact_secrets);
    let base_ref = raw
        .get("baseRefName")
        .and_then(Value::as_str)
        .or_else(|| raw.get("target_branch").and_then(Value::as_str))
        .map(redact_secrets);

    let head_oid = extract_head_oid(raw).map(redact_secrets);
    let mergeable = raw
        .get("mergeable")
        .and_then(Value::as_str)
        .map(str::to_ascii_uppercase);
    let conflicts_with_trunk = matches!(mergeable.as_deref(), Some("CONFLICTING" | "CONFLICT"))
        || raw
            .get("has_conflicts")
            .and_then(Value::as_bool)
            .unwrap_or(false);
    let review_decision = raw
        .get("reviewDecision")
        .and_then(Value::as_str)
        .map(str::to_ascii_uppercase);
    let is_draft = raw
        .get("isDraft")
        .and_then(Value::as_bool)
        .or_else(|| raw.get("draft").and_then(Value::as_bool))
        .unwrap_or(false);
    let needs_decision = is_draft
        || matches!(
            review_decision.as_deref(),
            Some("REVIEW_REQUIRED" | "CHANGES_REQUESTED")
        );
    let repairs_open_incident = raw
        .get("repairs_incident")
        .and_then(Value::as_str)
        .map(redact_secrets);

    let proposal_payload = json!({
        "provider": obs.provider,
        "instance": obs.instance,
        "account": obs.account,
        "repository": repo_label,
        "provider_id": provider_id,
        "change_id": change_id,
        "number": number,
        "title": title,
        "state": state,
        "url": url,
        "base_ref": base_ref,
        "head_oid": head_oid,
        "updated_at": summary.get("updated_at").and_then(Value::as_str),
        "observed_at_ms": obs.observed_at_ms,
        "occurred_at_ms": obs.occurred_at_ms,
    });
    records.push(DerivedRecord {
        kind: RecordKind::Proposal,
        id: proposal_id,
        source_seq: obs.seq,
        payload: proposal_payload.to_string(),
    });

    let change_payload = json!({
        "change_id": change_id,
        "provider": obs.provider,
        "instance": obs.instance,
        "account": obs.account,
        "repository": repo_label,
        "number": number,
        "title": title,
        "state": state,
        "url": url,
        "base_ref": base_ref,
        "current_revision": head_oid,
        "conflicts_with_trunk": conflicts_with_trunk,
        "needs_decision": needs_decision,
        "review_decision": review_decision,
        "is_draft": is_draft,
        "repairs_incident": repairs_open_incident,
        "observed_at_ms": obs.observed_at_ms,
        "occurred_at_ms": obs.occurred_at_ms,
    });
    records.push(DerivedRecord {
        kind: RecordKind::Change,
        id: change_id.clone(),
        source_seq: obs.seq,
        payload: change_payload.to_string(),
    });

    if let Some(oid) = &head_oid {
        let revision_id = format!("{change_id}@{oid}");
        let revision_payload = json!({
            "change_id": change_id,
            "repository": repo_label,
            "oid": oid,
            "is_trunk": false,
            "observed_at_ms": obs.observed_at_ms,
            "occurred_at_ms": obs.occurred_at_ms,
        });
        records.push(DerivedRecord {
            kind: RecordKind::Revision,
            id: revision_id,
            source_seq: obs.seq,
            payload: revision_payload.to_string(),
        });
    }

    let subject_oid = head_oid.as_deref().unwrap_or(provider_id);
    for check in extract_checks(raw) {
        emit_check_and_verdict(
            obs,
            repo_label,
            Some(&change_id),
            subject_oid,
            false,
            &check,
            records,
        );
    }
}

fn project_queue_batch(
    obs: &Observation,
    summary: &Value,
    raw: &Value,
    provider_id: &str,
    repository: Option<&str>,
    records: &mut Vec<DerivedRecord>,
) {
    let repo_label = repository.unwrap_or(obs.instance.as_str());
    let batch_id = summary
        .get("number")
        .and_then(Value::as_u64)
        .map_or_else(|| provider_id.to_owned(), |n| n.to_string());
    let status = summary
        .get("state")
        .and_then(Value::as_str)
        .or_else(|| raw.get("status").and_then(Value::as_str))
        .unwrap_or("unknown")
        .to_owned();
    let base_sha = raw
        .get("base_sha")
        .and_then(Value::as_str)
        .map(redact_secrets);
    let members = extract_batch_members(raw);
    let started_at = raw.get("started_at").and_then(Value::as_str);

    let attempt_id = format!(
        "{}:{}:{repo_label}:batch/{batch_id}",
        obs.provider, obs.instance
    );
    let attempt_payload = json!({
        "provider": obs.provider,
        "instance": obs.instance,
        "account": obs.account,
        "repository": repo_label,
        "batch_id": batch_id,
        "base_sha": base_sha,
        "status": status,
        "started_at": started_at,
        "members": members,
        "observed_at_ms": obs.observed_at_ms,
        "occurred_at_ms": obs.occurred_at_ms,
    });
    records.push(DerivedRecord {
        kind: RecordKind::Attempt,
        id: attempt_id,
        source_seq: obs.seq,
        payload: attempt_payload.to_string(),
    });

    let subject_oid = base_sha.as_deref().unwrap_or(&batch_id);
    let mut failed_checks = Vec::new();
    for check in extract_checks(raw) {
        let verdict =
            emit_check_and_verdict(obs, repo_label, None, subject_oid, true, &check, records);
        if verdict == CheckVerdict::Fail {
            failed_checks.push(check.name);
        }
    }

    let status_lower = status.to_ascii_lowercase();
    let batch_failed = matches!(
        status_lower.as_str(),
        "failed" | "broken" | "embarked_failed" | "trunk_broken"
    );
    if batch_failed || !failed_checks.is_empty() {
        let cause_key = failed_checks
            .first()
            .cloned()
            .unwrap_or_else(|| format!("batch-{batch_id}"));
        let incident_id = format!("incident:{repo_label}:{cause_key}");
        let incident_payload = json!({
            "id": incident_id,
            "repository": repo_label,
            "account": obs.account,
            "state": "open",
            "cause": cause_key,
            "batch_id": batch_id,
            "members": members,
            "base_sha": base_sha,
            "observed_at_ms": obs.observed_at_ms,
            "occurred_at_ms": obs.occurred_at_ms,
        });
        records.push(DerivedRecord {
            kind: RecordKind::Incident,
            id: incident_id,
            source_seq: obs.seq,
            payload: incident_payload.to_string(),
        });
    }
}

fn project_trunk_observation(
    obs: &Observation,
    summary: &Value,
    raw: &Value,
    provider_id: &str,
    repository: Option<&str>,
    records: &mut Vec<DerivedRecord>,
) {
    let repo_label = repository.unwrap_or(obs.instance.as_str());
    let oid = raw
        .get("oid")
        .or_else(|| raw.get("sha"))
        .or_else(|| raw.get("commit"))
        .and_then(Value::as_str)
        .unwrap_or(provider_id);
    let oid = redact_secrets(oid);

    let revision_id = format!("{repo_label}:trunk@{oid}");
    let revision_payload = json!({
        "change_id": Value::Null,
        "repository": repo_label,
        "oid": oid,
        "is_trunk": true,
        "observed_at_ms": obs.observed_at_ms,
        "occurred_at_ms": obs.occurred_at_ms,
    });
    records.push(DerivedRecord {
        kind: RecordKind::Revision,
        id: revision_id,
        source_seq: obs.seq,
        payload: revision_payload.to_string(),
    });

    let mut checks = extract_checks(raw);
    if checks.is_empty()
        && let Some(name) = raw
            .get("name")
            .or_else(|| summary.get("title"))
            .and_then(Value::as_str)
    {
        checks.push(RawCheck {
            name: redact_secrets(name),
            status: raw
                .get("status")
                .or_else(|| summary.get("state"))
                .and_then(Value::as_str)
                .map(redact_secrets),
            conclusion: raw
                .get("conclusion")
                .or_else(|| summary.get("state"))
                .and_then(Value::as_str)
                .map(redact_secrets),
            url: raw
                .get("detailsUrl")
                .or_else(|| raw.get("url"))
                .or_else(|| summary.get("url"))
                .and_then(Value::as_str)
                .map(redact_secrets),
        });
    }

    for check in checks {
        let verdict = emit_check_and_verdict(obs, repo_label, None, &oid, true, &check, records);
        let incident_id = format!("incident:{repo_label}:{}", check.name);
        match verdict {
            CheckVerdict::Fail => {
                let incident_payload = json!({
                    "id": incident_id,
                    "repository": repo_label,
                    "account": obs.account,
                    "state": "open",
                    "cause": check.name,
                    "trunk_commit": oid,
                    "observed_at_ms": obs.observed_at_ms,
                    "occurred_at_ms": obs.occurred_at_ms,
                });
                records.push(DerivedRecord {
                    kind: RecordKind::Incident,
                    id: incident_id,
                    source_seq: obs.seq,
                    payload: incident_payload.to_string(),
                });
            }
            CheckVerdict::Pass => {
                let incident_payload = json!({
                    "id": incident_id,
                    "repository": repo_label,
                    "account": obs.account,
                    "state": "resolved",
                    "cause": check.name,
                    "trunk_commit": oid,
                    "observed_at_ms": obs.observed_at_ms,
                    "occurred_at_ms": obs.occurred_at_ms,
                });
                records.push(DerivedRecord {
                    kind: RecordKind::Incident,
                    id: incident_id,
                    source_seq: obs.seq,
                    payload: incident_payload.to_string(),
                });
            }
            CheckVerdict::NotEvaluated => {}
        }
    }
}

struct RawCheck {
    name: String,
    status: Option<String>,
    conclusion: Option<String>,
    url: Option<String>,
}

fn emit_check_and_verdict(
    obs: &Observation,
    repo_label: &str,
    change_id: Option<&str>,
    subject_oid: &str,
    is_trunk: bool,
    check: &RawCheck,
    records: &mut Vec<DerivedRecord>,
) -> CheckVerdict {
    let check_id = format!("{repo_label}:{}", check.name);
    let check_payload = json!({
        "repository": repo_label,
        "name": check.name,
        "last_status": check.status,
        "last_conclusion": check.conclusion,
        "url": check.url,
        "observed_at_ms": obs.observed_at_ms,
    });
    records.push(DerivedRecord {
        kind: RecordKind::Check,
        id: check_id,
        source_seq: obs.seq,
        payload: check_payload.to_string(),
    });

    let observed = check
        .conclusion
        .as_deref()
        .or(check.status.as_deref())
        .map(|raw_val| ObservedRun {
            conclusion: parse_conclusion(raw_val),
            trusted_reporter: true,
        });
    let decision = judge_check(&CheckJudgmentInput {
        observed,
        evaluated: None,
        previous_verdict: None,
        declares_inputs: false,
        inputs_unchanged: false,
        change_edits_checker: false,
    });

    let verdict_id = if is_trunk {
        format!("{repo_label}:trunk:{subject_oid}:{}", check.name)
    } else {
        format!("{repo_label}:{subject_oid}:{}", check.name)
    };
    let verdict_payload = json!({
        "repository": repo_label,
        "change_id": change_id,
        "revision_oid": subject_oid,
        "is_trunk": is_trunk,
        "check_name": check.name,
        "verdict": verdict_str(decision.verdict),
        "basis": basis_str(decision.basis),
        "reason": decision.reason.map(|r| format!("{r:?}")),
        "status": check.status,
        "conclusion": check.conclusion,
        "url": check.url,
        "observed_at_ms": obs.observed_at_ms,
        "occurred_at_ms": obs.occurred_at_ms,
    });
    records.push(DerivedRecord {
        kind: RecordKind::Verdict,
        id: verdict_id,
        source_seq: obs.seq,
        payload: verdict_payload.to_string(),
    });
    decision.verdict
}

fn extract_head_oid(raw: &Value) -> Option<&str> {
    raw.get("headRefOid")
        .and_then(Value::as_str)
        .or_else(|| raw.get("sha").and_then(Value::as_str))
        .or_else(|| {
            raw.get("head")
                .and_then(|head| head.get("sha"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            raw.get("diff_refs")
                .and_then(|refs| refs.get("head_sha"))
                .and_then(Value::as_str)
        })
        .or_else(|| {
            raw.get("commits")
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_array)
                .and_then(|nodes| nodes.last())
                .and_then(|node| node.get("commit"))
                .and_then(|commit| commit.get("oid"))
                .and_then(Value::as_str)
        })
}

fn extract_checks(raw: &Value) -> Vec<RawCheck> {
    let mut out = Vec::new();
    if let Some(nodes) = raw
        .get("commits")
        .and_then(|c| c.get("nodes"))
        .and_then(Value::as_array)
    {
        for node in nodes {
            if let Some(contexts) = node
                .get("commit")
                .and_then(|c| c.get("statusCheckRollup"))
                .and_then(|r| r.get("contexts"))
                .and_then(|c| c.get("nodes"))
                .and_then(Value::as_array)
            {
                for ctx in contexts {
                    if let Some(check) = parse_raw_check(ctx) {
                        out.push(check);
                    }
                }
            }
        }
    }
    if let Some(checks) = raw.get("checks").and_then(Value::as_array) {
        for item in checks {
            if let Some(check) = parse_raw_check(item) {
                out.push(check);
            }
        }
    }
    out
}

fn parse_raw_check(value: &Value) -> Option<RawCheck> {
    let name = value
        .get("name")
        .or_else(|| value.get("context"))
        .and_then(Value::as_str)?;
    let status = value
        .get("status")
        .or_else(|| value.get("state"))
        .and_then(Value::as_str)
        .map(redact_secrets);
    let conclusion = value
        .get("conclusion")
        .or_else(|| value.get("state"))
        .and_then(Value::as_str)
        .map(redact_secrets);
    let url = value
        .get("detailsUrl")
        .or_else(|| value.get("targetUrl"))
        .or_else(|| value.get("url"))
        .and_then(Value::as_str)
        .map(redact_secrets);
    Some(RawCheck {
        name: redact_secrets(name),
        status,
        conclusion,
        url,
    })
}

fn extract_batch_members(raw: &Value) -> Vec<u64> {
    if let Some(prs) = raw.get("pull_requests").and_then(Value::as_array) {
        let mut members: Vec<u64> = prs
            .iter()
            .filter_map(|pr| pr.get("number").and_then(Value::as_u64))
            .collect();
        if !members.is_empty() {
            return members;
        }
        members = prs.iter().filter_map(Value::as_u64).collect();
        if !members.is_empty() {
            return members;
        }
    }
    raw.get("members")
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_u64).collect())
        .unwrap_or_default()
}

pub(crate) fn parse_conclusion(raw: &str) -> ObservedConclusion {
    match raw.to_ascii_uppercase().as_str() {
        "SUCCESS" | "PASS" | "PASSED" => ObservedConclusion::Success,
        "FAILURE" | "FAILED" | "ERROR" | "ACTION_REQUIRED" | "STARTUP_FAILURE" => {
            ObservedConclusion::Failure
        }
        "SKIPPED" => ObservedConclusion::Skipped,
        "NEUTRAL" => ObservedConclusion::Neutral,
        "CANCELLED" | "CANCELED" => ObservedConclusion::Cancelled,
        "TIMED_OUT" | "TIMEOUT" => ObservedConclusion::TimedOut,
        _ => ObservedConclusion::Other,
    }
}

fn verdict_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

fn basis_str(basis: VerdictBasis) -> &'static str {
    match basis {
        VerdictBasis::Observed => "observed",
        VerdictBasis::Evaluated => "evaluated",
        VerdictBasis::Carried => "carried",
        VerdictBasis::NotEvaluated => "not_evaluated",
    }
}
