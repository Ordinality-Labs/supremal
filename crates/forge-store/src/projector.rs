//! Deterministic observation-log projector for incidents and open changes.
//!
//! Replays observations in append order (`seq ASC`) through
//! [`crate::SqliteStore::rebuild_views`] into the existing `view_incidents`,
//! `view_changes`, and `view_repositories` tables without changing SQLite
//! `CURRENT_SCHEMA_VERSION`.

use std::collections::BTreeMap;

use forge_core::incident::{
    FirstBadLanding, Incident, IncidentStatus, IncidentThresholds, OwnedFailureSignature,
    RepairAttachment, attach_repair, close_incident, incident_id_for_signature,
    invalidate_repair_on_pr_update, invalidate_repair_on_trunk_move, open_incident,
    parse_failure_signature, should_open_incident,
};
use forge_core::next_step::{ChangeState, apply_incident_state};
use forge_core::trunk::CheckVerdict;
use serde_json::{Value, json};

use crate::error::StoreError;
use crate::records::{DerivedRecord, Observation, RecordKind};

/// Derived view format version produced by [`IncidentViewProjector`].
pub const INCIDENT_VIEW_VERSION: u32 = 1;

/// Derived open/closed change record stored in `view_changes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedChange {
    pub id: String,
    pub pr_number: u64,
    pub head_sha: String,
    pub trunk_tip_sha: String,
    pub state: String,
    pub title: Option<String>,
    pub data_missing_or_stale: bool,
    pub own_check_failed_while_trunk_passes: bool,
    pub conflicts_with_trunk: bool,
    pub needs_decision: bool,
    pub conflicts_with_change_ahead: bool,
    pub queued: bool,
    pub evidence_age_ms: u64,
}

impl ProjectedChange {
    /// Returns true when the change is currently open.
    pub fn is_open(&self) -> bool {
        self.state == "open"
    }

    /// Build a [`ChangeState`] with `incident_open` and `repairs_open_incident`
    /// derived from `incidents` and the current trunk tip and PR head SHAs.
    pub fn to_change_state<'a>(
        &self,
        incidents: &'a [Incident],
        current_trunk_tip_sha: &str,
    ) -> ChangeState<'a> {
        let trunk_tip = if current_trunk_tip_sha.is_empty() {
            self.trunk_tip_sha.as_str()
        } else {
            current_trunk_tip_sha
        };
        let base = ChangeState {
            data_missing_or_stale: self.data_missing_or_stale,
            own_check_failed_while_trunk_passes: self.own_check_failed_while_trunk_passes,
            conflicts_with_trunk: self.conflicts_with_trunk,
            incident_open: false,
            repairs_open_incident: false,
            needs_decision: self.needs_decision,
            conflicts_with_change_ahead: self.conflicts_with_change_ahead,
            queued: self.queued,
            evidence_age_ms: self.evidence_age_ms,
            ..ChangeState::EMPTY
        };
        apply_incident_state(base, incidents, self.pr_number, &self.head_sha, trunk_tip)
    }
}

/// Stateful, deterministic projector replaying observations into `view_incidents`,
/// `view_changes`, and `view_repositories`.
#[derive(Debug, Default)]
pub struct IncidentViewProjector {
    current_trunk_tip_sha: Option<String>,
    incidents: BTreeMap<String, Incident>,
    changes: BTreeMap<u64, ProjectedChange>,
    recent_batches: BTreeMap<String, Vec<bool>>,
}

impl IncidentViewProjector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Project a single observation in append order into zero or more derived
    /// view records.
    pub fn project(&mut self, obs: &Observation) -> Vec<DerivedRecord> {
        let Ok(value) = serde_json::from_str::<Value>(&obs.payload) else {
            return Vec::new();
        };
        let Some(kind) = value.get("kind").and_then(Value::as_str) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        match kind {
            "trunk_commit" | "trunk_tip" => {
                if let Some(trunk_sha) = value.get("trunk_sha").and_then(Value::as_str)
                    && !trunk_sha.is_empty()
                {
                    self.advance_trunk_tip(trunk_sha, obs.seq, &mut out);
                }
            }
            "trunk_verdict" => self.handle_trunk_verdict(obs, &value, &mut out),
            "batch_failure" => self.handle_batch_failure(obs, &value, &mut out),
            "change" => self.handle_change(obs, &value, &mut out),
            "repair_check" => self.handle_repair_check(obs, &value, &mut out),
            _ => {}
        }
        out
    }

    fn advance_trunk_tip(&mut self, trunk_sha: &str, seq: i64, out: &mut Vec<DerivedRecord>) {
        if self.current_trunk_tip_sha.as_deref() == Some(trunk_sha) {
            return;
        }
        self.current_trunk_tip_sha = Some(trunk_sha.to_owned());
        out.push(DerivedRecord {
            kind: RecordKind::Repository,
            id: "trunk".to_owned(),
            source_seq: seq,
            payload: json!({ "trunk_tip_sha": trunk_sha }).to_string(),
        });

        for incident in self.incidents.values_mut() {
            if !incident.is_open() {
                continue;
            }
            let updated = invalidate_repair_on_trunk_move(incident, trunk_sha);
            if updated != *incident {
                *incident = updated;
                out.push(incident_record(incident, seq));
            }
        }

        for change in self.changes.values_mut() {
            if change.trunk_tip_sha != trunk_sha {
                change.trunk_tip_sha = trunk_sha.to_owned();
                out.push(change_record(change, seq));
            }
        }
    }

    fn handle_trunk_verdict(
        &mut self,
        obs: &Observation,
        value: &Value,
        out: &mut Vec<DerivedRecord>,
    ) {
        let Some(trunk_sha) = value.get("trunk_sha").and_then(Value::as_str) else {
            return;
        };
        let Some(check) = value.get("check").and_then(Value::as_str) else {
            return;
        };
        let Some(verdict) = value
            .get("verdict")
            .and_then(Value::as_str)
            .and_then(parse_verdict)
        else {
            return;
        };

        if !trunk_sha.is_empty() {
            self.advance_trunk_tip(trunk_sha, obs.seq, out);
        }
        let at_ms = timestamp_u64(obs.occurred_at_ms);

        match verdict {
            CheckVerdict::Fail => {
                let signature = extract_signature(check, value);
                let id = incident_id_for_signature(&signature.as_borrowed());
                let landing = value
                    .get("first_bad_landing")
                    .and_then(parse_first_bad_landing);
                if let Some(existing) = self.incidents.get_mut(&id)
                    && existing.is_open()
                {
                    if existing.first_bad_landing.is_none() && landing.is_some() {
                        existing.first_bad_landing = landing;
                        out.push(incident_record(existing, obs.seq));
                    }
                    return;
                }
                let incident = open_incident(signature.as_borrowed(), at_ms, landing);
                out.push(incident_record(&incident, obs.seq));
                self.incidents.insert(id, incident);
            }
            CheckVerdict::Pass | CheckVerdict::NotEvaluated => {
                let explicit_sig = value.get("signature").and_then(parse_owned_signature);
                let mut closed_ids = Vec::new();
                for (id, incident) in &self.incidents {
                    if !incident.is_open() {
                        continue;
                    }
                    let matches = if let Some(ref sig) = explicit_sig {
                        incident.signature == *sig
                    } else {
                        incident.signature.check == check
                    };
                    if matches {
                        closed_ids.push(id.clone());
                    }
                }
                for id in closed_ids {
                    if let Some(incident) = self.incidents.get_mut(&id) {
                        let updated = close_incident(incident, verdict, trunk_sha, at_ms);
                        if updated != *incident {
                            *incident = updated;
                            out.push(incident_record(incident, obs.seq));
                        }
                    }
                }
            }
        }
    }

    fn handle_batch_failure(
        &mut self,
        obs: &Observation,
        value: &Value,
        out: &mut Vec<DerivedRecord>,
    ) {
        let Some(check) = value.get("check").and_then(Value::as_str) else {
            return;
        };
        if let Some(trunk_sha) = value.get("trunk_sha").and_then(Value::as_str)
            && !trunk_sha.is_empty()
        {
            self.advance_trunk_tip(trunk_sha, obs.seq, out);
        }
        let common_change_present = value
            .get("common_change_present")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let signature = extract_signature(check, value);
        let id = incident_id_for_signature(&signature.as_borrowed());

        let window = self.recent_batches.entry(id.clone()).or_default();
        window.push(common_change_present);
        if window.len() > IncidentThresholds::DEFAULT.window_size {
            window.remove(0);
        }
        let recent_matching_batches = window.len();
        let all_have_common = window.iter().all(|&has_common| has_common);

        if should_open_incident(
            false,
            recent_matching_batches,
            all_have_common,
            IncidentThresholds::DEFAULT,
        ) {
            if self.incidents.get(&id).is_some_and(Incident::is_open) {
                return;
            }
            let at_ms = timestamp_u64(obs.occurred_at_ms);
            let landing = value
                .get("first_bad_landing")
                .and_then(parse_first_bad_landing);
            let incident = open_incident(signature.as_borrowed(), at_ms, landing);
            out.push(incident_record(&incident, obs.seq));
            self.incidents.insert(id, incident);
        }
    }

    fn handle_change(&mut self, obs: &Observation, value: &Value, out: &mut Vec<DerivedRecord>) {
        let Some(pr_number) = value.get("pr_number").and_then(Value::as_u64) else {
            return;
        };
        let Some(head_sha) = value.get("head_sha").and_then(Value::as_str) else {
            return;
        };
        let id = value
            .get("change_id")
            .and_then(Value::as_str)
            .map_or_else(|| format!("pr-{pr_number}"), str::to_owned);
        let state = value
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_owned();
        if let Some(trunk_sha) = value.get("trunk_tip_sha").and_then(Value::as_str)
            && !trunk_sha.is_empty()
            && self.current_trunk_tip_sha.is_none()
        {
            self.advance_trunk_tip(trunk_sha, obs.seq, out);
        }
        let trunk_tip_sha = self
            .current_trunk_tip_sha
            .clone()
            .or_else(|| {
                value
                    .get("trunk_tip_sha")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();

        // Invalidate any incident repair pinned to an older revision of this PR
        // or to a PR that is no longer open.
        for incident in self.incidents.values_mut() {
            if !incident.is_open() {
                continue;
            }
            let updated = if state != "open" {
                if incident
                    .repair
                    .as_ref()
                    .is_some_and(|r| r.pr_number == pr_number)
                {
                    let mut cleared = incident.clone();
                    cleared.repair = None;
                    cleared
                } else {
                    incident.clone()
                }
            } else {
                invalidate_repair_on_pr_update(incident, pr_number, head_sha)
            };
            if updated != *incident {
                *incident = updated;
                out.push(incident_record(incident, obs.seq));
            }
        }

        let prev = self.changes.get(&pr_number);
        let change = ProjectedChange {
            id,
            pr_number,
            head_sha: head_sha.to_owned(),
            trunk_tip_sha,
            state,
            title: value
                .get("title")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| prev.and_then(|p| p.title.clone())),
            data_missing_or_stale: bool_field(
                value,
                "data_missing_or_stale",
                prev.is_some_and(|p| p.data_missing_or_stale),
            ),
            own_check_failed_while_trunk_passes: bool_field(
                value,
                "own_check_failed_while_trunk_passes",
                prev.is_some_and(|p| p.own_check_failed_while_trunk_passes),
            ),
            conflicts_with_trunk: bool_field(
                value,
                "conflicts_with_trunk",
                prev.is_some_and(|p| p.conflicts_with_trunk),
            ),
            needs_decision: bool_field(
                value,
                "needs_decision",
                prev.is_some_and(|p| p.needs_decision),
            ),
            conflicts_with_change_ahead: bool_field(
                value,
                "conflicts_with_change_ahead",
                prev.is_some_and(|p| p.conflicts_with_change_ahead),
            ),
            queued: bool_field(value, "queued", prev.is_some_and(|p| p.queued)),
            evidence_age_ms: value
                .get("evidence_age_ms")
                .and_then(Value::as_u64)
                .unwrap_or_else(|| prev.map_or(0, |p| p.evidence_age_ms)),
        };
        out.push(change_record(&change, obs.seq));
        self.changes.insert(pr_number, change);
    }

    fn handle_repair_check(
        &mut self,
        obs: &Observation,
        value: &Value,
        out: &mut Vec<DerivedRecord>,
    ) {
        let Some(pr_number) = value.get("pr_number").and_then(Value::as_u64) else {
            return;
        };
        let Some(pr_head_sha) = value.get("pr_head_sha").and_then(Value::as_str) else {
            return;
        };
        let Some(trunk_tip_sha) = value.get("trunk_tip_sha").and_then(Value::as_str) else {
            return;
        };
        let Some(verdict) = value
            .get("verdict")
            .and_then(Value::as_str)
            .and_then(parse_verdict)
        else {
            return;
        };

        // Do not attach repairs verified against a stale trunk tip or stale PR head.
        if self
            .current_trunk_tip_sha
            .as_deref()
            .is_some_and(|tip| tip != trunk_tip_sha)
        {
            return;
        }
        if let Some(change) = self.changes.get(&pr_number)
            && (!change.is_open() || change.head_sha != pr_head_sha)
        {
            return;
        }

        let verified_at_ms = value
            .get("verified_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| timestamp_u64(obs.occurred_at_ms));

        let explicit_id = value.get("incident_id").and_then(Value::as_str);
        let check = value.get("check").and_then(Value::as_str);
        let derived_id = check.and_then(|c| {
            value.get("diagnostic").and_then(Value::as_str).map(|diag| {
                let sig = parse_failure_signature(c, diag);
                incident_id_for_signature(&sig)
            })
        });

        let target_ids: Vec<String> = self
            .incidents
            .iter()
            .filter(|(id, inc)| {
                if !inc.is_open() {
                    return false;
                }
                if let Some(wanted) = explicit_id {
                    return id.as_str() == wanted;
                }
                if let Some(ref wanted) = derived_id {
                    return id.as_str() == wanted.as_str();
                }
                if let Some(wanted_check) = check {
                    return inc.signature.check == wanted_check;
                }
                false
            })
            .map(|(id, _)| id.clone())
            .collect();

        for id in target_ids {
            if let Some(incident) = self.incidents.get_mut(&id) {
                let updated = attach_repair(
                    incident,
                    pr_number,
                    pr_head_sha,
                    trunk_tip_sha,
                    verdict,
                    verified_at_ms,
                );
                if updated != *incident {
                    *incident = updated;
                    out.push(incident_record(incident, obs.seq));
                }
            }
        }
    }
}

/// Serialize an [`Incident`] to deterministic JSON for `view_incidents.payload`.
pub fn serialize_incident(incident: &Incident) -> String {
    let first_bad_landing = incident.first_bad_landing.as_ref().map(|landing| {
        json!({
            "commit_sha": landing.commit_sha,
            "pr_number": landing.pr_number,
            "batch_number": landing.batch_number,
            "check_ran_in_batch": landing.check_ran_in_batch,
            "skipped_check_jobs": landing.skipped_check_jobs,
        })
    });
    let repair = incident.repair.as_ref().map(|r| {
        json!({
            "pr_number": r.pr_number,
            "pr_head_sha": r.pr_head_sha,
            "trunk_tip_sha": r.trunk_tip_sha,
            "verified_at_ms": r.verified_at_ms,
        })
    });
    let closing_verdict = incident.closing_verdict.map(verdict_as_str);

    json!({
        "id": incident.id,
        "status": incident.status.as_str(),
        "cause": {
            "check": incident.signature.check,
            "kind": incident.signature.kind,
            "subject": incident.signature.subject,
        },
        "opened_at_ms": incident.opened_at_ms,
        "first_bad_landing": first_bad_landing,
        "repair": repair,
        "closing_verdict": closing_verdict,
        "closing_trunk_sha": incident.closing_trunk_sha,
        "closed_at_ms": incident.closed_at_ms,
    })
    .to_string()
}

/// Deserialize an [`Incident`] from a `view_incidents.payload` JSON string.
pub fn deserialize_incident(payload: &str) -> Result<Incident, StoreError> {
    let value: Value = serde_json::from_str(payload)
        .map_err(|err| StoreError::InvalidInput(format!("invalid incident view JSON: {err}")))?;
    let id = req_str(&value, "id")?;
    let status = match req_str(&value, "status")?.as_str() {
        "open" => IncidentStatus::Open,
        "closed" => IncidentStatus::Closed,
        other => {
            return Err(StoreError::InvalidInput(format!(
                "invalid incident status: {other}"
            )));
        }
    };
    let cause = value
        .get("cause")
        .ok_or_else(|| StoreError::InvalidInput("missing incident cause".to_owned()))?;
    let signature = OwnedFailureSignature {
        check: req_str(cause, "check")?,
        kind: req_str(cause, "kind")?,
        subject: req_str(cause, "subject")?,
    };
    let opened_at_ms = value
        .get("opened_at_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| StoreError::InvalidInput("missing opened_at_ms".to_owned()))?;
    let first_bad_landing = value
        .get("first_bad_landing")
        .filter(|v| !v.is_null())
        .and_then(parse_first_bad_landing);
    let repair = match value.get("repair") {
        Some(v) if !v.is_null() => Some(RepairAttachment {
            pr_number: req_u64(v, "pr_number")?,
            pr_head_sha: req_str(v, "pr_head_sha")?,
            trunk_tip_sha: req_str(v, "trunk_tip_sha")?,
            verified_at_ms: req_u64(v, "verified_at_ms")?,
        }),
        _ => None,
    };
    let closing_verdict = value
        .get("closing_verdict")
        .and_then(Value::as_str)
        .and_then(parse_verdict);
    let closing_trunk_sha = value
        .get("closing_trunk_sha")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let closed_at_ms = value.get("closed_at_ms").and_then(Value::as_u64);

    Ok(Incident {
        id,
        signature,
        status,
        opened_at_ms,
        first_bad_landing,
        repair,
        closing_verdict,
        closing_trunk_sha,
        closed_at_ms,
    })
}

/// Serialize a [`ProjectedChange`] to deterministic JSON for `view_changes.payload`.
pub fn serialize_projected_change(change: &ProjectedChange) -> String {
    json!({
        "id": change.id,
        "pr_number": change.pr_number,
        "head_sha": change.head_sha,
        "trunk_tip_sha": change.trunk_tip_sha,
        "state": change.state,
        "title": change.title,
        "data_missing_or_stale": change.data_missing_or_stale,
        "own_check_failed_while_trunk_passes": change.own_check_failed_while_trunk_passes,
        "conflicts_with_trunk": change.conflicts_with_trunk,
        "needs_decision": change.needs_decision,
        "conflicts_with_change_ahead": change.conflicts_with_change_ahead,
        "queued": change.queued,
        "evidence_age_ms": change.evidence_age_ms,
    })
    .to_string()
}

/// Deserialize a [`ProjectedChange`] from a `view_changes.payload` JSON string.
pub fn deserialize_projected_change(payload: &str) -> Result<ProjectedChange, StoreError> {
    let value: Value = serde_json::from_str(payload)
        .map_err(|err| StoreError::InvalidInput(format!("invalid change view JSON: {err}")))?;
    Ok(ProjectedChange {
        id: req_str(&value, "id")?,
        pr_number: req_u64(&value, "pr_number")?,
        head_sha: req_str(&value, "head_sha")?,
        trunk_tip_sha: value
            .get("trunk_tip_sha")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        state: value
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_owned(),
        title: value
            .get("title")
            .and_then(Value::as_str)
            .map(str::to_owned),
        data_missing_or_stale: bool_field(&value, "data_missing_or_stale", false),
        own_check_failed_while_trunk_passes: bool_field(
            &value,
            "own_check_failed_while_trunk_passes",
            false,
        ),
        conflicts_with_trunk: bool_field(&value, "conflicts_with_trunk", false),
        needs_decision: bool_field(&value, "needs_decision", false),
        conflicts_with_change_ahead: bool_field(&value, "conflicts_with_change_ahead", false),
        queued: bool_field(&value, "queued", false),
        evidence_age_ms: value
            .get("evidence_age_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0),
    })
}

fn incident_record(incident: &Incident, source_seq: i64) -> DerivedRecord {
    DerivedRecord {
        kind: RecordKind::Incident,
        id: incident.id.clone(),
        source_seq,
        payload: serialize_incident(incident),
    }
}

fn change_record(change: &ProjectedChange, source_seq: i64) -> DerivedRecord {
    DerivedRecord {
        kind: RecordKind::Change,
        id: change.id.clone(),
        source_seq,
        payload: serialize_projected_change(change),
    }
}

fn extract_signature(check: &str, value: &Value) -> OwnedFailureSignature {
    if let Some(sig) = value.get("signature").and_then(parse_owned_signature) {
        return sig;
    }
    let diagnostic = value
        .get("diagnostic")
        .and_then(Value::as_str)
        .unwrap_or_default();
    OwnedFailureSignature::from_signature(&parse_failure_signature(check, diagnostic))
}

fn parse_owned_signature(value: &Value) -> Option<OwnedFailureSignature> {
    Some(OwnedFailureSignature {
        check: value.get("check")?.as_str()?.to_owned(),
        kind: value.get("kind")?.as_str()?.to_owned(),
        subject: value.get("subject")?.as_str()?.to_owned(),
    })
}

fn parse_first_bad_landing(value: &Value) -> Option<FirstBadLanding> {
    Some(FirstBadLanding {
        commit_sha: value.get("commit_sha")?.as_str()?.to_owned(),
        pr_number: value.get("pr_number").and_then(Value::as_u64),
        batch_number: value.get("batch_number").and_then(Value::as_u64),
        check_ran_in_batch: value
            .get("check_ran_in_batch")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        skipped_check_jobs: value
            .get("skipped_check_jobs")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0),
    })
}

fn parse_verdict(value: &str) -> Option<CheckVerdict> {
    match value {
        "pass" => Some(CheckVerdict::Pass),
        "fail" => Some(CheckVerdict::Fail),
        "not_evaluated" => Some(CheckVerdict::NotEvaluated),
        _ => None,
    }
}

const fn verdict_as_str(verdict: CheckVerdict) -> &'static str {
    match verdict {
        CheckVerdict::Pass => "pass",
        CheckVerdict::Fail => "fail",
        CheckVerdict::NotEvaluated => "not_evaluated",
    }
}

fn timestamp_u64(ts: i64) -> u64 {
    u64::try_from(ts).unwrap_or(0)
}

fn bool_field(value: &Value, key: &str, default: bool) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn req_str(value: &Value, key: &str) -> Result<String, StoreError> {
    value
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| StoreError::InvalidInput(format!("missing string field `{key}`")))
}

fn req_u64(value: &Value, key: &str) -> Result<u64, StoreError> {
    value
        .get(key)
        .and_then(Value::as_u64)
        .ok_or_else(|| StoreError::InvalidInput(format!("missing integer field `{key}`")))
}
