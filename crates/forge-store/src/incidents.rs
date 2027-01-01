//! Stateful incident projection into `view_incidents` (Design §5).
//!
//! Folds append-only observations in `seq ASC` order through `forge-core`
//! incident attribution and lifecycle rules without modifying `actions` or
//! requiring any new SQLite schema migrations.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use forge_core::incident::{
    Attribution, AttributionInput, IncidentThresholds, attribute_batch, parse_failure_signature,
    should_close_incident, should_open_incident,
};
use forge_core::packet::redact_secrets;
use forge_core::trunk::CheckVerdict;
use serde_json::{Value, json};

use crate::{DerivedRecord, Observation, RecordKind, SqliteStore, StoreError};

/// Owned `(check, kind, subject)` failure signature persisted in `view_incidents`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct IncidentSignature {
    pub check: String,
    pub kind: String,
    pub subject: String,
}

impl IncidentSignature {
    pub fn from_diagnostic(check: &str, diagnostic: &str) -> Self {
        let sig = parse_failure_signature(check, diagnostic);
        Self {
            check: sig.check.to_owned(),
            kind: sig.kind.to_owned(),
            subject: sig.subject.into_owned(),
        }
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "check": redact_secrets(&self.check),
            "kind": redact_secrets(&self.kind),
            "subject": redact_secrets(&self.subject),
        })
    }

    pub fn key(&self) -> String {
        format!("{}:{}:{}", self.check, self.kind, self.subject)
    }
}

/// Canonical derived incident record stored in `view_incidents`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncidentRecord {
    pub id: String,
    pub status: String,
    pub signature: IncidentSignature,
    pub check: String,
    pub attribution: String,
    pub culprit_landing: Option<String>,
    pub batch: Option<String>,
    pub batch_ran_check: Option<bool>,
    pub affected_batches: usize,
    pub affected_changes: Vec<u64>,
    pub opened_at_ms: i64,
    pub resolved_at_ms: Option<i64>,
    pub opened_commit: Option<String>,
    pub resolved_commit: Option<String>,
    pub diagnostic: Option<String>,
}

impl IncidentRecord {
    pub fn is_open(&self) -> bool {
        self.status == "open"
    }

    /// Stable notification deduplication key for [`NotificationGate`].
    pub fn notification_key(&self) -> String {
        self.id.clone()
    }

    /// Human-readable notification summary for this incident.
    pub fn notification_summary(&self) -> String {
        match &self.culprit_landing {
            Some(culprit) => format!(
                "{} broken by {} ({}: {})",
                self.check, culprit, self.signature.kind, self.signature.subject
            ),
            None => format!(
                "{} incident ({}: {}, attribution: {})",
                self.check, self.signature.kind, self.signature.subject, self.attribution
            ),
        }
    }

    pub fn to_json_value(&self) -> Value {
        json!({
            "id": redact_secrets(&self.id),
            "status": self.status,
            "signature": self.signature.to_json_value(),
            "check": redact_secrets(&self.check),
            "attribution": self.attribution,
            "culprit_landing": self.culprit_landing.as_deref().map(redact_secrets),
            "batch": self.batch.as_deref().map(redact_secrets),
            "batch_ran_check": self.batch_ran_check,
            "affected_batches": self.affected_batches,
            "affected_changes": self.affected_changes,
            "opened_at_ms": self.opened_at_ms,
            "resolved_at_ms": self.resolved_at_ms,
            "opened_commit": self.opened_commit.as_deref().map(redact_secrets),
            "resolved_commit": self.resolved_commit.as_deref().map(redact_secrets),
            "diagnostic": self.diagnostic.as_deref().map(redact_secrets),
        })
    }

    pub fn from_json_str(fallback_id: &str, raw: &str) -> Result<Self, StoreError> {
        let value: Value = serde_json::from_str(raw)
            .map_err(|err| StoreError::InvalidInput(format!("invalid incident payload: {err}")))?;
        let obj = value.as_object().ok_or_else(|| {
            StoreError::InvalidInput("incident payload must be a JSON object".to_owned())
        })?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or(fallback_id)
            .to_owned();
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_owned();
        let sig_obj = obj.get("signature").and_then(Value::as_object);
        let check = obj
            .get("check")
            .and_then(Value::as_str)
            .or_else(|| sig_obj.and_then(|s| s.get("check")).and_then(Value::as_str))
            .unwrap_or("unknown")
            .to_owned();
        let signature = IncidentSignature {
            check: sig_obj
                .and_then(|s| s.get("check"))
                .and_then(Value::as_str)
                .unwrap_or(&check)
                .to_owned(),
            kind: sig_obj
                .and_then(|s| s.get("kind"))
                .and_then(Value::as_str)
                .unwrap_or("error")
                .to_owned(),
            subject: sig_obj
                .and_then(|s| s.get("subject"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
        };
        let attribution = obj
            .get("attribution")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned();
        let affected_batches = obj
            .get("affected_batches")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        let affected_changes = obj
            .get("affected_changes")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        Ok(Self {
            id,
            status,
            signature,
            check,
            attribution,
            culprit_landing: opt_string(obj.get("culprit_landing")),
            batch: opt_string(obj.get("batch")),
            batch_ran_check: obj.get("batch_ran_check").and_then(Value::as_bool),
            affected_batches,
            affected_changes,
            opened_at_ms: obj.get("opened_at_ms").and_then(Value::as_i64).unwrap_or(0),
            resolved_at_ms: obj.get("resolved_at_ms").and_then(Value::as_i64),
            opened_commit: opt_string(obj.get("opened_commit")),
            resolved_commit: opt_string(obj.get("resolved_commit")),
            diagnostic: opt_string(obj.get("diagnostic")),
        })
    }
}

fn opt_string(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn attribution_str(attribution: Attribution) -> &'static str {
    match attribution {
        Attribution::Infrastructure => "infrastructure",
        Attribution::Trunk => "trunk",
        Attribution::OneChange => "one_change",
        Attribution::Combination => "combination",
        Attribution::Unknown => "unknown",
    }
}

fn parse_verdict(verdict: Option<&str>, conclusion: Option<&str>) -> CheckVerdict {
    if let Some(v) = verdict {
        return match v.to_ascii_lowercase().as_str() {
            "pass" | "passed" | "success" => CheckVerdict::Pass,
            "fail" | "failed" | "failure" | "timed_out" | "action_required" => CheckVerdict::Fail,
            _ => CheckVerdict::NotEvaluated,
        };
    }
    match conclusion.map(str::to_ascii_uppercase).as_deref() {
        Some("SUCCESS") => CheckVerdict::Pass,
        Some("FAILURE" | "TIMED_OUT" | "ACTION_REQUIRED") => CheckVerdict::Fail,
        _ => CheckVerdict::NotEvaluated,
    }
}

#[derive(Debug, Clone)]
struct OpenIncidentState {
    record: IncidentRecord,
    opened_seq: i64,
    affected_change_set: BTreeSet<u64>,
}

#[derive(Debug, Clone)]
struct TrunkBreakage {
    signature: IncidentSignature,
    culprit_landing: Option<String>,
    batch: Option<String>,
    batch_ran_check: Option<bool>,
    commit: Option<String>,
}

#[derive(Debug, Clone)]
struct RecentBatch {
    members: BTreeSet<u64>,
    signatures: BTreeSet<IncidentSignature>,
}

/// Stateful projector that folds observations in append order into
/// `RecordKind::Incident` rows in `view_incidents`.
#[derive(Debug, Clone)]
pub struct IncidentProjector {
    thresholds: IncidentThresholds,
    next_incident_number: u64,
    open_by_signature: BTreeMap<IncidentSignature, OpenIncidentState>,
    broken_trunk_signatures: BTreeMap<IncidentSignature, TrunkBreakage>,
    broken_trunk_checks: BTreeMap<String, TrunkBreakage>,
    recent_batches: VecDeque<RecentBatch>,
}

impl Default for IncidentProjector {
    fn default() -> Self {
        Self::new()
    }
}

impl IncidentProjector {
    pub fn new() -> Self {
        Self::with_thresholds(IncidentThresholds::DEFAULT)
    }

    pub fn with_thresholds(thresholds: IncidentThresholds) -> Self {
        Self {
            thresholds,
            next_incident_number: 0,
            open_by_signature: BTreeMap::new(),
            broken_trunk_signatures: BTreeMap::new(),
            broken_trunk_checks: BTreeMap::new(),
            recent_batches: VecDeque::new(),
        }
    }

    /// Fold one observation in append order and emit any opened, updated, or
    /// closed `RecordKind::Incident` rows.
    pub fn project(&mut self, obs: &Observation) -> Vec<DerivedRecord> {
        let Ok(value) = serde_json::from_str::<Value>(&obs.payload) else {
            return Vec::new();
        };
        let Some(kind) = value.get("kind").and_then(Value::as_str) else {
            return Vec::new();
        };
        match kind {
            "trunk" | "main" | "trunk_verdict" => self.project_trunk(obs, &value),
            "queue_batch" => self.project_queue_batch(obs, &value),
            _ => Vec::new(),
        }
    }

    fn project_trunk(&mut self, obs: &Observation, value: &Value) -> Vec<DerivedRecord> {
        let commit = opt_string(value.get("commit").or_else(|| value.get("oid")));
        let culprit_landing = parse_culprit_landing(value.get("culprit_landing"))
            .or_else(|| parse_culprit_landing(value.get("landing_pr")));
        let batch = opt_string(value.get("batch"));
        let batch_ran_check = value.get("batch_ran_check").and_then(Value::as_bool);
        let is_infrastructure = value
            .get("is_infrastructure")
            .and_then(Value::as_bool)
            .unwrap_or(false);

        let mut emitted = Vec::new();

        // 1. Explicit `checks` array on trunk observation.
        if let Some(checks) = value.get("checks").and_then(Value::as_array) {
            for check in checks {
                let Some(name) = check
                    .get("name")
                    .or_else(|| check.get("check"))
                    .and_then(Value::as_str)
                else {
                    continue;
                };
                let verdict = parse_verdict(
                    check.get("verdict").and_then(Value::as_str),
                    check.get("conclusion").and_then(Value::as_str),
                );
                let diagnostic = combine_json_diagnostic(check);
                self.apply_trunk_check_verdict(
                    obs,
                    name,
                    verdict,
                    diagnostic.as_deref(),
                    commit.as_deref(),
                    culprit_landing.as_deref(),
                    batch.as_deref(),
                    batch_ran_check,
                    is_infrastructure,
                    &mut emitted,
                );
            }
            return emitted;
        }

        // 2. Single-check fields on root.
        if let Some(name) = value
            .get("check")
            .or_else(|| value.get("name"))
            .and_then(Value::as_str)
        {
            let verdict = parse_verdict(
                value.get("verdict").and_then(Value::as_str),
                value.get("conclusion").and_then(Value::as_str),
            );
            let diagnostic = combine_json_diagnostic(value);
            self.apply_trunk_check_verdict(
                obs,
                name,
                verdict,
                diagnostic.as_deref(),
                commit.as_deref(),
                culprit_landing.as_deref(),
                batch.as_deref(),
                batch_ran_check,
                is_infrastructure,
                &mut emitted,
            );
            return emitted;
        }

        // 3. Recorded-window `main` event shape (`ratchet_broken` / `ratchet_files`).
        if let Some(broken) = value.get("ratchet_broken").and_then(Value::as_bool) {
            let verdict = if broken {
                CheckVerdict::Fail
            } else {
                CheckVerdict::Pass
            };
            let diagnostic = if broken {
                let first_file = value
                    .get("ratchet_files")
                    .and_then(Value::as_array)
                    .and_then(|files| files.first())
                    .and_then(Value::as_str)
                    .unwrap_or("file-size-ratchet");
                Some(format!(
                    "ERROR: {first_file}: 1 lines exceeds allowlist cap 0"
                ))
            } else {
                None
            };
            self.apply_trunk_check_verdict(
                obs,
                "check (linux static)",
                verdict,
                diagnostic.as_deref(),
                commit.as_deref(),
                culprit_landing.as_deref(),
                batch.as_deref(),
                batch_ran_check,
                is_infrastructure,
                &mut emitted,
            );
        }

        emitted
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_trunk_check_verdict(
        &mut self,
        obs: &Observation,
        check_name: &str,
        verdict: CheckVerdict,
        diagnostic: Option<&str>,
        commit: Option<&str>,
        culprit_landing: Option<&str>,
        batch: Option<&str>,
        batch_ran_check: Option<bool>,
        is_infrastructure: bool,
        emitted: &mut Vec<DerivedRecord>,
    ) {
        match verdict {
            CheckVerdict::Fail => {
                let diag = diagnostic.unwrap_or("");
                let sig = IncidentSignature::from_diagnostic(check_name, diag);
                let breakage = TrunkBreakage {
                    signature: sig.clone(),
                    culprit_landing: culprit_landing.map(ToOwned::to_owned),
                    batch: batch.map(ToOwned::to_owned),
                    batch_ran_check,
                    commit: commit.map(ToOwned::to_owned),
                };
                self.broken_trunk_signatures
                    .insert(sig.clone(), breakage.clone());
                self.broken_trunk_checks
                    .insert(sig.check.clone(), breakage.clone());
                if sig.check != check_name {
                    self.broken_trunk_checks
                        .insert(check_name.to_owned(), breakage);
                }

                if self.open_by_signature.contains_key(&sig) {
                    return;
                }
                if !should_open_incident(true, 0, false, self.thresholds) {
                    return;
                }

                let attribution = attribute_batch(&AttributionInput {
                    is_infrastructure,
                    reproduces_on_trunk: true,
                    failing_members_alone: 0,
                    all_members_pass_alone: false,
                    member_count: 0,
                    historical_single_culprit: false,
                });
                let record = self.open_incident(
                    obs,
                    sig,
                    attribution,
                    culprit_landing.map(ToOwned::to_owned),
                    batch.map(ToOwned::to_owned),
                    batch_ran_check,
                    0,
                    &[],
                    commit.map(ToOwned::to_owned),
                    diagnostic.filter(|d| !d.is_empty()).map(ToOwned::to_owned),
                );
                emitted.push(to_derived_record(obs.seq, &record));
            }
            CheckVerdict::Pass => {
                if !should_close_incident(verdict) {
                    return;
                }
                let matching_sigs: Vec<IncidentSignature> = self
                    .open_by_signature
                    .iter()
                    .filter(|(sig, state)| {
                        let check_matches = sig.check == check_name
                            || state.record.check == check_name
                            || (check_name == "check (linux static)"
                                && sig.check == "file-size-ratchet");
                        if !check_matches {
                            return false;
                        }
                        is_later_trunk_commit(
                            state.opened_seq,
                            state.record.opened_commit.as_deref(),
                            obs.seq,
                            commit,
                        )
                    })
                    .map(|(sig, _)| sig.clone())
                    .collect();

                for sig in matching_sigs {
                    if let Some(mut state) = self.open_by_signature.remove(&sig) {
                        self.broken_trunk_signatures.remove(&sig);
                        self.broken_trunk_checks.remove(&sig.check);
                        self.broken_trunk_checks.remove(check_name);
                        state.record.status = "closed".to_owned();
                        state.record.resolved_at_ms = Some(obs.occurred_at_ms);
                        state.record.resolved_commit = commit.map(ToOwned::to_owned);
                        emitted.push(to_derived_record(obs.seq, &state.record));
                    }
                }
            }
            CheckVerdict::NotEvaluated => {
                // Guardrail: never close an open incident when a check is skipped or not evaluated.
                let _ = should_close_incident(verdict);
            }
        }
    }

    fn project_queue_batch(&mut self, obs: &Observation, value: &Value) -> Vec<DerivedRecord> {
        let outcome = value
            .get("outcome")
            .and_then(Value::as_str)
            .unwrap_or("pending")
            .to_ascii_lowercase();
        if !matches!(outcome.as_str(), "passed" | "failed") {
            return Vec::new();
        }

        let members: Vec<u64> = value
            .get("members")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
            .unwrap_or_default();
        let batch_label = opt_string(value.get("id")).or_else(|| {
            value
                .get("number")
                .and_then(Value::as_u64)
                .map(|n| format!("batch-{n}"))
        });

        let mut raw_diagnostics: Vec<(String, String)> = Vec::new();
        if let Some(map) = value
            .get("failure_diagnostics")
            .or_else(|| value.get("diagnostics"))
            .and_then(Value::as_object)
        {
            for (check_name, diag) in map {
                if let Some(text) = diag.as_str() {
                    raw_diagnostics.push((check_name.clone(), text.to_owned()));
                }
            }
        }
        if let Some(failed_jobs) = value.get("jobs_failed").and_then(Value::as_array) {
            for job in failed_jobs.iter().filter_map(Value::as_str) {
                if !raw_diagnostics.iter().any(|(name, _)| name == job) {
                    raw_diagnostics.push((job.to_owned(), String::new()));
                }
            }
        }

        let mut parsed_sigs: Vec<(IncidentSignature, String)> = Vec::new();
        let mut sig_set = BTreeSet::new();
        if outcome == "failed" {
            for (check_name, diag) in raw_diagnostics {
                let sig = IncidentSignature::from_diagnostic(&check_name, &diag);
                if sig_set.insert(sig.clone()) {
                    parsed_sigs.push((sig, diag));
                }
            }
        }

        let member_set: BTreeSet<u64> = members.iter().copied().collect();
        self.recent_batches.push_back(RecentBatch {
            members: member_set,
            signatures: sig_set,
        });
        while self.recent_batches.len() > self.thresholds.window_size {
            self.recent_batches.pop_front();
        }

        if outcome != "failed" {
            return Vec::new();
        }

        let explicit_infra = value
            .get("is_infrastructure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let explicit_trunk = value.get("reproduces_on_trunk").and_then(Value::as_bool);
        let failing_members_alone = value
            .get("failing_members_alone")
            .and_then(Value::as_u64)
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0);
        let all_members_pass_alone = value
            .get("all_members_pass_alone")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let explicit_historical = value
            .get("historical_single_culprit")
            .and_then(Value::as_bool);
        let base_commit = opt_string(value.get("base_commit"));

        let mut emitted = Vec::new();
        for (sig, diag) in parsed_sigs {
            let trunk_breakage = self
                .broken_trunk_signatures
                .get(&sig)
                .or_else(|| self.broken_trunk_checks.get(&sig.check))
                .cloned();
            let reproduces_on_trunk = explicit_trunk.unwrap_or(false) || trunk_breakage.is_some();
            let historical_single_culprit = explicit_historical
                .unwrap_or_else(|| has_historical_single_culprit(&self.recent_batches, &sig));

            let attribution = attribute_batch(&AttributionInput {
                is_infrastructure: explicit_infra,
                reproduces_on_trunk,
                failing_members_alone,
                all_members_pass_alone,
                member_count: members.len(),
                historical_single_culprit,
            });

            // If a trunk incident is already open for this signature (or same broken trunk check),
            // attribute this batch to that incident and update affected counts.
            let target_sig = if attribution == Attribution::Trunk {
                trunk_breakage
                    .as_ref()
                    .map(|b| b.signature.clone())
                    .filter(|trunk_sig| self.open_by_signature.contains_key(trunk_sig))
                    .or_else(|| {
                        self.open_by_signature
                            .contains_key(&sig)
                            .then_some(sig.clone())
                    })
            } else if self.open_by_signature.contains_key(&sig) {
                Some(sig.clone())
            } else {
                None
            };

            if let Some(existing_sig) = target_sig {
                if let Some(state) = self.open_by_signature.get_mut(&existing_sig) {
                    state.record.affected_batches += 1;
                    for &member in &members {
                        state.affected_change_set.insert(member);
                    }
                    state.record.affected_changes =
                        state.affected_change_set.iter().copied().collect();
                    if state.record.batch.is_none() {
                        state.record.batch = batch_label.clone();
                    }
                    if state.record.diagnostic.is_none() && !diag.is_empty() {
                        state.record.diagnostic = Some(diag);
                    }
                    emitted.push(to_derived_record(obs.seq, &state.record));
                }
                continue;
            }

            let (recent_matching_batches, common_change_present) =
                window_stats(&self.recent_batches, &sig);
            let trunk_broken = attribution == Attribution::Trunk;
            if should_open_incident(
                trunk_broken,
                recent_matching_batches,
                common_change_present,
                self.thresholds,
            ) {
                let record = self.open_incident(
                    obs,
                    sig,
                    attribution,
                    trunk_breakage
                        .as_ref()
                        .and_then(|b| b.culprit_landing.clone()),
                    batch_label
                        .clone()
                        .or_else(|| trunk_breakage.as_ref().and_then(|b| b.batch.clone())),
                    trunk_breakage.as_ref().and_then(|b| b.batch_ran_check),
                    recent_matching_batches.max(1),
                    &members,
                    trunk_breakage
                        .and_then(|b| b.commit)
                        .or_else(|| base_commit.clone()),
                    (!diag.is_empty()).then_some(diag),
                );
                emitted.push(to_derived_record(obs.seq, &record));
            }
        }

        emitted
    }

    #[allow(clippy::too_many_arguments)]
    fn open_incident(
        &mut self,
        obs: &Observation,
        signature: IncidentSignature,
        attribution: Attribution,
        culprit_landing: Option<String>,
        batch: Option<String>,
        batch_ran_check: Option<bool>,
        affected_batches: usize,
        members: &[u64],
        opened_commit: Option<String>,
        diagnostic: Option<String>,
    ) -> IncidentRecord {
        self.next_incident_number += 1;
        let id = format!("inc-{:06}", self.next_incident_number);
        let affected_change_set: BTreeSet<u64> = members.iter().copied().collect();
        let record = IncidentRecord {
            id,
            status: "open".to_owned(),
            check: signature.check.clone(),
            signature: signature.clone(),
            attribution: attribution_str(attribution).to_owned(),
            culprit_landing,
            batch,
            batch_ran_check,
            affected_batches,
            affected_changes: affected_change_set.iter().copied().collect(),
            opened_at_ms: obs.occurred_at_ms,
            resolved_at_ms: None,
            opened_commit,
            resolved_commit: None,
            diagnostic,
        };
        self.open_by_signature.insert(
            signature,
            OpenIncidentState {
                record: record.clone(),
                opened_seq: obs.seq,
                affected_change_set,
            },
        );
        record
    }
}

fn is_later_trunk_commit(
    opened_seq: i64,
    opened_commit: Option<&str>,
    obs_seq: i64,
    commit: Option<&str>,
) -> bool {
    if obs_seq <= opened_seq {
        return false;
    }
    match (opened_commit, commit) {
        (Some(opened), Some(current)) => opened != current,
        _ => true,
    }
}

fn parse_culprit_landing(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => n.as_u64().map(|pr| format!("PR #{pr}")),
        _ => None,
    }
}

fn combine_json_diagnostic(value: &Value) -> Option<String> {
    if let Some(diag) = opt_string(value.get("diagnostic")) {
        return Some(diag);
    }
    let title = opt_string(value.get("title"));
    let text = opt_string(value.get("text").or_else(|| value.get("summary")));
    match (title, text) {
        (Some(t), Some(b)) if t == b => Some(t),
        (Some(t), Some(b)) => Some(format!("{t}\n{b}")),
        (Some(t), None) => Some(t),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

fn window_stats(window: &VecDeque<RecentBatch>, sig: &IncidentSignature) -> (usize, bool) {
    let mut matching_count = 0_usize;
    let mut common: Option<BTreeSet<u64>> = None;
    for batch in window {
        if batch.signatures.contains(sig) {
            matching_count += 1;
            common = Some(match common {
                None => batch.members.clone(),
                Some(existing) => existing
                    .intersection(&batch.members)
                    .copied()
                    .collect::<BTreeSet<_>>(),
            });
        }
    }
    let common_change_present = common.is_some_and(|set| !set.is_empty());
    (matching_count, common_change_present)
}

fn has_historical_single_culprit(window: &VecDeque<RecentBatch>, sig: &IncidentSignature) -> bool {
    let mut candidates = BTreeSet::new();
    for batch in window {
        if batch.signatures.contains(sig) {
            candidates.extend(batch.members.iter().copied());
        }
    }
    let mut culprits = 0_usize;
    for candidate in candidates {
        let mut with_candidate_total = 0_usize;
        let mut with_candidate_failed = 0_usize;
        let mut without_candidate_clean = 0_usize;
        for batch in window {
            let has_sig = batch.signatures.contains(sig);
            if batch.members.contains(&candidate) {
                with_candidate_total += 1;
                if has_sig {
                    with_candidate_failed += 1;
                }
            } else if !has_sig {
                without_candidate_clean += 1;
            }
        }
        if with_candidate_total > 0
            && with_candidate_total == with_candidate_failed
            && without_candidate_clean >= 2
        {
            culprits += 1;
        }
    }
    culprits == 1
}

fn to_derived_record(source_seq: i64, record: &IncidentRecord) -> DerivedRecord {
    DerivedRecord {
        kind: RecordKind::Incident,
        id: record.id.clone(),
        source_seq,
        payload: record.to_json_value().to_string(),
    }
}

impl SqliteStore {
    /// Read all derived incident records from `view_incidents`, ordered by ID.
    pub fn list_incidents(&self) -> Result<Vec<IncidentRecord>, StoreError> {
        self.list_view_records(RecordKind::Incident)?
            .into_iter()
            .map(|row| IncidentRecord::from_json_str(&row.id, &row.payload))
            .collect()
    }
}

/// Read derived incidents from the configured `SUP_STORE_PATH` store if present.
pub fn list_configured_incidents() -> Result<Vec<IncidentRecord>, StoreError> {
    let Some(path) = SqliteStore::configured_path() else {
        return Ok(Vec::new());
    };
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    SqliteStore::open_readonly(path)?.list_incidents()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewAction, ObservationInput, sha256_hex};

    fn obs_input(native_id: &str, occurred_at_ms: i64, payload: Value) -> ObservationInput {
        let payload = payload.to_string();
        ObservationInput {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: "acct-1".to_owned(),
            native_id: native_id.to_owned(),
            observed_at_ms: occurred_at_ms,
            occurred_at_ms,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload,
        }
    }

    #[test]
    fn stateful_rebuild_views_is_deterministic_and_leaves_actions_untouched() {
        let db = crate::tests::temp_db("incident-deterministic");
        let mut store = SqliteStore::open(&db).unwrap();

        store
            .record_action(&NewAction {
                id: "act-1".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                action_class: "local_write".to_owned(),
                state: "done".to_owned(),
                actor: "human".to_owned(),
                account: "acct-1".to_owned(),
                grant_id: None,
                payload: "{}".to_owned(),
                outcome: Some("ok".to_owned()),
                created_at_ms: 100,
                updated_at_ms: 100,
            })
            .unwrap();

        store
            .append_observation(&obs_input(
                "trunk/c1",
                1_000,
                json!({
                    "kind": "trunk",
                    "commit": "c1",
                    "landing_pr": 4568,
                    "batch": "batch-4631",
                    "batch_ran_check": false,
                    "checks": [{
                        "name": "check (linux static)",
                        "verdict": "fail",
                        "text": "ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds allowlist cap 800"
                    }]
                }),
            ))
            .unwrap();
        store
            .append_observation(&obs_input(
                "batch/4650",
                2_000,
                json!({
                    "kind": "queue_batch",
                    "number": 4650,
                    "members": [4568, 4493],
                    "outcome": "failed",
                    "jobs_failed": ["check (linux static)"],
                    "failure_diagnostics": {
                        "check (linux static)": "ERROR: scripts/experiment-2/selftest-perf.sh: 840 lines exceeds allowlist cap 800"
                    }
                }),
            ))
            .unwrap();

        let mut p1 = IncidentProjector::new();
        let meta1 = store.rebuild_views(1, |obs| p1.project(obs)).unwrap();
        let first = store.list_incidents().unwrap();
        assert_eq!(meta1.last_observation_seq, 2);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].status, "open");
        assert_eq!(first[0].attribution, "trunk");
        assert_eq!(first[0].culprit_landing.as_deref(), Some("PR #4568"));
        assert_eq!(first[0].affected_batches, 1);
        assert_eq!(first[0].affected_changes, vec![4493, 4568]);

        let mut p2 = IncidentProjector::new();
        let meta2 = store.rebuild_views(1, |obs| p2.project(obs)).unwrap();
        let second = store.list_incidents().unwrap();
        assert_eq!(meta1, meta2);
        assert_eq!(first, second);
        assert_eq!(store.list_actions().unwrap().len(), 1);
    }

    #[test]
    fn opens_on_three_of_ten_batches_without_common_change_and_closes_only_on_later_trunk_pass() {
        let db = crate::tests::temp_db("incident-window");
        let mut store = SqliteStore::open(&db).unwrap();

        // Three failed batches with same signature and no common PR across all 3.
        for (idx, members) in [(1_u64, vec![10, 11]), (2, vec![11, 12]), (3, vec![13, 14])] {
            store
                .append_observation(&obs_input(
                    &format!("batch/{idx}"),
                    (idx as i64) * 1_000,
                    json!({
                        "kind": "queue_batch",
                        "number": idx,
                        "members": members,
                        "outcome": "failed",
                        "jobs_failed": ["check (linux)"],
                        "failure_diagnostics": {
                            "check (linux)": "error[E0425]: cannot find value `x`"
                        }
                    }),
                ))
                .unwrap();
        }

        let mut projector = IncidentProjector::new();
        store
            .rebuild_views(1, |obs| projector.project(obs))
            .unwrap();
        let incidents = store.list_incidents().unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].status, "open");
        assert_eq!(incidents[0].signature.check, "check (linux)");
        assert_eq!(incidents[0].signature.kind, "compile-error");
        assert_eq!(incidents[0].signature.subject, "E0425");
        assert_eq!(incidents[0].affected_batches, 3);

        // Skipped / not evaluated trunk check must NOT close the incident.
        store
            .append_observation(&obs_input(
                "trunk/c2",
                4_000,
                json!({
                    "kind": "trunk",
                    "commit": "c2",
                    "checks": [{
                        "name": "check (linux)",
                        "conclusion": "SKIPPED"
                    }]
                }),
            ))
            .unwrap();
        let mut projector = IncidentProjector::new();
        store
            .rebuild_views(1, |obs| projector.project(obs))
            .unwrap();
        assert_eq!(store.list_incidents().unwrap()[0].status, "open");

        // Passing verdict on a later trunk commit closes the incident.
        store
            .append_observation(&obs_input(
                "trunk/c3",
                5_000,
                json!({
                    "kind": "trunk",
                    "commit": "c3",
                    "checks": [{
                        "name": "check (linux)",
                        "verdict": "pass"
                    }]
                }),
            ))
            .unwrap();
        let mut projector = IncidentProjector::new();
        store
            .rebuild_views(1, |obs| projector.project(obs))
            .unwrap();
        let after = store.list_incidents().unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].status, "closed");
        assert_eq!(after[0].resolved_at_ms, Some(5_000));
        assert_eq!(after[0].resolved_commit.as_deref(), Some("c3"));
    }

    #[test]
    fn common_change_across_three_batches_does_not_open_shared_incident() {
        let db = crate::tests::temp_db("incident-common-change");
        let mut store = SqliteStore::open(&db).unwrap();

        for idx in 1..=3_u64 {
            store
                .append_observation(&obs_input(
                    &format!("batch/{idx}"),
                    (idx as i64) * 1_000,
                    json!({
                        "kind": "queue_batch",
                        "number": idx,
                        "members": [99, idx + 100],
                        "outcome": "failed",
                        "jobs_failed": ["check (linux)"],
                        "failure_diagnostics": {
                            "check (linux)": "error[E0425]: cannot find value `x`"
                        }
                    }),
                ))
                .unwrap();
        }
        let mut projector = IncidentProjector::new();
        store
            .rebuild_views(1, |obs| projector.project(obs))
            .unwrap();
        assert!(store.list_incidents().unwrap().is_empty());
    }
}
