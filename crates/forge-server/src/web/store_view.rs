use std::collections::BTreeMap;

use forge_core::trunk::{CheckVerdict, TrunkHealth};
use forge_store::{DerivedRecord, RecordKind, SqliteStore, StoreError};
use serde_json::Value;

use super::{
    BreakageView, ChangeBucket, ChangeRow, CheckHistoryEntry, DataStatus, ExposureView,
    LandingView, OpenIncidentView, TrunkCheckView, TrunkSummary, TrunkView, Views,
};
use crate::views::{
    age_field, is_incident_open, is_trunk_summary_verdict, parse_check_verdict, parse_payload,
    parse_trunk_health, str_field,
};

struct StoreRecords {
    changes: Vec<DerivedRecord>,
    checks: Vec<DerivedRecord>,
    verdicts: Vec<DerivedRecord>,
    incidents: Vec<DerivedRecord>,
    landings: Vec<DerivedRecord>,
    observation_count: i64,
    latest_observation_seq: i64,
    view_meta: Option<forge_store::ViewMeta>,
}

impl StoreRecords {
    fn load(store: &SqliteStore) -> Result<Self, StoreError> {
        Ok(Self {
            changes: store.list_view_records(RecordKind::Change)?,
            checks: store.list_view_records(RecordKind::Check)?,
            verdicts: store.list_view_records(RecordKind::Verdict)?,
            incidents: store.list_view_records(RecordKind::Incident)?,
            landings: store.list_view_records(RecordKind::Landing)?,
            observation_count: store.observation_count()?,
            latest_observation_seq: store.latest_observation_seq()?,
            view_meta: store.view_meta()?,
        })
    }

    fn has_any_derived(&self) -> bool {
        !self.changes.is_empty()
            || !self.checks.is_empty()
            || !self.verdicts.is_empty()
            || !self.incidents.is_empty()
            || !self.landings.is_empty()
    }

    fn base_status(&self) -> (DataStatus, Vec<String>) {
        if !self.has_any_derived() && self.observation_count == 0 {
            return (DataStatus::Empty, Vec::new());
        }
        let mut missing = Vec::new();
        match &self.view_meta {
            None if self.observation_count > 0 => missing.push("derived_views".to_owned()),
            None => missing.push("view_meta".to_owned()),
            Some(meta) if self.latest_observation_seq > meta.last_observation_seq => {
                missing.push("stale_views".to_owned());
            }
            Some(_) => {}
        }
        if !missing.is_empty() {
            (DataStatus::Partial, missing)
        } else if !self.has_any_derived() {
            (DataStatus::Empty, Vec::new())
        } else {
            (DataStatus::Ready, Vec::new())
        }
    }
}

impl Views {
    pub fn from_store(store: &SqliteStore) -> Result<Self, StoreError> {
        let records = StoreRecords::load(store)?;
        Ok(Self {
            landing: project_landing(&records),
            trunk: project_trunk(&records),
            diff: None,
        })
    }
}

impl LandingView {
    pub fn from_store(store: &SqliteStore) -> Result<Self, StoreError> {
        let records = StoreRecords::load(store)?;
        Ok(project_landing(&records))
    }
}

impl TrunkView {
    pub fn from_store(store: &SqliteStore) -> Result<Self, StoreError> {
        let records = StoreRecords::load(store)?;
        Ok(project_trunk(&records))
    }
}

fn project_landing(records: &StoreRecords) -> LandingView {
    let (mut data_status, mut missing_sources) = records.base_status();
    if data_status == DataStatus::Empty {
        return LandingView::default();
    }

    let checks = build_checks(records);
    let breakages = build_breakages(records);
    let open_incident = select_open_incident(records);
    let trunk = build_trunk_summary(records, &checks, open_incident.is_some());
    let changes = build_changes(records);

    if trunk.is_none()
        && (!changes.is_empty() || !breakages.is_empty())
        && !missing_sources.iter().any(|s| s == "trunk")
    {
        missing_sources.push("trunk".to_owned());
        data_status = DataStatus::Partial;
    }

    LandingView {
        data_status,
        missing_sources,
        trunk,
        open_incident,
        changes,
    }
}

fn project_trunk(records: &StoreRecords) -> TrunkView {
    let (mut data_status, mut missing_sources) = records.base_status();
    if data_status == DataStatus::Empty {
        return TrunkView::default();
    }

    let checks = build_checks(records);
    let breakages = build_breakages(records);
    let exposure = build_exposure(records);

    if checks.is_empty() && breakages.is_empty() && exposure.is_empty() {
        if !records.changes.is_empty() {
            if !missing_sources.iter().any(|s| s == "checks") {
                missing_sources.push("checks".to_owned());
            }
            data_status = DataStatus::Partial;
        } else if missing_sources.is_empty() {
            return TrunkView::default();
        }
    }

    TrunkView {
        data_status,
        missing_sources,
        checks,
        breakages,
        exposure,
    }
}

fn build_changes(records: &StoreRecords) -> Vec<ChangeRow> {
    records
        .changes
        .iter()
        .map(|record| {
            let payload = parse_payload(record);
            let bucket = match str_field(&payload, &["bucket", "step", "action"])
                .map(str::to_ascii_lowercase)
                .as_deref()
            {
                Some("decide") => ChangeBucket::Decide,
                Some("repair") => ChangeBucket::Repair,
                Some("wait") => ChangeBucket::Wait,
                _ => ChangeBucket::Unknown,
            };
            ChangeRow {
                bucket,
                change: str_field(&payload, &["change", "title", "id"])
                    .unwrap_or(&record.id)
                    .to_owned(),
                account: str_field(&payload, &["account"])
                    .unwrap_or("unknown")
                    .to_owned(),
                repository: str_field(&payload, &["repository"])
                    .unwrap_or("unknown")
                    .to_owned(),
                reason: str_field(&payload, &["reason", "reason_code"])
                    .unwrap_or("")
                    .to_owned(),
                age: age_field(&payload),
            }
        })
        .collect()
}

fn select_open_incident(records: &StoreRecords) -> Option<OpenIncidentView> {
    records
        .incidents
        .iter()
        .filter_map(|record| {
            let payload = parse_payload(record);
            if !is_incident_open(&payload) {
                return None;
            }
            let age = age_field(&payload);
            let view = OpenIncidentView {
                id: str_field(&payload, &["id"])
                    .unwrap_or(&record.id)
                    .to_owned(),
                check: str_field(&payload, &["check"])
                    .unwrap_or("unknown")
                    .to_owned(),
                culprit_landing: str_field(&payload, &["culprit_landing"]).map(str::to_owned),
                batch: str_field(&payload, &["batch"]).map(str::to_owned),
                batch_ran_check: payload.get("batch_ran_check").and_then(Value::as_bool),
                affected_count: payload
                    .get("affected_count")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok()),
                age,
            };
            Some((
                age.unwrap_or(i64::MIN),
                record.source_seq,
                record.id.clone(),
                view,
            ))
        })
        .max_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)))
        .map(|(_, _, _, view)| view)
}

fn build_trunk_summary(
    records: &StoreRecords,
    checks: &[TrunkCheckView],
    has_open_incident: bool,
) -> Option<TrunkSummary> {
    let mut explicit_verdict: Option<TrunkHealth> = None;
    let mut branch: Option<String> = None;
    let mut commit: Option<String> = None;
    let mut latest_age: Option<i64> = None;

    for record in &records.verdicts {
        let payload = parse_payload(record);
        if is_trunk_summary_verdict(&payload) {
            if let Some(health) = parse_trunk_health(&payload) {
                explicit_verdict = Some(health);
            }
            if let Some(b) = str_field(&payload, &["branch"]) {
                branch = Some(b.to_owned());
            }
            if let Some(c) = str_field(&payload, &["commit"]) {
                commit = Some(c.to_owned());
            }
            if let Some(age) = age_field(&payload) {
                latest_age = Some(latest_age.map_or(age, |prev| prev.max(age)));
            }
        }
    }

    for record in &records.checks {
        let payload = parse_payload(record);
        if branch.is_none()
            && let Some(b) = str_field(&payload, &["branch"])
        {
            branch = Some(b.to_owned());
        }
        if commit.is_none()
            && let Some(c) = str_field(&payload, &["commit"])
        {
            commit = Some(c.to_owned());
        }
        if let Some(age) = age_field(&payload) {
            latest_age = Some(latest_age.map_or(age, |prev| prev.max(age)));
        }
    }

    for record in &records.landings {
        let payload = parse_payload(record);
        if branch.is_none()
            && let Some(b) = str_field(&payload, &["branch"])
        {
            branch = Some(b.to_owned());
        }
        if commit.is_none()
            && let Some(c) = str_field(&payload, &["commit"])
        {
            commit = Some(c.to_owned());
        }
        if let Some(age) = age_field(&payload) {
            latest_age = Some(latest_age.map_or(age, |prev| prev.max(age)));
        }
    }

    for check in checks {
        if let Some(age) = check.age {
            latest_age = Some(latest_age.map_or(age, |prev| prev.max(age)));
        }
        if commit.is_none()
            && let Some(entry) = check.history.first()
        {
            commit = Some(entry.commit.clone());
        }
    }

    if checks.is_empty() && explicit_verdict.is_none() && !has_open_incident {
        return None;
    }

    let passed = checks
        .iter()
        .filter(|check| check.verdict == CheckVerdict::Pass)
        .count();
    let failed = checks
        .iter()
        .filter(|check| check.verdict == CheckVerdict::Fail)
        .count();
    let not_evaluated = checks
        .iter()
        .filter(|check| check.verdict == CheckVerdict::NotEvaluated)
        .count();

    let verdict = explicit_verdict.unwrap_or(if failed > 0 || has_open_incident {
        TrunkHealth::Broken
    } else if passed > 0 && not_evaluated == 0 {
        TrunkHealth::Working
    } else {
        TrunkHealth::Unknown
    });

    Some(TrunkSummary {
        verdict,
        branch,
        commit,
        passed,
        failed,
        not_evaluated,
        age: latest_age,
    })
}

fn build_checks(records: &StoreRecords) -> Vec<TrunkCheckView> {
    let mut by_name: BTreeMap<String, TrunkCheckView> = BTreeMap::new();

    for record in &records.checks {
        let payload = parse_payload(record);
        let name = str_field(&payload, &["name", "check"])
            .unwrap_or(&record.id)
            .to_owned();
        let history = parse_history(&payload);
        by_name.insert(
            name.clone(),
            TrunkCheckView {
                name,
                account: str_field(&payload, &["account"]).map(str::to_owned),
                repository: str_field(&payload, &["repository"]).map(str::to_owned),
                reason: str_field(&payload, &["reason"]).map(str::to_owned),
                verdict: parse_check_verdict(&payload),
                age: age_field(&payload),
                history,
            },
        );
    }

    for record in &records.verdicts {
        let payload = parse_payload(record);
        if is_trunk_summary_verdict(&payload) {
            continue;
        }
        let name = str_field(&payload, &["check", "name"])
            .unwrap_or(&record.id)
            .to_owned();
        let verdict = parse_check_verdict(&payload);
        let age = age_field(&payload);
        let commit = str_field(&payload, &["commit"]).map(str::to_owned);
        let extra_history = parse_history(&payload);

        let entry = by_name
            .entry(name.clone())
            .or_insert_with(|| TrunkCheckView {
                name,
                account: str_field(&payload, &["account"]).map(str::to_owned),
                repository: str_field(&payload, &["repository"]).map(str::to_owned),
                reason: str_field(&payload, &["reason"]).map(str::to_owned),
                verdict,
                age,
                history: Vec::new(),
            });

        let newer = match (entry.age, age) {
            (Some(old), Some(new)) => new >= old,
            (None, Some(_)) => true,
            _ => true,
        };
        if newer {
            entry.verdict = verdict;
            if let Some(a) = age {
                entry.age = Some(a);
            }
            if let Some(account) = str_field(&payload, &["account"]) {
                entry.account = Some(account.to_owned());
            }
            if let Some(repository) = str_field(&payload, &["repository"]) {
                entry.repository = Some(repository.to_owned());
            }
            if let Some(reason) = str_field(&payload, &["reason"]) {
                entry.reason = Some(reason.to_owned());
            }
        }
        if !extra_history.is_empty() {
            entry.history.extend(extra_history);
        } else if let Some(commit) = commit {
            entry.history.push(CheckHistoryEntry {
                commit,
                verdict,
                age,
            });
        }
    }

    for check in by_name.values_mut() {
        check
            .history
            .sort_by(|a, b| b.age.cmp(&a.age).then_with(|| a.commit.cmp(&b.commit)));
    }

    by_name.into_values().collect()
}

fn parse_history(payload: &Value) -> Vec<CheckHistoryEntry> {
    payload
        .get("history")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    let commit = str_field(item, &["commit"])?.to_owned();
                    Some(CheckHistoryEntry {
                        commit,
                        verdict: parse_check_verdict(item),
                        age: age_field(item),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn build_breakages(records: &StoreRecords) -> Vec<BreakageView> {
    records
        .incidents
        .iter()
        .map(|record| {
            let payload = parse_payload(record);
            BreakageView {
                id: str_field(&payload, &["id"])
                    .unwrap_or(&record.id)
                    .to_owned(),
                check: str_field(&payload, &["check"])
                    .unwrap_or("unknown")
                    .to_owned(),
                account: str_field(&payload, &["account"]).map(str::to_owned),
                repository: str_field(&payload, &["repository"]).map(str::to_owned),
                reason: str_field(&payload, &["reason"]).map(str::to_owned),
                culprit_landing: str_field(&payload, &["culprit_landing"]).map(str::to_owned),
                batch: str_field(&payload, &["batch"]).map(str::to_owned),
                batch_ran_check: payload.get("batch_ran_check").and_then(Value::as_bool),
                repairing_change: str_field(&payload, &["repairing_change"]).map(str::to_owned),
                status: str_field(&payload, &["status", "state"])
                    .unwrap_or("Open")
                    .to_owned(),
                age: age_field(&payload),
            }
        })
        .collect()
}

fn build_exposure(records: &StoreRecords) -> Vec<ExposureView> {
    let mut entries = Vec::new();
    for record in records.landings.iter().chain(records.checks.iter()) {
        let payload = parse_payload(record);
        let skipped_paths: Vec<String> = payload
            .get("skipped_paths")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let explicit = payload
            .get("exposure")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if skipped_paths.is_empty() && !explicit {
            continue;
        }
        entries.push(ExposureView {
            check: str_field(&payload, &["check", "name"])
                .unwrap_or(&record.id)
                .to_owned(),
            account: str_field(&payload, &["account"]).map(str::to_owned),
            repository: str_field(&payload, &["repository"]).map(str::to_owned),
            skipped_paths,
            reason: str_field(&payload, &["exposure_reason", "reason"])
                .unwrap_or("Check skipped on landing batch")
                .to_owned(),
            age: age_field(&payload),
        });
    }
    entries
}
