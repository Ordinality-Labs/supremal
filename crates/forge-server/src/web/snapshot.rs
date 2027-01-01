use std::collections::BTreeMap;

use super::{
    BreakageView, ChangeBucket, ChangeRow, CheckHistoryEntry, CheckVerdict, DataStatus,
    ExposureView, LandingView, OpenIncidentView, TrunkCheckView, TrunkHealth, TrunkSummary,
    TrunkView, Value, Views, sanitize_change_detail,
};
use crate::why;

type Parsed<T> = Result<T, &'static str>;

impl Views {
    /// Read an explicit local snapshot in the same shape returned by `to_json`.
    pub fn from_json(value: &Value) -> Parsed<Self> {
        Ok(Self {
            landing: parse_landing(&value["landing"])?,
            trunk: parse_trunk(&value["trunk"])?,
            diff: optional(&value["diff"], parse_diff)?,
            changes: optional(&value["changes"], parse_changes)?.unwrap_or_default(),
        })
    }
}

fn parse_changes(value: &Value) -> Parsed<BTreeMap<String, Value>> {
    let map = value
        .as_object()
        .ok_or("expected a map of change explanations")?;
    let mut changes = BTreeMap::new();
    for (id, detail) in map {
        if !detail.is_object() {
            return Err("expected a change explanation object");
        }
        changes.insert(id.clone(), sanitize_change_detail(detail.clone()));
    }
    Ok(changes)
}

fn optional_link(change: &Value, key: &str) -> Parsed<Option<String>> {
    let raw = if !change[key].is_null() {
        optional(&change[key], string)?
    } else if !change["links"][key].is_null() {
        optional(&change["links"][key], string)?
    } else {
        None
    };
    Ok(raw.and_then(|url| why::safe_link(&url)))
}

fn parse_diff(value: &Value) -> Parsed<Value> {
    if !value["base_rev"].is_string()
        || !value["head_rev"].is_string()
        || !value["files"].is_array()
    {
        return Err("expected a review diff with revisions and files");
    }
    Ok(value.clone())
}

fn array<T>(value: &Value, parse: impl Fn(&Value) -> Parsed<T>) -> Parsed<Vec<T>> {
    value
        .as_array()
        .ok_or("expected an array")?
        .iter()
        .map(parse)
        .collect()
}

fn optional<T>(value: &Value, parse: impl Fn(&Value) -> Parsed<T>) -> Parsed<Option<T>> {
    if value.is_null() {
        Ok(None)
    } else {
        parse(value).map(Some)
    }
}

fn string(value: &Value) -> Parsed<String> {
    value.as_str().map(str::to_owned).ok_or("expected a string")
}

fn count(value: &Value) -> Parsed<usize> {
    value
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("expected a count")
}

fn age(value: &Value) -> Parsed<Option<i64>> {
    optional(value, |value| {
        value.as_i64().ok_or("expected Unix milliseconds")
    })
}

fn ran_check(value: &Value) -> Parsed<Option<bool>> {
    optional(value, |value| {
        value
            .as_bool()
            .ok_or("expected whether the batch ran the check")
    })
}

fn data_status(value: &Value) -> Parsed<DataStatus> {
    match value.as_str() {
        Some("ready") => Ok(DataStatus::Ready),
        Some("empty") => Ok(DataStatus::Empty),
        Some("partial") => Ok(DataStatus::Partial),
        Some("offline") => Ok(DataStatus::Offline),
        _ => Err("invalid data status"),
    }
}

fn check_verdict(value: &Value) -> Parsed<CheckVerdict> {
    match value.as_str() {
        Some("pass") => Ok(CheckVerdict::Pass),
        Some("fail") => Ok(CheckVerdict::Fail),
        Some("not_evaluated") => Ok(CheckVerdict::NotEvaluated),
        _ => Err("invalid check verdict"),
    }
}

fn parse_landing(value: &Value) -> Parsed<LandingView> {
    let groups = array(&value["groups"], |group| {
        let bucket = ChangeBucket::ORDER
            .into_iter()
            .find(|bucket| Some(bucket.as_str()) == group["bucket"].as_str())
            .ok_or("invalid change bucket")?;
        array(&group["changes"], |change| {
            Ok(ChangeRow {
                bucket,
                change: string(&change["change"])?,
                change_id: optional(&change["change_id"], string)?,
                account: string(&change["account"])?,
                repository: string(&change["repository"])?,
                reason: string(&change["reason"])?,
                age: age(&change["age"])?,
                host_url: optional_link(change, "host_url")?,
                latest_job_url: optional_link(change, "latest_job_url")?,
                latest_batch_url: optional_link(change, "latest_batch_url")?,
            })
        })
    })?;
    Ok(LandingView {
        data_status: data_status(&value["data_status"])?,
        missing_sources: array(&value["missing_sources"], string)?,
        trunk: optional(&value["trunk"], |trunk| {
            Ok(TrunkSummary {
                verdict: match trunk["verdict"].as_str() {
                    Some("working") => TrunkHealth::Working,
                    Some("broken") => TrunkHealth::Broken,
                    Some("unknown") => TrunkHealth::Unknown,
                    _ => return Err("invalid trunk verdict"),
                },
                branch: optional(&trunk["branch"], string)?,
                commit: optional(&trunk["commit"], string)?,
                passed: count(&trunk["passed"])?,
                failed: count(&trunk["failed"])?,
                not_evaluated: count(&trunk["not_evaluated"])?,
                age: age(&trunk["age"])?,
            })
        })?,
        open_incident: optional(&value["open_incident"], |incident| {
            Ok(OpenIncidentView {
                id: string(&incident["id"])?,
                check: string(&incident["check"])?,
                culprit_landing: optional(&incident["culprit_landing"], string)?,
                batch: optional(&incident["batch"], string)?,
                batch_ran_check: ran_check(&incident["batch_ran_check"])?,
                affected_count: optional(&incident["affected_count"], count)?,
                age: age(&incident["age"])?,
            })
        })?,
        changes: groups.into_iter().flatten().collect(),
    })
}

fn parse_trunk(value: &Value) -> Parsed<TrunkView> {
    Ok(TrunkView {
        data_status: data_status(&value["data_status"])?,
        missing_sources: array(&value["missing_sources"], string)?,
        checks: array(&value["checks"], |check| {
            Ok(TrunkCheckView {
                name: string(&check["name"])?,
                account: optional(&check["account"], string)?,
                repository: optional(&check["repository"], string)?,
                reason: optional(&check["reason"], string)?,
                verdict: check_verdict(&check["verdict"])?,
                age: age(&check["age"])?,
                history: array(&check["history"], |entry| {
                    Ok(CheckHistoryEntry {
                        commit: string(&entry["commit"])?,
                        verdict: check_verdict(&entry["verdict"])?,
                        age: age(&entry["age"])?,
                    })
                })?,
            })
        })?,
        breakages: array(&value["breakages"], |entry| {
            Ok(BreakageView {
                id: string(&entry["id"])?,
                check: string(&entry["check"])?,
                account: optional(&entry["account"], string)?,
                repository: optional(&entry["repository"], string)?,
                reason: optional(&entry["reason"], string)?,
                culprit_landing: optional(&entry["culprit_landing"], string)?,
                batch: optional(&entry["batch"], string)?,
                batch_ran_check: ran_check(&entry["batch_ran_check"])?,
                repairing_change: optional(&entry["repairing_change"], string)?,
                status: string(&entry["status"])?,
                age: age(&entry["age"])?,
            })
        })?,
        exposure: array(&value["exposure"], |entry| {
            Ok(ExposureView {
                check: string(&entry["check"])?,
                account: optional(&entry["account"], string)?,
                repository: optional(&entry["repository"], string)?,
                skipped_paths: array(&entry["skipped_paths"], string)?,
                reason: string(&entry["reason"])?,
                age: age(&entry["age"])?,
            })
        })?,
    })
}
