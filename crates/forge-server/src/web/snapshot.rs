use super::{
    Actor, BreakageView, ChangeBucket, ChangeRow, CheckHistoryEntry, CheckVerdict, DataStatus,
    ExposureView, HostGateStatus, LandingView, OpenIncidentView, TrunkCheckView, TrunkHealth,
    TrunkSummary, TrunkView, Value, Views,
};

type Parsed<T> = Result<T, &'static str>;

impl Views {
    /// Read an explicit local snapshot in the same shape returned by `to_json`.
    pub fn from_json(value: &Value) -> Parsed<Self> {
        Ok(Self {
            landing: parse_landing(&value["landing"])?,
            trunk: parse_trunk(&value["trunk"])?,
            diff: optional(&value["diff"], parse_diff)?,
        })
    }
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

fn optional_bool(value: &Value, error: &'static str) -> Parsed<bool> {
    if value.is_null() {
        Ok(false)
    } else {
        value.as_bool().ok_or(error)
    }
}

fn actor(value: &Value) -> Parsed<Actor> {
    match value.as_str() {
        Some("maintainer") => Ok(Actor::Maintainer),
        Some("agent") => Ok(Actor::Agent),
        Some("none") => Ok(Actor::None),
        _ => Err("invalid actor"),
    }
}

fn host_gate(value: &Value) -> Parsed<HostGateStatus> {
    match value.as_str() {
        Some("green") => Ok(HostGateStatus::Green),
        Some("red") => Ok(HostGateStatus::Red),
        Some("unknown") => Ok(HostGateStatus::Unknown),
        _ => Err("invalid host gate status"),
    }
}

fn parse_open_incident(incident: &Value) -> Parsed<OpenIncidentView> {
    Ok(OpenIncidentView {
        id: string(&incident["id"])?,
        check: string(&incident["check"])?,
        reason: optional(&incident["reason"], string)?,
        culprit_landing: optional(&incident["culprit_landing"], string)?,
        batch: optional(&incident["batch"], string)?,
        batch_ran_check: ran_check(&incident["batch_ran_check"])?,
        repairing_change: optional(&incident["repairing_change"], string)?,
        affected_count: optional(&incident["affected_count"], count)?,
        age: age(&incident["age"])?,
    })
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
                account: string(&change["account"])?,
                repository: string(&change["repository"])?,
                reason: string(&change["reason"])?,
                actor: optional(&change["actor"], actor)?,
                do_not_push: optional_bool(&change["do_not_push"], "expected do_not_push boolean")?,
                age: age(&change["age"])?,
            })
        })
    })?;
    let open_incidents = if !value["open_incidents"].is_null() {
        array(&value["open_incidents"], parse_open_incident)?
    } else {
        optional(&value["open_incident"], parse_open_incident)?
            .into_iter()
            .collect()
    };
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
                host_gate: optional(&trunk["host_gate"], host_gate)?,
                branch: optional(&trunk["branch"], string)?,
                commit: optional(&trunk["commit"], string)?,
                passed: count(&trunk["passed"])?,
                failed: count(&trunk["failed"])?,
                not_evaluated: count(&trunk["not_evaluated"])?,
                age: age(&trunk["age"])?,
            })
        })?,
        open_incidents,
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
