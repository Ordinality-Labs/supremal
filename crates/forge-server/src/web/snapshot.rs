use std::fmt;

use serde_json::Value;

use crate::claims::now_ms;
use crate::refusal::Refusal;

use super::{
    BreakageView, ChangeBucket, ChangeRow, CheckHistoryEntry, CheckVerdict, DataStatus,
    ExposureView, LandingView, OpenIncidentView, TrunkCheckView, TrunkHealth, TrunkSummary,
    TrunkView, Views,
};

/// Structured error returned when parsing a local view snapshot JSON fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotParseError {
    pub path: Box<str>,
    pub expected: &'static str,
    pub source: &'static str,
    pub observed_at_ms: i64,
}

impl SnapshotParseError {
    fn new(path: &str, expected: &'static str) -> Self {
        Self {
            path: path.into(),
            expected,
            source: "web_snapshot",
            observed_at_ms: now_ms(),
        }
    }

    pub const fn reason_code(&self) -> &'static str {
        "invalid_snapshot"
    }

    pub fn cause(&self) -> String {
        format!(
            "Snapshot field '{}' is invalid: expected {}.",
            self.path, self.expected
        )
    }

    pub fn next_step(&self) -> String {
        format!(
            "Fix '{}' in the view snapshot JSON so it matches {}, or regenerate the snapshot with sup ui --json.",
            self.path, self.expected
        )
    }

    pub fn to_refusal(&self) -> Refusal {
        Refusal::new(
            self.reason_code(),
            self.cause(),
            self.source,
            self.next_step(),
        )
        .with_observed_at_ms(self.observed_at_ms)
        .with_field("path", Value::String(self.path.to_string()))
        .with_field("expected", Value::String(self.expected.to_owned()))
    }
}

impl fmt::Display for SnapshotParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (source: {}, observed_at_ms: {}). {}",
            self.cause(),
            self.source,
            self.observed_at_ms,
            self.next_step()
        )
    }
}

impl std::error::Error for SnapshotParseError {}

type Parsed<T> = Result<T, SnapshotParseError>;

impl Views {
    /// Read an explicit local snapshot in the same shape returned by `to_json`.
    pub fn from_json(value: &Value) -> Parsed<Self> {
        if !value.is_object() {
            return Err(SnapshotParseError::new("$", "JSON object"));
        }
        Ok(Self {
            landing: parse_landing(&value["landing"], "$.landing")?,
            trunk: parse_trunk(&value["trunk"], "$.trunk")?,
            diff: optional(&value["diff"], "$.diff", parse_diff)?,
        })
    }
}

fn parse_diff(value: &Value, path: &str) -> Parsed<Value> {
    if !value.is_object() {
        return Err(SnapshotParseError::new(
            path,
            "a review diff object with string base_rev, string head_rev, and array files",
        ));
    }
    if !value["base_rev"].is_string() {
        return Err(SnapshotParseError::new(
            &format!("{path}.base_rev"),
            "string",
        ));
    }
    if !value["head_rev"].is_string() {
        return Err(SnapshotParseError::new(
            &format!("{path}.head_rev"),
            "string",
        ));
    }
    if !value["files"].is_array() {
        return Err(SnapshotParseError::new(&format!("{path}.files"), "array"));
    }
    Ok(value.clone())
}

fn array<T>(
    value: &Value,
    path: &str,
    parse: impl Fn(&Value, &str) -> Parsed<T>,
) -> Parsed<Vec<T>> {
    value
        .as_array()
        .ok_or_else(|| SnapshotParseError::new(path, "array"))?
        .iter()
        .enumerate()
        .map(|(index, item)| parse(item, &format!("{path}[{index}]")))
        .collect()
}

fn optional<T>(
    value: &Value,
    path: &str,
    parse: impl Fn(&Value, &str) -> Parsed<T>,
) -> Parsed<Option<T>> {
    if value.is_null() {
        Ok(None)
    } else {
        parse(value, path).map(Some)
    }
}

fn string(value: &Value, path: &str) -> Parsed<String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| SnapshotParseError::new(path, "string"))
}

fn count(value: &Value, path: &str) -> Parsed<usize> {
    value
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(|| SnapshotParseError::new(path, "non-negative integer"))
}

fn age(value: &Value, path: &str) -> Parsed<Option<i64>> {
    optional(value, path, |value, path| {
        value
            .as_i64()
            .ok_or_else(|| SnapshotParseError::new(path, "Unix milliseconds (i64)"))
    })
}

fn ran_check(value: &Value, path: &str) -> Parsed<Option<bool>> {
    optional(value, path, |value, path| {
        value
            .as_bool()
            .ok_or_else(|| SnapshotParseError::new(path, "boolean"))
    })
}

fn data_status(value: &Value, path: &str) -> Parsed<DataStatus> {
    match value.as_str() {
        Some("ready") => Ok(DataStatus::Ready),
        Some("empty") => Ok(DataStatus::Empty),
        Some("partial") => Ok(DataStatus::Partial),
        Some("offline") => Ok(DataStatus::Offline),
        _ => Err(SnapshotParseError::new(
            path,
            r#"one of "ready", "empty", "partial", "offline""#,
        )),
    }
}

fn check_verdict(value: &Value, path: &str) -> Parsed<CheckVerdict> {
    match value.as_str() {
        Some("pass") => Ok(CheckVerdict::Pass),
        Some("fail") => Ok(CheckVerdict::Fail),
        Some("not_evaluated") => Ok(CheckVerdict::NotEvaluated),
        _ => Err(SnapshotParseError::new(
            path,
            r#"one of "pass", "fail", "not_evaluated""#,
        )),
    }
}

fn parse_landing(value: &Value, path: &str) -> Parsed<LandingView> {
    let groups = array(&value["groups"], &format!("{path}.groups"), |group, gp| {
        let bucket = ChangeBucket::ORDER
            .into_iter()
            .find(|bucket| Some(bucket.as_str()) == group["bucket"].as_str())
            .ok_or_else(|| {
                SnapshotParseError::new(
                    &format!("{gp}.bucket"),
                    r#"one of "decide", "repair", "wait", "unknown""#,
                )
            })?;
        array(&group["changes"], &format!("{gp}.changes"), |change, cp| {
            Ok(ChangeRow {
                bucket,
                change: string(&change["change"], &format!("{cp}.change"))?,
                account: string(&change["account"], &format!("{cp}.account"))?,
                repository: string(&change["repository"], &format!("{cp}.repository"))?,
                reason: string(&change["reason"], &format!("{cp}.reason"))?,
                age: age(&change["age"], &format!("{cp}.age"))?,
            })
        })
    })?;
    Ok(LandingView {
        data_status: data_status(&value["data_status"], &format!("{path}.data_status"))?,
        missing_sources: array(
            &value["missing_sources"],
            &format!("{path}.missing_sources"),
            string,
        )?,
        trunk: optional(&value["trunk"], &format!("{path}.trunk"), |trunk, tp| {
            Ok(TrunkSummary {
                verdict: match trunk["verdict"].as_str() {
                    Some("working") => TrunkHealth::Working,
                    Some("broken") => TrunkHealth::Broken,
                    Some("unknown") => TrunkHealth::Unknown,
                    _ => {
                        return Err(SnapshotParseError::new(
                            &format!("{tp}.verdict"),
                            r#"one of "working", "broken", "unknown""#,
                        ));
                    }
                },
                branch: optional(&trunk["branch"], &format!("{tp}.branch"), string)?,
                commit: optional(&trunk["commit"], &format!("{tp}.commit"), string)?,
                passed: count(&trunk["passed"], &format!("{tp}.passed"))?,
                failed: count(&trunk["failed"], &format!("{tp}.failed"))?,
                not_evaluated: count(&trunk["not_evaluated"], &format!("{tp}.not_evaluated"))?,
                age: age(&trunk["age"], &format!("{tp}.age"))?,
            })
        })?,
        open_incident: optional(
            &value["open_incident"],
            &format!("{path}.open_incident"),
            |incident, ip| {
                Ok(OpenIncidentView {
                    id: string(&incident["id"], &format!("{ip}.id"))?,
                    check: string(&incident["check"], &format!("{ip}.check"))?,
                    culprit_landing: optional(
                        &incident["culprit_landing"],
                        &format!("{ip}.culprit_landing"),
                        string,
                    )?,
                    batch: optional(&incident["batch"], &format!("{ip}.batch"), string)?,
                    batch_ran_check: ran_check(
                        &incident["batch_ran_check"],
                        &format!("{ip}.batch_ran_check"),
                    )?,
                    affected_count: optional(
                        &incident["affected_count"],
                        &format!("{ip}.affected_count"),
                        count,
                    )?,
                    age: age(&incident["age"], &format!("{ip}.age"))?,
                })
            },
        )?,
        changes: groups.into_iter().flatten().collect(),
    })
}

fn parse_trunk(value: &Value, path: &str) -> Parsed<TrunkView> {
    Ok(TrunkView {
        data_status: data_status(&value["data_status"], &format!("{path}.data_status"))?,
        missing_sources: array(
            &value["missing_sources"],
            &format!("{path}.missing_sources"),
            string,
        )?,
        checks: array(&value["checks"], &format!("{path}.checks"), |check, cp| {
            Ok(TrunkCheckView {
                name: string(&check["name"], &format!("{cp}.name"))?,
                account: optional(&check["account"], &format!("{cp}.account"), string)?,
                repository: optional(&check["repository"], &format!("{cp}.repository"), string)?,
                reason: optional(&check["reason"], &format!("{cp}.reason"), string)?,
                verdict: check_verdict(&check["verdict"], &format!("{cp}.verdict"))?,
                age: age(&check["age"], &format!("{cp}.age"))?,
                history: array(&check["history"], &format!("{cp}.history"), |entry, hp| {
                    Ok(CheckHistoryEntry {
                        commit: string(&entry["commit"], &format!("{hp}.commit"))?,
                        verdict: check_verdict(&entry["verdict"], &format!("{hp}.verdict"))?,
                        age: age(&entry["age"], &format!("{hp}.age"))?,
                    })
                })?,
            })
        })?,
        breakages: array(
            &value["breakages"],
            &format!("{path}.breakages"),
            |entry, bp| {
                Ok(BreakageView {
                    id: string(&entry["id"], &format!("{bp}.id"))?,
                    check: string(&entry["check"], &format!("{bp}.check"))?,
                    account: optional(&entry["account"], &format!("{bp}.account"), string)?,
                    repository: optional(
                        &entry["repository"],
                        &format!("{bp}.repository"),
                        string,
                    )?,
                    reason: optional(&entry["reason"], &format!("{bp}.reason"), string)?,
                    culprit_landing: optional(
                        &entry["culprit_landing"],
                        &format!("{bp}.culprit_landing"),
                        string,
                    )?,
                    batch: optional(&entry["batch"], &format!("{bp}.batch"), string)?,
                    batch_ran_check: ran_check(
                        &entry["batch_ran_check"],
                        &format!("{bp}.batch_ran_check"),
                    )?,
                    repairing_change: optional(
                        &entry["repairing_change"],
                        &format!("{bp}.repairing_change"),
                        string,
                    )?,
                    status: string(&entry["status"], &format!("{bp}.status"))?,
                    age: age(&entry["age"], &format!("{bp}.age"))?,
                })
            },
        )?,
        exposure: array(
            &value["exposure"],
            &format!("{path}.exposure"),
            |entry, ep| {
                Ok(ExposureView {
                    check: string(&entry["check"], &format!("{ep}.check"))?,
                    account: optional(&entry["account"], &format!("{ep}.account"), string)?,
                    repository: optional(
                        &entry["repository"],
                        &format!("{ep}.repository"),
                        string,
                    )?,
                    skipped_paths: array(
                        &entry["skipped_paths"],
                        &format!("{ep}.skipped_paths"),
                        string,
                    )?,
                    reason: string(&entry["reason"], &format!("{ep}.reason"))?,
                    age: age(&entry["age"], &format!("{ep}.age"))?,
                })
            },
        )?,
    })
}
