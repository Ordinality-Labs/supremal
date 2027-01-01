use super::{
    BreakageView, ChangeBucket, ChangeRow, CheckHistoryEntry, CheckVerdict, DataStatus,
    ExposureView, LandingView, OpenIncidentView, TrunkCheckView, TrunkHealth, TrunkSummary,
    TrunkView, Value, Views,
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
                age: age(&change["age"])?,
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn valid_snapshot() -> Value {
        json!({
            "landing": {
                "data_status": "ready",
                "missing_sources": [],
                "trunk": {
                    "verdict": "working",
                    "branch": "main",
                    "commit": "abc123",
                    "passed": 3,
                    "failed": 0,
                    "not_evaluated": 1,
                    "age": 1_700_000_000_000_i64
                },
                "open_incident": {
                    "id": "INC-1",
                    "check": "ci",
                    "culprit_landing": "PR #1",
                    "batch": "batch-1",
                    "batch_ran_check": true,
                    "affected_count": 2,
                    "age": 1_700_000_000_500_i64
                },
                "groups": [
                    {
                        "bucket": "decide",
                        "count": 1,
                        "changes": [{
                            "change": "PR #10",
                            "account": "alice",
                            "repository": "acme/app",
                            "reason": "ready to land",
                            "age": 1_700_000_000_100_i64
                        }]
                    }
                ]
            },
            "trunk": {
                "data_status": "partial",
                "missing_sources": ["gh"],
                "checks": [{
                    "name": "clippy",
                    "account": "alice",
                    "repository": "acme/app",
                    "reason": null,
                    "verdict": "pass",
                    "age": 1000,
                    "history": [
                        {"commit": "aaa", "verdict": "pass", "age": 900},
                        {"commit": "bbb", "verdict": "fail", "age": 800},
                        {"commit": "ccc", "verdict": "not_evaluated", "age": null}
                    ]
                }],
                "breakages": [{
                    "id": "BRK-1",
                    "check": "clippy",
                    "account": "alice",
                    "repository": "acme/app",
                    "reason": "lint",
                    "culprit_landing": "PR #9",
                    "batch": "b-1",
                    "batch_ran_check": false,
                    "repairing_change": "PR #11",
                    "status": "open",
                    "age": 950
                }],
                "exposure": [{
                    "check": "clippy",
                    "account": null,
                    "repository": "acme/app",
                    "skipped_paths": ["docs/**"],
                    "reason": "path filter",
                    "age": 960
                }]
            },
            "diff": {
                "base_rev": "base",
                "head_rev": "head",
                "files": []
            }
        })
    }

    #[test]
    fn from_json_parses_all_fields_and_verdicts() {
        let mut snap = valid_snapshot();
        let parsed = Views::from_json(&snap).unwrap();
        assert_eq!(parsed.landing.data_status, DataStatus::Ready);
        assert_eq!(
            parsed.landing.trunk.as_ref().unwrap().verdict,
            TrunkHealth::Working
        );
        assert_eq!(parsed.landing.changes.len(), 1);
        assert_eq!(parsed.trunk.data_status, DataStatus::Partial);
        assert_eq!(parsed.trunk.checks.len(), 1);
        assert_eq!(parsed.trunk.breakages.len(), 1);
        assert_eq!(parsed.trunk.exposure.len(), 1);
        assert!(parsed.diff.is_some());

        snap["landing"]["trunk"]["verdict"] = json!("unknown");
        assert_eq!(
            Views::from_json(&snap)
                .unwrap()
                .landing
                .trunk
                .unwrap()
                .verdict,
            TrunkHealth::Unknown
        );
    }

    #[test]
    fn from_json_rejects_invalid_variants_and_field_types() {
        type Mutator = fn(&mut Value);
        let cases: &[(&str, Mutator)] = &[
            ("invalid data status", |v| {
                v["landing"]["data_status"] = json!("bad")
            }),
            ("invalid trunk verdict", |v| {
                v["landing"]["trunk"]["verdict"] = json!("bad")
            }),
            ("invalid change bucket", |v| {
                v["landing"]["groups"][0]["bucket"] = json!("nope")
            }),
            ("invalid check verdict", |v| {
                v["trunk"]["checks"][0]["verdict"] = json!("nope")
            }),
            ("expected an array", |v| {
                v["landing"]["groups"] = json!("not-array")
            }),
            ("expected a string", |v| {
                v["landing"]["open_incident"]["id"] = json!(42)
            }),
            ("expected a count", |v| {
                v["landing"]["trunk"]["passed"] = json!(-1)
            }),
            ("expected Unix milliseconds", |v| {
                v["landing"]["trunk"]["age"] = json!("soon")
            }),
            ("expected whether the batch ran the check", |v| {
                v["landing"]["open_incident"]["batch_ran_check"] = json!("yes");
            }),
            ("expected a review diff with revisions and files", |v| {
                v["diff"] = json!({"base_rev": "a", "head_rev": 1, "files": []});
            }),
        ];

        for (expected_err, mutate) in cases {
            let mut snap = valid_snapshot();
            mutate(&mut snap);
            assert_eq!(Views::from_json(&snap).unwrap_err(), *expected_err);
        }
    }
}
