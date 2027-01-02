use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufReader, Read};

use forge_core::landing_order::{ChangeInput, ConflictEdge as LandingConflictEdge, RehearsalState};
use forge_core::rehearsal::{
    ConflictEdge as RehearsalConflictEdge, DEFAULT_HEAD_LIMIT, DEFAULT_SMALL_CHANGE_THRESHOLD,
    DEFAULT_TIMEOUT_SECS, DerivedFileRuleEntry, RehearsalChange, RehearsalConfig, RehearsalStatus,
    UnrehearsedReason,
};
use serde_json::Value;

use crate::{EXIT_FAILED, EXIT_UNREADABLE, SCHEMA};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedSnapshot {
    pub(super) changes: Vec<ParsedChange>,
    pub(super) conflicts: Vec<ParsedConflict>,
    pub(super) config: RehearsalConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedChange {
    pub(super) id: String,
    pub(super) agent: Option<String>,
    pub(super) diff_size: usize,
    pub(super) queue_position: usize,
    pub(super) status: RehearsalStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ParsedConflict {
    pub(super) change_a: String,
    pub(super) change_b: String,
    pub(super) paths: Vec<String>,
    pub(super) check: Option<String>,
    pub(super) derived_rule: Option<String>,
    pub(super) collision_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LoadError {
    pub(super) message: String,
    pub(super) exit_code: u8,
}

impl ParsedSnapshot {
    pub(super) fn parse(value: &Value) -> Result<Self, &'static str> {
        let Some(object) = value.as_object() else {
            return Err("expected a JSON object");
        };
        if object.get("schema").and_then(Value::as_str) == Some(SCHEMA) {
            if object.get("command").and_then(Value::as_str) != Some("rehearse") {
                return Err("expected a rehearse envelope");
            }
            let Some(data) = object.get("data").and_then(Value::as_object) else {
                return Err("expected an object in envelope data");
            };
            if data.contains_key("error") {
                return Err("rehearsal output contains an error");
            }
            if data.contains_key("trunk") || data.contains_key("pairs") {
                return parse_live_rehearsal(&Value::Object(data.clone()));
            }
            return Err("expected trunk and pairs in live rehearse envelope");
        }
        if !object.contains_key("changes")
            && (object.contains_key("trunk") || object.contains_key("pairs"))
        {
            return parse_live_rehearsal(value);
        }
        parse_snapshot_object(value)
    }

    pub(super) fn validate(&self) -> Result<(), &'static str> {
        let mut ids = BTreeSet::new();
        if self
            .changes
            .iter()
            .any(|change| change.id.trim().is_empty() || !ids.insert(change.id.as_str()))
        {
            return Err("change IDs must be nonempty and unique");
        }
        for edge in &self.conflicts {
            if edge.change_a == edge.change_b
                || !ids.contains(edge.change_a.as_str())
                || !ids.contains(edge.change_b.as_str())
            {
                return Err("each conflict must name two distinct known changes");
            }
            if !edge.paths.iter().any(|path| !path.trim().is_empty())
                && edge
                    .check
                    .as_deref()
                    .is_none_or(|check| check.trim().is_empty())
            {
                return Err("each conflict must name a path or check");
            }
        }
        Ok(())
    }

    pub(super) fn into_rehearsal(
        self,
    ) -> (
        Vec<RehearsalChange>,
        Vec<RehearsalConflictEdge>,
        RehearsalConfig,
    ) {
        let changes = self
            .changes
            .into_iter()
            .map(|change| RehearsalChange {
                id: change.id,
                agent: change.agent,
                diff_size: change.diff_size,
                status: change.status,
            })
            .collect();
        let conflicts = self
            .conflicts
            .into_iter()
            .map(|edge| RehearsalConflictEdge {
                change_a: edge.change_a,
                change_b: edge.change_b,
                paths: edge.paths,
                derived_rule: edge.derived_rule,
                whole_tree_check: edge.check,
            })
            .collect();
        (changes, conflicts, self.config)
    }

    pub(super) fn into_landing_order(self) -> (Vec<ChangeInput>, Vec<LandingConflictEdge>) {
        let changes = self
            .changes
            .into_iter()
            .map(|change| {
                let rehearsal = match change.status {
                    RehearsalStatus::Rehearsed => RehearsalState::Rehearsed,
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::Other(reason)) => {
                        RehearsalState::NotRehearsed { reason }
                    }
                    RehearsalStatus::Unrehearsed(reason) => RehearsalState::NotRehearsed {
                        reason: reason.describe(),
                    },
                };
                ChangeInput {
                    id: change.id,
                    agent: change.agent,
                    changed_lines: change.diff_size,
                    queue_position: change.queue_position,
                    rehearsal,
                }
            })
            .collect();
        let conflicts = self
            .conflicts
            .into_iter()
            .map(|edge| LandingConflictEdge {
                change_a: edge.change_a,
                change_b: edge.change_b,
                paths: edge.paths,
                check: edge.check,
                derived_rule: edge.derived_rule,
                collision_count: edge.collision_count,
            })
            .collect();
        (changes, conflicts)
    }
}

pub(super) fn load(path: &str) -> Result<ParsedSnapshot, LoadError> {
    if path == "-" {
        load_reader(io::stdin().lock())
    } else {
        let Ok(file) = File::open(path) else {
            return Err(LoadError {
                message: "cannot read rehearsal input".to_owned(),
                exit_code: EXIT_UNREADABLE,
            });
        };
        load_reader(BufReader::new(file))
    }
}

fn load_reader(reader: impl Read) -> Result<ParsedSnapshot, LoadError> {
    let value: Value = match serde_json::from_reader(reader) {
        Ok(value) => value,
        Err(err) if err.is_io() => {
            return Err(LoadError {
                message: "cannot read rehearsal input".to_owned(),
                exit_code: EXIT_UNREADABLE,
            });
        }
        Err(err) => {
            return Err(LoadError {
                message: format!(
                    "invalid rehearsal input at line {}, column {}",
                    err.line(),
                    err.column()
                ),
                exit_code: EXIT_FAILED,
            });
        }
    };
    let snapshot = ParsedSnapshot::parse(&value).map_err(|reason| LoadError {
        message: format!("invalid rehearsal input: {reason}"),
        exit_code: EXIT_FAILED,
    })?;
    snapshot.validate().map_err(|reason| LoadError {
        message: reason.to_owned(),
        exit_code: EXIT_FAILED,
    })?;
    Ok(snapshot)
}

fn parse_snapshot_object(value: &Value) -> Result<ParsedSnapshot, &'static str> {
    let raw_changes = value["changes"].as_array().ok_or("expected an array")?;
    let mut changes = Vec::with_capacity(raw_changes.len());
    for (index, row) in raw_changes.iter().enumerate() {
        changes.push(parse_change(row, index)?);
    }
    let conflicts = if value["conflicts"].is_null() {
        Vec::new()
    } else {
        parse_array(&value["conflicts"], parse_conflict)?
    };
    let derived_files = if value["derived_files"].is_null() {
        Vec::new()
    } else {
        parse_array(&value["derived_files"], parse_derived_rule)?
    };
    let small_change_threshold = if value["small_change_threshold"].is_null() {
        DEFAULT_SMALL_CHANGE_THRESHOLD
    } else {
        parse_count(&value["small_change_threshold"])?
    };
    Ok(ParsedSnapshot {
        changes,
        conflicts,
        config: RehearsalConfig {
            derived_files,
            small_change_threshold,
        },
    })
}

fn parse_live_rehearsal(data: &Value) -> Result<ParsedSnapshot, &'static str> {
    let trunk_rows = if data["trunk"].is_null() {
        &[][..]
    } else {
        data["trunk"]
            .as_array()
            .ok_or("expected trunk to be an array")?
            .as_slice()
    };
    let pair_rows = if data["pairs"].is_null() {
        &[][..]
    } else {
        data["pairs"]
            .as_array()
            .ok_or("expected pairs to be an array")?
            .as_slice()
    };

    let mut changes = Vec::with_capacity(trunk_rows.len());
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();

    for row in trunk_rows {
        let id = comparison_label(row, "right", "right_commit")?;
        let clean = row["clean"]
            .as_bool()
            .ok_or("expected boolean clean in trunk comparison")?;
        let conflict_paths = if row["conflict_paths"].is_null() {
            Vec::new()
        } else {
            parse_array(&row["conflict_paths"], parse_string)?
        };
        let status = if clean {
            RehearsalStatus::Rehearsed
        } else {
            RehearsalStatus::Unrehearsed(UnrehearsedReason::TrunkConflict {
                paths: conflict_paths,
            })
        };
        let position = changes.len();
        seen.entry(id.clone()).or_insert(position);
        changes.push(ParsedChange {
            id,
            agent: None,
            diff_size: 0,
            queue_position: position,
            status,
        });
    }

    let mut conflicts = Vec::new();
    let mut seen_check_conflicts: BTreeSet<(String, String, String)> = BTreeSet::new();
    for row in pair_rows {
        let left = comparison_label(row, "left", "left_commit")?;
        let right = comparison_label(row, "right", "right_commit")?;
        for id in [&left, &right] {
            if !seen.contains_key(id) {
                let position = changes.len();
                seen.insert(id.clone(), position);
                changes.push(ParsedChange {
                    id: id.clone(),
                    agent: None,
                    diff_size: 0,
                    queue_position: position,
                    status: RehearsalStatus::Rehearsed,
                });
            }
        }
        let clean = row["clean"]
            .as_bool()
            .ok_or("expected boolean clean in pair comparison")?;
        let mut failed_checks = if row["failed_checks"].is_null() {
            Vec::new()
        } else {
            parse_array(&row["failed_checks"], parse_string)?
        };
        if let Some(single) = optional_string(&row["whole_tree_check"])?
            .or(optional_string(&row["check"])?)
            .filter(|check| !check.trim().is_empty())
        {
            failed_checks.push(single);
        }
        if !clean {
            let paths = if row["conflict_paths"].is_null() {
                Vec::new()
            } else {
                parse_array(&row["conflict_paths"], parse_string)?
            };
            let check = if paths.iter().any(|path| !path.trim().is_empty())
                || failed_checks.iter().any(|check| !check.trim().is_empty())
            {
                None
            } else {
                Some("merge-conflict".to_owned())
            };
            if paths.iter().any(|path| !path.trim().is_empty()) || check.is_some() {
                conflicts.push(ParsedConflict {
                    change_a: left.clone(),
                    change_b: right.clone(),
                    paths,
                    check,
                    derived_rule: None,
                    collision_count: 1,
                });
            }
        }
        for check in failed_checks {
            if check.trim().is_empty() {
                continue;
            }
            let key = canonical_check_key(&left, &right, &check);
            if seen_check_conflicts.insert(key) {
                conflicts.push(ParsedConflict {
                    change_a: left.clone(),
                    change_b: right.clone(),
                    paths: Vec::new(),
                    check: Some(check),
                    derived_rule: None,
                    collision_count: 1,
                });
            }
        }
    }

    if !data["check_conflicts"].is_null() {
        for edge in parse_array(&data["check_conflicts"], parse_conflict)? {
            for id in [&edge.change_a, &edge.change_b] {
                if !seen.contains_key(id) {
                    let position = changes.len();
                    seen.insert(id.clone(), position);
                    changes.push(ParsedChange {
                        id: id.clone(),
                        agent: None,
                        diff_size: 0,
                        queue_position: position,
                        status: RehearsalStatus::Rehearsed,
                    });
                }
            }
            if let Some(check) = &edge.check
                && edge.paths.is_empty()
                && edge.derived_rule.is_none()
                && !seen_check_conflicts.insert(canonical_check_key(
                    &edge.change_a,
                    &edge.change_b,
                    check,
                ))
            {
                continue;
            }
            conflicts.push(edge);
        }
    }

    Ok(ParsedSnapshot {
        changes,
        conflicts,
        config: RehearsalConfig::default(),
    })
}

fn canonical_check_key(a: &str, b: &str, check: &str) -> (String, String, String) {
    if a <= b {
        (a.to_owned(), b.to_owned(), check.to_owned())
    } else {
        (b.to_owned(), a.to_owned(), check.to_owned())
    }
}

fn comparison_label(
    row: &Value,
    label_key: &str,
    commit_key: &str,
) -> Result<String, &'static str> {
    if !row[label_key].is_null() {
        parse_string(&row[label_key])
    } else if !row[commit_key].is_null() {
        parse_string(&row[commit_key])
    } else {
        Err("expected comparison label or commit")
    }
}

fn parse_array<T>(
    value: &Value,
    parse: impl Fn(&Value) -> Result<T, &'static str>,
) -> Result<Vec<T>, &'static str> {
    value
        .as_array()
        .ok_or("expected an array")?
        .iter()
        .map(parse)
        .collect()
}

fn parse_string(value: &Value) -> Result<String, &'static str> {
    value.as_str().map(str::to_owned).ok_or("expected a string")
}

fn optional_string(value: &Value) -> Result<Option<String>, &'static str> {
    if value.is_null() {
        Ok(None)
    } else {
        parse_string(value).map(Some)
    }
}

fn parse_count(value: &Value) -> Result<usize, &'static str> {
    value
        .as_u64()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or("expected a nonnegative integer")
}

fn parse_u64(value: &Value) -> Result<u64, &'static str> {
    value.as_u64().ok_or("expected a nonnegative integer")
}

fn parse_change(row: &Value, index: usize) -> Result<ParsedChange, &'static str> {
    let rehearsal = &row["rehearsal"];
    let status = match rehearsal["state"].as_str() {
        Some("rehearsed") => RehearsalStatus::Rehearsed,
        Some("unrehearsed" | "not_rehearsed") => {
            let reason = parse_unrehearsed_reason(rehearsal)?;
            RehearsalStatus::Unrehearsed(reason)
        }
        _ => return Err("expected rehearsal state of rehearsed, unrehearsed, or not_rehearsed"),
    };
    let diff_size_field = if row["diff_size"].is_null() {
        None
    } else {
        Some(parse_count(&row["diff_size"])?)
    };
    let changed_lines_field = if row["changed_lines"].is_null() {
        None
    } else {
        Some(parse_count(&row["changed_lines"])?)
    };
    let diff_size = diff_size_field.or(changed_lines_field).unwrap_or(0);
    let queue_position = if row["queue_position"].is_null() {
        index
    } else {
        parse_count(&row["queue_position"])?
    };
    Ok(ParsedChange {
        id: parse_string(&row["id"])?,
        agent: optional_string(&row["agent"])?,
        diff_size,
        queue_position,
        status,
    })
}

fn parse_unrehearsed_reason(rehearsal: &Value) -> Result<UnrehearsedReason, &'static str> {
    if !rehearsal["kind"].is_null() {
        match rehearsal["kind"].as_str() {
            Some("trunk_conflict") => {
                let paths = if rehearsal["paths"].is_null() {
                    Vec::new()
                } else {
                    parse_array(&rehearsal["paths"], parse_string)?
                };
                Ok(UnrehearsedReason::TrunkConflict { paths })
            }
            Some("head_limit_reached") => {
                let limit = if rehearsal["limit"].is_null() {
                    DEFAULT_HEAD_LIMIT
                } else {
                    parse_count(&rehearsal["limit"])?
                };
                Ok(UnrehearsedReason::HeadLimitReached { limit })
            }
            Some("timeout") => {
                let limit_secs = if rehearsal["limit_secs"].is_null() {
                    DEFAULT_TIMEOUT_SECS
                } else {
                    parse_u64(&rehearsal["limit_secs"])?
                };
                Ok(UnrehearsedReason::Timeout { limit_secs })
            }
            Some(_) => Err("unknown unrehearsed reason kind"),
            None => Err("expected a string"),
        }
    } else {
        Ok(UnrehearsedReason::Other(parse_string(
            &rehearsal["reason"],
        )?))
    }
}

fn parse_conflict(edge: &Value) -> Result<ParsedConflict, &'static str> {
    let paths = if edge["paths"].is_null() {
        Vec::new()
    } else {
        parse_array(&edge["paths"], parse_string)?
    };
    let whole_tree_check = optional_string(&edge["whole_tree_check"])?;
    let check_field = optional_string(&edge["check"])?;
    let check = whole_tree_check.or(check_field);
    let collision_count = if edge["collision_count"].is_null() {
        1
    } else {
        parse_count(&edge["collision_count"])?
    };
    Ok(ParsedConflict {
        change_a: parse_string(&edge["change_a"])?,
        change_b: parse_string(&edge["change_b"])?,
        paths,
        check,
        derived_rule: optional_string(&edge["derived_rule"])?,
        collision_count,
    })
}

fn parse_derived_rule(entry: &Value) -> Result<DerivedFileRuleEntry, &'static str> {
    Ok(DerivedFileRuleEntry {
        path: parse_string(&entry["path"])?,
        rule: parse_string(&entry["rule"])?,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parses_live_rehearse_envelope_with_trunk_and_pair_conflicts() {
        let live = json!({
            "schema": "ordinality.forge.v1",
            "command": "rehearse",
            "ok": true,
            "data": {
                "status": "conflicts",
                "trunk_commit": "0000000000000000000000000000000000000001",
                "coverage": {
                    "heads_total": 3,
                    "heads_checked": 3,
                    "pairs_total": 1,
                    "pairs_checked": 1,
                    "hit_head_limit": false,
                    "hit_time_limit": false,
                    "complete": true
                },
                "trunk": [
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000002",
                        "left": null,
                        "right": "first",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000010",
                        "conflict_paths": []
                    },
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000003",
                        "left": null,
                        "right": "second",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000011",
                        "conflict_paths": []
                    },
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000004",
                        "left": null,
                        "right": "stale",
                        "clean": false,
                        "tree_oid": null,
                        "conflict_paths": ["Cargo.toml"]
                    }
                ],
                "pairs": [
                    {
                        "left_commit": "0000000000000000000000000000000000000002",
                        "right_commit": "0000000000000000000000000000000000000003",
                        "left": "first",
                        "right": "second",
                        "clean": false,
                        "tree_oid": null,
                        "conflict_paths": ["src/lib.rs"]
                    }
                ]
            }
        });

        let snapshot = ParsedSnapshot::parse(&live).unwrap();
        snapshot.validate().unwrap();
        assert_eq!(snapshot.changes.len(), 3);
        assert_eq!(snapshot.changes[0].id, "first");
        assert_eq!(snapshot.changes[0].queue_position, 0);
        assert_eq!(snapshot.changes[0].status, RehearsalStatus::Rehearsed);
        assert_eq!(snapshot.changes[2].id, "stale");
        assert_eq!(
            snapshot.changes[2].status,
            RehearsalStatus::Unrehearsed(UnrehearsedReason::TrunkConflict {
                paths: vec!["Cargo.toml".to_owned()]
            })
        );
        assert_eq!(snapshot.conflicts.len(), 1);
        assert_eq!(snapshot.conflicts[0].change_a, "first");
        assert_eq!(snapshot.conflicts[0].change_b, "second");
        assert_eq!(snapshot.conflicts[0].paths, vec!["src/lib.rs"]);
        assert_eq!(snapshot.conflicts[0].collision_count, 1);
    }

    #[test]
    fn normalizes_optional_fields_and_variant_names() {
        let input = json!({
            "changes": [
                {"id": "a", "rehearsal": {"state": "rehearsed"}},
                {"id": "b", "diff_size": 25, "rehearsal": {"state": "unrehearsed", "kind": "timeout", "limit_secs": 30}}
            ]
        });
        let snapshot = ParsedSnapshot::parse(&input).unwrap();
        snapshot.validate().unwrap();
        assert_eq!(snapshot.changes[0].diff_size, 0);
        assert_eq!(snapshot.changes[0].queue_position, 0);
        assert_eq!(snapshot.changes[1].diff_size, 25);
        assert_eq!(snapshot.changes[1].queue_position, 1);
        assert!(snapshot.conflicts.is_empty());

        let (landing_changes, _) = snapshot.into_landing_order();
        assert_eq!(landing_changes[1].changed_lines, 25);
        assert_eq!(
            landing_changes[1].rehearsal,
            RehearsalState::NotRehearsed {
                reason: "Skipped because rehearsal timeout (30s) was reached.".to_owned()
            }
        );
    }

    #[test]
    fn parses_live_rehearse_envelope_with_failed_checks_and_check_conflicts_deduplicated() {
        let live = json!({
            "schema": "ordinality.forge.v1",
            "command": "rehearse",
            "ok": true,
            "data": {
                "status": "conflicts",
                "trunk_commit": "0000000000000000000000000000000000000001",
                "trunk": [
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000002",
                        "left": null,
                        "right": "pr-1",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000010",
                        "conflict_paths": []
                    },
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000003",
                        "left": null,
                        "right": "pr-2",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000011",
                        "conflict_paths": []
                    }
                ],
                "pairs": [
                    {
                        "left_commit": "0000000000000000000000000000000000000002",
                        "right_commit": "0000000000000000000000000000000000000003",
                        "left": "pr-1",
                        "right": "pr-2",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000012",
                        "conflict_paths": [],
                        "failed_checks": ["file-size-ratchet"]
                    }
                ],
                "check_conflicts": [
                    {
                        "change_a": "pr-1",
                        "change_b": "pr-2",
                        "paths": [],
                        "whole_tree_check": "file-size-ratchet"
                    },
                    {
                        "change_a": "pr-2",
                        "change_b": "pr-1",
                        "paths": [],
                        "whole_tree_check": "workspace-lint"
                    }
                ]
            }
        });

        let snapshot = ParsedSnapshot::parse(&live).unwrap();
        snapshot.validate().unwrap();
        assert_eq!(snapshot.conflicts.len(), 2);
        assert_eq!(
            snapshot.conflicts[0].check.as_deref(),
            Some("file-size-ratchet")
        );
        assert_eq!(
            snapshot.conflicts[1].check.as_deref(),
            Some("workspace-lint")
        );
    }
}
