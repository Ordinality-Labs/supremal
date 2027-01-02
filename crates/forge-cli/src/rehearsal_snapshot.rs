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
    pub(super) live: bool,
    pub(super) incomplete: bool,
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
                let envelope_ok = object.get("ok").and_then(Value::as_bool);
                let mut snapshot = parse_live_rehearsal(&Value::Object(data.clone()))?;
                if envelope_ok == Some(false) {
                    snapshot.incomplete = true;
                }
                return Ok(snapshot);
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
            if !self.live
                && !edge.paths.iter().any(|path| !path.trim().is_empty())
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
        live: false,
        incomplete: false,
    })
}

#[derive(Debug, Clone, Copy)]
struct LiveCoverage {
    heads_total: usize,
    heads_checked: usize,
    pairs_total: usize,
    pairs_checked: usize,
    hit_head_limit: bool,
    hit_time_limit: bool,
    complete: bool,
}

impl LiveCoverage {
    fn is_incomplete(self) -> bool {
        !self.complete
            || self.hit_head_limit
            || self.hit_time_limit
            || self.heads_checked < self.heads_total
            || self.pairs_checked < self.pairs_total
    }
}

fn parse_live_coverage(value: &Value) -> Result<Option<LiveCoverage>, &'static str> {
    if value.is_null() {
        return Ok(None);
    }
    if !value.is_object() {
        return Err("expected coverage to be an object");
    }
    let heads_total = if value["heads_total"].is_null() {
        0
    } else {
        parse_count(&value["heads_total"])?
    };
    let heads_checked = if value["heads_checked"].is_null() {
        0
    } else {
        parse_count(&value["heads_checked"])?
    };
    let pairs_total = if value["pairs_total"].is_null() {
        0
    } else {
        parse_count(&value["pairs_total"])?
    };
    let pairs_checked = if value["pairs_checked"].is_null() {
        0
    } else {
        parse_count(&value["pairs_checked"])?
    };
    let hit_head_limit = if value["hit_head_limit"].is_null() {
        false
    } else {
        value["hit_head_limit"]
            .as_bool()
            .ok_or("expected boolean hit_head_limit in coverage")?
    };
    let hit_time_limit = if value["hit_time_limit"].is_null() {
        false
    } else {
        value["hit_time_limit"]
            .as_bool()
            .ok_or("expected boolean hit_time_limit in coverage")?
    };
    let complete = if value["complete"].is_null() {
        !hit_head_limit
            && !hit_time_limit
            && heads_checked >= heads_total
            && pairs_checked >= pairs_total
    } else {
        value["complete"]
            .as_bool()
            .ok_or("expected boolean complete in coverage")?
    };
    Ok(Some(LiveCoverage {
        heads_total,
        heads_checked,
        pairs_total,
        pairs_checked,
        hit_head_limit,
        hit_time_limit,
        complete,
    }))
}

fn canonical_pair(a: &str, b: &str) -> (String, String) {
    if a <= b {
        (a.to_owned(), b.to_owned())
    } else {
        (b.to_owned(), a.to_owned())
    }
}

fn parse_live_rehearsal(data: &Value) -> Result<ParsedSnapshot, &'static str> {
    let coverage = parse_live_coverage(&data["coverage"])?;
    let derived_files = if data["derived_files"].is_null() {
        Vec::new()
    } else {
        parse_array(&data["derived_files"], parse_derived_rule)?
    };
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
    let unrehearsed_rows = if data["unrehearsed_heads"].is_null() {
        &[][..]
    } else {
        data["unrehearsed_heads"]
            .as_array()
            .ok_or("expected unrehearsed_heads to be an array")?
            .as_slice()
    };
    let ord_rows = if data["ord_rehearsal"].is_null() {
        &[][..]
    } else {
        data["ord_rehearsal"]
            .as_array()
            .ok_or("expected ord_rehearsal to be an array")?
            .as_slice()
    };
    let disagreement_rows = if data["disagreements"].is_null() {
        &[][..]
    } else {
        data["disagreements"]
            .as_array()
            .ok_or("expected disagreements to be an array")?
            .as_slice()
    };
    let ord_incomplete_reason = optional_string(&data["ord_rehearsal_incomplete_reason"])?;

    let mut changes = Vec::with_capacity(trunk_rows.len() + unrehearsed_rows.len());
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
        let agent = optional_string(&row["agent"])?;
        let diff_size = if !row["diff_size"].is_null() {
            parse_count(&row["diff_size"])?
        } else if !row["changed_lines"].is_null() {
            parse_count(&row["changed_lines"])?
        } else {
            0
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
            agent,
            diff_size,
            queue_position: position,
            status,
        });
    }

    let ensure_change =
        |id: &str, changes: &mut Vec<ParsedChange>, seen: &mut BTreeMap<String, usize>| -> usize {
            if let Some(&idx) = seen.get(id) {
                idx
            } else {
                let position = changes.len();
                seen.insert(id.to_owned(), position);
                changes.push(ParsedChange {
                    id: id.to_owned(),
                    agent: None,
                    diff_size: 0,
                    queue_position: position,
                    status: RehearsalStatus::Rehearsed,
                });
                position
            }
        };

    let mark_unrehearsed = |id: &str,
                            reason: UnrehearsedReason,
                            changes: &mut Vec<ParsedChange>,
                            seen: &mut BTreeMap<String, usize>| {
        let idx = ensure_change(id, changes, seen);
        if matches!(changes[idx].status, RehearsalStatus::Rehearsed) {
            changes[idx].status = RehearsalStatus::Unrehearsed(reason);
        }
    };

    let mut has_explicit_unrehearsed_heads = false;
    for row in unrehearsed_rows {
        has_explicit_unrehearsed_heads = true;
        let id = comparison_label(row, "label", "commit")?;
        let reason_str = parse_string(&row["reason"])?;
        let reason = match reason_str.as_str() {
            "head_limit_reached" => {
                let limit = if !row["limit"].is_null() {
                    parse_count(&row["limit"])?
                } else if let Some(cov) = coverage
                    && cov.hit_head_limit
                    && cov.heads_checked > 0
                {
                    cov.heads_checked
                } else {
                    DEFAULT_HEAD_LIMIT
                };
                UnrehearsedReason::HeadLimitReached { limit }
            }
            "timeout" => {
                let limit_secs = if !row["limit_secs"].is_null() {
                    parse_u64(&row["limit_secs"])?
                } else {
                    DEFAULT_TIMEOUT_SECS
                };
                UnrehearsedReason::Timeout { limit_secs }
            }
            _ => UnrehearsedReason::Other(reason_str),
        };
        mark_unrehearsed(&id, reason, &mut changes, &mut seen);
    }

    let mut conflict_map: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut record_conflict = |left: &str, right: &str, paths: Vec<String>| {
        if left == right {
            return;
        }
        let key = canonical_pair(left, right);
        let entry = conflict_map.entry(key).or_default();
        for path in paths {
            if !path.trim().is_empty() {
                entry.insert(path);
            }
        }
    };

    let mut checked_git_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    for row in pair_rows {
        let left = comparison_label(row, "left", "left_commit")?;
        let right = comparison_label(row, "right", "right_commit")?;
        ensure_change(&left, &mut changes, &mut seen);
        ensure_change(&right, &mut changes, &mut seen);
        if left != right {
            checked_git_pairs.insert(canonical_pair(&left, &right));
        }
        let clean = row["clean"]
            .as_bool()
            .ok_or("expected boolean clean in pair comparison")?;
        if !clean {
            let paths = if row["conflict_paths"].is_null() {
                Vec::new()
            } else {
                parse_array(&row["conflict_paths"], parse_string)?
            };
            record_conflict(&left, &right, paths);
        }
    }

    let mut ord_incomplete = ord_incomplete_reason.is_some();
    for row in ord_rows {
        let left = comparison_label(row, "left", "left_commit")?;
        let right = comparison_label(row, "right", "right_commit")?;
        ensure_change(&left, &mut changes, &mut seen);
        ensure_change(&right, &mut changes, &mut seen);
        let outcome = &row["outcome"];
        match outcome["status"].as_str() {
            Some("clean") => {}
            Some("conflict") => {
                let paths = if outcome["paths"].is_null() {
                    Vec::new()
                } else {
                    parse_array(&outcome["paths"], parse_string)?
                };
                record_conflict(&left, &right, paths);
            }
            Some("error") => {
                ord_incomplete = true;
                let message = optional_string(&outcome["message"])?
                    .filter(|m| !m.trim().is_empty())
                    .map_or_else(
                        || "Ordinality rehearsal error.".to_owned(),
                        |m| format!("Ordinality rehearsal error: {m}"),
                    );
                mark_unrehearsed(
                    &left,
                    UnrehearsedReason::Other(message.clone()),
                    &mut changes,
                    &mut seen,
                );
                mark_unrehearsed(
                    &right,
                    UnrehearsedReason::Other(message),
                    &mut changes,
                    &mut seen,
                );
            }
            _ => return Err("expected ord_rehearsal outcome status of clean, conflict, or error"),
        }
    }

    for row in disagreement_rows {
        let left = comparison_label(row, "left", "left_commit")?;
        let right = comparison_label(row, "right", "right_commit")?;
        ensure_change(&left, &mut changes, &mut seen);
        ensure_change(&right, &mut changes, &mut seen);
        let kind = parse_string(&row["kind"])?;
        match kind.as_str() {
            "git_clean_vcs_conflict" | "conflict_paths_differ" => {
                let ord_outcome = &row["ord"];
                if ord_outcome["status"].as_str() == Some("conflict") {
                    let paths = if ord_outcome["paths"].is_null() {
                        Vec::new()
                    } else {
                        parse_array(&ord_outcome["paths"], parse_string)?
                    };
                    record_conflict(&left, &right, paths);
                }
            }
            "git_conflict_vcs_clean" => {
                let git_outcome = &row["git"];
                if git_outcome["status"].as_str() == Some("conflict") {
                    let paths = if git_outcome["paths"].is_null() {
                        Vec::new()
                    } else {
                        parse_array(&git_outcome["paths"], parse_string)?
                    };
                    record_conflict(&left, &right, paths);
                }
            }
            "engine_error" => {
                ord_incomplete = true;
                let message = optional_string(&row["ord"]["message"])?
                    .or(optional_string(&row["git"]["message"])?)
                    .filter(|m| !m.trim().is_empty())
                    .map_or_else(
                        || "Ordinality rehearsal engine error.".to_owned(),
                        |m| format!("Ordinality rehearsal error: {m}"),
                    );
                mark_unrehearsed(
                    &left,
                    UnrehearsedReason::Other(message.clone()),
                    &mut changes,
                    &mut seen,
                );
                mark_unrehearsed(
                    &right,
                    UnrehearsedReason::Other(message),
                    &mut changes,
                    &mut seen,
                );
            }
            _ => {}
        }
    }

    if let Some(reason) = &ord_incomplete_reason {
        for change in &mut changes {
            if matches!(change.status, RehearsalStatus::Rehearsed) {
                change.status =
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::Other(reason.clone()));
            }
        }
    }

    let coverage_incomplete = coverage.is_some_and(LiveCoverage::is_incomplete);
    let status_incomplete = data["status"].as_str() == Some("incomplete");
    let live_incomplete = coverage_incomplete
        || has_explicit_unrehearsed_heads
        || ord_incomplete
        || status_incomplete;

    if let Some(cov) = coverage {
        let incomplete_reason = |cov: LiveCoverage| -> UnrehearsedReason {
            if cov.hit_time_limit {
                UnrehearsedReason::Timeout {
                    limit_secs: DEFAULT_TIMEOUT_SECS,
                }
            } else if cov.hit_head_limit {
                let limit = if cov.heads_checked > 0 {
                    cov.heads_checked
                } else {
                    DEFAULT_HEAD_LIMIT
                };
                UnrehearsedReason::HeadLimitReached { limit }
            } else {
                UnrehearsedReason::Other("Rehearsal coverage was incomplete.".to_owned())
            }
        };

        if cov.pairs_checked < cov.pairs_total {
            let rehearsed_ids: Vec<String> = changes
                .iter()
                .filter(|c| matches!(c.status, RehearsalStatus::Rehearsed))
                .map(|c| c.id.clone())
                .collect();
            let mut missing_pair_ids = BTreeSet::new();
            for (i, left) in rehearsed_ids.iter().enumerate() {
                for right in &rehearsed_ids[i + 1..] {
                    if !checked_git_pairs.contains(&canonical_pair(left, right)) {
                        missing_pair_ids.insert(left.clone());
                        missing_pair_ids.insert(right.clone());
                    }
                }
            }
            let reason = incomplete_reason(cov);
            if missing_pair_ids.is_empty() {
                for change in &mut changes {
                    if matches!(change.status, RehearsalStatus::Rehearsed) {
                        change.status = RehearsalStatus::Unrehearsed(reason.clone());
                    }
                }
            } else {
                for id in missing_pair_ids {
                    mark_unrehearsed(&id, reason.clone(), &mut changes, &mut seen);
                }
            }
        }

        if cov.is_incomplete()
            && !has_explicit_unrehearsed_heads
            && cov.pairs_checked >= cov.pairs_total
        {
            let conflicted_ids: BTreeSet<&str> = conflict_map
                .keys()
                .flat_map(|(a, b)| [a.as_str(), b.as_str()])
                .collect();
            let reason = incomplete_reason(cov);
            for change in &mut changes {
                if matches!(change.status, RehearsalStatus::Rehearsed)
                    && !conflicted_ids.contains(change.id.as_str())
                {
                    change.status = RehearsalStatus::Unrehearsed(reason.clone());
                }
            }
        }
    }

    let conflicts = conflict_map
        .into_iter()
        .map(|((change_a, change_b), paths)| ParsedConflict {
            change_a,
            change_b,
            paths: paths.into_iter().collect(),
            check: None,
            derived_rule: None,
            collision_count: 1,
        })
        .collect();

    Ok(ParsedSnapshot {
        changes,
        conflicts,
        config: RehearsalConfig {
            derived_files,
            small_change_threshold: DEFAULT_SMALL_CHANGE_THRESHOLD,
        },
        live: true,
        incomplete: live_incomplete,
    })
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
    fn live_rehearsal_honors_unrehearsed_heads_and_incomplete_coverage() {
        let live = json!({
            "schema": "ordinality.forge.v1",
            "command": "rehearse",
            "ok": false,
            "data": {
                "status": "incomplete",
                "trunk_commit": "0000000000000000000000000000000000000001",
                "coverage": {
                    "heads_total": 4,
                    "heads_checked": 2,
                    "pairs_total": 1,
                    "pairs_checked": 1,
                    "hit_head_limit": true,
                    "hit_time_limit": false,
                    "complete": false
                },
                "trunk": [
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000002",
                        "left": null,
                        "right": "b1",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000010",
                        "conflict_paths": [],
                        "agent": "alice",
                        "diff_size": 12
                    },
                    {
                        "left_commit": "0000000000000000000000000000000000000001",
                        "right_commit": "0000000000000000000000000000000000000003",
                        "left": null,
                        "right": "b2",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000011",
                        "conflict_paths": [],
                        "agent": "alice",
                        "diff_size": 8
                    }
                ],
                "pairs": [
                    {
                        "left_commit": "0000000000000000000000000000000000000002",
                        "right_commit": "0000000000000000000000000000000000000003",
                        "left": "b1",
                        "right": "b2",
                        "clean": true,
                        "tree_oid": "0000000000000000000000000000000000000012",
                        "conflict_paths": []
                    }
                ],
                "unrehearsed_heads": [
                    {"label": "b3", "commit": "0000000000000000000000000000000000000004", "reason": "head_limit_reached", "limit": 2},
                    {"label": "b4", "commit": "0000000000000000000000000000000000000005", "reason": "head_limit_reached", "limit": 2}
                ],
                "derived_files": [
                    {"path": "Cargo.lock", "rule": "regenerate"}
                ]
            }
        });
        let snapshot = ParsedSnapshot::parse(&live).unwrap();
        snapshot.validate().unwrap();
        assert!(snapshot.live);
        assert!(snapshot.incomplete);
        assert_eq!(snapshot.changes[0].agent.as_deref(), Some("alice"));
        assert_eq!(snapshot.changes[0].diff_size, 12);
        assert_eq!(snapshot.changes[1].diff_size, 8);
        assert_eq!(
            snapshot.changes[2].status,
            RehearsalStatus::Unrehearsed(UnrehearsedReason::HeadLimitReached { limit: 2 })
        );
        assert_eq!(
            snapshot.changes[3].status,
            RehearsalStatus::Unrehearsed(UnrehearsedReason::HeadLimitReached { limit: 2 })
        );
        assert_eq!(snapshot.config.derived_files.len(), 1);
        assert_eq!(snapshot.config.derived_files[0].path, "Cargo.lock");
        assert_eq!(snapshot.config.derived_files[0].rule, "regenerate");
    }

    #[test]
    fn live_rehearsal_marks_missing_pairs_unrehearsed_on_stage2_timeout() {
        let live = json!({
            "schema": "ordinality.forge.v1",
            "command": "rehearse",
            "ok": false,
            "data": {
                "status": "incomplete",
                "coverage": {
                    "heads_total": 3,
                    "heads_checked": 3,
                    "pairs_total": 3,
                    "pairs_checked": 1,
                    "hit_head_limit": false,
                    "hit_time_limit": true,
                    "complete": false
                },
                "trunk": [
                    {"right": "a", "clean": true, "conflict_paths": []},
                    {"right": "b", "clean": true, "conflict_paths": []},
                    {"right": "c", "clean": true, "conflict_paths": []}
                ],
                "pairs": [
                    {"left": "a", "right": "b", "clean": true, "conflict_paths": []}
                ]
            }
        });
        let snapshot = ParsedSnapshot::parse(&live).unwrap();
        snapshot.validate().unwrap();
        assert!(snapshot.incomplete);
        for change in &snapshot.changes {
            assert!(
                matches!(
                    change.status,
                    RehearsalStatus::Unrehearsed(UnrehearsedReason::Timeout { .. })
                ),
                "expected {} to be unrehearsed due to timeout",
                change.id
            );
        }
    }

    #[test]
    fn live_rehearsal_includes_ordinality_conflicts_and_marks_ordinality_errors_unrehearsed() {
        let live = json!({
            "schema": "ordinality.forge.v1",
            "command": "rehearse",
            "ok": false,
            "data": {
                "status": "incomplete",
                "coverage": {
                    "heads_total": 4,
                    "heads_checked": 4,
                    "pairs_total": 2,
                    "pairs_checked": 2,
                    "hit_head_limit": false,
                    "hit_time_limit": false,
                    "complete": true
                },
                "trunk": [
                    {"right": "a", "clean": true, "conflict_paths": []},
                    {"right": "b", "clean": true, "conflict_paths": []},
                    {"right": "c", "clean": true, "conflict_paths": []},
                    {"right": "d", "clean": true, "conflict_paths": []}
                ],
                "pairs": [
                    {"left": "a", "right": "b", "clean": true, "conflict_paths": []},
                    {"left": "c", "right": "d", "clean": true, "conflict_paths": []}
                ],
                "ord_rehearsal": [
                    {"left": "a", "right": "b", "outcome": {"status": "conflict", "paths": ["semantic.rs"]}},
                    {"left": "c", "right": "d", "outcome": {"status": "error", "message": "verdict missing"}}
                ],
                "disagreements": [
                    {
                        "left": "a",
                        "right": "b",
                        "engine": "ord",
                        "kind": "git_clean_vcs_conflict",
                        "git": {"status": "clean"},
                        "ord": {"status": "conflict", "paths": ["semantic.rs"]}
                    },
                    {
                        "left": "c",
                        "right": "d",
                        "engine": "ord",
                        "kind": "engine_error",
                        "git": {"status": "clean"},
                        "ord": {"status": "error", "message": "verdict missing"}
                    }
                ]
            }
        });
        let snapshot = ParsedSnapshot::parse(&live).unwrap();
        snapshot.validate().unwrap();
        assert!(snapshot.incomplete);
        assert_eq!(snapshot.conflicts.len(), 1);
        assert_eq!(snapshot.conflicts[0].change_a, "a");
        assert_eq!(snapshot.conflicts[0].change_b, "b");
        assert_eq!(snapshot.conflicts[0].paths, vec!["semantic.rs"]);
        assert_eq!(snapshot.conflicts[0].collision_count, 1);
        assert_eq!(snapshot.changes[0].status, RehearsalStatus::Rehearsed);
        assert_eq!(snapshot.changes[1].status, RehearsalStatus::Rehearsed);
        assert!(matches!(
            snapshot.changes[2].status,
            RehearsalStatus::Unrehearsed(UnrehearsedReason::Other(_))
        ));
        assert!(matches!(
            snapshot.changes[3].status,
            RehearsalStatus::Unrehearsed(UnrehearsedReason::Other(_))
        ));
    }

    #[test]
    fn live_rehearsal_keeps_pathless_merge_conflicts_without_fabricating_check() {
        let live = json!({
            "schema": "ordinality.forge.v1",
            "command": "rehearse",
            "ok": true,
            "data": {
                "status": "conflicts",
                "coverage": {
                    "heads_total": 2,
                    "heads_checked": 2,
                    "pairs_total": 1,
                    "pairs_checked": 1,
                    "hit_head_limit": false,
                    "hit_time_limit": false,
                    "complete": true
                },
                "trunk": [
                    {"right": "a", "clean": true, "conflict_paths": []},
                    {"right": "b", "clean": true, "conflict_paths": []}
                ],
                "pairs": [
                    {"left": "a", "right": "b", "clean": false, "conflict_paths": []}
                ]
            }
        });
        let snapshot = ParsedSnapshot::parse(&live).unwrap();
        snapshot.validate().unwrap();
        assert!(!snapshot.incomplete);
        assert_eq!(snapshot.conflicts.len(), 1);
        assert!(snapshot.conflicts[0].paths.is_empty());
        assert_eq!(snapshot.conflicts[0].check, None);
    }
}
