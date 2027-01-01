use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::BufReader;
use std::path::Path;
use std::process::ExitCode;

use forge_core::landing_order::{
    ChangeInput, ConflictEdge, ConflictGraph, RehearsalState, suggest_landing_order,
};
use forge_store::{RecordKind, RehearsalKind};
use serde_json::{Value, json};

use crate::context::RepoContext;
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

struct Snapshot {
    changes: Vec<ChangeInput>,
    conflicts: Vec<ConflictEdge>,
}

impl Snapshot {
    fn parse(value: &Value) -> Result<Self, &'static str> {
        Ok(Self {
            changes: parse_array(&value["changes"], parse_change)?,
            conflicts: parse_array(&value["conflicts"], parse_conflict)?,
        })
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

fn parse_change(row: &Value) -> Result<ChangeInput, &'static str> {
    let rehearsal = &row["rehearsal"];
    let rehearsal = match rehearsal["state"].as_str() {
        Some("rehearsed") => RehearsalState::Rehearsed,
        Some("not_rehearsed") => RehearsalState::NotRehearsed {
            reason: parse_string(&rehearsal["reason"])?,
        },
        _ => return Err("expected a rehearsal state of rehearsed or not_rehearsed"),
    };
    Ok(ChangeInput {
        id: parse_string(&row["id"])?,
        agent: optional_string(&row["agent"])?,
        changed_lines: parse_count(&row["changed_lines"])?,
        queue_position: parse_count(&row["queue_position"])?,
        rehearsal,
    })
}

fn parse_conflict(edge: &Value) -> Result<ConflictEdge, &'static str> {
    Ok(ConflictEdge {
        change_a: parse_string(&edge["change_a"])?,
        change_b: parse_string(&edge["change_b"])?,
        paths: parse_array(&edge["paths"], parse_string)?,
        check: optional_string(&edge["check"])?,
        derived_rule: optional_string(&edge["derived_rule"])?,
        collision_count: parse_count(&edge["collision_count"])?,
    })
}

pub(super) fn usage() -> ExitCode {
    eprintln!("Usage: sup suggest order [--input FILE] [--repo PATH] [--store PATH] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub(super) fn run(
    json: bool,
    input: Option<&str>,
    repo: Option<&str>,
    store: Option<&str>,
) -> ExitCode {
    let mut store_source: Option<String> = None;
    let (changes, graph) = if let Some(path) = input {
        let Ok(file) = File::open(path) else {
            return error(json, "cannot read rehearsal input", EXIT_UNREADABLE);
        };
        let value = match serde_json::from_reader(BufReader::new(file)) {
            Ok(value) => value,
            Err(err) if err.is_io() => {
                return error(json, "cannot read rehearsal input", EXIT_UNREADABLE);
            }
            Err(err) => {
                return error(
                    json,
                    &format!(
                        "invalid rehearsal input at line {}, column {}",
                        err.line(),
                        err.column()
                    ),
                    EXIT_FAILED,
                );
            }
        };
        let snapshot = match Snapshot::parse(&value) {
            Ok(snapshot) => snapshot,
            Err(reason) => {
                return error(
                    json,
                    &format!("invalid rehearsal input: {reason}"),
                    EXIT_FAILED,
                );
            }
        };
        if let Err(reason) = validate(&snapshot) {
            return error(json, reason, EXIT_FAILED);
        }
        (snapshot.changes, ConflictGraph::new(snapshot.conflicts))
    } else {
        match load_from_store(repo, store) {
            Ok((changes, graph, source)) => {
                store_source = Some(source);
                (changes, graph)
            }
            Err((message, code)) => return error(json, &message, code),
        }
    };
    let advice = suggest_landing_order(&changes, &graph);
    if json {
        let data = json!({
            "advisory": advice.advisory,
            "notice": advice.notice,
            "ordered": advice.ordered.iter().map(|row| json!({
                "id": redact_secrets(&row.id), "reason": redact_secrets(&row.reason),
            })).collect::<Vec<_>>(),
            "combine": advice.combine.iter().map(|row| json!({
                "change_a": redact_secrets(&row.change_a), "change_b": redact_secrets(&row.change_b),
                "agent": redact_secrets(&row.agent), "reason": redact_secrets(&row.reason),
            })).collect::<Vec<_>>(),
            "unrehearsed": advice.unrehearsed.iter().map(|row| json!({
                "id": redact_secrets(&row.id), "reason": redact_secrets(&row.reason),
            })).collect::<Vec<_>>(),
        });
        emit_json("suggest order", true, &data.to_string());
    } else {
        println!("{}", advice.notice);
        if changes.is_empty() {
            println!("No rehearsal observations available.");
            if let Some(source) = store_source {
                println!(
                    "Next: run `sup init` and `sup rehearse --db {source}` to record local rehearsals, or pass `--input FILE`."
                );
            }
        } else if advice.ordered.is_empty() {
            println!("No rehearsed changes to order.");
        } else {
            println!("Suggested landing order:");
        }
        for (index, row) in advice.ordered.iter().enumerate() {
            println!(
                "  {}. {}: {}",
                index + 1,
                display(&row.id),
                display(&row.reason)
            );
        }
        for row in advice.combine {
            println!(
                "  Combine {} and {} ({}): {}",
                display(&row.change_a),
                display(&row.change_b),
                display(&row.agent),
                display(&row.reason)
            );
        }
        for row in advice.unrehearsed {
            println!(
                "  Not rehearsed {}: {}",
                display(&row.id),
                display(&row.reason)
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn load_from_store(
    repo: Option<&str>,
    store: Option<&str>,
) -> Result<(Vec<ChangeInput>, ConflictGraph, String), (String, u8)> {
    let resolved = RepoContext::resolve(repo.map(Path::new), store.map(Path::new))
        .map_err(|err| (redact_secrets(&err), EXIT_FAILED))?;
    let source = redact_secrets(&resolved.store_path.to_string_lossy());
    let Some(db) = resolved.open_store_readonly().map_err(|err| {
        (
            redact_secrets(&format!("cannot open local store: {err}")),
            EXIT_UNREADABLE,
        )
    })?
    else {
        return Ok((Vec::new(), ConflictGraph::default(), source));
    };

    let rehearsals = db.list_rehearsals().map_err(|err| {
        (
            redact_secrets(&format!("cannot read cached rehearsals: {err}")),
            EXIT_UNREADABLE,
        )
    })?;
    let view_changes = db.list_view_records(RecordKind::Change).unwrap_or_default();

    let mut commit_labels: BTreeMap<String, String> = BTreeMap::new();
    if let Some(git_dir) = resolved.git_dir.as_deref()
        && let Ok(heads) = forge_git::local_heads(git_dir, None)
    {
        for (ref_name, oid) in heads {
            let short = ref_name.trim_start_matches("refs/heads/").to_owned();
            commit_labels.entry(oid).or_insert(short);
        }
    }

    struct Meta {
        agent: Option<String>,
        changed_lines: usize,
        queue_position: usize,
    }
    let mut change_meta: BTreeMap<String, Meta> = BTreeMap::new();
    let mut open_view_ids: BTreeSet<String> = BTreeSet::new();
    for (idx, record) in view_changes.iter().enumerate() {
        let parsed = serde_json::from_str::<Value>(&record.payload).ok();
        let closed = parsed.as_ref().is_some_and(|v| {
            matches!(
                v["status"].as_str(),
                Some("merged" | "landed" | "closed" | "abandoned")
            )
        });
        if closed {
            continue;
        }
        let id = parsed
            .as_ref()
            .and_then(|v| v["commit"].as_str().or_else(|| v["id"].as_str()))
            .unwrap_or(&record.id)
            .to_owned();
        let label = commit_labels
            .get(&id)
            .cloned()
            .unwrap_or_else(|| id.clone());
        open_view_ids.insert(label.clone());
        change_meta.insert(
            label,
            Meta {
                agent: parsed
                    .as_ref()
                    .and_then(|v| v["agent"].as_str())
                    .map(str::to_owned),
                changed_lines: parsed
                    .as_ref()
                    .and_then(|v| v["changed_lines"].as_u64())
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(0),
                queue_position: parsed
                    .as_ref()
                    .and_then(|v| v["queue_position"].as_u64())
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(idx + 1),
            },
        );
    }

    let label_for = |oid: &str| -> String {
        commit_labels
            .get(oid)
            .cloned()
            .unwrap_or_else(|| oid.to_owned())
    };

    let mut rehearsed_ids: BTreeSet<String> = BTreeSet::new();
    let mut conflict_pairs: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    for row in rehearsals {
        match row.kind {
            RehearsalKind::Trunk => {
                rehearsed_ids.insert(label_for(&row.right_commit));
            }
            RehearsalKind::Pair => {
                let left = label_for(&row.left_commit);
                let right = label_for(&row.right_commit);
                rehearsed_ids.insert(left.clone());
                rehearsed_ids.insert(right.clone());
                if !row.merge.clean && left != right {
                    let key = if left < right {
                        (left, right)
                    } else {
                        (right, left)
                    };
                    let entry = conflict_pairs.entry(key).or_default();
                    for path in row.merge.conflict_paths {
                        if !path.trim().is_empty() && !entry.contains(&path) {
                            entry.push(path);
                        }
                    }
                }
            }
        }
    }

    let mut changes = Vec::new();
    let mut next_pos = 1usize;
    for id in &rehearsed_ids {
        let meta = change_meta.get(id);
        let queue_position = meta.map_or(next_pos, |m| m.queue_position);
        next_pos += 1;
        changes.push(ChangeInput {
            id: id.clone(),
            agent: meta.and_then(|m| m.agent.clone()),
            changed_lines: meta.map_or(0, |m| m.changed_lines),
            queue_position,
            rehearsal: RehearsalState::Rehearsed,
        });
    }
    for id in &open_view_ids {
        if rehearsed_ids.contains(id) {
            continue;
        }
        let meta = change_meta.get(id);
        let queue_position = meta.map_or(next_pos, |m| m.queue_position);
        next_pos += 1;
        changes.push(ChangeInput {
            id: id.clone(),
            agent: meta.and_then(|m| m.agent.clone()),
            changed_lines: meta.map_or(0, |m| m.changed_lines),
            queue_position,
            rehearsal: RehearsalState::NotRehearsed {
                reason: "not rehearsed yet".to_owned(),
            },
        });
    }

    let conflicts: Vec<ConflictEdge> = conflict_pairs
        .into_iter()
        .map(|((change_a, change_b), mut paths)| {
            if paths.is_empty() {
                paths.push("merge-conflict".to_owned());
            }
            let collision_count = paths.len();
            ConflictEdge {
                change_a,
                change_b,
                paths,
                check: None,
                derived_rule: None,
                collision_count,
            }
        })
        .collect();

    Ok((changes, ConflictGraph::new(conflicts), source))
}

fn validate(snapshot: &Snapshot) -> Result<(), &'static str> {
    let mut ids = BTreeSet::new();
    if snapshot
        .changes
        .iter()
        .any(|change| change.id.trim().is_empty() || !ids.insert(change.id.as_str()))
    {
        return Err("change IDs must be nonempty and unique");
    }
    for edge in &snapshot.conflicts {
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

fn display(text: &str) -> String {
    redact_secrets(text).replace(
        |ch: char| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'),
        " ",
    )
}

fn error(json: bool, message: &str, code: u8) -> ExitCode {
    if json {
        emit_json(
            "suggest order",
            false,
            &json!({ "error": message }).to_string(),
        );
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_rejects_wrong_field_types_and_unknown_rehearsal_states() {
        let example: Value = serde_json::from_str(include_str!("../tests/rehearsal.json")).unwrap();
        for (path, invalid) in [
            ("/changes", json!(null)),
            ("/changes/0/agent", json!(42)),
            ("/changes/0/queue_position", json!(-1)),
            ("/changes/0/rehearsal/state", json!("skipped")),
            ("/changes/3/rehearsal/reason", json!(null)),
            ("/conflicts/0/paths/0", json!(true)),
        ] {
            let mut input = example.clone();
            *input.pointer_mut(path).unwrap() = invalid;
            assert!(Snapshot::parse(&input).is_err(), "{path}");
        }
    }
}
