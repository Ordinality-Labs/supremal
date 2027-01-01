use std::collections::BTreeSet;
use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;

use forge_core::landing_order::{
    ChangeInput, ConflictEdge, ConflictGraph, RehearsalState, suggest_landing_order,
};
use forge_core::packet::{MAX_TEXT_BYTES, sanitize_untrusted_text};
use forge_store::untrusted::untrusted_value;
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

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
    eprintln!("Usage: sup suggest order [--input FILE] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub(super) fn run(json: bool, input: Option<&str>) -> ExitCode {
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
        (Vec::new(), ConflictGraph::default())
    };
    let advice = suggest_landing_order(&changes, &graph);
    if json {
        let data = json!({
            "advisory": advice.advisory,
            "notice": advice.notice,
            "ordered": advice.ordered.iter().map(|row| json!({
                "id": untrusted_value("change_id", &row.id),
                "reason": untrusted_value("advice_reason", &row.reason),
            })).collect::<Vec<_>>(),
            "combine": advice.combine.iter().map(|row| json!({
                "change_a": untrusted_value("change_id", &row.change_a),
                "change_b": untrusted_value("change_id", &row.change_b),
                "agent": untrusted_value("agent_id", &row.agent),
                "reason": untrusted_value("advice_reason", &row.reason),
            })).collect::<Vec<_>>(),
            "unrehearsed": advice.unrehearsed.iter().map(|row| json!({
                "id": untrusted_value("change_id", &row.id),
                "reason": untrusted_value("unrehearsed_reason", &row.reason),
            })).collect::<Vec<_>>(),
        });
        emit_json("suggest order", true, &data.to_string());
    } else {
        println!("{}", advice.notice);
        if changes.is_empty() {
            println!("No rehearsal observations available.");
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
    sanitize_untrusted_text(text, MAX_TEXT_BYTES, true).text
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
