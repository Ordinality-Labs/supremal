use std::collections::BTreeSet;
use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;

use forge_core::landing_order::{
    ChangeInput, ConflictEdge, ConflictGraph, RehearsalState, suggest_landing_order,
};
use serde::Deserialize;
use serde_json::json;

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

#[derive(Deserialize)]
struct Snapshot {
    changes: Vec<Change>,
    conflicts: Vec<Edge>,
}

#[derive(Deserialize)]
struct Change {
    id: String,
    agent: Option<String>,
    changed_lines: usize,
    queue_position: usize,
    rehearsal: Rehearsal,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Rehearsal {
    Rehearsed,
    NotRehearsed { reason: String },
}

#[derive(Deserialize)]
struct Edge {
    change_a: String,
    change_b: String,
    paths: Vec<String>,
    check: Option<String>,
    derived_rule: Option<String>,
    collision_count: usize,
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
        let snapshot: Snapshot = match serde_json::from_reader(BufReader::new(file)) {
            Ok(snapshot) => snapshot,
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
        if let Err(reason) = validate(&snapshot) {
            return error(json, reason, EXIT_FAILED);
        }
        (
            snapshot
                .changes
                .into_iter()
                .map(|row| ChangeInput {
                    id: row.id,
                    agent: row.agent,
                    changed_lines: row.changed_lines,
                    queue_position: row.queue_position,
                    rehearsal: match row.rehearsal {
                        Rehearsal::Rehearsed => RehearsalState::Rehearsed,
                        Rehearsal::NotRehearsed { reason } => {
                            RehearsalState::NotRehearsed { reason }
                        }
                    },
                })
                .collect(),
            ConflictGraph::new(snapshot.conflicts.into_iter().map(|edge| ConflictEdge {
                change_a: edge.change_a,
                change_b: edge.change_b,
                paths: edge.paths,
                check: edge.check,
                derived_rule: edge.derived_rule,
                collision_count: edge.collision_count,
            })),
        )
    } else {
        (Vec::new(), ConflictGraph::default())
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
