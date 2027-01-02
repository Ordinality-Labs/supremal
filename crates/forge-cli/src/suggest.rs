use std::process::ExitCode;

use forge_core::landing_order::{ConflictGraph, suggest_landing_order};
use serde_json::json;

use crate::rehearsal_snapshot;
use crate::{EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

pub(super) fn usage() -> ExitCode {
    eprintln!("Usage: sup suggest order [--input FILE] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub(super) fn run(json: bool, input: Option<&str>) -> ExitCode {
    let (changes, graph) = if let Some(path) = input {
        let snapshot = match rehearsal_snapshot::load(path) {
            Ok(snapshot) => snapshot,
            Err(err) => return error(json, &err.message, err.exit_code),
        };
        let (changes, conflicts) = snapshot.into_landing_order();
        (changes, ConflictGraph::new(conflicts))
    } else {
        (Vec::new(), ConflictGraph::default())
    };
    let advice = suggest_landing_order(&changes, &graph);
    if json {
        let data = json!({
            "advisory": advice.advisory,
            "notice": advice.notice,
            "ordered": advice.ordered.iter().map(|row| json!({
                "id": redact_secrets(&row.id),
                "avoided_paths": row.avoided_paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
                "avoided_checks": row.avoided_checks.iter().map(|c| redact_secrets(c)).collect::<Vec<_>>(),
                "reason": redact_secrets(&row.reason),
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
    use serde_json::{Value, json};

    use crate::rehearsal_snapshot::ParsedSnapshot;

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
            assert!(ParsedSnapshot::parse(&input).is_err(), "{path}");
        }
    }
}
