use std::process::ExitCode;

use forge_core::rehearsal::{ConflictGraph, RehearsalConfig, advise_rehearsal};
use serde_json::json;

use crate::rehearsal_snapshot;
use crate::{EXIT_INCOMPLETE, EXIT_OK, EXIT_USAGE, emit_json, redact_secrets};

pub(super) fn usage() -> ExitCode {
    eprintln!("Usage: sup rehearse [--input FILE] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub(super) fn run(json: bool, input: Option<&str>) -> ExitCode {
    let (changes, graph, config, snapshot_incomplete) = if let Some(path) = input {
        let snapshot = match rehearsal_snapshot::load(path) {
            Ok(snapshot) => snapshot,
            Err(err) => return error(json, &err.message, err.exit_code),
        };
        let snapshot_incomplete = snapshot.incomplete;
        let (changes, conflicts, config) = snapshot.into_rehearsal();
        (
            changes,
            ConflictGraph::new(conflicts),
            config,
            snapshot_incomplete,
        )
    } else {
        (
            Vec::new(),
            ConflictGraph::default(),
            RehearsalConfig::default(),
            false,
        )
    };

    let advice = advise_rehearsal(&changes, &graph, &config);
    let incomplete = advice.incomplete || snapshot_incomplete;
    let exit_code = if incomplete { EXIT_INCOMPLETE } else { EXIT_OK };

    if json {
        let data = json!({
            "advisory": advice.advisory,
            "notice": advice.notice,
            "incomplete": incomplete,
            "independent": advice.independent.iter().map(|row| json!({
                "id": redact_secrets(&row.id),
                "delay": row.delay,
                "reason": redact_secrets(&row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "ordered": advice.ordered.iter().map(|row| json!({
                "id": redact_secrets(&row.id),
                "active_blocks": row.active_blocks,
                "avoided_paths": row.avoided_paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
                "avoided_checks": row.avoided_checks.iter().map(|c| redact_secrets(c)).collect::<Vec<_>>(),
                "reason": redact_secrets(&row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "derived_file_suggestions": advice.derived_file_suggestions.iter().map(|row| json!({
                "change_a": redact_secrets(&row.change_a),
                "change_b": redact_secrets(&row.change_b),
                "paths": row.paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
                "rules": row.rules.iter().map(|r| redact_secrets(r)).collect::<Vec<_>>(),
                "reason": redact_secrets(&row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "combine_suggestions": advice.combine_suggestions.iter().map(|row| json!({
                "change_a": redact_secrets(&row.change_a),
                "change_b": redact_secrets(&row.change_b),
                "agent": redact_secrets(&row.agent),
                "combined_diff_size": row.combined_diff_size,
                "shared_paths": row.shared_paths.iter().map(|p| redact_secrets(p)).collect::<Vec<_>>(),
                "shared_checks": row.shared_checks.iter().map(|c| redact_secrets(c)).collect::<Vec<_>>(),
                "reason": redact_secrets(&row.reason),
                "advisory": row.advisory,
            })).collect::<Vec<_>>(),
            "unrehearsed": advice.unrehearsed.iter().map(|row| json!({
                "id": redact_secrets(&row.id),
                "reason_code": row.reason.code(),
                "reason": redact_secrets(&row.reason_text),
            })).collect::<Vec<_>>(),
        });
        emit_json("rehearse", !incomplete, &data.to_string());
    } else {
        println!("{}", advice.notice);
        if changes.is_empty() {
            println!("No rehearsal observations available.");
        }
        if !advice.independent.is_empty() {
            println!("Independent changes (zero delay):");
            for row in &advice.independent {
                println!("  - {}: {}", display(&row.id), display(&row.reason));
            }
        }
        if !advice.ordered.is_empty() {
            println!("Suggested landing order:");
            for (index, row) in advice.ordered.iter().enumerate() {
                println!(
                    "  {}. {}: {}",
                    index + 1,
                    display(&row.id),
                    display(&row.reason)
                );
            }
        }
        for row in &advice.derived_file_suggestions {
            println!(
                "  Derived-file rule for {} & {}: {}",
                display(&row.change_a),
                display(&row.change_b),
                display(&row.reason)
            );
        }
        for row in &advice.combine_suggestions {
            println!(
                "  Combine {} and {} ({}): {}",
                display(&row.change_a),
                display(&row.change_b),
                display(&row.agent),
                display(&row.reason)
            );
        }
        if !advice.unrehearsed.is_empty() {
            println!("Unrehearsed changes (incomplete run):");
            for row in &advice.unrehearsed {
                println!(
                    "  - {} [{}]: {}",
                    display(&row.id),
                    row.reason.code(),
                    display(&row.reason_text)
                );
            }
        }
    }

    ExitCode::from(exit_code)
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
            "rehearse",
            false,
            &json!({ "error": redact_secrets(message) }).to_string(),
        );
    } else {
        eprintln!("{}", redact_secrets(message));
    }
    ExitCode::from(code)
}
