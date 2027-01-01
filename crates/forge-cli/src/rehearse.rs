use std::collections::BTreeSet;
use std::fs::File;
use std::io::BufReader;
use std::process::ExitCode;

use forge_core::rehearsal::{
    ConflictEdge, ConflictGraph, DEFAULT_HEAD_LIMIT, DEFAULT_SMALL_CHANGE_THRESHOLD,
    DEFAULT_TIMEOUT_SECS, DerivedFileRuleEntry, RehearsalChange, RehearsalConfig, RehearsalStatus,
    UnrehearsedReason, advise_rehearsal,
};
use serde_json::{Value, json};

use crate::refusal::CliRefusal;
use crate::{EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, emit_json, redact_secrets};

struct RehearsalSnapshot {
    changes: Vec<RehearsalChange>,
    conflicts: Vec<ConflictEdge>,
    config: RehearsalConfig,
}

impl RehearsalSnapshot {
    fn parse(value: &Value) -> Result<Self, &'static str> {
        let changes = parse_array(&value["changes"], parse_change)?;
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
        Ok(Self {
            changes,
            conflicts,
            config: RehearsalConfig {
                derived_files,
                small_change_threshold,
            },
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

fn parse_u64(value: &Value) -> Result<u64, &'static str> {
    value.as_u64().ok_or("expected a nonnegative integer")
}

fn parse_change(row: &Value) -> Result<RehearsalChange, &'static str> {
    let rehearsal = &row["rehearsal"];
    let status = match rehearsal["state"].as_str() {
        Some("rehearsed") => RehearsalStatus::Rehearsed,
        Some("unrehearsed" | "not_rehearsed") => {
            let reason = parse_unrehearsed_reason(rehearsal)?;
            RehearsalStatus::Unrehearsed(reason)
        }
        _ => return Err("expected rehearsal state of rehearsed or unrehearsed"),
    };
    let diff_size = if !row["diff_size"].is_null() {
        parse_count(&row["diff_size"])?
    } else if !row["changed_lines"].is_null() {
        parse_count(&row["changed_lines"])?
    } else {
        0
    };
    Ok(RehearsalChange {
        id: parse_string(&row["id"])?,
        agent: optional_string(&row["agent"])?,
        diff_size,
        status,
    })
}

fn parse_unrehearsed_reason(rehearsal: &Value) -> Result<UnrehearsedReason, &'static str> {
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
        None => Ok(UnrehearsedReason::Other(parse_string(
            &rehearsal["reason"],
        )?)),
    }
}

fn parse_conflict(edge: &Value) -> Result<ConflictEdge, &'static str> {
    let paths = if edge["paths"].is_null() {
        Vec::new()
    } else {
        parse_array(&edge["paths"], parse_string)?
    };
    let whole_tree_check = if !edge["whole_tree_check"].is_null() {
        optional_string(&edge["whole_tree_check"])?
    } else {
        optional_string(&edge["check"])?
    };
    Ok(ConflictEdge {
        change_a: parse_string(&edge["change_a"])?,
        change_b: parse_string(&edge["change_b"])?,
        paths,
        derived_rule: optional_string(&edge["derived_rule"])?,
        whole_tree_check,
    })
}

fn parse_derived_rule(entry: &Value) -> Result<DerivedFileRuleEntry, &'static str> {
    Ok(DerivedFileRuleEntry {
        path: parse_string(&entry["path"])?,
        rule: parse_string(&entry["rule"])?,
    })
}

pub(super) fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "rehearse",
        "invalid arguments for sup rehearse",
        "Usage: sup rehearse [--input FILE] [--json]",
    )
    .emit(json)
}

pub(super) fn run(json: bool, input: Option<&str>) -> ExitCode {
    let (changes, graph, config) = if let Some(path) = input {
        let Ok(file) = File::open(path) else {
            return error(json, "cannot read rehearsal input", path, EXIT_UNREADABLE);
        };
        let value = match serde_json::from_reader(BufReader::new(file)) {
            Ok(value) => value,
            Err(err) if err.is_io() => {
                return error(json, "cannot read rehearsal input", path, EXIT_UNREADABLE);
            }
            Err(err) => {
                return error(
                    json,
                    &format!(
                        "invalid rehearsal input at line {}, column {}",
                        err.line(),
                        err.column()
                    ),
                    path,
                    EXIT_FAILED,
                );
            }
        };
        let snapshot = match RehearsalSnapshot::parse(&value) {
            Ok(snapshot) => snapshot,
            Err(reason) => {
                return error(
                    json,
                    &format!("invalid rehearsal input: {reason}"),
                    path,
                    EXIT_FAILED,
                );
            }
        };
        if let Err(reason) = validate(&snapshot) {
            return error(json, reason, path, EXIT_FAILED);
        }
        (
            snapshot.changes,
            ConflictGraph::new(snapshot.conflicts),
            snapshot.config,
        )
    } else {
        (
            Vec::new(),
            ConflictGraph::default(),
            RehearsalConfig::default(),
        )
    };

    let advice = advise_rehearsal(&changes, &graph, &config);
    let exit_code = if advice.incomplete {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    };

    if json {
        let data = json!({
            "advisory": advice.advisory,
            "notice": advice.notice,
            "incomplete": advice.incomplete,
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
        emit_json("rehearse", !advice.incomplete, &data.to_string());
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

fn validate(snapshot: &RehearsalSnapshot) -> Result<(), &'static str> {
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
                .whole_tree_check
                .as_deref()
                .is_none_or(|check| check.trim().is_empty())
        {
            return Err("each conflict must name a path or whole-tree check");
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

fn error(json: bool, message: &str, source: &str, code: u8) -> ExitCode {
    let next_step = if code == EXIT_UNREADABLE {
        "check that the --input file exists and is readable JSON"
    } else {
        "fix the rehearsal snapshot JSON and retry sup rehearse"
    };
    CliRefusal::new("rehearse", code, message, source, next_step).emit(json)
}
