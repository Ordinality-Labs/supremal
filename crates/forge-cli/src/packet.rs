use std::fs;
use std::process::ExitCode;

use forge_server::packet::packet_json;
use serde_json::Value;

use crate::output::{OutputMode, emit_ok_raw, emit_usage_error};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, emit_json, redact_secrets};

const USAGE: &str =
    "Usage: sup packet <change or incident> [--input FILE] [--max-log-bytes N] [--json]";

pub(super) fn run(args: &[String]) -> ExitCode {
    let mode = OutputMode::from_args(args);
    let mut iter = args.iter().map(String::as_str);
    let mut target = None;
    let mut input = None;
    let mut max = None;
    let mut json = false;
    while let Some(arg) = iter.next() {
        match arg {
            "--json" if !json => json = true,
            "--input" if input.is_none() => {
                input = iter.next().filter(|path| !path.starts_with('-'));
                if input.is_none() {
                    return emit_usage_error("packet", mode, USAGE);
                }
            }
            "--max-log-bytes" if max.is_none() => {
                max = iter.next().and_then(|value| value.parse().ok());
                if max.is_none() {
                    return emit_usage_error("packet", mode, USAGE);
                }
            }
            id if !id.is_empty() && !id.starts_with('-') && target.is_none() => target = Some(id),
            _ => return emit_usage_error("packet", mode, USAGE),
        }
    }
    let Some(target) = target else {
        return emit_usage_error("packet", mode, USAGE);
    };
    let input = match input.map(fs::read_to_string).transpose() {
        Ok(input) => input,
        Err(_) => {
            print_error(mode, r#"{"reason_code":"unreadable_packet_input"}"#);
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    match packet_json(input.as_deref().unwrap_or("{}"), Some(target), max) {
        Ok(data) => {
            emit_ok_raw("packet", mode, &data, || format_human(&data));
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            print_error(mode, &error.data_json());
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn print_error(mode: OutputMode, data: &str) {
    if mode.is_json() {
        emit_json("packet", false, data);
    } else if let Ok(value) = serde_json::from_str::<Value>(data) {
        let reason = value["reason_code"].as_str().unwrap_or("packet_error");
        match reason {
            "unreadable_packet_input" => eprintln!("sup packet: cannot read packet input"),
            "invalid_packet_input" => eprintln!("sup packet: invalid packet input"),
            "sensitive_reproduction_data" => {
                eprintln!("sup packet: sensitive reproduction data refused")
            }
            "revision_replaced" => {
                let req = value["requested"].as_str().unwrap_or("unknown");
                let cur = value["current"].as_str().unwrap_or("unknown");
                eprintln!(
                    "sup packet: revision replaced (requested: {}, current: {})",
                    redact_secrets(req),
                    redact_secrets(cur)
                );
            }
            other => eprintln!("sup packet: {}", redact_secrets(other)),
        }
    } else {
        eprintln!("sup packet: {}", redact_secrets(data));
    }
}

fn format_human(data: &str) {
    let Ok(v) = serde_json::from_str::<Value>(data) else {
        println!("{data}");
        return;
    };
    let target_kind = v["target_kind"].as_str().unwrap_or("change");
    let step = v["step"].as_str().unwrap_or("unknown");
    let reason = v["reason_code"].as_str().unwrap_or("unknown");
    println!("Packet ({target_kind}): step={step} reason={reason}");
    if let Some(rev) = v["revision"].as_str() {
        println!("  Revision: {rev}");
    }
    if let Some(base) = v["base"].as_str() {
        println!("  Base: {base}");
    }
    if let Some(kind) = v["failure_kind"].as_str() {
        println!("  Failure kind: {kind}");
    }
    if let Some(sig) = v["signature"].as_str() {
        println!("  Signature: {sig}");
    }
    if let Some(repro) = v["reproduction_command"].as_str() {
        println!("  Reproduce: {repro}");
    }
    if let Some(paths) = v["paths"].as_array().filter(|a| !a.is_empty()) {
        let joined = paths
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        println!("  Paths: {joined}");
    }
    if let Some(checks) = v["checks"].as_array().filter(|a| !a.is_empty()) {
        println!("  Checks:");
        for check in checks.iter().filter_map(Value::as_str) {
            println!("    - {check}");
        }
    }
    if let Some(conflict) = v["conflict"].as_object() {
        let other = conflict
            .get("other_change")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        println!("  Conflict with: {other}");
        if let Some(paths) = conflict
            .get("paths")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
        {
            let joined = paths
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ");
            println!("  Conflict paths: {joined}");
        }
    }
    if v["do_not_push"].as_bool() == Some(true) {
        println!("  Do not push: true");
    }
    if let Some(do_not) = v["do_not"].as_array().filter(|a| !a.is_empty()) {
        for item in do_not.iter().filter_map(Value::as_str) {
            println!("  Rule: {item}");
        }
    }
    if let Some(ctx) = v["untrusted_context"].as_array().filter(|a| !a.is_empty()) {
        println!("  Untrusted context:");
        for item in ctx {
            let src = item["source"].as_str().unwrap_or("unknown");
            let truncated = if item["truncated"].as_bool() == Some(true) {
                " [truncated]"
            } else {
                ""
            };
            let text = item["text"].as_str().unwrap_or_default();
            println!("    [{src}{truncated}] {text}");
        }
    }
}
