use std::fs;
use std::process::ExitCode;

use forge_core::packet::PacketError;
use forge_server::packet::{InputError, packet_json};
use serde_json::json;

use crate::refusal::{CliRefusal, has_json_flag};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let json_requested = has_json_flag(args);
    let mut iter = args.iter().map(String::as_str);
    let mut target = None;
    let mut input = None;
    let mut max = None;
    let mut json = false;
    while let Some(arg) = iter.next() {
        match arg {
            "--json" => json = true,
            "--input" if input.is_none() => {
                input = iter.next().filter(|path| !path.starts_with('-'));
                if input.is_none() {
                    return usage(json_requested);
                }
            }
            "--max-log-bytes" if max.is_none() => {
                max = iter.next().and_then(|value| value.parse().ok());
                if max.is_none() {
                    return usage(json_requested);
                }
            }
            id if !id.is_empty() && !id.starts_with('-') && target.is_none() => target = Some(id),
            _ => return usage(json_requested),
        }
    }
    let Some(target) = target else {
        return usage(json_requested);
    };
    let input_path = input;
    let input = match input_path.map(fs::read_to_string).transpose() {
        Ok(input) => input,
        Err(err) => {
            return CliRefusal::new(
                "packet",
                EXIT_UNREADABLE,
                format!("could not read packet input: {err}"),
                input_path.unwrap_or("packet input"),
                "check that the --input file exists and is readable UTF-8 JSON",
            )
            .with_extra("reason_code", json!("unreadable_packet_input"))
            .emit(json);
        }
    };
    match packet_json(input.as_deref().unwrap_or("{}"), Some(target), max) {
        Ok(data) => {
            if json {
                emit_json("packet", true, &data);
            } else {
                println!("{data}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let source = input_path.unwrap_or("packet input");
            let mut refusal = CliRefusal::new(
                "packet",
                EXIT_FAILED,
                error.cause(),
                source,
                error.next_step(),
            )
            .with_extra("reason_code", json!(error.reason_code()));
            if let InputError::Packet(PacketError::RevisionReplaced { requested, current }) = &error
            {
                refusal = refusal
                    .with_extra("requested", json!(requested))
                    .with_extra("current", json!(current));
            }
            refusal.emit(json)
        }
    }
}

fn usage(json: bool) -> ExitCode {
    CliRefusal::usage(
        "packet",
        "invalid arguments for sup packet",
        "Usage: sup packet <change or incident> [--input FILE] [--max-log-bytes N] [--json]",
    )
    .emit(json)
}
