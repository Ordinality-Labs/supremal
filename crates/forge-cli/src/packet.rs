use std::fs;
use std::process::ExitCode;

use forge_server::packet::packet_json;

use crate::cli::{GlobalContext, PacketArgs};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub(super) fn run(args: &PacketArgs, global: &GlobalContext) -> ExitCode {
    if args.target.is_empty() {
        return usage();
    }
    let target = args.target.as_str();
    let json = global.json;
    let input = match args.input.as_deref().map(fs::read_to_string).transpose() {
        Ok(input) => input,
        Err(_) => {
            print_error(json, r#"{"reason_code":"unreadable_packet_input"}"#);
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    match packet_json(
        input.as_deref().unwrap_or("{}"),
        Some(target),
        args.max_log_bytes,
    ) {
        Ok(data) => {
            if json {
                emit_json("packet", true, &data);
            } else {
                println!("{data}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            print_error(json, &error.data_json());
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn print_error(json: bool, data: &str) {
    if json {
        emit_json("packet", false, data);
    } else {
        eprintln!("{data}");
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup packet <change or incident> [--input FILE] [--max-log-bytes N] [--json]");
    ExitCode::from(EXIT_USAGE)
}
