use std::fs;
use std::process::ExitCode;

use forge_server::packet::packet_json;
use forge_server::views;
use serde_json::Value;

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut args = args.iter().map(String::as_str);
    let mut target = None;
    let mut input = None;
    let mut max = None;
    let mut json = false;
    while let Some(arg) = args.next() {
        match arg {
            "--json" => json = true,
            "--input" if input.is_none() => {
                input = args.next().filter(|path| !path.starts_with('-'));
                if input.is_none() {
                    return usage();
                }
            }
            "--max-log-bytes" if max.is_none() => {
                max = args.next().and_then(|value| value.parse().ok());
                if max.is_none() {
                    return usage();
                }
            }
            id if !id.is_empty() && !id.starts_with('-') && target.is_none() => target = Some(id),
            _ => return usage(),
        }
    }
    let Some(target) = target else {
        return usage();
    };
    let input = match input.map(fs::read_to_string).transpose() {
        Ok(input) => input,
        Err(_) => {
            print_error(json, r#"{"reason_code":"unreadable_packet_input"}"#);
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };
    match packet_json(input.as_deref().unwrap_or("{}"), Some(target), max) {
        Ok(data) => {
            if json {
                let value: Value = serde_json::from_str(&data).expect("valid packet JSON");
                println!("{}", views::envelope("packet", true, value));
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
        let value: Value = serde_json::from_str(data).expect("valid packet error JSON");
        println!("{}", views::envelope("packet", false, value));
    } else {
        eprintln!("{data}");
    }
}

fn usage() -> ExitCode {
    eprintln!("Usage: sup packet <change or incident> [--input FILE] [--max-log-bytes N] [--json]");
    ExitCode::from(EXIT_USAGE)
}
