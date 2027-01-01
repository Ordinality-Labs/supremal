use std::fs;
use std::path::Path;
use std::process::ExitCode;

use forge_server::packet::packet_json_with_repo;

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

pub(super) fn run(args: &[String]) -> ExitCode {
    let mut args = args.iter().map(String::as_str);
    let mut target = None;
    let mut input = None;
    let mut repo = None;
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
            "--repo" if repo.is_none() => {
                repo = args
                    .next()
                    .filter(|path| !path.is_empty() && !path.starts_with('-'));
                if repo.is_none() {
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
    match packet_json_with_repo(
        input.as_deref().unwrap_or("{}"),
        Some(target),
        max,
        repo.map(Path::new),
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
    eprintln!(
        "Usage: sup packet <change or incident> [--input FILE] [--repo PATH] [--max-log-bytes N] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
