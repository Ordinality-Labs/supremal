use std::fs;
use std::path::Path;
use std::process::ExitCode;

use forge_core::config::ConfigValidationError;
use forge_git::config::{CONFIG_PATH, MAX_CONFIG_BYTES, parse_config, read_repo_config_at_commit};
use serde_json::{Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup config validate [--path FILE | --trunk REV [--repo DIR]] [--json]";

struct Options<'a> {
    path: Option<&'a str>,
    trunk: Option<&'a str>,
    repo: Option<&'a str>,
    json: bool,
}

impl<'a> Options<'a> {
    fn parse(args: &'a [String]) -> Result<Self, String> {
        let Some((subcommand, rest)) = args.split_first() else {
            return Err(USAGE.to_owned());
        };
        if subcommand != "validate" {
            return Err(format!(
                "Unknown config subcommand: {}. {USAGE}",
                redact_secrets(subcommand)
            ));
        }

        let mut options = Self {
            path: None,
            trunk: None,
            repo: None,
            json: false,
        };
        let mut iter = rest.iter().map(String::as_str);
        while let Some(arg) = iter.next() {
            match arg {
                "--json" if !options.json => options.json = true,
                "--json" => return Err(format!("Duplicate --json flag. {USAGE}")),
                "--path" | "--trunk" | "--repo" => {
                    let slot = match arg {
                        "--path" => &mut options.path,
                        "--trunk" => &mut options.trunk,
                        "--repo" => &mut options.repo,
                        _ => unreachable!(),
                    };
                    if slot.is_some() {
                        return Err(format!("Duplicate {arg} flag. {USAGE}"));
                    }
                    let Some(value) = iter.next().filter(|v| !v.is_empty() && !v.starts_with('-'))
                    else {
                        return Err(format!("Missing value for {arg}. {USAGE}"));
                    };
                    *slot = Some(value);
                }
                other => {
                    return Err(format!(
                        "Unsupported option {}. {USAGE}",
                        redact_secrets(other)
                    ));
                }
            }
        }

        if options.path.is_some() && options.trunk.is_some() {
            return Err(format!(
                "--path and --trunk cannot be used together. {USAGE}"
            ));
        }
        if options.repo.is_some() && options.trunk.is_none() {
            return Err(format!("--repo requires --trunk. {USAGE}"));
        }

        Ok(options)
    }
}

pub(super) fn run(args: &[String]) -> ExitCode {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }

    let json_flag = args.iter().any(|arg| arg == "--json");
    let options = match Options::parse(args) {
        Ok(options) => options,
        Err(message) => return emit_error(json_flag, EXIT_USAGE, &message),
    };

    let (bytes, source_json, source_label) = if let Some(trunk) = options.trunk {
        let repo_dir = Path::new(options.repo.unwrap_or("."));
        match read_repo_config_at_commit(repo_dir, trunk) {
            Ok(Some(bytes)) => (
                bytes,
                json!({
                    "kind": "trunk",
                    "trunk": trunk,
                    "path": CONFIG_PATH,
                }),
                format!("{trunk}:{CONFIG_PATH}"),
            ),
            Ok(None) => {
                return emit_error(
                    options.json,
                    EXIT_UNREADABLE,
                    &format!("{CONFIG_PATH} not found at trunk commit `{trunk}`"),
                );
            }
            Err(err) => {
                return emit_error(
                    options.json,
                    EXIT_UNREADABLE,
                    &format!("failed to read {CONFIG_PATH} at `{trunk}`: {err}"),
                );
            }
        }
    } else {
        let path_str = options.path.unwrap_or(CONFIG_PATH);
        let path = Path::new(path_str);
        match fs::metadata(path) {
            Ok(meta) if !meta.is_file() => {
                return emit_error(
                    options.json,
                    EXIT_UNREADABLE,
                    &format!("cannot read `{path_str}`: not a regular file"),
                );
            }
            Ok(meta) if meta.len() > MAX_CONFIG_BYTES as u64 => {
                return emit_error(
                    options.json,
                    EXIT_UNREADABLE,
                    &format!(
                        "cannot read `{path_str}`: file exceeds maximum size of {MAX_CONFIG_BYTES} bytes"
                    ),
                );
            }
            Ok(_) => {}
            Err(err) => {
                return emit_error(
                    options.json,
                    EXIT_UNREADABLE,
                    &format!("cannot read `{path_str}`: {err}"),
                );
            }
        }
        match fs::read(path) {
            Ok(bytes) => (
                bytes,
                json!({
                    "kind": "file",
                    "path": path_str,
                }),
                path_str.to_owned(),
            ),
            Err(err) => {
                return emit_error(
                    options.json,
                    EXIT_UNREADABLE,
                    &format!("cannot read `{path_str}`: {err}"),
                );
            }
        }
    };

    match parse_config(&bytes) {
        Ok(config) => {
            if options.json {
                let data = json!({
                    "action": "validate",
                    "valid": true,
                    "source": source_json,
                    "summary": {
                        "schema_version": config.schema_version,
                        "derived_files": config.derived_files.len(),
                        "trunk_checks": config.trunk_checks.len(),
                        "has_policy": !config.policy.is_empty(),
                    },
                    "errors": [],
                });
                emit_json("config", true, &data.to_string());
            } else {
                println!(
                    "Valid configuration at {source_label} (derived_files: {}, trunk_checks: {}, policy: {}).",
                    config.derived_files.len(),
                    config.trunk_checks.len(),
                    if config.policy.is_empty() {
                        "default"
                    } else {
                        "configured"
                    }
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(errors) => {
            if options.json {
                let error_items: Vec<Value> = errors
                    .iter()
                    .map(|err| {
                        json!({
                            "path": err.path,
                            "message": redact_secrets(&err.message),
                        })
                    })
                    .collect();
                let data = json!({
                    "action": "validate",
                    "valid": false,
                    "source": source_json,
                    "errors": error_items,
                });
                emit_json("config", false, &data.to_string());
            } else {
                eprintln!("Invalid configuration at {source_label}:");
                for err in &errors {
                    eprintln!("  - {}", format_error_line(err));
                }
            }
            ExitCode::from(EXIT_FAILED)
        }
    }
}

fn format_error_line(err: &ConfigValidationError) -> String {
    let message = redact_secrets(&err.message);
    if err.path.is_empty() || err.path == "$" {
        message
    } else {
        format!("{}: {message}", err.path)
    }
}

fn emit_error(json: bool, code: u8, message: &str) -> ExitCode {
    let message = redact_secrets(message);
    if json {
        emit_json("config", false, &json!({ "error": message }).to_string());
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(code)
}
