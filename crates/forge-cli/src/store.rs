//! CLI handlers for `sup store rollback`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::packet::redact_secrets;
use forge_server::views;
use forge_store::rollback::{discover_backups, rollback_to_backup, verify_backup};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const NAME: &str = "sup";

pub fn run(args: &[String]) -> ExitCode {
    let Some((sub, rest)) = args.split_first() else {
        return usage();
    };
    match sub.as_str() {
        "rollback" => cmd_rollback(rest),
        _ => usage(),
    }
}

fn cmd_rollback(args: &[String]) -> ExitCode {
    let mut list = false;
    let mut verify_only = false;
    let mut version: Option<u32> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut db: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--list" => list = true,
            "--verify-only" => verify_only = true,
            "--version" => {
                let Some(v) = next_value(args, &mut i) else {
                    return usage();
                };
                let Ok(parsed) = v.parse::<u32>() else {
                    return emit_error(
                        "store rollback",
                        json_mode,
                        &format!("invalid --version value '{v}': expected non-negative integer"),
                    );
                };
                version = Some(parsed);
            }
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return usage();
                };
                db = Some(PathBuf::from(v));
            }
            _ => return usage(),
        }
        i += 1;
    }

    if list && (verify_only || version.is_some()) {
        return usage();
    }

    let db_path = resolve_db_path(data_dir.as_deref(), db.as_deref());

    if list {
        return match discover_backups(&db_path) {
            Ok(entries) => {
                if json_mode {
                    println!(
                        "{}",
                        views::envelope(
                            "store rollback",
                            true,
                            json!({
                                "database_path": db_path.display().to_string(),
                                "backups": entries.iter().map(|e| e.to_json_value()).collect::<Vec<_>>(),
                            })
                        )
                    );
                } else if entries.is_empty() {
                    println!("No pre-migration backups found for {}.", db_path.display());
                } else {
                    println!("Pre-migration backups for {}:", db_path.display());
                    for entry in &entries {
                        match (entry.schema_version, &entry.error) {
                            (Some(schema), None) => println!(
                                "  v{} (schema v{}, {} bytes)  {}",
                                entry.version,
                                schema,
                                entry.size_bytes,
                                entry.path.display()
                            ),
                            (_, Some(err)) => println!(
                                "  v{} (unreadable: {}, {} bytes)  {}",
                                entry.version,
                                redact_secrets(err),
                                entry.size_bytes,
                                entry.path.display()
                            ),
                            (None, None) => println!(
                                "  v{} (schema unknown, {} bytes)  {}",
                                entry.version,
                                entry.size_bytes,
                                entry.path.display()
                            ),
                        }
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => emit_error("store rollback", json_mode, &err.to_string()),
        };
    }

    if verify_only {
        if let Some(target_version) = version {
            return match verify_backup(&db_path, target_version) {
                Ok(verified) => {
                    if json_mode {
                        println!(
                            "{}",
                            views::envelope(
                                "store rollback",
                                true,
                                json!({
                                    "verified_only": true,
                                    "database_path": db_path.display().to_string(),
                                    "backup": verified.to_json_value(),
                                })
                            )
                        );
                    } else {
                        println!(
                            "Backup v{} verified (schema v{}, {} bytes, sha256 {}).",
                            verified.version,
                            verified.schema_version,
                            verified.size_bytes,
                            verified.sha256
                        );
                    }
                    ExitCode::from(EXIT_OK)
                }
                Err(err) => emit_error("store rollback", json_mode, &err.to_string()),
            };
        }

        let entries = match discover_backups(&db_path) {
            Ok(entries) => entries,
            Err(err) => return emit_error("store rollback", json_mode, &err.to_string()),
        };
        if entries.is_empty() {
            return emit_error(
                "store rollback",
                json_mode,
                &format!("no pre-migration backups found for {}", db_path.display()),
            );
        }
        let mut verified_all = Vec::new();
        for entry in &entries {
            match verify_backup(&db_path, entry.version) {
                Ok(v) => verified_all.push(v),
                Err(err) => return emit_error("store rollback", json_mode, &err.to_string()),
            }
        }
        if json_mode {
            println!(
                "{}",
                views::envelope(
                    "store rollback",
                    true,
                    json!({
                        "verified_only": true,
                        "database_path": db_path.display().to_string(),
                        "backups": verified_all.iter().map(|v| v.to_json_value()).collect::<Vec<_>>(),
                    })
                )
            );
        } else {
            for v in &verified_all {
                println!(
                    "Backup v{} verified (schema v{}, {} bytes, sha256 {}).",
                    v.version, v.schema_version, v.size_bytes, v.sha256
                );
            }
        }
        return ExitCode::from(EXIT_OK);
    }

    let Some(target_version) = version else {
        return usage();
    };

    match rollback_to_backup(&db_path, target_version) {
        Ok(report) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope("store rollback", true, report.to_json_value())
                );
            } else {
                println!(
                    "Rolled back {} to schema v{} from {} (sha256 {}).",
                    report.database_path.display(),
                    report.restored_version,
                    report.restored_from.display(),
                    report.sha256
                );
                if let Some(safety) = &report.safety_backup {
                    println!("Previous database saved to {}.", safety.display());
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("store rollback", json_mode, &err.to_string()),
    }
}

fn resolve_db_path(data_dir: Option<&Path>, db: Option<&Path>) -> PathBuf {
    if let Some(db_path) = db {
        return db_path.to_path_buf();
    }
    if let Some(dir) = data_dir {
        return dir.join("supremal.db");
    }
    if let Some(configured) = SqliteStore::configured_path() {
        return configured;
    }
    StorageConfig::data_root(None).join("supremal.db")
}

fn next_value<'a>(args: &'a [String], i: &mut usize) -> Option<&'a str> {
    let next = args.get(*i + 1)?;
    if next.is_empty() || next.starts_with('-') {
        return None;
    }
    *i += 1;
    Some(next.as_str())
}

fn emit_error(command: &str, json_mode: bool, msg: &str) -> ExitCode {
    let clean = redact_secrets(msg);
    if json_mode {
        println!(
            "{}",
            views::envelope(command, false, json!({ "error": clean }))
        );
    } else {
        eprintln!("Error: {clean}");
    }
    ExitCode::from(EXIT_FAILED)
}

fn usage() -> ExitCode {
    eprintln!("Usage:");
    eprintln!("  {NAME} store rollback --list [--data-dir <dir>] [--db <path>] [--json]");
    eprintln!(
        "  {NAME} store rollback --verify-only [--version <n>] [--data-dir <dir>] [--db <path>] [--json]"
    );
    eprintln!("  {NAME} store rollback --version <n> [--data-dir <dir>] [--db <path>] [--json]");
    ExitCode::from(EXIT_USAGE)
}
