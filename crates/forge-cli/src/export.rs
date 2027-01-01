//! CLI handlers for `sup export`, `sup restore`, and `sup backup`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::packet::redact_secrets;
use forge_server::claims::now_ms;
use forge_server::views;
use forge_store::SqliteStore;
use forge_store::backup::{
    BackupState, configure_backup_schedule, format_interval, format_utc_timestamp,
    parse_interval_secs, run_scheduled_backup, test_restore_backup,
};
use forge_store::export::{
    ExportOptions, ExportSource, export_bundle, restore_bundle, verify_bundle,
};
use serde_json::json;

use crate::store_path::{self, STORE_CONFLICT_ERROR, StoreFlag, StoreFlagError};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const NAME: &str = "sup";

pub fn run(command: &str, args: &[String]) -> ExitCode {
    match command {
        "export" => cmd_export(args),
        "restore" => cmd_restore(args),
        "backup" => cmd_backup(args),
        _ => ExitCode::from(EXIT_USAGE),
    }
}

fn cmd_export(args: &[String]) -> ExitCode {
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut store_flag = StoreFlag::default();
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--output" | "-o" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_usage();
                };
                output = Some(PathBuf::from(v));
            }
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            "--store" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_usage();
                };
                match store_flag.set_store(v) {
                    Ok(()) => {}
                    Err(StoreFlagError::Conflict) => {
                        eprintln!("{STORE_CONFLICT_ERROR}");
                        return ExitCode::from(EXIT_USAGE);
                    }
                    Err(StoreFlagError::Duplicate) => return export_usage(),
                }
            }
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_usage();
                };
                match store_flag.set_db(v) {
                    Ok(()) => {}
                    Err(StoreFlagError::Conflict) => {
                        eprintln!("{STORE_CONFLICT_ERROR}");
                        return ExitCode::from(EXIT_USAGE);
                    }
                    Err(StoreFlagError::Duplicate) => return export_usage(),
                }
            }
            _ => return export_usage(),
        }
        i += 1;
    }

    let Some(output_dir) = output else {
        return export_usage();
    };
    let source = resolve_source(data_dir.as_deref(), store_flag.as_deref());
    match export_bundle(
        &source,
        &output_dir,
        ExportOptions {
            exported_at_ms: now_ms(),
        },
    ) {
        Ok(manifest) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope(
                        "export",
                        true,
                        json!({
                            "output": output_dir.display().to_string(),
                            "manifest": manifest.to_json_value(),
                        })
                    )
                );
            } else {
                let total_rows: usize = manifest.counts.tables.values().sum();
                println!(
                    "Exported {} ({} records, {} files, {} git repos, {} git refs).",
                    output_dir.display(),
                    total_rows,
                    manifest.counts.files,
                    manifest.counts.git_repositories,
                    manifest.counts.git_refs
                );
                if !manifest.reconnect.is_empty() {
                    println!(
                        "Secrets excluded; reconnect {} account(s) after restore.",
                        manifest.reconnect.len()
                    );
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("export", json_mode, &err.to_string()),
    }
}

fn cmd_restore(args: &[String]) -> ExitCode {
    let mut bundle: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;
    let mut verify_only = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--verify-only" => verify_only = true,
            "--bundle" => {
                let Some(v) = next_value(args, &mut i) else {
                    return restore_usage();
                };
                bundle = Some(PathBuf::from(v));
            }
            "--target" => {
                let Some(v) = next_value(args, &mut i) else {
                    return restore_usage();
                };
                target = Some(PathBuf::from(v));
            }
            other if !other.starts_with('-') && bundle.is_none() => {
                bundle = Some(PathBuf::from(other));
            }
            _ => return restore_usage(),
        }
        i += 1;
    }

    let Some(bundle_dir) = bundle else {
        return restore_usage();
    };

    if verify_only {
        return match verify_bundle(&bundle_dir) {
            Ok(manifest) => {
                if json_mode {
                    println!(
                        "{}",
                        views::envelope(
                            "restore",
                            true,
                            json!({
                                "verified_only": true,
                                "bundle": bundle_dir.display().to_string(),
                                "manifest": manifest.to_json_value(),
                            })
                        )
                    );
                } else {
                    println!(
                        "Bundle {} verified ({} parts, format {}).",
                        bundle_dir.display(),
                        manifest.parts.len(),
                        manifest.format_version
                    );
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => emit_error("restore", json_mode, &err.to_string()),
        };
    }

    let Some(target_dir) = target else {
        return restore_usage();
    };

    match restore_bundle(&bundle_dir, &target_dir) {
        Ok(report) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope("restore", true, report.to_json_value())
                );
            } else {
                let total_rows: usize = report.inventory.tables.values().sum();
                println!(
                    "Restored {} offline ({} records, {} files, {} git repos, {} git refs; inventory matched).",
                    report.target_dir.display(),
                    total_rows,
                    report.inventory.files,
                    report.inventory.git_repositories,
                    report.inventory.git_refs
                );
                if !report.reconnect.is_empty() {
                    println!("Reconnect after restore (secrets are never exported):");
                    for item in &report.reconnect {
                        let who = item.login.as_deref().unwrap_or(&item.account_id);
                        println!("  - {} ({}) account {}", item.provider, item.instance, who);
                    }
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("restore", json_mode, &err.to_string()),
    }
}

fn cmd_backup(args: &[String]) -> ExitCode {
    let Some((sub, rest)) = args.split_first() else {
        return backup_usage();
    };
    match sub.as_str() {
        "schedule" => cmd_backup_schedule(rest),
        "run" => cmd_backup_run(rest),
        "test-restore" => cmd_backup_test_restore(rest),
        "status" => cmd_backup_status(rest),
        _ => backup_usage(),
    }
}

fn cmd_backup_schedule(args: &[String]) -> ExitCode {
    let mut interval: Option<String> = None;
    let mut destination: Option<PathBuf> = None;
    let mut retain: Option<usize> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--interval" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                interval = Some(v.to_owned());
            }
            "--destination" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                destination = Some(PathBuf::from(v));
            }
            "--retain" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => retain = Some(n),
                    _ => return emit_error("backup schedule", json_mode, "invalid --retain value"),
                }
            }
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let (Some(interval_raw), Some(dest)) = (interval, destination) else {
        return backup_usage();
    };
    let interval_secs = match parse_interval_secs(&interval_raw) {
        Ok(secs) => secs,
        Err(err) => return emit_error("backup schedule", json_mode, &err.to_string()),
    };
    let root = resolve_data_root(data_dir.as_deref());
    match configure_backup_schedule(&root, interval_secs, &dest, retain, now_ms()) {
        Ok(state) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope("backup schedule", true, state.to_json_value())
                );
            } else {
                println!(
                    "Scheduled backups every {} to {}.",
                    format_interval(interval_secs),
                    state
                        .schedule
                        .as_ref()
                        .expect("schedule")
                        .destination
                        .display()
                );
                print_tested_restore_line(&state);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("backup schedule", json_mode, &err.to_string()),
    }
}

fn cmd_backup_run(args: &[String]) -> ExitCode {
    let mut data_dir: Option<PathBuf> = None;
    let mut store_flag = StoreFlag::default();
    let mut destination: Option<PathBuf> = None;
    let mut force = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--force" => force = true,
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            "--store" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                match store_flag.set_store(v) {
                    Ok(()) => {}
                    Err(StoreFlagError::Conflict) => {
                        eprintln!("{STORE_CONFLICT_ERROR}");
                        return ExitCode::from(EXIT_USAGE);
                    }
                    Err(StoreFlagError::Duplicate) => return backup_usage(),
                }
            }
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                match store_flag.set_db(v) {
                    Ok(()) => {}
                    Err(StoreFlagError::Conflict) => {
                        eprintln!("{STORE_CONFLICT_ERROR}");
                        return ExitCode::from(EXIT_USAGE);
                    }
                    Err(StoreFlagError::Duplicate) => return backup_usage(),
                }
            }
            "--destination" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                destination = Some(PathBuf::from(v));
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let source = resolve_source(data_dir.as_deref(), store_flag.as_deref());
    match run_scheduled_backup(&source, now_ms(), force, destination.as_deref()) {
        Ok(report) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope("backup run", true, report.to_json_value())
                );
            } else if report.ran {
                println!(
                    "Backup completed: {} (pruned: {}).",
                    report
                        .bundle_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    report.pruned
                );
                print_tested_restore_line(&report.state);
            } else {
                println!("Backup skipped: {}.", report.reason);
                print_tested_restore_line(&report.state);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("backup run", json_mode, &err.to_string()),
    }
}

fn cmd_backup_test_restore(args: &[String]) -> ExitCode {
    let mut bundle: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--bundle" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                bundle = Some(PathBuf::from(v));
            }
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let root = resolve_data_root(data_dir.as_deref());
    match test_restore_backup(&root, bundle.as_deref(), now_ms()) {
        Ok(report) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope("backup test-restore", report.ok, report.to_json_value())
                );
            } else if report.ok {
                println!(
                    "Tested restore passed for {} at {}.",
                    report.bundle_path.display(),
                    format_utc_timestamp(report.tested_at_ms)
                );
            } else {
                eprintln!(
                    "Tested restore FAILED for {}: {}",
                    report.bundle_path.display(),
                    redact_secrets(report.error.as_deref().unwrap_or("unknown error"))
                );
            }
            ExitCode::from(if report.ok { EXIT_OK } else { EXIT_FAILED })
        }
        Err(err) => emit_error("backup test-restore", json_mode, &err.to_string()),
    }
}

fn cmd_backup_status(args: &[String]) -> ExitCode {
    let mut data_dir: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let root = resolve_data_root(data_dir.as_deref());
    match BackupState::load_or_default(&root) {
        Ok(state) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope("backup status", true, state.to_json_value())
                );
            } else {
                match &state.schedule {
                    Some(s) => println!(
                        "Backup schedule: every {} -> {} (retain: {})",
                        format_interval(s.interval_secs),
                        s.destination.display(),
                        s.retain
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "all".into())
                    ),
                    None => println!("Backup schedule: not configured"),
                }
                match state.last_backup_at_ms {
                    Some(ts) => println!(
                        "Last backup: {} ({})",
                        format_utc_timestamp(ts),
                        state
                            .last_backup_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default()
                    ),
                    None => println!("Last backup: never"),
                }
                print_tested_restore_line(&state);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("backup status", json_mode, &err.to_string()),
    }
}

fn print_tested_restore_line(state: &BackupState) {
    match (
        state.last_tested_restore_at_ms,
        state.last_tested_restore_ok,
    ) {
        (Some(ts), Some(true)) => {
            println!("Last tested restore: {} (ok)", format_utc_timestamp(ts))
        }
        (Some(ts), Some(false)) => {
            println!("Last tested restore: {} (failed)", format_utc_timestamp(ts))
        }
        _ => println!("Last tested restore: never"),
    }
}

fn resolve_data_root(explicit: Option<&Path>) -> PathBuf {
    store_path::resolve_data_root(explicit, None)
}

fn resolve_source(data_dir: Option<&Path>, db: Option<&Path>) -> ExportSource {
    let root = store_path::resolve_data_root(data_dir, db);
    let database = db
        .map(Path::to_path_buf)
        .or_else(|| {
            if data_dir.is_none() {
                SqliteStore::configured_path()
            } else {
                None
            }
        })
        .unwrap_or_else(|| root.join("supremal.db"));
    ExportSource::with_database(root, database)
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

fn export_usage() -> ExitCode {
    eprintln!("Usage: {NAME} export --output <dir> [--data-dir <dir>] [--store <path>] [--json]");
    ExitCode::from(EXIT_USAGE)
}

fn restore_usage() -> ExitCode {
    eprintln!("Usage: {NAME} restore --bundle <dir> (--target <dir> | --verify-only) [--json]");
    ExitCode::from(EXIT_USAGE)
}

fn backup_usage() -> ExitCode {
    eprintln!("Usage:");
    eprintln!(
        "  {NAME} backup schedule --interval <dur> --destination <dir> [--retain <n>] [--data-dir <dir>] [--json]"
    );
    eprintln!(
        "  {NAME} backup run [--data-dir <dir>] [--store <path>] [--destination <dir>] [--force] [--json]"
    );
    eprintln!("  {NAME} backup test-restore [--bundle <dir>] [--data-dir <dir>] [--json]");
    eprintln!("  {NAME} backup status [--data-dir <dir>] [--json]");
    ExitCode::from(EXIT_USAGE)
}
