//! CLI handlers for `sup export`, `sup restore`, and `sup backup`.

use std::path::Path;
use std::process::ExitCode;

use forge_core::packet::redact_secrets;
use forge_server::claims::now_ms;
use forge_server::views;
use forge_store::StorageConfig;
use forge_store::backup::{
    BackupState, configure_backup_schedule, format_interval, format_utc_timestamp,
    parse_interval_secs, run_scheduled_backup, test_restore_backup,
};
use forge_store::export::{
    ExportOptions, ExportSource, export_bundle, restore_bundle, verify_bundle,
};
use serde_json::json;

use crate::cli::{BackupArgs, BackupCommand, ExportArgs, GlobalContext, RestoreArgs};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const NAME: &str = "sup";

pub fn run_export(args: &ExportArgs, global: &GlobalContext) -> ExitCode {
    let output_dir = &args.output;
    if output_dir.as_os_str().is_empty() {
        return export_usage();
    }
    let json_mode = global.json;
    let source = resolve_source(global);
    match export_bundle(
        &source,
        output_dir,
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

pub fn run_restore(args: &RestoreArgs, global: &GlobalContext) -> ExitCode {
    let Some(bundle_dir) = args.bundle.as_ref().or(args.bundle_pos.as_ref()) else {
        return restore_usage();
    };
    if bundle_dir.as_os_str().is_empty() {
        return restore_usage();
    }
    let json_mode = global.json;

    if args.verify_only {
        return match verify_bundle(bundle_dir) {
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

    let Some(target_dir) = args.target.as_ref() else {
        return restore_usage();
    };
    if target_dir.as_os_str().is_empty() {
        return restore_usage();
    }

    match restore_bundle(bundle_dir, target_dir) {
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

pub fn run_backup(args: &BackupArgs, global: &GlobalContext) -> ExitCode {
    match &args.command {
        BackupCommand::Schedule {
            interval,
            destination,
            retain,
        } => cmd_backup_schedule(interval, destination, retain.as_deref(), global),
        BackupCommand::Run { destination, force } => {
            cmd_backup_run(destination.as_deref(), *force, global)
        }
        BackupCommand::TestRestore { bundle } => cmd_backup_test_restore(bundle.as_deref(), global),
        BackupCommand::Status => cmd_backup_status(global),
    }
}

fn cmd_backup_schedule(
    interval_raw: &str,
    dest: &Path,
    retain: Option<&str>,
    global: &GlobalContext,
) -> ExitCode {
    let json_mode = global.json;
    let retain = match retain {
        None => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n) if n > 0 => Some(n),
            _ => return emit_error("backup schedule", json_mode, "invalid --retain value"),
        },
    };
    let interval_secs = match parse_interval_secs(interval_raw) {
        Ok(secs) => secs,
        Err(err) => return emit_error("backup schedule", json_mode, &err.to_string()),
    };
    let root = global.data_dir();
    match configure_backup_schedule(&root, interval_secs, dest, retain, now_ms()) {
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

fn cmd_backup_run(destination: Option<&Path>, force: bool, global: &GlobalContext) -> ExitCode {
    let json_mode = global.json;
    let source = resolve_source(global);
    match run_scheduled_backup(&source, now_ms(), force, destination) {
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

fn cmd_backup_test_restore(bundle: Option<&Path>, global: &GlobalContext) -> ExitCode {
    let json_mode = global.json;
    let root = global.data_dir();
    match test_restore_backup(&root, bundle, now_ms()) {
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

fn cmd_backup_status(global: &GlobalContext) -> ExitCode {
    let json_mode = global.json;
    let root = global.data_dir();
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

fn resolve_source(global: &GlobalContext) -> ExportSource {
    let data_dir = global.explicit_data_dir();
    let db = global.explicit_store();
    let root = if let Some(dir) = data_dir {
        dir.to_path_buf()
    } else if let Some(db_path) = db {
        StorageConfig::data_root(Some(db_path))
    } else {
        global.data_dir()
    };
    let database = db
        .map(Path::to_path_buf)
        .or_else(|| {
            if data_dir.is_none() {
                global.configured_store().map(Path::to_path_buf)
            } else {
                None
            }
        })
        .unwrap_or_else(|| root.join("supremal.db"));
    ExportSource::with_database(root, database)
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
