//! CLI handlers for `sup export`, `sup restore`, and `sup backup`.

use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use forge_core::packet::redact_secrets;
use forge_server::api::Server;
use forge_server::claims::now_ms;
use forge_server::views;
use forge_server::web::{Views, WebServer};
use forge_store::backup::{
    BackupState, configure_backup_schedule, format_interval, format_utc_timestamp,
    parse_interval_secs, run_scheduled_backup, test_restore_backup,
};
use forge_store::export::{
    BundleComparisonReport, ExportOptions, ExportSource, compare_bundles, export_bundle,
    restore_bundle, verify_bundle,
};
use forge_store::{SqliteStore, StorageConfig};
use serde_json::{Value, json};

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
    if args.first().map(String::as_str) == Some("compare") {
        return cmd_export_compare(&args[1..]);
    }
    let mut output: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut db: Option<PathBuf> = None;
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
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_usage();
                };
                db = Some(PathBuf::from(v));
            }
            _ => return export_usage(),
        }
        i += 1;
    }

    let Some(output_dir) = output else {
        return export_usage();
    };
    let source = resolve_source(data_dir.as_deref(), db.as_deref());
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

fn cmd_export_compare(args: &[String]) -> ExitCode {
    let mut left: Option<PathBuf> = None;
    let mut right: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--left" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_compare_usage();
                };
                left = Some(PathBuf::from(v));
            }
            "--right" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_compare_usage();
                };
                right = Some(PathBuf::from(v));
            }
            _ => return export_compare_usage(),
        }
        i += 1;
    }

    let (Some(left_dir), Some(right_dir)) = (left, right) else {
        return export_compare_usage();
    };

    match compare_bundles(&left_dir, &right_dir) {
        Ok(report) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope(
                        "export compare",
                        report.equivalent,
                        json!({
                            "left": redact_secrets(&left_dir.display().to_string()),
                            "right": redact_secrets(&right_dir.display().to_string()),
                            "equivalent": report.equivalent,
                            "report": redacted_comparison_json(&report),
                        })
                    )
                );
            } else if report.equivalent {
                println!(
                    "Bundles match semantically ({} parts, {} git repos; ignored exported_at_ms and raw git packfile bytes).",
                    report.compared_parts, report.compared_git_repositories
                );
            } else {
                eprintln!("Bundles differ ({} mismatch(es)):", report.mismatches.len());
                for mismatch in &report.mismatches {
                    eprintln!(
                        "  - [{}] {}: {}",
                        redact_secrets(&mismatch.category),
                        redact_secrets(&mismatch.target),
                        redact_secrets(&mismatch.detail)
                    );
                }
            }
            ExitCode::from(if report.equivalent {
                EXIT_OK
            } else {
                EXIT_FAILED
            })
        }
        Err(err) => emit_error("export compare", json_mode, &err.to_string()),
    }
}

fn redacted_comparison_json(report: &BundleComparisonReport) -> Value {
    let mismatches: Vec<Value> = report
        .mismatches
        .iter()
        .map(|m| {
            json!({
                "category": redact_secrets(&m.category),
                "target": redact_secrets(&m.target),
                "detail": redact_secrets(&m.detail),
            })
        })
        .collect();
    json!({
        "equivalent": report.equivalent,
        "left_format_version": redact_secrets(&report.left_format_version),
        "right_format_version": redact_secrets(&report.right_format_version),
        "left_schema_version": report.left_schema_version,
        "right_schema_version": report.right_schema_version,
        "left_exported_at_ms": report.left_exported_at_ms,
        "right_exported_at_ms": report.right_exported_at_ms,
        "compared_parts": report.compared_parts,
        "compared_git_repositories": report.compared_git_repositories,
        "mismatches": mismatches,
    })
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
        "exit-drill" => cmd_backup_exit_drill(rest),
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
    let mut db: Option<PathBuf> = None;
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
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                db = Some(PathBuf::from(v));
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

    let source = resolve_source(data_dir.as_deref(), db.as_deref());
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

fn cmd_backup_exit_drill(args: &[String]) -> ExitCode {
    let mut data_dir: Option<PathBuf> = None;
    let mut db: Option<PathBuf> = None;
    let mut keep_temp = false;
    let mut record_status = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--keep-temp" => keep_temp = true,
            "--record-status" => record_status = true,
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                db = Some(PathBuf::from(v));
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let source = resolve_source(data_dir.as_deref(), db.as_deref());
    let started_ms = now_ms();
    let temp_root = std::env::temp_dir().join(format!(
        "sup-exit-drill-{}-{started_ms}-{}",
        std::process::id(),
        next_drill_id()
    ));
    let bundle_a = temp_root.join("bundle-a");
    let restored_dir = temp_root.join("restored");
    let bundle_b = temp_root.join("bundle-b");

    let mut checks: Vec<DrillCheck> = Vec::new();
    let mut comparison: Option<BundleComparisonReport> = None;
    let mut first_error: Option<String> = None;

    if let Err(err) = create_drill_dir(&temp_root) {
        return emit_error("backup exit-drill", json_mode, &err.to_string());
    }

    // 1. Export source installation into bundle-a.
    let export_ok = match export_bundle(
        &source,
        &bundle_a,
        ExportOptions {
            exported_at_ms: started_ms,
        },
    ) {
        Ok(manifest) => {
            let total_rows: usize = manifest.counts.tables.values().sum();
            checks.push(DrillCheck::pass(
                "export",
                format!(
                    "{total_rows} records, {} files, {} git repos, {} git refs",
                    manifest.counts.files,
                    manifest.counts.git_repositories,
                    manifest.counts.git_refs
                ),
            ));
            true
        }
        Err(err) => {
            let msg = redact_secrets(&err.to_string());
            first_error.get_or_insert_with(|| msg.clone());
            checks.push(DrillCheck::fail("export", msg));
            false
        }
    };

    // 2. Restore bundle-a into clean restored directory.
    let restore_ok = if export_ok {
        match restore_bundle(&bundle_a, &restored_dir) {
            Ok(report) => {
                checks.push(DrillCheck::pass(
                    "restore",
                    format!(
                        "inventory matched ({} files, {} git repos, {} git refs)",
                        report.inventory.files,
                        report.inventory.git_repositories,
                        report.inventory.git_refs
                    ),
                ));
                true
            }
            Err(err) => {
                let msg = redact_secrets(&err.to_string());
                first_error.get_or_insert_with(|| msg.clone());
                checks.push(DrillCheck::fail("restore", msg));
                false
            }
        }
    } else {
        false
    };

    // 3. Re-export restored store into bundle-b with a distinct timestamp.
    let reexport_ok = if restore_ok {
        let restored_source = ExportSource::from_data_root(&restored_dir);
        match export_bundle(
            &restored_source,
            &bundle_b,
            ExportOptions {
                exported_at_ms: started_ms.saturating_add(1),
            },
        ) {
            Ok(manifest) => {
                checks.push(DrillCheck::pass(
                    "reexport",
                    format!("{} parts exported", manifest.parts.len()),
                ));
                true
            }
            Err(err) => {
                let msg = redact_secrets(&err.to_string());
                first_error.get_or_insert_with(|| msg.clone());
                checks.push(DrillCheck::fail("reexport", msg));
                false
            }
        }
    } else {
        false
    };

    // 4. Semantic bundle comparison (bundle-a vs bundle-b).
    if reexport_ok {
        match compare_bundles(&bundle_a, &bundle_b) {
            Ok(report) => {
                if report.equivalent {
                    checks.push(DrillCheck::pass(
                        "compare",
                        format!(
                            "{} parts and {} git repos semantically equivalent",
                            report.compared_parts, report.compared_git_repositories
                        ),
                    ));
                } else {
                    let msg = format!("{} semantic mismatch(es)", report.mismatches.len());
                    first_error.get_or_insert_with(|| msg.clone());
                    checks.push(DrillCheck::fail("compare", msg));
                }
                comparison = Some(report);
            }
            Err(err) => {
                let msg = redact_secrets(&err.to_string());
                first_error.get_or_insert_with(|| msg.clone());
                checks.push(DrillCheck::fail("compare", msg));
            }
        }
    }

    // 5. Core local offline smoke checks against the restored store.
    if restore_ok {
        let restored_db = restored_dir.join("supremal.db");
        for (name, args) in [
            ("doctor", &["doctor", "--json"][..]),
            ("trunk", &["trunk", "--json"][..]),
            ("next", &["next", "--json"][..]),
            ("rehearse", &["rehearse", "--json"][..]),
        ] {
            let check = smoke_check_cli(name, args, &restored_db);
            if !check.ok {
                first_error.get_or_insert_with(|| check.detail.clone());
            }
            checks.push(check);
        }

        let serve_check = smoke_check_serve(&restored_db);
        if !serve_check.ok {
            first_error.get_or_insert_with(|| serve_check.detail.clone());
        }
        checks.push(serve_check);

        let ui_check = smoke_check_ui(&restored_db);
        if !ui_check.ok {
            first_error.get_or_insert_with(|| ui_check.detail.clone());
        }
        checks.push(ui_check);
    }

    let all_ok = !checks.is_empty() && checks.iter().all(|c| c.ok);

    let recorded_state = if record_status {
        match BackupState::update_atomic(&source.data_root, |latest| {
            latest.last_tested_restore_at_ms = Some(started_ms);
            latest.last_tested_restore_ok = Some(all_ok);
            latest.last_tested_restore_bundle = if keep_temp {
                Some(bundle_a.clone())
            } else {
                latest.last_backup_path.clone()
            };
            latest.last_tested_restore_error = if all_ok { None } else { first_error.clone() };
        }) {
            Ok(state) => Some(state),
            Err(err) => {
                let msg = redact_secrets(&err.to_string());
                first_error.get_or_insert_with(|| msg.clone());
                checks.push(DrillCheck::fail("record-status", msg));
                None
            }
        }
    } else {
        None
    };

    let all_ok = !checks.is_empty() && checks.iter().all(|c| c.ok);

    if !keep_temp {
        let _ = fs::remove_dir_all(&temp_root);
    }

    if json_mode {
        println!(
            "{}",
            views::envelope(
                "backup exit-drill",
                all_ok,
                json!({
                    "ok": all_ok,
                    "tested_at_ms": started_ms,
                    "tested_at": format_utc_timestamp(started_ms),
                    "kept_temp": keep_temp,
                    "temp_dir": if keep_temp {
                        Some(redact_secrets(&temp_root.display().to_string()))
                    } else {
                        None
                    },
                    "checks": checks.iter().map(DrillCheck::to_json_value).collect::<Vec<_>>(),
                    "comparison": comparison.as_ref().map(redacted_comparison_json),
                    "backup_state": recorded_state.as_ref().map(BackupState::to_json_value),
                })
            )
        );
    } else if all_ok {
        println!(
            "Offline exit drill passed ({} checks verified at {}).",
            checks.len(),
            format_utc_timestamp(started_ms)
        );
        if keep_temp {
            println!("Temporary artifacts kept at {}", temp_root.display());
        }
    } else {
        eprintln!(
            "Offline exit drill FAILED ({} of {} checks failed):",
            checks.iter().filter(|c| !c.ok).count(),
            checks.len()
        );
        for check in checks.iter().filter(|c| !c.ok) {
            eprintln!("  - {}: {}", check.name, redact_secrets(&check.detail));
        }
        if keep_temp {
            eprintln!("Temporary artifacts kept at {}", temp_root.display());
        }
    }

    ExitCode::from(if all_ok { EXIT_OK } else { EXIT_FAILED })
}

struct DrillCheck {
    name: &'static str,
    ok: bool,
    detail: String,
}

impl DrillCheck {
    fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            ok: true,
            detail: redact_secrets(&detail.into()),
        }
    }

    fn fail(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            ok: false,
            detail: redact_secrets(&detail.into()),
        }
    }

    fn to_json_value(&self) -> Value {
        json!({
            "name": self.name,
            "ok": self.ok,
            "detail": self.detail,
        })
    }
}

fn smoke_check_cli(name: &'static str, args: &[&str], restored_db: &Path) -> DrillCheck {
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => return DrillCheck::fail(name, format!("could not locate sup binary: {err}")),
    };
    let output = match Command::new(exe)
        .args(args)
        .env("SUP_STORE_PATH", restored_db)
        .output()
    {
        Ok(out) => out,
        Err(err) => return DrillCheck::fail(name, format!("failed to run command: {err}")),
    };
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_owned()
        } else {
            stdout.trim().to_owned()
        };
        return DrillCheck::fail(name, format!("exited with {}: {detail}", output.status));
    }
    match serde_json::from_slice::<Value>(&output.stdout) {
        Ok(val) if val.get("ok") == Some(&Value::Bool(true)) => {
            DrillCheck::pass(name, "returned ok=true offline")
        }
        Ok(val) => DrillCheck::fail(name, format!("unexpected JSON ok field: {}", val["ok"])),
        Err(err) => DrillCheck::fail(name, format!("invalid JSON output: {err}")),
    }
}

fn smoke_check_serve(restored_db: &Path) -> DrillCheck {
    let bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let server = match Server::bind(bind_addr, restored_db) {
        Ok(server) => server,
        Err(err) => return DrillCheck::fail("serve", format!("bind failed: {err}")),
    };
    let addr = server.local_addr();
    let token = server.session_token().to_owned();
    let probe = http_loopback_get(addr, "/api/v1/doctor", &token);
    let shutdown = server.shutdown();
    match (probe, shutdown) {
        (Ok((status_line, body)), Ok(())) => {
            if !status_line.starts_with("HTTP/1.1 200") {
                return DrillCheck::fail("serve", format!("unexpected HTTP status: {status_line}"));
            }
            match serde_json::from_str::<Value>(&body) {
                Ok(val) if val.get("ok") == Some(&Value::Bool(true)) => DrillCheck::pass(
                    "serve",
                    format!(
                        "loopback GET /api/v1/doctor returned 200 on 127.0.0.1:{}",
                        addr.port()
                    ),
                ),
                Ok(_) => DrillCheck::fail("serve", "GET /api/v1/doctor returned ok != true"),
                Err(err) => DrillCheck::fail("serve", format!("invalid JSON body: {err}")),
            }
        }
        (Err(err), _) => DrillCheck::fail("serve", format!("loopback request failed: {err}")),
        (Ok(_), Err(err)) => DrillCheck::fail("serve", format!("shutdown failed: {err}")),
    }
}

fn smoke_check_ui(restored_db: &Path) -> DrillCheck {
    let server = match WebServer::bind_with_repositories(0, &Views::default(), restored_db) {
        Ok(server) => server,
        Err(err) => return DrillCheck::fail("ui", format!("bind failed: {err}")),
    };
    let addr = match server.local_addr() {
        Ok(addr) => addr,
        Err(err) => return DrillCheck::fail("ui", format!("local_addr failed: {err}")),
    };
    let token = server.session_token().to_owned();
    let handle = thread::spawn(move || server.serve_one());
    let probe = http_loopback_get(addr, "/", &token);
    let joined = handle
        .join()
        .map_err(|_| "ui server thread panicked".to_owned())
        .and_then(|res| res.map_err(|err| err.to_string()));
    match (probe, joined) {
        (Ok((status_line, body)), Ok(())) => {
            if !status_line.starts_with("HTTP/1.1 200") {
                return DrillCheck::fail("ui", format!("unexpected HTTP status: {status_line}"));
            }
            if !body.to_ascii_lowercase().contains("<html") {
                return DrillCheck::fail("ui", "GET / did not return HTML");
            }
            DrillCheck::pass(
                "ui",
                format!(
                    "loopback GET / returned 200 HTML on 127.0.0.1:{}",
                    addr.port()
                ),
            )
        }
        (Err(err), _) => DrillCheck::fail("ui", format!("loopback request failed: {err}")),
        (Ok(_), Err(err)) => DrillCheck::fail("ui", format!("serve_one failed: {err}")),
    }
}

fn http_loopback_get(
    addr: SocketAddr,
    path: &str,
    bearer_token: &str,
) -> std::io::Result<(String, String)> {
    let timeout = Duration::from_secs(3);
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {bearer_token}\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw)?;
    let (head, body) = raw
        .split_once("\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("malformed HTTP response"))?;
    let status_line = head.lines().next().unwrap_or_default().to_owned();
    Ok((status_line, body.to_owned()))
}

fn create_drill_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn next_drill_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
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
    if let Some(dir) = explicit {
        return dir.to_path_buf();
    }
    StorageConfig::data_root(SqliteStore::configured_path().as_deref())
}

fn resolve_source(data_dir: Option<&Path>, db: Option<&Path>) -> ExportSource {
    let root = if let Some(dir) = data_dir {
        dir.to_path_buf()
    } else if let Some(db_path) = db {
        StorageConfig::data_root(Some(db_path))
    } else {
        StorageConfig::data_root(SqliteStore::configured_path().as_deref())
    };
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
    eprintln!("Usage:");
    eprintln!("  {NAME} export --output <dir> [--data-dir <dir>] [--db <path>] [--json]");
    eprintln!("  {NAME} export compare --left <dir> --right <dir> [--json]");
    ExitCode::from(EXIT_USAGE)
}

fn export_compare_usage() -> ExitCode {
    eprintln!("Usage: {NAME} export compare --left <dir> --right <dir> [--json]");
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
        "  {NAME} backup run [--data-dir <dir>] [--db <path>] [--destination <dir>] [--force] [--json]"
    );
    eprintln!("  {NAME} backup test-restore [--bundle <dir>] [--data-dir <dir>] [--json]");
    eprintln!(
        "  {NAME} backup exit-drill [--data-dir <dir>] [--db <path>] [--keep-temp] [--record-status] [--json]"
    );
    eprintln!("  {NAME} backup status [--data-dir <dir>] [--json]");
    ExitCode::from(EXIT_USAGE)
}
