//! CLI handlers for `sup export`, `sup restore`, and `sup backup`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::packet::redact_secrets;
use forge_server::claims::now_ms;
use forge_server::views;
use forge_store::backup::{
    BackupState, configure_backup_schedule, format_interval, format_utc_timestamp,
    parse_interval_secs, run_scheduled_backup, test_restore_backup,
};
use forge_store::export::{
    ExportOptions, ExportSource, export_bundle, restore_bundle, verify_bundle,
};
use forge_store::profile::Profile;
use forge_store::{SqliteStore, StorageConfig};
use serde_json::json;

use crate::profile_scope;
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
    let mut db: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut all_profiles = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--all-profiles" => all_profiles = true,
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
            "--profile" => {
                let Some(v) = next_value(args, &mut i) else {
                    return export_usage();
                };
                profile = Some(v.to_owned());
            }
            _ => return export_usage(),
        }
        i += 1;
    }

    let Some(output_dir) = output else {
        return export_usage();
    };
    if all_profiles && (profile.is_some() || db.is_some()) {
        return emit_usage_error(
            "export",
            json_mode,
            "cannot combine --all-profiles with --profile or --db",
        );
    }
    if profile.is_some() && db.is_some() {
        return emit_usage_error("export", json_mode, "cannot combine --profile with --db");
    }

    if all_profiles {
        return export_all_profiles(data_dir.as_deref(), &output_dir, json_mode);
    }

    let source = match resolve_export_source(data_dir.as_deref(), db.as_deref(), profile.as_deref())
    {
        Ok(source) => source,
        Err(err) => return emit_usage_error("export", json_mode, &err),
    };
    match export_bundle(
        &source,
        &output_dir,
        ExportOptions {
            exported_at_ms: now_ms(),
        },
    ) {
        Ok(manifest) => {
            if json_mode {
                let mut payload = json!({
                    "output": output_dir.display().to_string(),
                    "manifest": manifest.to_json_value(),
                });
                if let Some(profile_name) = &manifest.profile {
                    payload["profile"] = json!(profile_name);
                }
                println!("{}", views::envelope("export", true, payload));
            } else {
                let total_rows: usize = manifest.counts.tables.values().sum();
                if let Some(profile_name) = &manifest.profile {
                    println!(
                        "Exported profile '{}' to {} ({} records, {} files, {} git repos, {} git refs).",
                        profile_name,
                        output_dir.display(),
                        total_rows,
                        manifest.counts.files,
                        manifest.counts.git_repositories,
                        manifest.counts.git_refs
                    );
                } else {
                    println!(
                        "Exported {} ({} records, {} files, {} git repos, {} git refs).",
                        output_dir.display(),
                        total_rows,
                        manifest.counts.files,
                        manifest.counts.git_repositories,
                        manifest.counts.git_refs
                    );
                }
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

fn export_all_profiles(data_dir: Option<&Path>, output_dir: &Path, json_mode: bool) -> ExitCode {
    let root = resolve_data_root(data_dir);
    let profiles: Vec<Profile> = match Profile::list(&root) {
        Ok(list) => list.into_iter().filter(|p| p.database().exists()).collect(),
        Err(err) => return emit_error("export", json_mode, &err.to_string()),
    };
    if profiles.is_empty() {
        return emit_error(
            "export",
            json_mode,
            &format!("no profiles found under {}", root.display()),
        );
    }

    let mut exported = Vec::with_capacity(profiles.len());
    for profile in profiles {
        let profile_output = output_dir.join(profile.name());
        let source = ExportSource::for_profile(&profile);
        match export_bundle(
            &source,
            &profile_output,
            ExportOptions {
                exported_at_ms: now_ms(),
            },
        ) {
            Ok(manifest) => exported.push((profile.name().to_owned(), profile_output, manifest)),
            Err(err) => {
                return emit_error(
                    "export",
                    json_mode,
                    &format!("profile '{}': {err}", profile.name()),
                );
            }
        }
    }

    if json_mode {
        let items: Vec<_> = exported
            .iter()
            .map(|(name, out, manifest)| {
                json!({
                    "profile": name,
                    "output": out.display().to_string(),
                    "manifest": manifest.to_json_value(),
                })
            })
            .collect();
        println!(
            "{}",
            views::envelope(
                "export",
                true,
                json!({
                    "output": output_dir.display().to_string(),
                    "all_profiles": true,
                    "profiles": items,
                })
            )
        );
    } else {
        for (name, out, manifest) in &exported {
            let total_rows: usize = manifest.counts.tables.values().sum();
            println!(
                "Exported profile '{}' to {} ({} records, {} files, {} git repos, {} git refs).",
                name,
                out.display(),
                total_rows,
                manifest.counts.files,
                manifest.counts.git_repositories,
                manifest.counts.git_refs
            );
        }
        println!(
            "Exported {} profile(s) to {}.",
            exported.len(),
            output_dir.display()
        );
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_restore(args: &[String]) -> ExitCode {
    let mut bundle: Option<PathBuf> = None;
    let mut target: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
    let mut data_dir: Option<PathBuf> = None;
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
            "--profile" => {
                let Some(v) = next_value(args, &mut i) else {
                    return restore_usage();
                };
                profile = Some(v.to_owned());
            }
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return restore_usage();
                };
                data_dir = Some(PathBuf::from(v));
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
    if profile.is_some() && target.is_some() {
        return emit_usage_error(
            "restore",
            json_mode,
            "cannot combine --profile with --target",
        );
    }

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

    let (target_dir, resolved_profile) = if let Some(dir) = target {
        (dir, None)
    } else if let Some(profile_name) = profile.or_else(profile_scope::env_profile) {
        let root = resolve_data_root(data_dir.as_deref());
        match Profile::new(&root, &profile_name) {
            Ok(p) => (p.directory().to_path_buf(), Some(p.name().to_owned())),
            Err(err) => return emit_usage_error("restore", json_mode, &err.to_string()),
        }
    } else {
        return restore_usage();
    };

    match restore_bundle(&bundle_dir, &target_dir) {
        Ok(report) => {
            if json_mode {
                let mut payload = report.to_json_value();
                if let Some(profile_name) = &resolved_profile {
                    payload["profile"] = json!(profile_name);
                }
                println!("{}", views::envelope("restore", true, payload));
            } else {
                let total_rows: usize = report.inventory.tables.values().sum();
                if let Some(profile_name) = &resolved_profile {
                    println!(
                        "Restored profile '{}' to {} offline ({} records, {} files, {} git repos, {} git refs; inventory matched).",
                        profile_name,
                        report.target_dir.display(),
                        total_rows,
                        report.inventory.files,
                        report.inventory.git_repositories,
                        report.inventory.git_refs
                    );
                } else {
                    println!(
                        "Restored {} offline ({} records, {} files, {} git repos, {} git refs; inventory matched).",
                        report.target_dir.display(),
                        total_rows,
                        report.inventory.files,
                        report.inventory.git_repositories,
                        report.inventory.git_refs
                    );
                }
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
    let mut profile: Option<String> = None;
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
            "--profile" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                profile = Some(v.to_owned());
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
    let root = match resolve_scoped_root(data_dir.as_deref(), profile.as_deref()) {
        Ok(root) => root,
        Err(err) => return emit_usage_error("backup schedule", json_mode, &err),
    };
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
    let mut profile: Option<String> = None;
    let mut all_profiles = false;
    let mut destination: Option<PathBuf> = None;
    let mut force = false;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--force" => force = true,
            "--all-profiles" => all_profiles = true,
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
            "--profile" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                profile = Some(v.to_owned());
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

    if all_profiles && (profile.is_some() || db.is_some()) {
        return emit_usage_error(
            "backup run",
            json_mode,
            "cannot combine --all-profiles with --profile or --db",
        );
    }
    if profile.is_some() && db.is_some() {
        return emit_usage_error(
            "backup run",
            json_mode,
            "cannot combine --profile with --db",
        );
    }

    if all_profiles {
        return backup_run_all_profiles(
            data_dir.as_deref(),
            force,
            destination.as_deref(),
            json_mode,
        );
    }

    let source = match resolve_export_source(data_dir.as_deref(), db.as_deref(), profile.as_deref())
    {
        Ok(source) => source,
        Err(err) => return emit_usage_error("backup run", json_mode, &err),
    };
    match run_scheduled_backup(&source, now_ms(), force, destination.as_deref()) {
        Ok(report) => {
            if json_mode {
                let mut payload = report.to_json_value();
                if let Some(profile_name) = &source.profile {
                    payload["profile"] = json!(profile_name);
                }
                println!("{}", views::envelope("backup run", true, payload));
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

fn backup_run_all_profiles(
    data_dir: Option<&Path>,
    force: bool,
    destination: Option<&Path>,
    json_mode: bool,
) -> ExitCode {
    let root = resolve_data_root(data_dir);
    let profiles: Vec<Profile> = match Profile::list(&root) {
        Ok(list) => list.into_iter().filter(|p| p.database().exists()).collect(),
        Err(err) => return emit_error("backup run", json_mode, &err.to_string()),
    };
    if profiles.is_empty() {
        return emit_error(
            "backup run",
            json_mode,
            &format!("no profiles found under {}", root.display()),
        );
    }

    let mut reports = Vec::with_capacity(profiles.len());
    for profile in profiles {
        let source = ExportSource::for_profile(&profile);
        let profile_dest = destination.map(|dir| dir.join(profile.name()));
        match run_scheduled_backup(&source, now_ms(), force, profile_dest.as_deref()) {
            Ok(report) => reports.push((profile.name().to_owned(), report)),
            Err(err) => {
                return emit_error(
                    "backup run",
                    json_mode,
                    &format!("profile '{}': {err}", profile.name()),
                );
            }
        }
    }

    if json_mode {
        let items: Vec<_> = reports
            .iter()
            .map(|(name, report)| {
                let mut value = report.to_json_value();
                value["profile"] = json!(name);
                value
            })
            .collect();
        println!(
            "{}",
            views::envelope(
                "backup run",
                true,
                json!({
                    "all_profiles": true,
                    "profiles": items,
                })
            )
        );
    } else {
        for (name, report) in &reports {
            if report.ran {
                println!(
                    "Profile '{}': backup completed: {} (pruned: {}).",
                    name,
                    report
                        .bundle_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    report.pruned
                );
            } else {
                println!("Profile '{}': backup skipped: {}.", name, report.reason);
            }
        }
    }
    ExitCode::from(EXIT_OK)
}

fn cmd_backup_test_restore(args: &[String]) -> ExitCode {
    let mut bundle: Option<PathBuf> = None;
    let mut data_dir: Option<PathBuf> = None;
    let mut profile: Option<String> = None;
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
            "--profile" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                profile = Some(v.to_owned());
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let root = match resolve_scoped_root(data_dir.as_deref(), profile.as_deref()) {
        Ok(root) => root,
        Err(err) => return emit_usage_error("backup test-restore", json_mode, &err),
    };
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
    let mut profile: Option<String> = None;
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
            "--profile" => {
                let Some(v) = next_value(args, &mut i) else {
                    return backup_usage();
                };
                profile = Some(v.to_owned());
            }
            _ => return backup_usage(),
        }
        i += 1;
    }

    let root = match resolve_scoped_root(data_dir.as_deref(), profile.as_deref()) {
        Ok(root) => root,
        Err(err) => return emit_usage_error("backup status", json_mode, &err),
    };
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

fn resolve_scoped_root(
    explicit_data_dir: Option<&Path>,
    explicit_profile: Option<&str>,
) -> Result<PathBuf, String> {
    let root = resolve_data_root(explicit_data_dir);
    let profile_name = explicit_profile
        .map(str::to_owned)
        .or_else(profile_scope::env_profile);
    match profile_name {
        Some(name) => Profile::new(&root, &name)
            .map(|p| p.directory().to_path_buf())
            .map_err(|err| err.to_string()),
        None => Ok(root),
    }
}

fn resolve_export_source(
    data_dir: Option<&Path>,
    db: Option<&Path>,
    explicit_profile: Option<&str>,
) -> Result<ExportSource, String> {
    let profile_name = if db.is_some() {
        None
    } else {
        explicit_profile
            .map(str::to_owned)
            .or_else(profile_scope::env_profile)
    };
    if let Some(name) = profile_name {
        let root = resolve_data_root(data_dir);
        let profile = Profile::new(&root, &name).map_err(|err| err.to_string())?;
        return Ok(ExportSource::for_profile(&profile));
    }
    Ok(resolve_source(data_dir, db))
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

fn emit_usage_error(command: &str, json_mode: bool, msg: &str) -> ExitCode {
    let clean = redact_secrets(msg);
    if json_mode {
        println!(
            "{}",
            views::envelope(command, false, json!({ "error": clean }))
        );
    } else {
        eprintln!("Error: {clean}");
    }
    ExitCode::from(EXIT_USAGE)
}

fn export_usage() -> ExitCode {
    eprintln!(
        "Usage: {NAME} export --output <dir> [--data-dir <dir>] [--db <path> | --profile <name> | --all-profiles] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn restore_usage() -> ExitCode {
    eprintln!(
        "Usage: {NAME} restore --bundle <dir> (--target <dir> | --profile <name> [--data-dir <dir>] | --verify-only) [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn backup_usage() -> ExitCode {
    eprintln!("Usage:");
    eprintln!(
        "  {NAME} backup schedule --interval <dur> --destination <dir> [--retain <n>] [--data-dir <dir>] [--profile <name>] [--json]"
    );
    eprintln!(
        "  {NAME} backup run [--data-dir <dir>] [--db <path> | --profile <name> | --all-profiles] [--destination <dir>] [--force] [--json]"
    );
    eprintln!(
        "  {NAME} backup test-restore [--bundle <dir>] [--data-dir <dir>] [--profile <name>] [--json]"
    );
    eprintln!("  {NAME} backup status [--data-dir <dir>] [--profile <name>] [--json]");
    ExitCode::from(EXIT_USAGE)
}
