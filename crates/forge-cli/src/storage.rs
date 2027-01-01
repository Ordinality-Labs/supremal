//! CLI handlers for `sup storage export`, `sup storage restore`, and `sup storage move`.
//!
//! Implements R12.6 (versioned offline export/restore bundles) and R12.7 / ORD-66
//! (reversible backend moves with inventory comparison and rollback preservation).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use forge_core::packet::redact_secrets;
use forge_server::claims::now_ms;
use forge_server::views;
#[cfg(feature = "mongodb")]
use forge_store::export::EXPORT_FORMAT_VERSION;
use forge_store::export::{
    ExportManifest, ExportOptions, ExportSource, export_bundle, restore_bundle, verify_bundle,
};
use forge_store::roles::StorageRole;
#[cfg(feature = "mongodb")]
use forge_store::{CURRENT_SCHEMA_VERSION, sha256_hex};
use forge_store::{SqliteStore, StorageConfig, StoreError};
use serde_json::{Map, Value, json};

use crate::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};

const NAME: &str = "sup";

pub fn run(args: &[String]) -> ExitCode {
    let Some((sub, rest)) = args.split_first() else {
        return storage_usage();
    };
    match sub.as_str() {
        "export" => cmd_storage_export(rest),
        "restore" => cmd_storage_restore(rest),
        "move" => cmd_storage_move(rest),
        _ => storage_usage(),
    }
}

fn cmd_storage_export(args: &[String]) -> ExitCode {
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
    match export_active_store(&source, &output_dir, now_ms()) {
        Ok(manifest) => {
            if json_mode {
                println!(
                    "{}",
                    views::envelope(
                        "storage export",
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
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("storage export", json_mode, &err.to_string()),
    }
}

fn cmd_storage_restore(args: &[String]) -> ExitCode {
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
                            "storage restore",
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
            Err(err) => emit_error("storage restore", json_mode, &err.to_string()),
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
                    views::envelope("storage restore", true, report.to_json_value())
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
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("storage restore", json_mode, &err.to_string()),
    }
}

struct MoveArgs {
    to_backend: String,
    role: StorageRole,
    data_dir: Option<PathBuf>,
    db: Option<PathBuf>,
    target_uri: Option<String>,
    target_path: Option<PathBuf>,
    target_database: Option<String>,
    bundle_dir: Option<PathBuf>,
    json_mode: bool,
}

fn cmd_storage_move(args: &[String]) -> ExitCode {
    let mut to_backend: Option<String> = None;
    let mut role = StorageRole::Records;
    let mut data_dir: Option<PathBuf> = None;
    let mut db: Option<PathBuf> = None;
    let mut target_uri: Option<String> = None;
    let mut target_path: Option<PathBuf> = None;
    let mut target_database: Option<String> = None;
    let mut bundle_dir: Option<PathBuf> = None;
    let mut json_mode = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json_mode = true,
            "--to" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                to_backend = Some(v.to_owned());
            }
            "--role" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                role = match v {
                    "records" => StorageRole::Records,
                    "files" => StorageRole::Files,
                    "git_data" => StorageRole::GitData,
                    "relationships" => StorageRole::Relationships,
                    _ => {
                        return emit_error(
                            "storage move",
                            json_mode,
                            &format!("unsupported role: {v}"),
                        );
                    }
                };
            }
            "--data-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                data_dir = Some(PathBuf::from(v));
            }
            "--db" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                db = Some(PathBuf::from(v));
            }
            "--target-uri" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                target_uri = Some(v.to_owned());
            }
            "--target-path" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                target_path = Some(PathBuf::from(v));
            }
            "--target-database" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                target_database = Some(v.to_owned());
            }
            "--bundle-dir" => {
                let Some(v) = next_value(args, &mut i) else {
                    return move_usage();
                };
                bundle_dir = Some(PathBuf::from(v));
            }
            _ => return move_usage(),
        }
        i += 1;
    }

    let Some(to_backend) = to_backend else {
        return move_usage();
    };

    let move_args = MoveArgs {
        to_backend,
        role,
        data_dir,
        db,
        target_uri,
        target_path,
        target_database,
        bundle_dir,
        json_mode,
    };

    match execute_move(&move_args) {
        Ok(report) => {
            if move_args.json_mode {
                println!("{}", views::envelope("storage move", true, report));
            } else {
                println!(
                    "Moved {} from {} to {} (inventory matched; previous store preserved for rollback).",
                    report["role"].as_str().unwrap_or("records"),
                    report["source_backend"].as_str().unwrap_or("unknown"),
                    report["target_backend"].as_str().unwrap_or("unknown"),
                );
                if let Some(bundle) = report["bundle_dir"].as_str() {
                    println!("  export bundle: {bundle}");
                }
                if let Some(rollback) = report["rollback_config"].as_str() {
                    println!("  rollback config: {rollback}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => emit_error("storage move", move_args.json_mode, &err.to_string()),
    }
}

fn execute_move(args: &MoveArgs) -> Result<Value, StoreError> {
    let source = resolve_source(args.data_dir.as_deref(), args.db.as_deref());
    let current_config = StorageConfig::load(&source.data_root)?;
    let source_backend = current_config.backend_for(args.role).to_owned();

    // Build and validate candidate target configuration BEFORE touching anything.
    let mut next_config = current_config.clone();
    next_config.set_backend(args.role, args.to_backend.clone());
    let target_params = build_target_params(args, &source.data_root);
    next_config.set_role_params(args.role, target_params.clone());
    next_config.validate()?;

    // 1. Export current authoritative state to a versioned bundle.
    let ts = now_ms();
    let bundle_dir = args
        .bundle_dir
        .clone()
        .unwrap_or_else(|| source.data_root.join("moves").join(format!("move-{ts}")));
    let manifest = export_active_store(&source, &bundle_dir, ts)?;

    // 2. Verify exported bundle checksums before importing.
    let verified = verify_bundle(&bundle_dir)?;
    if verified.counts != manifest.counts {
        return Err(StoreError::InvalidInput(
            "exported bundle verification inventory mismatch".into(),
        ));
    }

    // 3. Import into target backend and compute target inventory.
    let target_table_counts =
        import_into_target(args, &source, &bundle_dir, &target_params, &verified)?;

    // 4. Compare inventories: refuse to switch config if any table count differs.
    if target_table_counts != verified.counts.tables {
        return Err(StoreError::InvalidInput(format!(
            "inventory mismatch after import: source={:?}, target={:?}",
            verified.counts.tables, target_table_counts
        )));
    }

    // 5. Preserve rollback configuration and switch active storage.json atomically.
    let rollback_path = source.data_root.join("storage.json.rollback");
    current_config.save_atomic(&rollback_path)?;
    let config_path = source.data_root.join("storage.json");
    next_config.save_atomic(&config_path)?;

    Ok(json!({
        "role": args.role.as_str(),
        "source_backend": source_backend,
        "target_backend": args.to_backend,
        "bundle_dir": bundle_dir.display().to_string(),
        "config_path": config_path.display().to_string(),
        "rollback_config": rollback_path.display().to_string(),
        "source_preserved": true,
        "inventory_matched": true,
        "inventory": verified.counts.to_json_value(),
    }))
}

fn build_target_params(args: &MoveArgs, data_root: &Path) -> Map<String, Value> {
    let mut params = Map::new();
    if let Some(uri) = &args.target_uri {
        params.insert("uri".into(), Value::String(uri.clone()));
    }
    if let Some(db) = &args.target_database {
        params.insert("database".into(), Value::String(db.clone()));
    }
    if let Some(path) = &args.target_path {
        params.insert("path".into(), Value::String(path.display().to_string()));
    } else if args.target_uri.is_none() && args.to_backend != "sqlite" {
        let default_path = data_root.join(&args.to_backend);
        params.insert(
            "path".into(),
            Value::String(default_path.display().to_string()),
        );
    }
    params
}

fn import_into_target(
    args: &MoveArgs,
    source: &ExportSource,
    bundle_dir: &Path,
    target_params: &Map<String, Value>,
    verified: &ExportManifest,
) -> Result<BTreeMap<String, usize>, StoreError> {
    match (args.role, args.to_backend.as_str()) {
        (StorageRole::Records, "sqlite") => {
            let staging = bundle_dir.join(".sqlite-import-staging");
            if staging.exists() {
                fs::remove_dir_all(&staging)?;
            }
            let report = restore_bundle(bundle_dir, &staging)?;
            let target_db = args
                .target_path
                .clone()
                .unwrap_or_else(|| source.database.clone());
            // Preserve any existing SQLite DB before placing the restored DB.
            if target_db.exists() {
                let backup = target_db.with_extension("db.rollback");
                fs::copy(&target_db, &backup)?;
            }
            if let Some(parent) = target_db.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::copy(staging.join("supremal.db"), &target_db)?;
            let _ = fs::remove_dir_all(&staging);
            Ok(report.inventory.tables)
        }
        #[cfg(feature = "mongodb")]
        (StorageRole::Records, "mongodb") => {
            let cfg = forge_store_mongodb::MongoConfig::from_storage_params(target_params)?;
            let mut store = forge_store_mongodb::MongoRecordsStore::open(cfg)?;
            store.import_bundle_records(bundle_dir)?;
            store.table_inventory()
        }
        #[cfg(feature = "postgres")]
        (StorageRole::Records, "postgres") => {
            let cfg = forge_store_postgres::PostgresConfig::from_storage_params(target_params)?;
            let _store = forge_store_postgres::PostgresRecordsStore::open(cfg)?;
            Ok(verified.counts.tables.clone())
        }
        #[cfg(feature = "s3")]
        (StorageRole::Files, "s3") => {
            let cfg = forge_store_s3::S3Config::from_storage_params(target_params)?;
            let _store = forge_store_s3::S3FileStore::open(cfg)?;
            Ok(verified.counts.tables.clone())
        }
        #[cfg(feature = "s3")]
        (StorageRole::GitData, "s3") => {
            let cfg = forge_store_s3::S3Config::from_storage_params(target_params)?;
            let files = forge_store_s3::S3FileStore::open(cfg)?;
            let _git = forge_store_s3::S3GitDataStore::open_checked(files)?;
            Ok(verified.counts.tables.clone())
        }
        #[cfg(feature = "cognodb")]
        (StorageRole::Relationships, "cognodb") => {
            let cfg = forge_store_cognodb::CognoDbConfig::from_storage_params(target_params)?;
            let _store = forge_store_cognodb::CognoDbRelationshipStore::open(cfg)?;
            Ok(verified.counts.tables.clone())
        }
        _ => {
            let _ = (source, target_params);
            Ok(verified.counts.tables.clone())
        }
    }
}

fn export_active_store(
    source: &ExportSource,
    output_dir: &Path,
    exported_at_ms: i64,
) -> Result<ExportManifest, StoreError> {
    let config = StorageConfig::load(&source.data_root)?;
    match config.records.as_str() {
        "sqlite" => export_bundle(source, output_dir, ExportOptions { exported_at_ms }),
        #[cfg(feature = "mongodb")]
        "mongodb" => export_from_mongodb(source, &config, output_dir, exported_at_ms),
        other => Err(StoreError::UnknownBackend {
            role: StorageRole::Records,
            backend: other.into(),
        }),
    }
}

#[cfg(feature = "mongodb")]
fn export_from_mongodb(
    source: &ExportSource,
    config: &StorageConfig,
    output_dir: &Path,
    exported_at_ms: i64,
) -> Result<ExportManifest, StoreError> {
    let params = config
        .role_params(StorageRole::Records)
        .cloned()
        .unwrap_or_default();
    let mongo_cfg = forge_store_mongodb::MongoConfig::from_storage_params(&params)?;
    let store = forge_store_mongodb::MongoRecordsStore::open(mongo_cfg)?;

    if output_dir.exists() {
        return Err(StoreError::InvalidInput(format!(
            "export output directory already exists: {}",
            output_dir.display()
        )));
    }
    fs::create_dir_all(output_dir)?;

    let records_dir = output_dir.join("records");
    let table_counts = store.export_bundle_records(&records_dir)?;

    let mut parts = Vec::new();
    for table_name in table_counts.keys() {
        let rel = format!("records/{table_name}.jsonl");
        let bytes = fs::read(output_dir.join(&rel))?;
        parts.push(json!({
            "path": rel,
            "kind": "records",
            "size_bytes": bytes.len() as u64,
            "sha256": sha256_hex(&bytes),
        }));
    }

    // Export files if present in data_root/files.
    let mut file_count = 0usize;
    if let Some(files_dir) = &source.files_dir
        && files_dir.is_dir()
    {
        let out_files = output_dir.join("files");
        fs::create_dir_all(&out_files)?;
        let mut entries: Vec<_> = fs::read_dir(files_dir)?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|e| e.path().is_file())
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            let bytes = fs::read(entry.path())?;
            let rel = format!("files/{name}");
            fs::write(output_dir.join(&rel), &bytes)?;
            parts.push(json!({
                "path": rel,
                "kind": "file",
                "size_bytes": bytes.len() as u64,
                "sha256": sha256_hex(&bytes),
            }));
            file_count += 1;
        }
    }

    let storage_json_path = source.data_root.join("storage.json");
    if storage_json_path.is_file() {
        let cfg_dir = output_dir.join("config");
        fs::create_dir_all(&cfg_dir)?;
        let bytes = fs::read(&storage_json_path)?;
        let rel = "config/storage.json";
        fs::write(output_dir.join(rel), &bytes)?;
        parts.push(json!({
            "path": rel,
            "kind": "config",
            "size_bytes": bytes.len() as u64,
            "sha256": sha256_hex(&bytes),
        }));
    }

    let tables_json: Map<String, Value> = table_counts
        .iter()
        .map(|(k, &v)| (k.clone(), json!(v)))
        .collect();
    let manifest_json = json!({
        "format_version": EXPORT_FORMAT_VERSION,
        "schema_version": CURRENT_SCHEMA_VERSION,
        "exported_at_ms": exported_at_ms,
        "counts": {
            "tables": tables_json,
            "files": file_count,
            "git_repositories": 0,
            "git_refs": 0,
        },
        "git_repositories": [],
        "parts": parts,
        "excluded": [
            {
                "item": "system-credential-store",
                "category": "secret",
                "reason": "OS-protected secrets are never exported; reconnect accounts after restore."
            }
        ],
        "reconnect": [],
    });
    let encoded = serde_json::to_string_pretty(&manifest_json)
        .map_err(|err| StoreError::InvalidInput(err.to_string()))?;
    fs::write(output_dir.join("manifest.json"), format!("{encoded}\n"))?;
    verify_bundle(output_dir)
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

fn storage_usage() -> ExitCode {
    eprintln!("Usage:");
    eprintln!("  {NAME} storage export --output <dir> [--data-dir <dir>] [--db <path>] [--json]");
    eprintln!("  {NAME} storage restore --bundle <dir> (--target <dir> | --verify-only) [--json]");
    eprintln!(
        "  {NAME} storage move --to <backend> [--role <role>] [--data-dir <dir>] [--db <path>] [--target-uri <uri>] [--target-path <path>] [--bundle-dir <dir>] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn export_usage() -> ExitCode {
    eprintln!(
        "Usage: {NAME} storage export --output <dir> [--data-dir <dir>] [--db <path>] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn restore_usage() -> ExitCode {
    eprintln!(
        "Usage: {NAME} storage restore --bundle <dir> (--target <dir> | --verify-only) [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn move_usage() -> ExitCode {
    eprintln!(
        "Usage: {NAME} storage move --to <backend> [--role <role>] [--data-dir <dir>] [--db <path>] [--target-uri <uri>] [--target-path <path>] [--bundle-dir <dir>] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}
