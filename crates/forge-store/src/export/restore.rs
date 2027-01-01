//! Offline export bundle restore engine and post-restore inventory check.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use super::codec::import_table_jsonl;
use super::git::{checked_git, git_cmd, list_bare_repo_refs, restore_mirror_paths};
use super::manifest::{BundlePart, ExportInventory, RestoreReport};
use super::registry::{EXPORT_TABLES, find_table_spec};
use super::verify::verify_bundle;
use super::{damaged, write_synced};
use crate::roles::FileStore;
use crate::{BareGitDataStore, FilesystemFileStore, SqliteStore, StoreError};

/// Restore a verified export bundle offline into a clean `target_dir`.
///
/// Refuses damaged/incomplete bundles (naming the damaged part) and refuses to
/// overwrite an existing non-empty target directory. Never replays actions,
/// never revives revoked grants, and never reopens closed incidents.
pub fn restore_bundle(
    bundle_dir: impl AsRef<Path>,
    target_dir: impl AsRef<Path>,
) -> Result<RestoreReport, StoreError> {
    let bundle_dir = bundle_dir.as_ref();
    let target_dir = target_dir.as_ref();

    // 1. Refuse damaged or incomplete bundles BEFORE touching target_dir.
    let manifest = verify_bundle(bundle_dir)?;

    if target_dir.try_exists()? && fs::read_dir(target_dir)?.next().transpose()?.is_some() {
        return Err(StoreError::InvalidInput(format!(
            "restore target directory is not empty: {}",
            target_dir.display()
        )));
    }
    fs::create_dir_all(target_dir)?;

    // 2. Restore SQLite records into a fresh store in one atomic transaction.
    let db_path = target_dir.join("supremal.db");
    let store = SqliteStore::open(&db_path)?;
    drop(store);

    let mut conn = Connection::open(&db_path)?;
    conn.execute_batch("PRAGMA foreign_keys = ON;")?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    // Clear the default seeded automation_state row if the bundle has one.
    let automation_path = bundle_dir.join("records/automation_state.jsonl");
    if automation_path.try_exists()? && fs::metadata(&automation_path)?.len() > 0 {
        tx.execute("DELETE FROM automation_state", [])?;
    }

    for spec in EXPORT_TABLES {
        if spec.name == "api_events" {
            continue;
        }
        if manifest.schema_version < spec.introduced_in
            && !manifest.counts.tables.contains_key(spec.name)
        {
            continue;
        }
        let rel = format!("records/{}.jsonl", spec.name);
        import_table_jsonl(&tx, &bundle_dir.join(&rel), &rel, spec)?;
    }

    // Replace trigger-generated api_events with the exact exported api_events rows.
    tx.execute("DELETE FROM api_events", [])?;
    if let Some(api_spec) = find_table_spec("api_events")
        && (manifest.schema_version >= api_spec.introduced_in
            || manifest.counts.tables.contains_key("api_events"))
    {
        import_table_jsonl(
            &tx,
            &bundle_dir.join("records/api_events.jsonl"),
            "records/api_events.jsonl",
            api_spec,
        )?;
    }

    // Advance sqlite_sequence for all AUTOINCREMENT tables.
    for spec in EXPORT_TABLES {
        if let Some(col) = spec.autoincrement_col {
            let max_id: Option<i64> = tx.query_row(
                &format!("SELECT MAX({col}) FROM {}", spec.name),
                [],
                |row| row.get(0),
            )?;
            if let Some(max_id) = max_id {
                let updated = tx.execute(
                    "UPDATE sqlite_sequence SET seq = MAX(seq, ?1) WHERE name = ?2",
                    rusqlite::params![max_id, spec.name],
                )?;
                if updated == 0 {
                    tx.execute(
                        "INSERT INTO sqlite_sequence (name, seq) VALUES (?1, ?2)",
                        rusqlite::params![spec.name, max_id],
                    )?;
                }
            }
        }
    }

    tx.commit()?;
    drop(conn);

    // 3. Restore content-addressed files.
    let mut restored_files = 0usize;
    let file_parts: Vec<&BundlePart> = manifest
        .parts
        .iter()
        .filter(|part| part.kind == "file")
        .collect();
    if !file_parts.is_empty() {
        let file_store = FilesystemFileStore::open(target_dir.join("files"))?;
        for part in file_parts {
            let bytes = fs::read(bundle_dir.join(&part.path))?;
            let digest = file_store.put_once(&bytes)?;
            if digest.as_str() != part.sha256 {
                return Err(damaged(&part.path, "restored file digest mismatch"));
            }
            restored_files += 1;
        }
    }

    // 4. Restore bare Git repositories from Git bundles.
    let mut restored_git_refs = 0usize;
    for repo in &manifest.git_repositories {
        let repo_target = if repo.name == "default" {
            target_dir.join("git")
        } else {
            target_dir.join("git").join(&repo.name)
        };
        if let Some(parent) = repo_target.parent() {
            fs::create_dir_all(parent)?;
        }
        let _bare = BareGitDataStore::open(&repo_target)?;
        if let Some(bundle_rel) = &repo.bundle {
            let bundle_abs = bundle_dir.join(bundle_rel);
            // Verify packfile and prerequisites inside the target bare repo.
            checked_git(
                git_cmd()
                    .arg("--git-dir")
                    .arg(&repo_target)
                    .args(["bundle", "verify"])
                    .arg(&bundle_abs)
                    .output()?,
            )
            .map_err(|err| damaged(bundle_rel, &format!("git bundle verify failed: {err}")))?;
            // Fetch all refs from the bundle into the bare repository.
            checked_git(
                git_cmd()
                    .arg("--git-dir")
                    .arg(&repo_target)
                    .args(["fetch", "--no-tags"])
                    .arg(&bundle_abs)
                    .arg("refs/*:refs/*")
                    .output()?,
            )
            .map_err(|err| damaged(bundle_rel, &format!("git fetch from bundle failed: {err}")))?;

            let restored_refs = list_bare_repo_refs(&repo_target)?;
            if restored_refs != repo.refs {
                return Err(damaged(
                    bundle_rel,
                    "restored git refs do not match manifest inventory",
                ));
            }
            restored_git_refs += restored_refs.len();
        }
        if let Some(head_ref) = &repo.head
            && head_ref.starts_with("refs/")
        {
            let _ = checked_git(
                git_cmd()
                    .arg("--git-dir")
                    .arg(&repo_target)
                    .args(["symbolic-ref", "HEAD", head_ref])
                    .output()?,
            );
        }
    }

    restore_mirror_paths(&db_path, target_dir, &manifest.git_repositories)?;

    // 5. Restore optional storage.json configuration.
    if manifest
        .parts
        .iter()
        .any(|p| p.kind == "config" && p.path == "config/storage.json")
    {
        let raw = fs::read(bundle_dir.join("config/storage.json"))?;
        write_synced(&target_dir.join("storage.json"), &raw)?;
    }

    // 6. Compute and verify the post-restore inventory against the manifest.
    let inventory = compute_restored_inventory(
        &db_path,
        restored_files,
        manifest.git_repositories.len(),
        restored_git_refs,
    )?;
    let mut expected_counts = manifest.counts.clone();
    for spec in EXPORT_TABLES {
        if manifest.schema_version < spec.introduced_in {
            expected_counts
                .tables
                .entry(spec.name.to_owned())
                .or_insert(0);
        }
    }
    // Pre-v7 databases did not have `automation_state`, whereas the restored schema
    // seeds the default singleton row (`stopped = 0`).
    if manifest.schema_version < 7
        && expected_counts.tables.get("automation_state").copied() == Some(0)
    {
        expected_counts
            .tables
            .insert("automation_state".to_owned(), 1);
    }
    let inventory_matched = inventory == expected_counts;
    if !inventory_matched {
        return Err(StoreError::Backend {
            backend: "restore".into(),
            message: "restored inventory does not match export manifest".into(),
        });
    }

    Ok(RestoreReport {
        format_version: manifest.format_version,
        schema_version: manifest.schema_version,
        target_dir: target_dir.to_path_buf(),
        database_path: db_path,
        inventory,
        inventory_matched,
        reconnect: manifest.reconnect,
        excluded: manifest.excluded,
    })
}

fn compute_restored_inventory(
    db_path: &Path,
    files: usize,
    git_repositories: usize,
    git_refs: usize,
) -> Result<ExportInventory, StoreError> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut tables = BTreeMap::new();
    for spec in EXPORT_TABLES {
        let n: i64 = conn.query_row(&format!("SELECT COUNT(*) FROM {}", spec.name), [], |r| {
            r.get(0)
        })?;
        tables.insert(spec.name.to_owned(), usize::try_from(n).unwrap_or(0));
    }
    Ok(ExportInventory {
        tables,
        files,
        git_repositories,
        git_refs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{ExportOptions, ExportSource, export_bundle};
    use crate::migrations::RUNNER_SCHEMA_VERSION;
    use crate::tests::{cleanup, temp_db};

    #[test]
    fn restore_succeeds_for_pre_v18_bundle_with_empty_runner_tables() {
        let db = temp_db("restore-pre-v18");
        let root = db.parent().unwrap().join("restore-pre-v18-root");
        let bundle = db.parent().unwrap().join("restore-pre-v18-bundle");
        let dst = db.parent().unwrap().join("restore-pre-v18-dst");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&root).unwrap();

        let _store = SqliteStore::open(&db).unwrap();
        let source = ExportSource::with_database(&root, &db);
        let mut manifest = export_bundle(
            &source,
            &bundle,
            ExportOptions {
                exported_at_ms: 1_700_000_000_000,
            },
        )
        .unwrap();

        manifest.schema_version = RUNNER_SCHEMA_VERSION - 1;
        for spec in EXPORT_TABLES
            .iter()
            .filter(|s| s.introduced_in >= RUNNER_SCHEMA_VERSION)
        {
            let rel = format!("records/{}.jsonl", spec.name);
            manifest.parts.retain(|p| p.path != rel);
            manifest.counts.tables.remove(spec.name);
            let _ = fs::remove_file(bundle.join(&rel));
        }
        fs::write(
            bundle.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest.to_json_value()).unwrap(),
        )
        .unwrap();

        let report = restore_bundle(&bundle, &dst).unwrap();
        assert!(report.inventory_matched);
        assert_eq!(report.inventory.tables["runners"], 0);
        assert_eq!(report.inventory.tables["runner_jobs"], 0);
        assert_eq!(report.inventory.tables["runner_job_logs"], 0);
        assert_eq!(report.inventory.tables["runner_report_deliveries"], 0);

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        let _ = fs::remove_dir_all(&dst);
        cleanup(&db);
    }
}
