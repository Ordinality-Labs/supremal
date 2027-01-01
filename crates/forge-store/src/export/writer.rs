//! Export bundle writer and live inventory computation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use super::codec::export_table_jsonl;
use super::git::{
    checked_git, export_git_repos, git_cmd, list_bare_repo_refs, list_bundle_heads,
    read_symbolic_head,
};
use super::manifest::{
    BundlePart, ExportInventory, ExportManifest, ExportOptions, ExportSource, GitRepositoryEntry,
    ReconnectItem, default_excluded_items,
};
use super::registry::{EXPORT_TABLES, validate_schema_completeness};
use super::{
    EXPORT_FORMAT_VERSION, create_private_dir_all, part_for_file, restrict_file_permissions,
    table_exists, write_synced,
};
use crate::migrations::{CURRENT_SCHEMA_VERSION, read_user_version};
use crate::roles::{FileDigest, FileStore};
use crate::{FilesystemFileStore, StorageConfig, StoreError};

/// Export all authoritative records, content-addressed files, and bare Git repositories
/// into a self-contained, versioned directory bundle at `output_dir`.
///
/// Acquires a single consistent SQLite WAL read snapshot without blocking concurrent writers.
/// Never exports secrets or OS credentials; lists accounts that must be reconnected in `manifest.json`.
pub fn export_bundle(
    source: &ExportSource,
    output_dir: impl AsRef<Path>,
    options: ExportOptions,
) -> Result<ExportManifest, StoreError> {
    let output_dir = output_dir.as_ref();
    if output_dir.try_exists()? && fs::read_dir(output_dir)?.next().transpose()?.is_some() {
        return Err(StoreError::InvalidInput(format!(
            "export target directory is not empty: {}",
            output_dir.display()
        )));
    }
    if !source.database.try_exists()? {
        return Err(StoreError::InvalidInput(format!(
            "source database does not exist: {}",
            source.database.display()
        )));
    }

    create_private_dir_all(output_dir)?;
    create_private_dir_all(&output_dir.join("records"))?;
    create_private_dir_all(&output_dir.join("files"))?;
    create_private_dir_all(&output_dir.join("git"))?;

    let mut parts = Vec::new();
    let mut table_counts = BTreeMap::new();
    let mut reconnect = Vec::new();

    // 1. Open SQLite read-only and pin a single consistent WAL snapshot transaction.
    let conn = Connection::open_with_flags(&source.database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(std::time::Duration::from_secs(5))?;
    let schema_version = read_user_version(&conn)?;
    if schema_version > CURRENT_SCHEMA_VERSION {
        return Err(StoreError::SchemaTooNew {
            found: schema_version,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    let tx = conn.unchecked_transaction()?;
    // Execute a read immediately so SQLite pins the WAL read snapshot before any table reads.
    let _: i64 = tx.query_row("SELECT COUNT(*) FROM sqlite_schema", [], |row| row.get(0))?;
    validate_schema_completeness(&tx)?;

    for spec in EXPORT_TABLES {
        let rel_path = format!("records/{}.jsonl", spec.name);
        let dest = output_dir.join(&rel_path);
        let count = if table_exists(&tx, spec.name)? {
            export_table_jsonl(&tx, spec, &dest)?
        } else {
            write_synced(&dest, b"")?;
            0
        };
        table_counts.insert(spec.name.to_owned(), count);
        parts.push(part_for_file(output_dir, &rel_path, "records")?);
    }

    let git_repos = export_git_repos(source.git_dir.as_deref(), &tx)?;
    collect_reconnect_items(&tx, &mut reconnect)?;
    tx.finish()?;
    drop(conn);

    // 2. Export content-addressed files (immutable, write-once).
    let file_count = export_files(source.files_dir.as_deref(), output_dir, &mut parts)?;

    // 3. Export bare Git repositories as standard `git bundle` files.
    let (git_repositories, total_git_refs) = export_git_bundles(git_repos, output_dir, &mut parts)?;

    // 4. Optional storage.json configuration.
    let storage_json_path = source.data_root.join("storage.json");
    if storage_json_path.try_exists()? {
        let raw = fs::read_to_string(&storage_json_path)?;
        StorageConfig::from_json_str(&raw)?;
        create_private_dir_all(&output_dir.join("config"))?;
        let rel_path = "config/storage.json".to_owned();
        write_synced(&output_dir.join(&rel_path), raw.as_bytes())?;
        parts.push(part_for_file(output_dir, &rel_path, "config")?);
    }

    parts.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest = ExportManifest {
        format_version: EXPORT_FORMAT_VERSION.to_owned(),
        exported_at_ms: options.exported_at_ms,
        schema_version,
        counts: ExportInventory {
            tables: table_counts,
            files: file_count,
            git_repositories: git_repositories.len(),
            git_refs: total_git_refs,
        },
        parts,
        git_repositories,
        excluded: default_excluded_items(),
        reconnect,
    };

    // Write manifest.json last so an interrupted export never appears complete.
    let manifest_bytes = serde_json::to_vec_pretty(&manifest.to_json_value())
        .map_err(|err| StoreError::InvalidInput(format!("failed to serialize manifest: {err}")))?;
    write_synced(&output_dir.join("manifest.json"), &manifest_bytes)?;

    Ok(manifest)
}

/// Compute the live inventory of a data directory (tables, files, git repos, git refs).
pub fn compute_inventory(source: &ExportSource) -> Result<ExportInventory, StoreError> {
    let conn = Connection::open_with_flags(&source.database, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut tables = BTreeMap::new();
    for spec in EXPORT_TABLES {
        let count = if table_exists(&conn, spec.name)? {
            let n: i64 =
                conn.query_row(&format!("SELECT COUNT(*) FROM {}", spec.name), [], |r| {
                    r.get(0)
                })?;
            usize::try_from(n).unwrap_or(0)
        } else {
            0
        };
        tables.insert(spec.name.to_owned(), count);
    }

    let mut files = 0usize;
    if let Some(files_dir) = &source.files_dir
        && files_dir.try_exists()?
    {
        for entry in fs::read_dir(files_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|n| !n.starts_with('.'))
            {
                files += 1;
            }
        }
    }

    let mut git_repositories = 0usize;
    let mut git_refs = 0usize;
    for (_, path) in export_git_repos(source.git_dir.as_deref(), &conn)? {
        git_repositories += 1;
        git_refs += list_bare_repo_refs(&path)?.len();
    }

    Ok(ExportInventory {
        tables,
        files,
        git_repositories,
        git_refs,
    })
}

fn export_files(
    files_dir: Option<&Path>,
    output_dir: &Path,
    parts: &mut Vec<BundlePart>,
) -> Result<usize, StoreError> {
    let mut file_count = 0usize;
    let Some(files_dir) = files_dir else {
        return Ok(0);
    };
    if !files_dir.try_exists()? {
        return Ok(0);
    }
    let mut digests = Vec::new();
    for entry in fs::read_dir(files_dir)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let digest: FileDigest = name_str.parse().map_err(|_| {
            StoreError::InvalidInput(format!(
                "unexpected non-digest file in file store: {name_str}"
            ))
        })?;
        digests.push(digest);
    }
    digests.sort_by(|a, b| a.as_str().cmp(b.as_str()));
    let file_store = FilesystemFileStore::open(files_dir)?;
    for digest in digests {
        let bytes = file_store.get(&digest)?;
        let rel_path = format!("files/{}", digest.as_str());
        write_synced(&output_dir.join(&rel_path), &bytes)?;
        parts.push(BundlePart {
            path: rel_path,
            kind: "file".into(),
            size_bytes: bytes.len() as u64,
            sha256: digest.as_str().to_owned(),
        });
        file_count += 1;
    }
    Ok(file_count)
}

fn export_git_bundles(
    git_repos: Vec<(String, std::path::PathBuf)>,
    output_dir: &Path,
    parts: &mut Vec<BundlePart>,
) -> Result<(Vec<GitRepositoryEntry>, usize), StoreError> {
    let mut git_repositories = Vec::new();
    let mut total_git_refs = 0usize;
    for (repo_name, repo_path) in git_repos {
        let refs = list_bare_repo_refs(&repo_path)?;
        let sym_head = read_symbolic_head(&repo_path)?;
        if refs.is_empty() {
            git_repositories.push(GitRepositoryEntry {
                name: repo_name,
                bundle: None,
                empty: true,
                head: sym_head,
                ref_count: 0,
                refs: Vec::new(),
            });
            continue;
        }
        let bundle_rel = format!("git/{repo_name}.bundle");
        let bundle_abs = output_dir.join(&bundle_rel);
        if let Some(parent) = bundle_abs.parent() {
            create_private_dir_all(parent)?;
        }
        checked_git(
            git_cmd()
                .current_dir(&repo_path)
                .arg("--git-dir=.")
                .args(["bundle", "create"])
                .arg(std::path::absolute(&bundle_abs)?)
                .arg("--all")
                .output()?,
        )?;
        restrict_file_permissions(&bundle_abs)?;
        let bundle_refs = list_bundle_heads(&bundle_abs)?;
        let head = sym_head
            .filter(|h| bundle_refs.iter().any(|(r, _)| r == h))
            .or_else(|| {
                bundle_refs
                    .iter()
                    .find(|(r, _)| r == "refs/heads/main")
                    .or_else(|| {
                        bundle_refs
                            .iter()
                            .find(|(r, _)| r.starts_with("refs/heads/"))
                    })
                    .map(|(r, _)| r.clone())
            });
        total_git_refs += bundle_refs.len();
        parts.push(part_for_file(output_dir, &bundle_rel, "git_bundle")?);
        git_repositories.push(GitRepositoryEntry {
            name: repo_name,
            bundle: Some(bundle_rel),
            empty: false,
            head,
            ref_count: bundle_refs.len(),
            refs: bundle_refs,
        });
    }
    Ok((git_repositories, total_git_refs))
}

fn collect_reconnect_items(
    conn: &Connection,
    out: &mut Vec<ReconnectItem>,
) -> Result<(), StoreError> {
    let mut seen = BTreeSet::new();

    if table_exists(conn, "credential_refs")? {
        let mut stmt = conn.prepare(
            "SELECT provider, instance, provider_user_id, login, scopes, status
               FROM credential_refs
              ORDER BY provider, instance, provider_user_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
            ))
        })?;
        for row in rows {
            let (provider, instance, user_id, login, scopes, status) = row?;
            if status == "revoked" {
                continue;
            }
            let key = (provider.clone(), instance.clone(), user_id.clone());
            seen.insert(key);
            out.push(ReconnectItem {
                provider,
                instance,
                account_id: user_id,
                login: Some(login),
                scopes: Some(scopes),
                source: "credential_refs".into(),
                reason: "Sign in again to restore OS credential store token.".into(),
            });
        }
    }

    if table_exists(conn, "profile_accounts")? {
        let mut stmt = conn.prepare(
            "SELECT id, provider, instance, active
               FROM profile_accounts
              WHERE active = 1
              ORDER BY id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        for row in rows {
            let (id, provider, instance) = row?;
            let key = (provider.clone(), instance.clone(), id.clone());
            if seen.insert(key) {
                out.push(ReconnectItem {
                    provider,
                    instance,
                    account_id: id,
                    login: None,
                    scopes: None,
                    source: "profile_accounts".into(),
                    reason: "Reconnect profile account credentials after restore.".into(),
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteStore;
    use crate::tests::{cleanup, temp_db};

    #[test]
    fn export_bundle_rejects_unmapped_table_and_names_it() {
        let db = temp_db("writer-unmapped");
        let root = db.parent().unwrap().join("writer-unmapped-root");
        let bundle = db.parent().unwrap().join("writer-unmapped-bundle");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        fs::create_dir_all(&root).unwrap();

        let store = SqliteStore::open(&db).unwrap();
        store
            .conn
            .execute_batch("CREATE TABLE synthetic_drift_table (id INTEGER PRIMARY KEY);")
            .unwrap();
        drop(store);

        let source = ExportSource::with_database(&root, &db);
        let err = export_bundle(
            &source,
            &bundle,
            ExportOptions {
                exported_at_ms: 1_700_000_000_000,
            },
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("synthetic_drift_table"),
            "expected error to name synthetic_drift_table, got: {err}"
        );

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        cleanup(&db);
    }

    #[test]
    fn export_bundle_refuses_missing_database_and_non_empty_target() {
        let db = temp_db("writer-invalid");
        let root = db.parent().unwrap().join("writer-invalid-root");
        let bundle = db.parent().unwrap().join("writer-invalid-bundle");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&bundle).unwrap();

        let missing = ExportSource::from_data_root(&root);
        assert!(export_bundle(&missing, &bundle, ExportOptions { exported_at_ms: 0 }).is_err());

        fs::write(bundle.join("existing.txt"), b"x").unwrap();
        let _store = SqliteStore::open(&db).unwrap();
        let source = ExportSource::with_database(&root, &db);
        assert!(export_bundle(&source, &bundle, ExportOptions { exported_at_ms: 0 }).is_err());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        cleanup(&db);
    }
}
