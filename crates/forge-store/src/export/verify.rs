//! Offline export bundle integrity and schema compatibility verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};

use super::codec::validate_jsonl_file;
use super::damaged;
use super::git::{list_bundle_heads, validate_repo_name};
use super::manifest::ExportManifest;
use super::registry::{EXPORT_TABLES, find_table_spec};
use crate::{StorageConfig, StoreError, sha256_hex};

/// Verify every part of an export bundle without modifying any target store.
///
/// Refuses missing, truncated, tampered, or syntactically corrupt parts and
/// names the exact damaged part in the returned error.
pub fn verify_bundle(bundle_dir: impl AsRef<Path>) -> Result<ExportManifest, StoreError> {
    let bundle_dir = bundle_dir.as_ref();
    let manifest_path = bundle_dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|err| damaged("manifest.json", &format!("could not read manifest: {err}")))?;
    let manifest = ExportManifest::from_json_str(&raw)?;

    let mut seen_paths = BTreeSet::new();
    let mut file_parts = 0usize;
    let mut record_parts = BTreeMap::new();
    let mut bundle_heads: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();

    for part in &manifest.parts {
        validate_relative_bundle_path(&part.path)?;
        if !seen_paths.insert(part.path.clone()) {
            return Err(damaged(&part.path, "duplicate part entry in manifest"));
        }
        let abs = bundle_dir.join(&part.path);
        if !abs.try_exists()? {
            return Err(damaged(&part.path, "missing part"));
        }
        let bytes = fs::read(&abs)
            .map_err(|err| damaged(&part.path, &format!("unreadable part: {err}")))?;
        if bytes.len() as u64 != part.size_bytes {
            return Err(damaged(
                &part.path,
                &format!(
                    "size mismatch (expected {} bytes, found {} bytes)",
                    part.size_bytes,
                    bytes.len()
                ),
            ));
        }
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != part.sha256 {
            return Err(damaged(
                &part.path,
                &format!(
                    "SHA-256 mismatch (expected {}, found {actual_sha})",
                    part.sha256
                ),
            ));
        }
        match part.kind.as_str() {
            "file" => {
                let expected_name = part
                    .path
                    .strip_prefix("files/")
                    .ok_or_else(|| damaged(&part.path, "file part must live under files/"))?;
                if expected_name != actual_sha {
                    return Err(damaged(
                        &part.path,
                        "file digest name does not match content SHA-256",
                    ));
                }
                file_parts += 1;
            }
            "records" => {
                let table_name = part
                    .path
                    .strip_prefix("records/")
                    .and_then(|s| s.strip_suffix(".jsonl"))
                    .ok_or_else(|| {
                        damaged(&part.path, "record part must match records/<table>.jsonl")
                    })?;
                let spec = find_table_spec(table_name)
                    .ok_or_else(|| damaged(&part.path, "unknown record table"))?;
                let count = validate_jsonl_file(&abs, &part.path, spec)?;
                record_parts.insert(table_name.to_owned(), count);
            }
            "git_bundle" => {
                let heads = list_bundle_heads(&abs)
                    .map_err(|err| damaged(&part.path, &format!("invalid git bundle: {err}")))?;
                if heads.is_empty() {
                    return Err(damaged(&part.path, "git bundle contains no refs"));
                }
                bundle_heads.insert(part.path.clone(), heads);
            }
            "config" => {
                if part.path == "config/storage.json" {
                    let text = std::str::from_utf8(&bytes)
                        .map_err(|_| damaged(&part.path, "config is not valid UTF-8"))?;
                    StorageConfig::from_json_str(text)
                        .map_err(|err| damaged(&part.path, &err.to_string()))?;
                }
            }
            other => {
                return Err(damaged(
                    &part.path,
                    &format!("unrecognized part kind '{other}'"),
                ));
            }
        }
    }

    // Verify all required record tables for this bundle's schema version are present
    // and match manifest.counts.
    for spec in EXPORT_TABLES {
        let rel = format!("records/{}.jsonl", spec.name);
        if manifest.schema_version < spec.introduced_in
            && !record_parts.contains_key(spec.name)
            && !manifest.counts.tables.contains_key(spec.name)
        {
            continue;
        }
        let Some(&actual_count) = record_parts.get(spec.name) else {
            return Err(damaged(&rel, "required record table missing from manifest"));
        };
        let expected_count = manifest
            .counts
            .tables
            .get(spec.name)
            .copied()
            .ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!("counts.tables missing entry for {}", spec.name),
                )
            })?;
        if actual_count != expected_count {
            return Err(damaged(
                &rel,
                &format!(
                    "row count mismatch (manifest expects {expected_count}, file has {actual_count})"
                ),
            ));
        }
    }

    if file_parts != manifest.counts.files {
        return Err(damaged(
            "manifest.json",
            &format!(
                "file count mismatch (manifest expects {}, parts has {file_parts})",
                manifest.counts.files
            ),
        ));
    }

    if manifest.git_repositories.len() != manifest.counts.git_repositories {
        return Err(damaged(
            "manifest.json",
            "git_repositories count does not match manifest.counts.git_repositories",
        ));
    }

    let mut counted_refs = 0usize;
    for repo in &manifest.git_repositories {
        validate_repo_name(&repo.name)?;
        if repo.empty {
            if repo.bundle.is_some() || repo.ref_count != 0 || !repo.refs.is_empty() {
                return Err(damaged(
                    "manifest.json",
                    &format!(
                        "empty git repository '{}' must have no bundle or refs",
                        repo.name
                    ),
                ));
            }
        } else {
            let bundle_rel = repo.bundle.as_deref().ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!(
                        "non-empty git repository '{}' is missing its bundle path",
                        repo.name
                    ),
                )
            })?;
            let Some(actual_heads) = bundle_heads.get(bundle_rel) else {
                return Err(damaged(
                    bundle_rel,
                    "git bundle is missing from manifest.parts",
                ));
            };
            if repo.refs.len() != repo.ref_count {
                return Err(damaged(
                    bundle_rel,
                    "git repository ref_count does not match refs list",
                ));
            }
            if actual_heads != &repo.refs {
                return Err(damaged(
                    bundle_rel,
                    "git bundle refs do not match manifest git_repositories[].refs",
                ));
            }
            counted_refs += repo.ref_count;
        }
    }

    if counted_refs != manifest.counts.git_refs {
        return Err(damaged(
            "manifest.json",
            &format!(
                "git_refs count mismatch (manifest expects {}, repos total {counted_refs})",
                manifest.counts.git_refs
            ),
        ));
    }

    Ok(manifest)
}

fn validate_relative_bundle_path(rel: &str) -> Result<(), StoreError> {
    if rel.is_empty() || rel.contains('\\') || rel.starts_with('/') {
        return Err(damaged(rel, "invalid relative part path"));
    }
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(_) => {}
            _ => return Err(damaged(rel, "part path must not escape bundle directory")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteStore;
    use crate::export::{ExportOptions, ExportSource, export_bundle};
    use crate::migrations::RUNNER_SCHEMA_VERSION;
    use crate::tests::{cleanup, temp_db};

    #[test]
    fn validate_relative_bundle_path_rejects_escape_paths() {
        assert!(validate_relative_bundle_path("records/runners.jsonl").is_ok());
        assert!(validate_relative_bundle_path("").is_err());
        assert!(validate_relative_bundle_path("/etc/passwd").is_err());
        assert!(validate_relative_bundle_path("../escape").is_err());
        assert!(validate_relative_bundle_path("records\\runners.jsonl").is_err());
    }

    #[test]
    fn verify_accepts_pre_v18_bundle_without_runner_tables() {
        let db = temp_db("verify-pre-v18");
        let root = db.parent().unwrap().join("verify-pre-v18-root");
        let bundle = db.parent().unwrap().join("verify-pre-v18-bundle");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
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

        // Simulate a v17 bundle that predates runner tables and v20+ tables.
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

        let verified = verify_bundle(&bundle).unwrap();
        assert_eq!(verified.schema_version, RUNNER_SCHEMA_VERSION - 1);
        assert!(!verified.counts.tables.contains_key("runners"));

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&bundle);
        cleanup(&db);
    }
}
