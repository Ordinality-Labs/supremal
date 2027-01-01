//! Export bundle manifest, inventory, and restore report types.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use super::{EXPORT_FORMAT_VERSION, damaged};
use crate::StoreError;
use crate::migrations::CURRENT_SCHEMA_VERSION;

/// Source paths to include in an export bundle.
#[derive(Debug, Clone)]
pub struct ExportSource {
    pub data_root: PathBuf,
    pub database: PathBuf,
    pub git_dir: Option<PathBuf>,
    pub files_dir: Option<PathBuf>,
}

impl ExportSource {
    /// Resolve standard layout under `data_root`: `supremal.db`, `git/`, `files/`.
    pub fn from_data_root(data_root: impl AsRef<Path>) -> Self {
        let root = data_root.as_ref().to_path_buf();
        Self {
            database: root.join("supremal.db"),
            git_dir: Some(root.join("git")),
            files_dir: Some(root.join("files")),
            data_root: root,
        }
    }

    /// Resolve layout with an explicit SQLite database path.
    pub fn with_database(data_root: impl AsRef<Path>, database: impl AsRef<Path>) -> Self {
        let root = data_root.as_ref().to_path_buf();
        Self {
            database: database.as_ref().to_path_buf(),
            git_dir: Some(root.join("git")),
            files_dir: Some(root.join("files")),
            data_root: root,
        }
    }
}

/// Deterministic options controlling an export run.
#[derive(Debug, Clone, Copy)]
pub struct ExportOptions {
    pub exported_at_ms: i64,
}

/// Inventory counts recorded in `manifest.json` and verified after restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportInventory {
    pub tables: BTreeMap<String, usize>,
    pub files: usize,
    pub git_repositories: usize,
    pub git_refs: usize,
}

impl ExportInventory {
    pub fn to_json_value(&self) -> Value {
        let tables: Map<String, Value> = self
            .tables
            .iter()
            .map(|(name, &count)| (name.clone(), json!(count)))
            .collect();
        json!({
            "tables": tables,
            "files": self.files,
            "git_repositories": self.git_repositories,
            "git_refs": self.git_refs,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "counts must be a JSON object"))?;
        let tables_obj = obj
            .get("tables")
            .and_then(Value::as_object)
            .ok_or_else(|| damaged("manifest.json", "counts.tables must be a JSON object"))?;
        let mut tables = BTreeMap::new();
        for (name, count) in tables_obj {
            let n = count.as_u64().ok_or_else(|| {
                damaged(
                    "manifest.json",
                    "counts.tables values must be unsigned integers",
                )
            })?;
            tables.insert(
                name.clone(),
                usize::try_from(n)
                    .map_err(|_| damaged("manifest.json", "table count exceeds usize"))?,
            );
        }
        let get_usize = |key: &str| -> Result<usize, StoreError> {
            let n = obj.get(key).and_then(Value::as_u64).ok_or_else(|| {
                damaged(
                    "manifest.json",
                    &format!("counts.{key} must be an unsigned integer"),
                )
            })?;
            usize::try_from(n)
                .map_err(|_| damaged("manifest.json", &format!("counts.{key} exceeds usize")))
        };
        Ok(Self {
            tables,
            files: get_usize("files")?,
            git_repositories: get_usize("git_repositories")?,
            git_refs: get_usize("git_refs")?,
        })
    }
}

/// One integrity-checked file inside the export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundlePart {
    pub path: String,
    pub kind: String,
    pub size_bytes: u64,
    pub sha256: String,
}

impl BundlePart {
    pub fn to_json_value(&self) -> Value {
        json!({
            "path": self.path,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "each entry in parts must be an object"))?;
        let get_str = |key: &str| -> Result<String, StoreError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| damaged("manifest.json", &format!("parts[].{key} must be a string")))
        };
        let size_bytes = obj
            .get("size_bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| {
                damaged(
                    "manifest.json",
                    "parts[].size_bytes must be an unsigned integer",
                )
            })?;
        Ok(Self {
            path: get_str("path")?,
            kind: get_str("kind")?,
            size_bytes,
            sha256: get_str("sha256")?,
        })
    }
}

/// One Git repository represented in the export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitRepositoryEntry {
    pub name: String,
    pub bundle: Option<String>,
    pub empty: bool,
    pub head: Option<String>,
    pub ref_count: usize,
    pub refs: Vec<(String, String)>,
}

impl GitRepositoryEntry {
    pub fn to_json_value(&self) -> Value {
        let refs: Vec<Value> = self
            .refs
            .iter()
            .map(|(name, oid)| json!({ "name": name, "oid": oid }))
            .collect();
        json!({
            "name": self.name,
            "bundle": self.bundle,
            "empty": self.empty,
            "head": self.head,
            "ref_count": self.ref_count,
            "refs": refs,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "git_repositories[] must be an object"))?;
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| damaged("manifest.json", "git_repositories[].name must be a string"))?
            .to_owned();
        let bundle = match obj.get("bundle") {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => {
                return Err(damaged(
                    "manifest.json",
                    "git_repositories[].bundle must be a string or null",
                ));
            }
        };
        let empty = obj.get("empty").and_then(Value::as_bool).ok_or_else(|| {
            damaged(
                "manifest.json",
                "git_repositories[].empty must be a boolean",
            )
        })?;
        let head = match obj.get("head") {
            Some(Value::Null) | None => None,
            Some(Value::String(s)) => Some(s.clone()),
            _ => {
                return Err(damaged(
                    "manifest.json",
                    "git_repositories[].head must be a string or null",
                ));
            }
        };
        let ref_count = usize::try_from(obj.get("ref_count").and_then(Value::as_u64).ok_or_else(
            || {
                damaged(
                    "manifest.json",
                    "git_repositories[].ref_count must be an integer",
                )
            },
        )?)
        .map_err(|_| {
            damaged(
                "manifest.json",
                "git_repositories[].ref_count exceeds usize",
            )
        })?;
        let refs_arr = obj
            .get("refs")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "git_repositories[].refs must be an array"))?;
        let mut refs = Vec::with_capacity(refs_arr.len());
        for item in refs_arr {
            let rname = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| damaged("manifest.json", "git ref name must be a string"))?;
            let oid = item
                .get("oid")
                .and_then(Value::as_str)
                .ok_or_else(|| damaged("manifest.json", "git ref oid must be a string"))?;
            refs.push((rname.to_owned(), oid.to_owned()));
        }
        Ok(Self {
            name,
            bundle,
            empty,
            head,
            ref_count,
            refs,
        })
    }
}

/// An item intentionally omitted from the export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExcludedItem {
    pub item: String,
    pub category: String,
    pub reason: String,
}

impl ExcludedItem {
    pub fn to_json_value(&self) -> Value {
        json!({
            "item": self.item,
            "category": self.category,
            "reason": self.reason,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "excluded[] must be an object"))?;
        let get_str = |key: &str| -> Result<String, StoreError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    damaged(
                        "manifest.json",
                        &format!("excluded[].{key} must be a string"),
                    )
                })
        };
        Ok(Self {
            item: get_str("item")?,
            category: get_str("category")?,
            reason: get_str("reason")?,
        })
    }
}

/// An account or credential that must be reconnected after restore.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectItem {
    pub provider: String,
    pub instance: String,
    pub account_id: String,
    pub login: Option<String>,
    pub scopes: Option<String>,
    pub source: String,
    pub reason: String,
}

impl ReconnectItem {
    pub fn to_json_value(&self) -> Value {
        json!({
            "provider": self.provider,
            "instance": self.instance,
            "account_id": self.account_id,
            "login": self.login,
            "scopes": self.scopes,
            "source": self.source,
            "reason": self.reason,
        })
    }

    fn from_json_value(value: &Value) -> Result<Self, StoreError> {
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "reconnect[] must be an object"))?;
        let get_str = |key: &str| -> Result<String, StoreError> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(ToOwned::to_owned)
                .ok_or_else(|| {
                    damaged(
                        "manifest.json",
                        &format!("reconnect[].{key} must be a string"),
                    )
                })
        };
        let get_opt_str = |key: &str| -> Result<Option<String>, StoreError> {
            match obj.get(key) {
                Some(Value::Null) | None => Ok(None),
                Some(Value::String(s)) => Ok(Some(s.clone())),
                _ => Err(damaged(
                    "manifest.json",
                    &format!("reconnect[].{key} must be a string or null"),
                )),
            }
        };
        Ok(Self {
            provider: get_str("provider")?,
            instance: get_str("instance")?,
            account_id: get_str("account_id")?,
            login: get_opt_str("login")?,
            scopes: get_opt_str("scopes")?,
            source: get_str("source")?,
            reason: get_str("reason")?,
        })
    }
}

/// Top-level `manifest.json` structure of a Supremal export bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportManifest {
    pub format_version: String,
    pub exported_at_ms: i64,
    pub schema_version: u32,
    pub counts: ExportInventory,
    pub parts: Vec<BundlePart>,
    pub git_repositories: Vec<GitRepositoryEntry>,
    pub excluded: Vec<ExcludedItem>,
    pub reconnect: Vec<ReconnectItem>,
}

impl ExportManifest {
    pub fn to_json_value(&self) -> Value {
        json!({
            "format_version": self.format_version,
            "exported_at_ms": self.exported_at_ms,
            "schema_version": self.schema_version,
            "counts": self.counts.to_json_value(),
            "parts": self.parts.iter().map(BundlePart::to_json_value).collect::<Vec<_>>(),
            "git_repositories": self.git_repositories.iter().map(GitRepositoryEntry::to_json_value).collect::<Vec<_>>(),
            "excluded": self.excluded.iter().map(ExcludedItem::to_json_value).collect::<Vec<_>>(),
            "reconnect": self.reconnect.iter().map(ReconnectItem::to_json_value).collect::<Vec<_>>(),
        })
    }

    pub fn from_json_str(raw: &str) -> Result<Self, StoreError> {
        let value: Value = serde_json::from_str(raw)
            .map_err(|err| damaged("manifest.json", &format!("invalid JSON: {err}")))?;
        let obj = value
            .as_object()
            .ok_or_else(|| damaged("manifest.json", "manifest must be a JSON object"))?;
        let format_version = obj
            .get("format_version")
            .and_then(Value::as_str)
            .ok_or_else(|| damaged("manifest.json", "missing format_version"))?
            .to_owned();
        if format_version != EXPORT_FORMAT_VERSION {
            return Err(damaged(
                "manifest.json",
                &format!(
                    "unsupported export format version '{format_version}' (expected '{EXPORT_FORMAT_VERSION}')"
                ),
            ));
        }
        let exported_at_ms = obj
            .get("exported_at_ms")
            .and_then(Value::as_i64)
            .ok_or_else(|| damaged("manifest.json", "missing or invalid exported_at_ms"))?;
        let schema_version = u32::try_from(
            obj.get("schema_version")
                .and_then(Value::as_u64)
                .ok_or_else(|| damaged("manifest.json", "missing or invalid schema_version"))?,
        )
        .map_err(|_| damaged("manifest.json", "schema_version out of range"))?;
        if schema_version > CURRENT_SCHEMA_VERSION {
            return Err(StoreError::SchemaTooNew {
                found: schema_version,
                supported: CURRENT_SCHEMA_VERSION,
            });
        }
        let counts = ExportInventory::from_json_value(
            obj.get("counts")
                .ok_or_else(|| damaged("manifest.json", "missing counts"))?,
        )?;
        let parts = obj
            .get("parts")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing parts array"))?
            .iter()
            .map(BundlePart::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        let git_repositories = obj
            .get("git_repositories")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing git_repositories array"))?
            .iter()
            .map(GitRepositoryEntry::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        let excluded = obj
            .get("excluded")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing excluded array"))?
            .iter()
            .map(ExcludedItem::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        let reconnect = obj
            .get("reconnect")
            .and_then(Value::as_array)
            .ok_or_else(|| damaged("manifest.json", "missing reconnect array"))?
            .iter()
            .map(ReconnectItem::from_json_value)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            format_version,
            exported_at_ms,
            schema_version,
            counts,
            parts,
            git_repositories,
            excluded,
            reconnect,
        })
    }
}

/// Summary returned after restoring a bundle into a target directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    pub format_version: String,
    pub schema_version: u32,
    pub target_dir: PathBuf,
    pub database_path: PathBuf,
    pub inventory: ExportInventory,
    pub inventory_matched: bool,
    pub reconnect: Vec<ReconnectItem>,
    pub excluded: Vec<ExcludedItem>,
}

impl RestoreReport {
    pub fn to_json_value(&self) -> Value {
        json!({
            "format_version": self.format_version,
            "schema_version": self.schema_version,
            "target_dir": self.target_dir.display().to_string(),
            "database_path": self.database_path.display().to_string(),
            "inventory": self.inventory.to_json_value(),
            "inventory_matched": self.inventory_matched,
            "reconnect": self.reconnect.iter().map(ReconnectItem::to_json_value).collect::<Vec<_>>(),
            "excluded": self.excluded.iter().map(ExcludedItem::to_json_value).collect::<Vec<_>>(),
        })
    }
}

pub(super) fn default_excluded_items() -> Vec<ExcludedItem> {
    vec![
        ExcludedItem {
            item: "secrets".into(),
            category: "credentials".into(),
            reason: "OS credential store tokens and isolated CLI configs (gh/) are never exported; reconnect listed accounts after restore.".into(),
        },
        ExcludedItem {
            item: "profile_accounts.credential_key".into(),
            category: "credentials".into(),
            reason: "Local OS keyring reference is machine-specific and cleared on restore.".into(),
        },
        ExcludedItem {
            item: "rehearsal_cache".into(),
            category: "cache".into(),
            reason: "Disposable merge-rehearsal cache; recomputed on demand.".into(),
        },
        ExcludedItem {
            item: "repository_cache".into(),
            category: "cache".into(),
            reason: "Disposable remote repository cache; refreshed on sync.".into(),
        },
        ExcludedItem {
            item: "relationships".into(),
            category: "index".into(),
            reason: "Rebuildable relationship index; recomputed from authoritative records.".into(),
        },
        ExcludedItem {
            item: "search".into(),
            category: "index".into(),
            reason: "Rebuildable full-text search index; recomputed from authoritative records.".into(),
        },
        ExcludedItem {
            item: "runtime_files".into(),
            category: "runtime".into(),
            reason: "Lock files (*.writer.lock, *.dispatch.lock), WAL/SHM sidecars, and pre-migration backups (*.bak-v*) are excluded.".into(),
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_round_trips_through_json() {
        let manifest = ExportManifest {
            format_version: EXPORT_FORMAT_VERSION.to_owned(),
            exported_at_ms: 1_700_000_000_000,
            schema_version: CURRENT_SCHEMA_VERSION,
            counts: ExportInventory {
                tables: BTreeMap::from([("runners".to_owned(), 2)]),
                files: 1,
                git_repositories: 1,
                git_refs: 1,
            },
            parts: vec![BundlePart {
                path: "records/runners.jsonl".to_owned(),
                kind: "records".to_owned(),
                size_bytes: 12,
                sha256: "abc".to_owned(),
            }],
            git_repositories: vec![GitRepositoryEntry {
                name: "default".to_owned(),
                bundle: Some("git/default.bundle".to_owned()),
                empty: false,
                head: Some("refs/heads/main".to_owned()),
                ref_count: 1,
                refs: vec![("refs/heads/main".to_owned(), "deadbeef".to_owned())],
            }],
            excluded: default_excluded_items(),
            reconnect: vec![ReconnectItem {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account_id: "acct-1".to_owned(),
                login: Some("alice".to_owned()),
                scopes: Some("repo".to_owned()),
                source: "credential_refs".to_owned(),
                reason: "reconnect".to_owned(),
            }],
        };

        let raw = serde_json::to_string(&manifest.to_json_value()).unwrap();
        let parsed = ExportManifest::from_json_str(&raw).unwrap();
        assert_eq!(parsed, manifest);
    }

    #[test]
    fn manifest_rejects_unknown_format_and_future_schema() {
        let bad_format = json!({
            "format_version": "supremal.export.v99",
            "exported_at_ms": 0,
            "schema_version": CURRENT_SCHEMA_VERSION,
            "counts": { "tables": {}, "files": 0, "git_repositories": 0, "git_refs": 0 },
            "parts": [],
            "git_repositories": [],
            "excluded": [],
            "reconnect": [],
        });
        assert!(ExportManifest::from_json_str(&bad_format.to_string()).is_err());

        let future_schema = json!({
            "format_version": EXPORT_FORMAT_VERSION,
            "exported_at_ms": 0,
            "schema_version": CURRENT_SCHEMA_VERSION + 1,
            "counts": { "tables": {}, "files": 0, "git_repositories": 0, "git_refs": 0 },
            "parts": [],
            "git_repositories": [],
            "excluded": [],
            "reconnect": [],
        });
        assert!(matches!(
            ExportManifest::from_json_str(&future_schema.to_string()),
            Err(StoreError::SchemaTooNew { .. })
        ));
    }
}
