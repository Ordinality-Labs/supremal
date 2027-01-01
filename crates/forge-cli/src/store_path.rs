//! Shared SQLite store path and data root resolution for the `sup` CLI.

use std::path::{Path, PathBuf};

use forge_store::{SqliteStore, StorageConfig};

pub(crate) const DEFAULT_STORE_PATH: &str = ".supremal/supremal.db";
pub(crate) const STORE_CONFLICT_ERROR: &str =
    "Conflicting options: --store and --db cannot be used together";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoreFlagError {
    Duplicate,
    Conflict,
}

/// Tracks `--store` and its backward-compatible `--db` alias, rejecting
/// duplicates and conflicting combinations.
#[derive(Default)]
pub(crate) struct StoreFlag {
    store: Option<PathBuf>,
    db: Option<PathBuf>,
}

impl StoreFlag {
    pub(crate) fn set_store(&mut self, value: impl Into<PathBuf>) -> Result<(), StoreFlagError> {
        if self.db.is_some() {
            return Err(StoreFlagError::Conflict);
        }
        if self.store.replace(value.into()).is_some() {
            return Err(StoreFlagError::Duplicate);
        }
        Ok(())
    }

    pub(crate) fn set_db(&mut self, value: impl Into<PathBuf>) -> Result<(), StoreFlagError> {
        if self.store.is_some() {
            return Err(StoreFlagError::Conflict);
        }
        if self.db.replace(value.into()).is_some() {
            return Err(StoreFlagError::Duplicate);
        }
        Ok(())
    }

    pub(crate) fn as_deref(&self) -> Option<&Path> {
        self.store.as_deref().or(self.db.as_deref())
    }
}

/// Resolve the SQLite store path in canonical precedence order:
/// 1. Explicit CLI flag (`--store` or alias `--db`)
/// 2. Non-empty `SUP_STORE_PATH`
/// 3. `<SUP_DATA_DIR>/supremal.db` when `SUP_DATA_DIR` is non-empty
/// 4. `.supremal/supremal.db`
pub(crate) fn resolve_store_path(explicit: Option<&Path>) -> PathBuf {
    explicit
        .map(Path::to_path_buf)
        .or_else(SqliteStore::configured_path)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH))
}

/// Resolve an opt-in store path (used by `sup rehearse` cache persistence):
/// 1. Explicit CLI flag (`--store` or alias `--db`)
/// 2. Non-empty `SUP_STORE_PATH`
/// 3. `None` (no database created implicitly)
pub(crate) fn resolve_opt_in_store_path(explicit: Option<&Path>) -> Option<PathBuf> {
    explicit.map(Path::to_path_buf).or_else(|| {
        std::env::var_os("SUP_STORE_PATH")
            .filter(|p| !p.is_empty())
            .map(PathBuf::from)
    })
}

/// Resolve the data root directory in canonical precedence order:
/// 1. Explicit `--data-dir`
/// 2. Non-empty `SUP_DATA_DIR`
/// 3. Parent directory of the resolved store path
/// 4. `.supremal`
pub(crate) fn resolve_data_root(
    explicit_data_dir: Option<&Path>,
    explicit_store: Option<&Path>,
) -> PathBuf {
    if let Some(dir) = explicit_data_dir {
        return dir.to_path_buf();
    }
    let store = explicit_store
        .map(Path::to_path_buf)
        .or_else(SqliteStore::configured_path);
    StorageConfig::data_root(store.as_deref())
}
