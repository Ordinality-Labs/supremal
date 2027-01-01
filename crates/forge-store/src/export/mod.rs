//! Versioned offline export bundles and verified restore.
//!
//! Implements Design section 14 (Export bundle) and R12.6:
//! - `manifest.json`: format version, schema version, counts, SHA-256 of every part,
//!   excluded items, and accounts/credentials that must be reconnected after restore.
//! - `records/<table>.jsonl`: authoritative SQLite tables from one consistent WAL snapshot.
//! - `git/<repo>.bundle`: standard Git bundles recoverable with Git alone.
//! - `files/<sha256>`: content-addressed files verified by SHA-256.
//! - `config/storage.json`: optional storage role configuration.

mod codec;
mod git;
mod manifest;
mod registry;
mod restore;
mod verify;
mod writer;

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use rusqlite::Connection;

use crate::{StoreError, sha256_hex};

pub use manifest::{
    BundlePart, ExcludedItem, ExportInventory, ExportManifest, ExportOptions, ExportSource,
    GitRepositoryEntry, ReconnectItem, RestoreReport,
};
pub use restore::restore_bundle;
pub use verify::verify_bundle;
pub use writer::{compute_inventory, export_bundle};

/// Canonical format version for Supremal export bundles.
pub const EXPORT_FORMAT_VERSION: &str = "supremal.export.v1";

pub(super) fn table_exists(conn: &Connection, name: &str) -> Result<bool, StoreError> {
    let exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
        [name],
        |row| row.get(0),
    )?;
    Ok(exists)
}

pub(super) fn part_for_file(
    root: &Path,
    rel_path: &str,
    kind: &str,
) -> Result<BundlePart, StoreError> {
    let bytes = fs::read(root.join(rel_path))?;
    Ok(BundlePart {
        path: rel_path.to_owned(),
        kind: kind.to_owned(),
        size_bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
    })
}

pub(super) fn write_synced(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let mut file = create_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn create_private_dir_all(path: &Path) -> Result<(), StoreError> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(super) fn create_private_file(path: &Path) -> Result<File, StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        Ok(File::create(path)?)
    }
}

pub(super) fn restrict_file_permissions(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub(super) fn damaged(part: &str, detail: &str) -> StoreError {
    StoreError::InvalidInput(format!("damaged or incomplete bundle ({part}): {detail}"))
}
