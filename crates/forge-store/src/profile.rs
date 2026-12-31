//! Validated profile identifiers and per-profile SQLite store management.
//!
//! Each profile is isolated in its own directory under
//! `<data_dir>/profiles/<profile_id>/forge.db` with a dedicated writer lock,
//! WAL files, and migration backups.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::error::StoreError;
use crate::records::sha256_hex;
use crate::{SqliteStore, WriterLock};

/// Maximum length in bytes of a valid [`ProfileId`].
const MAX_PROFILE_ID_LEN: usize = 128;

/// Validated profile identifier safe for use as a single directory name across
/// Linux, macOS, and Windows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProfileId(String);

impl ProfileId {
    /// Validate and construct a [`ProfileId`].
    ///
    /// A valid profile identifier:
    /// - is non-empty and at most 128 ASCII bytes;
    /// - starts with an ASCII letter or digit (`A-Z`, `a-z`, `0-9`);
    /// - contains only ASCII letters, digits, `.`, `_`, or `-`;
    /// - does not end with `.`;
    /// - is not a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`,
    ///   `COM1`-`COM9`, `LPT1`-`LPT9`).
    ///
    /// Empty values, path separators (`/` or `\`), directory traversal
    /// segments (`.` or `..`), and leading hyphens or dots are rejected with
    /// [`StoreError::InvalidInput`].
    pub fn new(value: impl Into<String>) -> Result<Self, StoreError> {
        let value = value.into();
        validate_profile_id(&value)?;
        Ok(Self(value))
    }

    /// Return the validated profile identifier as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_profile_id(value: &str) -> Result<(), StoreError> {
    if value.is_empty() {
        return Err(StoreError::InvalidInput(
            "profile id must not be empty".to_owned(),
        ));
    }
    if value.len() > MAX_PROFILE_ID_LEN {
        return Err(StoreError::InvalidInput(format!(
            "profile id exceeds maximum length of {MAX_PROFILE_ID_LEN} bytes"
        )));
    }
    if value == "." || value == ".." || value.contains('/') || value.contains('\\') {
        return Err(StoreError::InvalidInput(format!(
            "profile id {value:?} must not contain path separators or traversal segments"
        )));
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(StoreError::InvalidInput(format!(
            "profile id {value:?} must start with an ASCII letter or digit"
        )));
    }
    if value.ends_with('.') {
        return Err(StoreError::InvalidInput(format!(
            "profile id {value:?} must not end with '.'"
        )));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(StoreError::InvalidInput(format!(
            "profile id {value:?} may only contain ASCII letters, digits, '.', '_', or '-'"
        )));
    }
    let stem = value.split('.').next().unwrap_or(value);
    if is_windows_reserved_name(stem) {
        return Err(StoreError::InvalidInput(format!(
            "profile id {value:?} uses a reserved filesystem name"
        )));
    }
    Ok(())
}

fn is_windows_reserved_name(stem: &str) -> bool {
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ProfileId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl FromStr for ProfileId {
    type Err = StoreError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s)
    }
}

impl TryFrom<&str> for ProfileId {
    type Error = StoreError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for ProfileId {
    type Error = StoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

/// Summary of an exported profile store written by
/// [`ProfileStoreManager::export_profile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedProfile {
    pub profile_id: ProfileId,
    pub export_dir: PathBuf,
    pub db_path: PathBuf,
    pub manifest_path: PathBuf,
    pub schema_version: u32,
    pub observation_count: i64,
    pub action_count: i64,
    pub db_sha256: String,
}

/// Manages isolated per-profile SQLite stores under a base data directory.
///
/// Each profile lives at `<data_dir>/profiles/<profile_id>/forge.db` with its
/// own writer lock, WAL files, and migration backups.
#[derive(Debug, Clone)]
pub struct ProfileStoreManager {
    data_dir: PathBuf,
}

impl ProfileStoreManager {
    /// Create a profile store manager rooted at `data_dir`.
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            data_dir: data_dir.as_ref().to_path_buf(),
        }
    }

    /// Base data directory passed to [`Self::new`].
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Directory containing all profile subdirectories (`<data_dir>/profiles`).
    pub fn profiles_dir(&self) -> PathBuf {
        self.data_dir.join("profiles")
    }

    /// Directory for a single profile (`<data_dir>/profiles/<profile_id>`).
    pub fn profile_dir(&self, profile: &ProfileId) -> PathBuf {
        self.profiles_dir().join(profile.as_str())
    }

    /// SQLite database file path for a single profile
    /// (`<data_dir>/profiles/<profile_id>/forge.db`).
    pub fn db_path(&self, profile: &ProfileId) -> PathBuf {
        self.profile_dir(profile).join("forge.db")
    }

    /// Open a profile store for reading and writing, acquiring that profile's
    /// dedicated single-writer lock.
    pub fn open(&self, profile: &ProfileId) -> Result<SqliteStore, StoreError> {
        SqliteStore::open(self.db_path(profile))
    }

    /// Open a profile store read-only without acquiring the writer lock.
    ///
    /// Reading continues to work while a writer holds that profile's lock or
    /// while another profile writes concurrently.
    pub fn open_readonly(&self, profile: &ProfileId) -> Result<SqliteStore, StoreError> {
        SqliteStore::open_readonly(self.db_path(profile))
    }

    /// List all existing profiles under `<data_dir>/profiles` in sorted order.
    pub fn list_profiles(&self) -> Result<Vec<ProfileId>, StoreError> {
        let profiles_dir = self.profiles_dir();
        let entries = match std::fs::read_dir(&profiles_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StoreError::Io(err)),
        };

        let mut profiles = Vec::new();
        for entry in entries {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if !file_type.is_dir() {
                continue;
            }
            if !entry.path().join("forge.db").is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Ok(profile_id) = ProfileId::new(name) {
                profiles.push(profile_id);
            }
        }
        profiles.sort();
        Ok(profiles)
    }

    /// Export a single profile's SQLite database and manifest into
    /// `destination_dir` without modifying the source profile or touching any
    /// other profile.
    pub fn export_profile(
        &self,
        profile: &ProfileId,
        destination_dir: impl AsRef<Path>,
    ) -> Result<ExportedProfile, StoreError> {
        let profile_dir = self.profile_dir(profile);
        let source_db = self.db_path(profile);
        if !source_db.is_file() {
            return Err(StoreError::ProfileNotFound {
                profile: profile.as_str().to_owned(),
            });
        }

        let destination_dir = destination_dir.as_ref().to_path_buf();
        if path_is_within(&destination_dir, &profile_dir)? {
            return Err(StoreError::InvalidInput(
                "export destination must not be inside the source profile directory".to_owned(),
            ));
        }

        let export_db = destination_dir.join("forge.db");
        let manifest_path = destination_dir.join("manifest.json");
        if export_db.exists() || manifest_path.exists() {
            return Err(StoreError::InvalidInput(format!(
                "export destination already contains profile export files: {}",
                destination_dir.display()
            )));
        }

        // Open read-only first so newer schemas are refused untouched and
        // active writers on this or other profiles are not blocked.
        let store = SqliteStore::open_readonly(&source_db)?;
        let schema_version = store.schema_version()?;
        let observation_count = store.observation_count()?;
        let action_count = store.list_actions()?.len() as i64;

        std::fs::create_dir_all(&destination_dir)?;
        if let Err(err) = store.vacuum_into(&export_db) {
            let _ = std::fs::remove_file(&export_db);
            return Err(err);
        }

        let db_bytes = std::fs::read(&export_db)?;
        let db_sha256 = sha256_hex(&db_bytes);
        let manifest = format!(
            concat!(
                "{{\n",
                "  \"format_version\": 1,\n",
                "  \"profile_id\": \"{profile_id}\",\n",
                "  \"schema_version\": {schema_version},\n",
                "  \"observation_count\": {observation_count},\n",
                "  \"action_count\": {action_count},\n",
                "  \"database_file\": \"forge.db\",\n",
                "  \"database_sha256\": \"{db_sha256}\"\n",
                "}}\n"
            ),
            profile_id = profile.as_str(),
            schema_version = schema_version,
            observation_count = observation_count,
            action_count = action_count,
            db_sha256 = db_sha256,
        );
        std::fs::write(&manifest_path, manifest)?;

        Ok(ExportedProfile {
            profile_id: profile.clone(),
            export_dir: destination_dir,
            db_path: export_db,
            manifest_path,
            schema_version,
            observation_count,
            action_count,
            db_sha256,
        })
    }

    /// Safely delete a single profile directory without touching other
    /// profiles.
    ///
    /// Refuses to delete a profile that does not exist, is a symlink, or
    /// currently has an active writer holding its lock.
    pub fn delete_profile(&self, profile: &ProfileId) -> Result<(), StoreError> {
        let profile_dir = self.profile_dir(profile);
        let meta = match std::fs::symlink_metadata(&profile_dir) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::ProfileNotFound {
                    profile: profile.as_str().to_owned(),
                });
            }
            Err(err) => return Err(StoreError::Io(err)),
        };

        if meta.file_type().is_symlink() {
            return Err(StoreError::InvalidInput(format!(
                "refusing to delete symlinked profile path: {}",
                profile_dir.display()
            )));
        }
        if !meta.is_dir() {
            return Err(StoreError::InvalidInput(format!(
                "profile path is not a directory: {}",
                profile_dir.display()
            )));
        }

        // Verify no active writer holds this profile's lock before deleting.
        // Drop the lock handle immediately afterwards so Windows can remove
        // the directory without an open file handle blocking deletion.
        let lock = WriterLock::acquire(&self.db_path(profile))?;
        drop(lock);

        std::fs::remove_dir_all(&profile_dir)?;
        Ok(())
    }
}

fn path_is_within(candidate: &Path, root: &Path) -> Result<bool, StoreError> {
    let canonical_root = std::fs::canonicalize(root)?;
    let mut existing = candidate.to_path_buf();
    let mut remainder = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name() else {
            break;
        };
        remainder.push(name.to_os_string());
        if !existing.pop() {
            break;
        }
    }
    let resolved = if existing.exists() {
        let mut base = std::fs::canonicalize(&existing)?;
        for part in remainder.into_iter().rev() {
            base.push(part);
        }
        base
    } else {
        candidate.to_path_buf()
    };
    Ok(resolved.starts_with(&canonical_root))
}
