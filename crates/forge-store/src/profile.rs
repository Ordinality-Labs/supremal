//! Profile databases, validated profile identifiers, per-profile SQLite store
//! management, and repository-account resolution.
//!
//! Each profile is isolated in its own directory under `<data_dir>/profiles/`
//! with a dedicated writer lock, WAL files, and migration backups.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use forge_core::account::AccountId;
use rusqlite::{OptionalExtension, params};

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

#[derive(Debug, Clone)]
pub struct Profile {
    directory: PathBuf,
}

impl Profile {
    pub fn new(root: &Path, name: &str) -> Result<Self, StoreError> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(invalid(
                "profile names use 1–64 lowercase letters, digits, or hyphens",
            ));
        }
        Ok(Self {
            directory: std::path::absolute(root)?
                .join("profiles")
                .join(format!("profile-{name}")),
        })
    }

    pub fn database(&self) -> PathBuf {
        self.directory.join("supremal.db")
    }

    pub fn from_database(path: &Path) -> Option<Self> {
        let path = std::path::absolute(path).ok()?;
        let directory = path.parent()?;
        let name = directory.file_name()?.to_str()?.strip_prefix("profile-")?;
        let root = directory.parent()?.parent()?;
        let profile = Self::new(root, name).ok()?;
        (profile.database() == path).then_some(profile)
    }

    pub fn gh_config(&self, account: &AccountId) -> PathBuf {
        self.directory
            .join("gh")
            .join(sha256_hex(account.to_string().as_bytes()))
    }

    #[cfg(unix)]
    pub(crate) fn secure_directory(&self) -> Result<(), StoreError> {
        use std::fs::{self, DirBuilder, Permissions};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&self.directory)?;
        if !fs::symlink_metadata(&self.directory)?.is_dir() {
            return Err(invalid("profile path must be a directory, not a symlink"));
        }
        fs::set_permissions(&self.directory, Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[cfg(unix)]
    pub(crate) fn secure_database_files(&self) -> Result<(), StoreError> {
        use std::fs::{self, OpenOptions, Permissions};
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.database())
        {
            Ok(_) => (),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(err) => return Err(err.into()),
        }
        for entry in fs::read_dir(&self.directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if matches!(
                name,
                "supremal.db"
                    | "supremal.db-wal"
                    | "supremal.db-shm"
                    | "supremal.db-journal"
                    | "supremal.db.writer.lock"
            ) || name.starts_with("supremal.db.bak-v")
            {
                if !entry.file_type()?.is_file() {
                    return Err(invalid("profile database files must be regular files"));
                }
                fs::set_permissions(entry.path(), Permissions::from_mode(0o600))?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CachedRepository {
    pub account: AccountId,
    pub repository: String,
    pub payload: String,
}

impl SqliteStore {
    pub fn prepare_account_credential(
        &mut self,
        account: &AccountId,
    ) -> Result<String, StoreError> {
        Ok(self.conn.query_row(
            "INSERT INTO profile_accounts (id, provider, instance, active, credential_key)
             VALUES (?1, ?2, ?3, 0, lower(hex(randomblob(32))))
             ON CONFLICT (id) DO UPDATE
                 SET credential_key = coalesce(profile_accounts.credential_key, excluded.credential_key)
             RETURNING credential_key",
            params![account.to_string(), account.provider(), account.instance()],
            |row| row.get(0),
        )?)
    }

    pub fn account_credential_key(
        &self,
        account: &AccountId,
    ) -> Result<Option<String>, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT credential_key FROM profile_accounts WHERE id = ?1",
                [account.to_string()],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn clear_account_credential(&mut self, account: &AccountId) -> Result<(), StoreError> {
        self.conn.execute(
            "UPDATE profile_accounts SET credential_key = NULL WHERE id = ?1 AND active = 0",
            [account.to_string()],
        )?;
        Ok(())
    }

    pub fn activate_account(&mut self, account: &AccountId) -> Result<(), StoreError> {
        self.conn.execute(
            "INSERT INTO profile_accounts (id, provider, instance, active) VALUES (?1, ?2, ?3, 1)
             ON CONFLICT (id) DO UPDATE SET active = 1",
            params![account.to_string(), account.provider(), account.instance()],
        )?;
        Ok(())
    }

    pub fn is_account_active(&self, account: &AccountId) -> Result<bool, StoreError> {
        Ok(self
            .conn
            .query_row(
                "SELECT active FROM profile_accounts WHERE id = ?1",
                [account.to_string()],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(false))
    }

    pub fn disconnect_account(&mut self, account: &AccountId) -> Result<(), StoreError> {
        let id = account.to_string();
        let tx = self.conn.transaction()?;
        if tx.execute(
            "UPDATE profile_accounts SET active = 0 WHERE id = ?1",
            [&id],
        )? == 0
        {
            return Err(invalid("account is not registered in this profile"));
        }
        tx.execute("DELETE FROM repository_cache WHERE account = ?1", [&id])?;
        tx.commit()?;
        Ok(())
    }

    pub fn bind_repository(
        &mut self,
        repository: &str,
        account: &AccountId,
    ) -> Result<(), StoreError> {
        let repository = repository_key(repository)?;
        if !self.is_account_active(account)? {
            return Err(invalid("choose an active account in this profile"));
        }
        self.conn.execute(
            "INSERT INTO repository_bindings (provider, instance, repository, account)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (provider, instance, repository) DO UPDATE SET account = excluded.account",
            params![
                account.provider(),
                account.instance(),
                repository,
                account.to_string()
            ],
        )?;
        Ok(())
    }

    pub fn resolve_repository_account(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<AccountId, StoreError> {
        let repository = repository_key(repository)?;
        let binding: Option<(String, bool)> = self
            .conn
            .query_row(
                "SELECT b.account, a.active
             FROM repository_bindings b JOIN profile_accounts a ON a.id = b.account
             WHERE b.provider = ?1 AND b.instance = ?2 AND b.repository = ?3",
                params![host.provider(), host.instance(), repository],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if let Some((account, active)) = binding {
            return if active {
                stored_id(&account)
            } else {
                Err(invalid(
                    "the repository's bound account is disconnected; explicitly bind another account",
                ))
            };
        }
        let mut stmt = self.conn.prepare(
            "SELECT id FROM profile_accounts
             WHERE active = 1 AND provider = ?1 AND instance = ?2 LIMIT 2",
        )?;
        let accounts: Vec<String> = stmt
            .query_map(params![host.provider(), host.instance()], |row| row.get(0))?
            .collect::<Result<_, _>>()?;
        match accounts.as_slice() {
            [account] => stored_id(account),
            [] => Err(invalid(
                "no active account for this repository in the selected profile",
            )),
            _ => Err(invalid(
                "more than one account fits this repository; explicitly bind an account",
            )),
        }
    }

    pub fn cache_repository(&mut self, row: &CachedRepository) -> Result<(), StoreError> {
        let repository = repository_key(&row.repository)?;
        if self.resolve_repository_account(&row.account, &repository)? != row.account {
            return Err(invalid("repository cache must use the resolved account"));
        }
        self.conn.execute(
            "INSERT INTO repository_cache (account, repository, payload) VALUES (?1, ?2, ?3)
             ON CONFLICT (account, repository) DO UPDATE SET payload = excluded.payload",
            params![row.account.to_string(), repository, row.payload],
        )?;
        Ok(())
    }

    pub fn cached_repository(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<Option<CachedRepository>, StoreError> {
        let repository = repository_key(repository)?;
        let account = self.resolve_repository_account(host, &repository)?;
        let payload = self
            .conn
            .query_row(
                "SELECT payload FROM repository_cache WHERE account = ?1 AND repository = ?2",
                params![account.to_string(), repository],
                |row| row.get(0),
            )
            .optional()?;
        Ok(payload.map(|payload| CachedRepository {
            account,
            repository,
            payload,
        }))
    }

    pub fn search_cached_repositories(
        &self,
        text: &str,
    ) -> Result<Vec<CachedRepository>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT c.account, c.repository, c.payload
             FROM repository_cache c JOIN profile_accounts a ON a.id = c.account
             LEFT JOIN repository_bindings b
                ON b.provider = a.provider AND b.instance = a.instance AND b.repository = c.repository
             WHERE a.active = 1 AND instr(c.repository, ?1) > 0
               AND (b.account = c.account OR (b.account IS NULL AND NOT EXISTS (
                   SELECT 1 FROM profile_accounts other
                   WHERE other.provider = a.provider AND other.instance = a.instance
                     AND other.active = 1 AND other.id <> a.id
               )))
             ORDER BY c.repository, c.account",
        )?;
        let rows = stmt.query_map([text.to_ascii_lowercase()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get(2)?,
            ))
        })?;
        rows.map(|row| {
            let (id, repository, payload) = row?;
            let account = stored_id(&id)?;
            Ok(CachedRepository {
                account,
                repository,
                payload,
            })
        })
        .collect()
    }
}

fn stored_id(id: &str) -> Result<AccountId, StoreError> {
    AccountId::parse(id).ok_or_else(|| invalid("invalid stored account identity"))
}

fn repository_key(name: &str) -> Result<String, StoreError> {
    let valid = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
    };
    if !name
        .split_once('/')
        .is_some_and(|(owner, repo)| valid(owner) && valid(repo))
    {
        return Err(invalid("expected an owner/repository name"));
    }
    Ok(name.to_ascii_lowercase())
}

fn invalid(message: &str) -> StoreError {
    StoreError::InvalidInput(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn private_profile_cache_and_sqlite_sidecars_are_owner_only() {
        use std::fs::{self, Permissions};
        use std::os::unix::fs::PermissionsExt;

        let root = crate::tests::temp_db("profile-permissions");
        let profile = Profile::new(&root, "work").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        store.activate_account(&account).unwrap();
        store
            .cache_repository(&CachedRepository {
                account,
                repository: "org/private".to_owned(),
                payload: "private work data".to_owned(),
            })
            .unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&profile.directory), 0o700);
        for name in [
            "supremal.db",
            "supremal.db-wal",
            "supremal.db-shm",
            "supremal.db.writer.lock",
        ] {
            assert_eq!(mode(&profile.directory.join(name)), 0o600, "{name}");
        }
        drop(store);
        fs::set_permissions(&profile.directory, Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(profile.database(), Permissions::from_mode(0o644)).unwrap();
        drop(SqliteStore::open(profile.database()).unwrap());
        assert_eq!(mode(&profile.directory), 0o700);
        assert_eq!(mode(&profile.database()), 0o600);
    }

    #[test]
    fn profiles_isolate_bindings_search_and_cache_across_disconnect_and_reopen() {
        let root = crate::tests::temp_db("profiles");
        let work = Profile::new(&root, "work").unwrap();
        let personal = Profile::new(&root, "personal").unwrap();
        assert!(Profile::new(&root, "../work").is_err());
        let first = AccountId::new("github", "github.com", "1").unwrap();
        let second = AccountId::new("github", "github.com", "2").unwrap();
        assert_ne!(work.gh_config(&first), work.gh_config(&second));
        assert_ne!(work.gh_config(&first), personal.gh_config(&first));
        let mut store = SqliteStore::open(work.database()).unwrap();
        let mut other = SqliteStore::open(personal.database()).unwrap();
        store.activate_account(&first).unwrap();
        let repository = "org/private";
        store
            .cache_repository(&CachedRepository {
                account: first.clone(),
                repository: repository.to_owned(),
                payload: "private work data".to_owned(),
            })
            .unwrap();
        store.activate_account(&second).unwrap();
        assert!(
            store
                .resolve_repository_account(&first, repository)
                .unwrap_err()
                .to_string()
                .contains("more than one")
        );
        assert!(
            store
                .search_cached_repositories("private")
                .unwrap()
                .is_empty()
        );
        store.bind_repository(repository, &first).unwrap();
        assert_eq!(
            store
                .resolve_repository_account(&second, repository)
                .unwrap(),
            first
        );
        assert_eq!(
            store.search_cached_repositories("private").unwrap().len(),
            1
        );
        other.activate_account(&first).unwrap();
        assert!(
            other
                .search_cached_repositories("private")
                .unwrap()
                .is_empty()
        );
        assert!(
            other
                .cached_repository(&first, repository)
                .unwrap()
                .is_none()
        );
        store.disconnect_account(&first).unwrap();
        drop(store);
        let mut store = SqliteStore::open(work.database()).unwrap();
        assert!(store.cached_repository(&second, repository).is_err());
        assert!(store.search_cached_repositories("").unwrap().is_empty());
        store.activate_account(&first).unwrap();
        assert!(
            store
                .cached_repository(&first, repository)
                .unwrap()
                .is_none()
        );
        assert!(other.is_account_active(&first).unwrap());
        drop(store);
        drop(other);
        crate::tests::cleanup(&root);
    }
}
