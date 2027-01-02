//! Profile databases and repository-account resolution.

use std::path::{Path, PathBuf};

use forge_core::account::AccountId;
use rusqlite::{OptionalExtension, params};

use crate::{SqliteStore, StoreError, sha256_hex};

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountCredentialState {
    pub active: bool,
    pub credential_key: Option<String>,
    pub verified_credential_key: Option<String>,
    pub verified_token_digest: Option<String>,
    pub verified_until_ms: Option<i64>,
}

impl SqliteStore {
    pub fn prepare_account_credential(
        &mut self,
        account: &AccountId,
    ) -> Result<String, StoreError> {
        let key: String = self.conn.query_row(
            "INSERT INTO profile_accounts (id, provider, instance, active, credential_key)
             VALUES (?1, ?2, ?3, 0, lower(hex(randomblob(32))))
             ON CONFLICT (id) DO UPDATE
                 SET credential_key = coalesce(profile_accounts.credential_key, excluded.credential_key)
             RETURNING credential_key",
            params![account.to_string(), account.provider(), account.instance()],
            |row| row.get(0),
        )?;
        self.conn.execute(
            "DELETE FROM account_verifications WHERE account = ?1 AND credential_key <> ?2",
            params![account.to_string(), &key],
        )?;
        Ok(key)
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

    pub fn account_credential_state(
        &self,
        account: &AccountId,
    ) -> Result<Option<AccountCredentialState>, StoreError> {
        if self.schema_version()? < crate::migrations::ACCOUNT_VERIFICATIONS_SCHEMA_VERSION {
            return Ok(self
                .conn
                .query_row(
                    "SELECT active, credential_key FROM profile_accounts WHERE id = ?1",
                    [account.to_string()],
                    |row| {
                        Ok(AccountCredentialState {
                            active: row.get(0)?,
                            credential_key: row.get(1)?,
                            verified_credential_key: None,
                            verified_token_digest: None,
                            verified_until_ms: None,
                        })
                    },
                )
                .optional()?);
        }
        Ok(self
            .conn
            .query_row(
                "SELECT a.active, a.credential_key, v.credential_key, v.token_digest, v.verified_until_ms
                 FROM profile_accounts a
                 LEFT JOIN account_verifications v ON v.account = a.id
                 WHERE a.id = ?1",
                [account.to_string()],
                |row| {
                    Ok(AccountCredentialState {
                        active: row.get(0)?,
                        credential_key: row.get(1)?,
                        verified_credential_key: row.get(2)?,
                        verified_token_digest: row.get(3)?,
                        verified_until_ms: row.get(4)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn record_account_verification(
        &mut self,
        account: &AccountId,
        credential_key: &str,
        token_digest: &str,
        verified_until_ms: i64,
    ) -> Result<(), StoreError> {
        record_account_verification_conn(
            &self.conn,
            account,
            credential_key,
            token_digest,
            verified_until_ms,
        )
    }

    pub fn clear_account_verification(&mut self, account: &AccountId) -> Result<(), StoreError> {
        clear_account_verification_conn(&self.conn, account)
    }

    pub fn record_account_verification_at_path(
        path: impl AsRef<Path>,
        account: &AccountId,
        credential_key: &str,
        token_digest: &str,
        verified_until_ms: i64,
    ) -> Result<(), StoreError> {
        let conn = Self::open_transactional(path.as_ref())?;
        record_account_verification_conn(
            &conn,
            account,
            credential_key,
            token_digest,
            verified_until_ms,
        )
    }

    pub fn clear_account_verification_at_path(
        path: impl AsRef<Path>,
        account: &AccountId,
    ) -> Result<(), StoreError> {
        let conn = Self::open_transactional(path.as_ref())?;
        clear_account_verification_conn(&conn, account)
    }

    pub fn clear_account_credential(&mut self, account: &AccountId) -> Result<(), StoreError> {
        let id = account.to_string();
        self.conn.execute(
            "UPDATE profile_accounts SET credential_key = NULL WHERE id = ?1 AND active = 0",
            [&id],
        )?;
        self.conn.execute(
            "DELETE FROM account_verifications WHERE account = ?1",
            [&id],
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
        tx.execute(
            "DELETE FROM account_verifications WHERE account = ?1",
            [&id],
        )?;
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

fn record_account_verification_conn(
    conn: &rusqlite::Connection,
    account: &AccountId,
    credential_key: &str,
    token_digest: &str,
    verified_until_ms: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO account_verifications (account, credential_key, token_digest, verified_until_ms)
         SELECT id, ?2, ?3, ?4
         FROM profile_accounts
         WHERE id = ?1 AND active = 1 AND credential_key = ?2
         ON CONFLICT (account) DO UPDATE SET
             credential_key = excluded.credential_key,
             token_digest = excluded.token_digest,
             verified_until_ms = excluded.verified_until_ms",
        params![account.to_string(), credential_key, token_digest, verified_until_ms],
    )?;
    Ok(())
}

fn clear_account_verification_conn(
    conn: &rusqlite::Connection,
    account: &AccountId,
) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM account_verifications WHERE account = ?1",
        [account.to_string()],
    )?;
    Ok(())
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
        let mut store = SqliteStore::open_for_test(profile.database()).unwrap();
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
        drop(SqliteStore::open_for_test(profile.database()).unwrap());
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
        let mut store = SqliteStore::open_for_test(work.database()).unwrap();
        let mut other = SqliteStore::open_for_test(personal.database()).unwrap();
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
        let mut store = SqliteStore::open_for_test(work.database()).unwrap();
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
