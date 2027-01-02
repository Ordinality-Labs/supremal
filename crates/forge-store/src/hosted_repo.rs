//! Hosted repository lifecycle. The writer lock serializes SQLite and disk changes.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RECOVERY_WINDOW_MS, RepoLimits, RepoLookup, RepoRuleError, RepoState,
    RepoVisibility, can_access, canonical_key, check_repo_count_limit, check_repo_size_limit,
    validate_owner, validate_repo_name,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::git_data::sync_dir;
use crate::{BareGitDataStore, SqliteStore, StoreError};

#[derive(Debug)]
pub enum HostedRepoError {
    NotFound,
    NameTaken,
    InvalidState,
    RecoveryExpired,
    AmbiguousDeletedName,
    Rule(RepoRuleError),
    Store(StoreError),
}

impl fmt::Display for HostedRepoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(err) => err.fmt(f),
            Self::Store(err) => err.fmt(f),
            error => f.write_str(match error {
                Self::NotFound => "repository not found",
                Self::NameTaken => "repository name is already in use",
                Self::InvalidState => "repository is not in the required state",
                Self::RecoveryExpired => "repository recovery period has expired",
                Self::AmbiguousDeletedName => {
                    "multiple deleted repositories have this name; use the repository ID"
                }
                Self::Rule(_) | Self::Store(_) => unreachable!(),
            }),
        }
    }
}

impl std::error::Error for HostedRepoError {}

impl From<StoreError> for HostedRepoError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<rusqlite::Error> for HostedRepoError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

impl From<RepoRuleError> for HostedRepoError {
    fn from(err: RepoRuleError) -> Self {
        Self::Rule(err)
    }
}

type Result<T> = std::result::Result<T, HostedRepoError>;

pub struct NewHostedRepo<'a> {
    pub owner: &'a str,
    pub name: &'a str,
    pub visibility: RepoVisibility,
    pub description: &'a str,
}

pub enum RestoreTarget<'a> {
    Name { owner: &'a str, name: &'a str },
    Id(&'a HostedRepoId),
}

const COLUMNS: &str = "r.id, r.owner, r.name, r.canonical_name, r.visibility, r.state,
    r.description, r.size_bytes, r.created_at_ms, r.updated_at_ms, r.deleted_at_ms, r.purge_after_ms";

const RESERVED: &str = "('creating', 'active', 'archived', 'deleting')";

/// Maximum forward wall-clock step allowed from the persisted monotonic clock
/// watermark before `purge_expired_hosted_repos` defers expiry purges.
const MAX_CLOCK_JUMP_MS: i64 = RECOVERY_WINDOW_MS + 60 * 60 * 1000;

impl SqliteStore {
    pub fn create_hosted_repo(
        &mut self,
        actor: &str,
        input: NewHostedRepo<'_>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo> {
        self.create_hosted_repo_with_activation_hook(actor, input, limits, now, |_| Ok(()))
    }

    fn create_hosted_repo_with_activation_hook(
        &mut self,
        actor: &str,
        input: NewHostedRepo<'_>,
        limits: RepoLimits,
        now: i64,
        before_commit: impl FnOnce(&rusqlite::Transaction<'_>) -> std::result::Result<(), StoreError>,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        if !input.owner.eq_ignore_ascii_case(actor) {
            return Err(HostedRepoError::NotFound);
        }
        validate_owner(input.owner)?;
        validate_repo_name(input.name)?;
        let owner = canonical_key(input.owner);
        let name = canonical_key(input.name);
        ensure_available(&self.conn, &owner, &name)?;
        ensure_capacity(&self.conn, &owner, limits)?;
        let root = self.ensure_hosted_root()?;
        let id = HostedRepoId(self.conn.query_row(
            "SELECT lower(hex(randomblob(16)))",
            [],
            |row| row.get(0),
        )?);
        let path = root.join(format!("{}.git", id.0));
        if path.symlink_metadata().is_ok() {
            return Err(HostedRepoError::NameTaken);
        }
        self.conn.execute(
            "INSERT INTO hosted_repos (id, owner, owner_canonical, name, canonical_name,
                visibility, state, description, size_bytes, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'creating', ?7, 0, ?8, ?8)",
            params![
                id.0,
                input.owner,
                owner,
                input.name,
                name,
                input.visibility.as_str(),
                input.description,
                now
            ],
        )?;
        let initialized = (|| {
            BareGitDataStore::open(&path)?;
            let size = disk_size(&path)?;
            check_repo_size_limit(size, limits)?;
            Ok(size)
        })();
        let size = match initialized {
            Ok(size) => size,
            Err(error) => {
                let _ = self.remove_transitional_repo(&root, &id);
                return Err(error);
            }
        };
        let activated: Result<()> = (|| {
            let tx = self.conn.transaction()?;
            remove_redirect(&tx, &owner, &name)?;
            tx.execute(
                "UPDATE hosted_repos SET state = 'active', size_bytes = ?2 WHERE id = ?1",
                params![id.0, to_sql_size(size)?],
            )?;
            advance_clock_watermark(&tx, now)?;
            before_commit(&tx)?;
            tx.commit()?;
            Ok(())
        })();
        if let Err(error) = activated {
            let _ = self.remove_transitional_repo(&root, &id);
            return Err(error);
        }
        self.get_hosted_repo_by_id(actor, &id)
    }

    pub fn get_hosted_repo(&self, actor: &str, owner: &str, name: &str) -> Result<RepoLookup> {
        validate_owner(owner)?;
        validate_repo_name(name)?;
        self.lookup_hosted_repo(owner, name)?
            .filter(|lookup| can_access(&lookup.repo, actor))
            .ok_or(HostedRepoError::NotFound)
    }

    pub fn get_hosted_repo_by_id(&self, actor: &str, id: &HostedRepoId) -> Result<HostedRepo> {
        if self.schema_version()? < crate::migrations::HOSTED_REPOS_SCHEMA_VERSION {
            return Err(HostedRepoError::NotFound);
        }
        self.conn.query_row(
            &format!("SELECT {COLUMNS} FROM hosted_repos r WHERE id = ?1 AND state IN ('active', 'archived')"),
            [&id.0],
            read_repo,
        ).optional()?.filter(|repo| can_access(repo, actor)).ok_or(HostedRepoError::NotFound)
    }

    pub fn list_hosted_repos(&self, actor: &str, include_deleted: bool) -> Result<Vec<HostedRepo>> {
        if self.schema_version()? < crate::migrations::HOSTED_REPOS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut query = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM hosted_repos r
             WHERE (state IN ('active', 'archived') AND (visibility = 'public' OR owner_canonical = ?1))
                OR (?2 AND state = 'deleted' AND owner_canonical = ?1)
             ORDER BY owner_canonical, canonical_name, created_at_ms, id"
        ))?;
        Ok(query
            .query_map(params![canonical_key(actor), include_deleted], read_repo)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn rename_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        new_name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let repo = self.owned_hosted_repo(actor, owner, name)?;
        validate_repo_name(new_name)?;
        let owner = canonical_key(owner);
        let key = canonical_key(new_name);
        ensure_available(&self.conn, &owner, &key)?;
        let tx = self.conn.transaction()?;
        remove_redirect(&tx, &owner, &key)?;
        tx.execute(
            "UPDATE hosted_repos SET name = ?2, canonical_name = ?3, updated_at_ms = ?4 WHERE id = ?1",
            params![repo.id.0, new_name, key, now],
        )?;
        tx.execute(
            "INSERT INTO hosted_repo_redirects (owner_canonical, canonical_name, display_name, repo_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![owner, repo.canonical_name, repo.name, repo.id.0, now],
        )?;
        advance_clock_watermark(&tx, now)?;
        tx.commit()?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    pub fn archive_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.set_hosted_archive(actor, owner, name, now, true)
    }

    pub fn unarchive_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.set_hosted_archive(actor, owner, name, now, false)
    }

    pub fn delete_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let repo = self.owned_hosted_repo(actor, owner, name)?;
        let root = self.ensure_hosted_root()?;
        let marker = deletion_marker(&root, &repo.id)?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE hosted_repos SET restore_state = state, state = 'deleting',
             updated_at_ms = ?2, deleted_at_ms = ?2, purge_after_ms = ?3 WHERE id = ?1",
            params![repo.id.0, now, now.saturating_add(RECOVERY_WINDOW_MS)],
        )?;
        advance_clock_watermark(&tx, now)?;
        use std::io::Write;
        let mut file = fs::File::create(marker).map_err(StoreError::from)?;
        file.write_all(&now.to_le_bytes())
            .map_err(StoreError::from)?;
        file.sync_all().map_err(StoreError::from)?;
        sync_dir(&root).map_err(StoreError::from)?;
        tx.commit()?;
        self.finish_hosted_delete(&repo.id, now)?;
        self.read_deleted_repo(&repo.id)?
            .ok_or(HostedRepoError::NotFound)
    }

    pub fn restore_hosted_repo(
        &mut self,
        actor: &str,
        target: RestoreTarget<'_>,
        new_name: Option<&str>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let repo = match target {
            RestoreTarget::Id(id) => self
                .read_deleted_repo(id)?
                .filter(|repo| repo.owner.eq_ignore_ascii_case(actor))
                .ok_or(HostedRepoError::NotFound)?,
            RestoreTarget::Name { owner, name } => {
                if !owner.eq_ignore_ascii_case(actor) {
                    return Err(HostedRepoError::NotFound);
                }
                validate_owner(owner)?;
                validate_repo_name(name)?;
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT {COLUMNS} FROM hosted_repos r WHERE state = 'deleted'
                     AND owner_canonical = ?1 AND canonical_name = ?2 LIMIT 2"
                ))?;
                let mut rows = stmt.query(params![canonical_key(owner), canonical_key(name)])?;
                let repo = read_repo(rows.next()?.ok_or(HostedRepoError::NotFound)?)?;
                if rows.next()?.is_some() {
                    return Err(HostedRepoError::AmbiguousDeletedName);
                }
                repo
            }
        };
        if repo.purge_after_ms.is_none_or(|deadline| now > deadline) {
            return Err(HostedRepoError::RecoveryExpired);
        }
        let name = new_name.unwrap_or(&repo.name);
        validate_repo_name(name)?;
        let owner = canonical_key(&repo.owner);
        let key = canonical_key(name);
        ensure_available(&self.conn, &owner, &key)?;
        ensure_capacity(&self.conn, &owner, limits)?;
        let marker = deletion_marker(&self.hosted_root(), &repo.id)?;
        if marker.try_exists().map_err(StoreError::from)? && !self.owns_hosted_root()? {
            return Err(root_conflict().into());
        }
        let tx = self.conn.transaction()?;
        remove_redirect(&tx, &owner, &key)?;
        tx.execute(
            "UPDATE hosted_repos SET name = ?2, canonical_name = ?3, state = restore_state,
                updated_at_ms = ?4, deleted_at_ms = NULL, purge_after_ms = NULL WHERE id = ?1",
            params![repo.id.0, name, key, now],
        )?;
        advance_clock_watermark(&tx, now)?;
        tx.commit()?;
        remove_deletion_marker(&marker)?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    pub fn purge_expired_hosted_repos(&mut self, now: i64) -> Result<usize> {
        self.require_hosted_writer()?;
        if let Some(watermark) = read_clock_watermark(&self.conn)?
            && (now < watermark || now.saturating_sub(watermark) > MAX_CLOCK_JUMP_MS)
        {
            return Ok(0);
        }
        advance_clock_watermark(&self.conn, now)?;
        Ok(self.purge_expired(now)?)
    }

    fn purge_expired(&self, now: i64) -> std::result::Result<usize, StoreError> {
        let ids: Vec<_> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, deleted_at_ms FROM hosted_repos WHERE state = 'deleted' AND purge_after_ms < ?1",
            )?;
            stmt.query_map([now], |row| Ok((HostedRepoId(row.get(0)?), row.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        if !ids.is_empty() {
            let root = self.hosted_root();
            if root.try_exists()? && !self.owns_hosted_root()? {
                return Err(root_conflict());
            }
            for (id, deleted_at) in &ids {
                self.conn.execute(
                    "UPDATE hosted_repos SET state = 'purging' WHERE id = ?1",
                    [&id.0],
                )?;
                self.finish_hosted_purge(&root, id, *deleted_at)?;
            }
        }
        Ok(ids.len())
    }

    pub fn reconcile_hosted_repos(&mut self) -> std::result::Result<(), StoreError> {
        if self._writer_lock.is_none() {
            return Err(StoreError::InvalidInput(
                "hosted repositories require a writer".into(),
            ));
        }
        let rows: Vec<_> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, state, updated_at_ms, deleted_at_ms FROM hosted_repos
                    WHERE state IN ('creating', 'deleting', 'purging')",
            )?;
            stmt.query_map([], |row| {
                Ok((
                    HostedRepoId(row.get(0)?),
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        let root = self.hosted_root();
        let owned_root = self.owns_hosted_root()?;
        for (id, state, updated, deleted_at) in &rows {
            match state.as_str() {
                "deleting" => self.finish_hosted_delete(id, *updated)?,
                "purging" if owned_root || !root.try_exists()? => {
                    self.finish_hosted_purge(&root, id, *deleted_at)?
                }
                "creating" if owned_root || !root.try_exists()? => {
                    self.remove_transitional_repo(&root, id)?
                }
                "creating" | "purging" => return Err(root_conflict()),
                _ => (),
            }
        }
        Ok(())
    }

    pub fn measure_hosted_repo_size(
        &mut self,
        actor: &str,
        id: &HostedRepoId,
        limits: RepoLimits,
    ) -> Result<u64> {
        self.require_hosted_writer()?;
        let repo = self.get_hosted_repo_by_id(actor, id)?;
        if !repo.owner.eq_ignore_ascii_case(actor) {
            return Err(HostedRepoError::NotFound);
        }
        let size = disk_size(&repo_path(&self.ensure_hosted_root()?, id)?)?;
        self.conn.execute(
            "UPDATE hosted_repos SET size_bytes = ?2 WHERE id = ?1",
            params![id.0, to_sql_size(size)?],
        )?;
        check_repo_size_limit(size, limits)?;
        Ok(size)
    }

    fn lookup_hosted_repo(&self, owner: &str, name: &str) -> Result<Option<RepoLookup>> {
        if self.schema_version()? < crate::migrations::HOSTED_REPOS_SCHEMA_VERSION {
            return Ok(None);
        }
        let owner = canonical_key(owner);
        let name = canonical_key(name);
        Ok(self.conn.query_row(
            &format!("SELECT {COLUMNS}, NULL FROM hosted_repos r
                    WHERE r.owner_canonical = ?1 AND r.canonical_name = ?2 AND r.state IN ('active', 'archived')
                UNION ALL SELECT {COLUMNS}, d.display_name FROM hosted_repo_redirects d
                    JOIN hosted_repos r ON r.id = d.repo_id
                    WHERE d.owner_canonical = ?1 AND d.canonical_name = ?2 AND r.state IN ('active', 'archived')
                LIMIT 1"),
            [owner, name],
            |row| Ok(RepoLookup { repo: read_repo(row)?, redirected_from: row.get(12)? }),
        ).optional()?)
    }

    fn owned_hosted_repo(&self, actor: &str, owner: &str, name: &str) -> Result<HostedRepo> {
        if !actor.eq_ignore_ascii_case(owner) {
            return Err(HostedRepoError::NotFound);
        }
        Ok(self.get_hosted_repo(actor, owner, name)?.repo)
    }

    fn set_hosted_archive(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
        archive: bool,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let repo = self.owned_hosted_repo(actor, owner, name)?;
        let (expected, next) = if archive {
            (RepoState::Active, RepoState::Archived)
        } else {
            (RepoState::Archived, RepoState::Active)
        };
        if repo.state != expected {
            return Err(HostedRepoError::InvalidState);
        }
        self.conn.execute(
            "UPDATE hosted_repos SET state = ?2, updated_at_ms = ?3 WHERE id = ?1",
            params![repo.id.0, next.as_str(), now],
        )?;
        advance_clock_watermark(&self.conn, now)?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    fn read_deleted_repo(&self, id: &HostedRepoId) -> Result<Option<HostedRepo>> {
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM hosted_repos r WHERE id = ?1 AND state = 'deleted'"
                ),
                [&id.0],
                read_repo,
            )
            .optional()?)
    }

    fn finish_hosted_delete(
        &self,
        id: &HostedRepoId,
        now: i64,
    ) -> std::result::Result<(), StoreError> {
        self.conn.execute(
            "UPDATE hosted_repos SET state = 'deleted', deleted_at_ms = COALESCE(deleted_at_ms, ?2),
                purge_after_ms = COALESCE(purge_after_ms, COALESCE(deleted_at_ms, ?2) + ?3)
             WHERE id = ?1 AND state = 'deleting'",
            params![id.0, now, RECOVERY_WINDOW_MS],
        )?;
        Ok(())
    }

    fn hosted_root(&self) -> PathBuf {
        let name = self.path().file_name().unwrap_or_default();
        self.path()
            .with_file_name("hosted-repos")
            .join(crate::sha256_hex(name.as_encoded_bytes()))
    }

    fn owns_hosted_root(&self) -> std::result::Result<bool, StoreError> {
        let root = self.hosted_root();
        match self
            .path()
            .with_file_name("hosted-repos")
            .symlink_metadata()
        {
            Ok(meta) if !meta.is_dir() => return Err(root_conflict()),
            Ok(_) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        }
        match root.symlink_metadata() {
            Ok(meta) if !meta.is_dir() => return Err(root_conflict()),
            Ok(_) => (),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        let marker = root.join(".store");
        match fs::read(marker) {
            Ok(name) => Ok(self
                .path()
                .file_name()
                .is_some_and(|file| file.as_encoded_bytes() == name)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err.into()),
        }
    }

    fn ensure_hosted_root(&self) -> std::result::Result<PathBuf, StoreError> {
        use std::io::Write;

        let root = self.hosted_root();
        if self.owns_hosted_root()? {
            return Ok(root);
        }
        fs::create_dir_all(self.path().with_file_name("hosted-repos"))?;
        match fs::create_dir(&root) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
            Err(err) => return Err(err.into()),
        }
        let db_name = self.path().file_name().ok_or_else(root_conflict)?;
        if fs::read_dir(&root)?.next().transpose()?.is_some() {
            return Err(root_conflict());
        }
        let mut marker = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(root.join(".store"))?;
        marker.write_all(db_name.as_encoded_bytes())?;
        marker.sync_all()?;
        sync_dir(&root)?;
        Ok(root)
    }

    fn require_hosted_writer(&self) -> Result<()> {
        if self._writer_lock.is_none() {
            return Err(
                StoreError::InvalidInput("hosted repositories require a writer".into()).into(),
            );
        }
        Ok(())
    }

    fn remove_transitional_repo(
        &self,
        root: &Path,
        id: &HostedRepoId,
    ) -> std::result::Result<(), StoreError> {
        let path = repo_path(root, id)?;
        match fs::remove_dir_all(path) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        self.conn.execute(
            "DELETE FROM hosted_repos WHERE id = ?1 AND state IN ('creating', 'purging')",
            [&id.0],
        )?;
        Ok(())
    }

    fn finish_hosted_purge(
        &self,
        root: &Path,
        id: &HostedRepoId,
        deleted_at: Option<i64>,
    ) -> std::result::Result<(), StoreError> {
        let marker = deletion_marker(root, id)?;
        match fs::read(&marker) {
            Ok(bytes) if deleted_at.is_some_and(|time| bytes == time.to_le_bytes()) => {
                self.remove_transitional_repo(root, id)?;
                return remove_deletion_marker(&marker);
            }
            Ok(_) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let git_dir = repo_path(root, id)?;
                if !git_dir.try_exists()? {
                    self.conn.execute(
                        "DELETE FROM hosted_repos WHERE id = ?1 AND state = 'purging'",
                        [&id.0],
                    )?;
                    return Ok(());
                }
                // <id>.git still exists on disk without a matching deletion marker
                // (e.g., after restoring a repo and rolling back the database).
                // Preserve the git directory and drop only the stale 'purging' row.
            }
            Err(err) => return Err(err.into()),
        }
        self.conn.execute(
            "DELETE FROM hosted_repos WHERE id = ?1 AND state = 'purging'",
            [&id.0],
        )?;
        Ok(())
    }
}

fn read_clock_watermark(conn: &Connection) -> std::result::Result<Option<i64>, StoreError> {
    if let Some(watermark) = conn
        .query_row(
            "SELECT watermark_ms FROM hosted_repo_clock WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()?
    {
        return Ok(Some(watermark));
    }
    let fallback: Option<i64> = conn.query_row(
        "SELECT MAX(COALESCE(deleted_at_ms, updated_at_ms)) FROM hosted_repos",
        [],
        |row| row.get(0),
    )?;
    Ok(fallback)
}

fn advance_clock_watermark(conn: &Connection, now: i64) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO hosted_repo_clock (singleton, watermark_ms)
         VALUES (1, ?1)
         ON CONFLICT(singleton) DO UPDATE SET watermark_ms = MAX(watermark_ms, excluded.watermark_ms)",
        [now],
    )?;
    Ok(())
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for hosted repository expiry tests"
)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

fn root_conflict() -> StoreError {
    StoreError::InvalidInput("hosted-repos directory is not managed by this database".into())
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn repo_path(root: &Path, id: &HostedRepoId) -> std::result::Result<PathBuf, StoreError> {
    if !valid_id(&id.0) {
        return Err(StoreError::InvalidInput(
            "invalid hosted repository ID".into(),
        ));
    }
    Ok(root.join(format!("{}.git", id.0)))
}

fn deletion_marker(root: &Path, id: &HostedRepoId) -> std::result::Result<PathBuf, StoreError> {
    Ok(repo_path(root, id)?.with_extension("deleted"))
}

fn remove_deletion_marker(marker: &Path) -> std::result::Result<(), StoreError> {
    match fs::remove_file(marker) {
        Ok(()) => {
            if let Some(parent) = marker.parent() {
                sync_dir(parent)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn disk_size(path: &Path) -> std::result::Result<u64, StoreError> {
    let metadata = path.symlink_metadata()?;
    if !metadata.is_dir() {
        return Err(StoreError::InvalidInput(
            "hosted repository must be a directory".into(),
        ));
    }
    let mut directories = vec![path.to_owned()];
    let mut size = 0_u64;
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let metadata = entry.path().symlink_metadata()?;
            if metadata.is_dir() {
                directories.push(entry.path());
            } else if metadata.is_file() {
                size = size.saturating_add(metadata.len());
            }
        }
    }
    Ok(size)
}

fn to_sql_size(size: u64) -> std::result::Result<i64, StoreError> {
    i64::try_from(size)
        .map_err(|_| StoreError::InvalidInput("repository size exceeds the storage range".into()))
}

fn ensure_available(conn: &Connection, owner: &str, key: &str) -> Result<()> {
    let exists: bool = conn.query_row(
        &format!(
            "SELECT EXISTS (SELECT 1 FROM hosted_repos WHERE owner_canonical = ?1
                  AND canonical_name = ?2 AND state IN {RESERVED})"
        ),
        [owner, key],
        |row| row.get(0),
    )?;
    if exists {
        return Err(HostedRepoError::NameTaken);
    }
    Ok(())
}

fn ensure_capacity(conn: &Connection, owner: &str, limits: RepoLimits) -> Result<()> {
    let count: i64 = conn.query_row(
        &format!(
            "SELECT COUNT(*) FROM hosted_repos WHERE owner_canonical = ?1 AND state IN {RESERVED}"
        ),
        [owner],
        |row| row.get(0),
    )?;
    Ok(check_repo_count_limit(
        usize::try_from(count).unwrap_or(usize::MAX),
        limits,
    )?)
}

fn remove_redirect(conn: &Connection, owner: &str, key: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM hosted_repo_redirects WHERE owner_canonical = ?1 AND canonical_name = ?2",
        [owner, key],
    )?;
    Ok(())
}

fn read_repo(row: &Row<'_>) -> rusqlite::Result<HostedRepo> {
    let visibility = match row.get_ref(4)?.as_str()? {
        "private" => RepoVisibility::Private,
        "public" => RepoVisibility::Public,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let state = match row.get_ref(5)?.as_str()? {
        "creating" => RepoState::Creating,
        "active" => RepoState::Active,
        "archived" => RepoState::Archived,
        "deleting" => RepoState::Deleting,
        "deleted" => RepoState::Deleted,
        "purging" => RepoState::Purging,
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(HostedRepo {
        id: HostedRepoId(row.get(0)?),
        owner: row.get(1)?,
        name: row.get(2)?,
        canonical_name: row.get(3)?,
        visibility,
        state,
        description: row.get(6)?,
        size_bytes: u64::try_from(row.get::<_, i64>(7)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        created_at_ms: row.get(8)?,
        updated_at_ms: row.get(9)?,
        deleted_at_ms: row.get(10)?,
        purge_after_ms: row.get(11)?,
    })
}

#[cfg(test)]
mod tests {
    use forge_core::hosted_repo::RepoState;

    use super::*;
    use crate::roles::{GitDataStore, GitObjectKind};
    use crate::tests::{cleanup, temp_db};

    fn create(store: &mut SqliteStore, name: &str, limits: RepoLimits) -> Result<HostedRepo> {
        store.create_hosted_repo(
            "Alice",
            NewHostedRepo {
                owner: "Alice",
                name,
                visibility: RepoVisibility::default(),
                description: "settings",
            },
            limits,
            10,
        )
    }

    #[test]
    fn redirects_are_private_and_released_only_on_successful_reuse() {
        let db = temp_db("hosted-redirect");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        assert!(store.list_hosted_repos("Alice", true).unwrap().is_empty());
        let repo = create(&mut store, "Alpha", limits).unwrap();
        assert!(matches!(
            create(&mut store, "alpha", limits),
            Err(HostedRepoError::NameTaken)
        ));
        assert!(matches!(
            store.rename_hosted_repo("Alice", "Alice", "Alpha", "alpha", 20),
            Err(HostedRepoError::NameTaken)
        ));
        let renamed = store
            .rename_hosted_repo("Alice", "alice", "Alpha", "Beta", 20)
            .unwrap();
        assert_eq!(repo.id, renamed.id);
        for name in ["Alpha", "Beta", "missing"] {
            assert!(matches!(
                store.get_hosted_repo("Bob", "Alice", name),
                Err(HostedRepoError::NotFound)
            ));
        }
        assert!(matches!(
            store.get_hosted_repo_by_id("Bob", &repo.id),
            Err(HostedRepoError::NotFound)
        ));
        assert!(store.list_hosted_repos("Bob", true).unwrap().is_empty());
        assert_eq!(
            store
                .get_hosted_repo("Alice", "Alice", "alpha")
                .unwrap()
                .redirected_from
                .as_deref(),
            Some("Alpha")
        );
        assert!(
            create(
                &mut store,
                "Alpha",
                RepoLimits {
                    max_repo_bytes: 0,
                    ..limits
                }
            )
            .is_err()
        );
        assert_eq!(
            store
                .get_hosted_repo("Alice", "Alice", "Alpha")
                .unwrap()
                .repo
                .id,
            repo.id
        );
        let reused = create(&mut store, "alpha", limits).unwrap();
        assert_ne!(reused.id, repo.id);
        assert_eq!(
            store.get_hosted_repo("Alice", "Alice", "Alpha").unwrap(),
            RepoLookup {
                repo: reused,
                redirected_from: None
            }
        );
        assert!(repo_path(&store.hosted_root(), &repo.id).unwrap().is_dir());
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn restore_keeps_git_history_settings_and_archive_state() {
        let db = temp_db("hosted-restore");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let repo = create(&mut store, "Alpha", limits).unwrap();
        let path = repo_path(&store.hosted_root(), &repo.id).unwrap();
        let data = BareGitDataStore::open(&path).unwrap();
        let tree = data.write_object(GitObjectKind::Tree, b"").unwrap();
        let commit = data.write_object(GitObjectKind::Commit, format!(
            "tree {tree}\nauthor Tester <test@example.invalid> 1 +0000\ncommitter Tester <test@example.invalid> 1 +0000\n\nHistory\n"
        ).as_bytes()).unwrap();
        data.update_ref_if_expected("refs/heads/main", None, &commit)
            .unwrap();
        store
            .archive_hosted_repo("Alice", "Alice", "Alpha", 15)
            .unwrap();
        let deleted = store
            .delete_hosted_repo("Alice", "Alice", "Alpha", 20)
            .unwrap();
        assert_eq!(deleted.state, RepoState::Deleted);
        assert!(store.list_hosted_repos("Bob", true).unwrap().is_empty());
        assert!(store.list_hosted_repos("Alice", false).unwrap().is_empty());
        assert_eq!(store.list_hosted_repos("Alice", true).unwrap(), [deleted]);
        create(&mut store, "Alpha", limits).unwrap();
        let deadline = 20 + RECOVERY_WINDOW_MS;
        let target = || RestoreTarget::Id(&repo.id);
        assert!(matches!(
            store.restore_hosted_repo("Bob", target(), None, limits, deadline),
            Err(HostedRepoError::NotFound)
        ));
        assert!(matches!(
            store.restore_hosted_repo("Alice", target(), None, limits, deadline),
            Err(HostedRepoError::NameTaken)
        ));
        assert!(matches!(
            store.restore_hosted_repo(
                "Alice",
                target(),
                Some("Recovered"),
                RepoLimits {
                    max_repos: 1,
                    ..limits
                },
                deadline
            ),
            Err(HostedRepoError::Rule(RepoRuleError::CountLimit))
        ));
        assert_eq!(store.purge_expired_hosted_repos(deadline).unwrap(), 0);
        let restored = store
            .restore_hosted_repo("Alice", target(), Some("Recovered"), limits, deadline)
            .unwrap();
        assert_eq!(restored.id, repo.id);
        assert_eq!(restored.created_at_ms, repo.created_at_ms);
        assert_eq!(restored.description, repo.description);
        assert_eq!(restored.visibility, RepoVisibility::Private);
        assert_eq!(restored.state, RepoState::Archived);
        assert_eq!(
            data.read_ref("refs/heads/main").unwrap().as_deref(),
            Some(commit.as_str())
        );
        assert_eq!(
            data.read_object(&commit).unwrap().kind,
            GitObjectKind::Commit
        );
        store
            .delete_hosted_repo("Alice", "Alice", "Recovered", deadline)
            .unwrap();
        let expired = deadline + RECOVERY_WINDOW_MS + 1;
        assert!(matches!(
            store.restore_hosted_repo("Alice", target(), None, limits, expired),
            Err(HostedRepoError::RecoveryExpired)
        ));
        assert_eq!(store.purge_expired_hosted_repos(expired).unwrap(), 1);
        assert!(!path.exists());
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn startup_resolves_interrupted_lifecycles_and_preserves_unknown_directories() {
        let db = temp_db("hosted-reconcile");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let creating = create(&mut store, "Creating", limits).unwrap();
        let deleting = create(&mut store, "Deleting", limits).unwrap();
        let purging = create(&mut store, "Purging", limits).unwrap();
        let root = store.hosted_root();
        let partial = repo_path(&root, &creating.id).unwrap();
        fs::remove_file(partial.join("HEAD")).unwrap();
        let orphan = root.join(format!("{}.git", "0".repeat(32)));
        fs::create_dir(&orphan).unwrap();
        let now = now_ms();
        store
            .delete_hosted_repo("Alice", "Alice", "Purging", now)
            .unwrap();
        for (repo, state) in [
            (&creating, "creating"),
            (&deleting, "deleting"),
            (&purging, "purging"),
        ] {
            store
                .conn
                .execute(
                    "UPDATE hosted_repos SET state = ?2, updated_at_ms = ?3 WHERE id = ?1",
                    params![repo.id.0, state, now],
                )
                .unwrap();
        }
        drop(store);
        let store = SqliteStore::open_for_test(&db).unwrap();
        assert!(!partial.exists());
        assert!(orphan.is_dir());
        assert!(!repo_path(&root, &purging.id).unwrap().exists());
        assert!(
            repo_path(&root, &deleting.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        let remaining = store.list_hosted_repos("Alice", true).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, deleting.id);
        assert_eq!(remaining[0].state, RepoState::Deleted);
        assert_eq!(remaining[0].purge_after_ms, Some(now + RECOVERY_WINDOW_MS));
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn rolling_back_a_deletion_does_not_purge_restored_git_data() {
        let db = temp_db("hosted-restored-rollback");
        let backup = db.with_extension("deleted.db");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let repo = create(&mut store, "Restored", limits).unwrap();
        let root = store.hosted_root();
        let marker = deletion_marker(&root, &repo.id).unwrap();
        let path = repo_path(&root, &repo.id).unwrap();
        let now = now_ms();
        store
            .delete_hosted_repo("Alice", "Alice", "Restored", now)
            .unwrap();
        assert!(marker.is_file());
        drop(store);
        fs::copy(&db, &backup).unwrap();

        let mut store = SqliteStore::open_for_test(&db).unwrap();
        store
            .restore_hosted_repo("Alice", RestoreTarget::Id(&repo.id), None, limits, now)
            .unwrap();
        assert!(!marker.exists());
        drop(store);
        fs::copy(&backup, &db).unwrap();

        let mut store = SqliteStore::open_for_test(&db).unwrap();
        assert_eq!(
            store
                .purge_expired_hosted_repos(now + RECOVERY_WINDOW_MS + 1)
                .unwrap(),
            1
        );
        assert!(path.join("HEAD").is_file());
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn restoring_an_older_database_preserves_newer_git_data() {
        let db = temp_db("hosted-rollback");
        let backup = db.with_extension("pre-create.db");
        drop(SqliteStore::open_for_test(&db).unwrap());
        fs::copy(&db, &backup).unwrap();

        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let repo = create(&mut store, "Newer", RepoLimits::default()).unwrap();
        let path = repo_path(&store.hosted_root(), &repo.id).unwrap();
        drop(store);

        fs::copy(&backup, &db).unwrap();
        let store = SqliteStore::open_for_test(&db).unwrap();
        assert!(store.list_hosted_repos("Alice", true).unwrap().is_empty());
        assert!(path.join("HEAD").is_file());
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn sibling_databases_can_host_repositories_independently() {
        let db = temp_db("hosted-siblings");
        let sibling = db.with_extension("sqlite");
        let mut first = SqliteStore::open_for_test(&db).unwrap();
        let mut second = SqliteStore::open_for_test(&sibling).unwrap();
        let limits = RepoLimits::default();
        let first_repo = create(&mut first, "Alpha", limits).unwrap();
        let second_repo = create(&mut second, "Alpha", limits).unwrap();
        let first_root = first.hosted_root();
        let second_root = second.hosted_root();
        assert_ne!(first_root, second_root);
        assert!(
            repo_path(&first_root, &first_repo.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        assert!(
            repo_path(&second_root, &second_repo.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        assert_eq!(
            first.list_hosted_repos("Alice", false).unwrap(),
            [first_repo]
        );
        assert_eq!(
            second.list_hosted_repos("Alice", false).unwrap(),
            [second_repo]
        );
        drop((first, second));
        cleanup(&db);
    }

    #[test]
    fn startup_purges_expired_repositories_but_keeps_recoverable_ones() {
        let db = temp_db("hosted-expiry");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let now = now_ms();
        let expired = create(&mut store, "Expired", limits).unwrap();
        let recoverable = create(&mut store, "Recoverable", limits).unwrap();
        let root = store.hosted_root();
        store
            .delete_hosted_repo("Alice", "Alice", "Expired", now - RECOVERY_WINDOW_MS - 1)
            .unwrap();
        let kept = store
            .delete_hosted_repo("Alice", "Alice", "Recoverable", now)
            .unwrap();
        drop(store);

        // Opening the store does not purge expired repositories on startup.
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        assert!(
            repo_path(&root, &expired.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        assert_eq!(store.list_hosted_repos("Alice", true).unwrap().len(), 2);

        // Explicit maintenance purge removes expired repositories and keeps recoverable ones.
        assert_eq!(store.purge_expired_hosted_repos(now).unwrap(), 1);
        assert!(!repo_path(&root, &expired.id).unwrap().exists());
        assert!(
            repo_path(&root, &recoverable.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        assert_eq!(store.list_hosted_repos("Alice", true).unwrap(), [kept]);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn finish_hosted_purge_handles_missing_marker_with_and_without_git_dir() {
        let db = temp_db("hosted-missing-marker");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let absent_git = create(&mut store, "AbsentGit", limits).unwrap();
        let present_git = create(&mut store, "PresentGit", limits).unwrap();
        let root = store.hosted_root();
        let now = now_ms();

        store
            .delete_hosted_repo("Alice", "Alice", "AbsentGit", now)
            .unwrap();
        store
            .delete_hosted_repo("Alice", "Alice", "PresentGit", now)
            .unwrap();

        // Case 1: marker and .git directory are both absent; 'purging' row is deleted immediately.
        let absent_marker = deletion_marker(&root, &absent_git.id).unwrap();
        let absent_path = repo_path(&root, &absent_git.id).unwrap();
        assert!(absent_marker.is_file());
        fs::remove_file(&absent_marker).unwrap();
        fs::remove_dir_all(&absent_path).unwrap();
        store
            .conn
            .execute(
                "UPDATE hosted_repos SET state = 'purging' WHERE id = ?1",
                [&absent_git.id.0],
            )
            .unwrap();
        store
            .finish_hosted_purge(&root, &absent_git.id, Some(now))
            .unwrap();
        let absent_count: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM hosted_repos WHERE id = ?1",
                [&absent_git.id.0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(absent_count, 0);

        // Case 2: marker is absent but .git still exists (e.g., restored repo + DB rollback);
        // .git data is preserved on disk while the stale 'purging' row is dropped.
        let present_marker = deletion_marker(&root, &present_git.id).unwrap();
        let present_path = repo_path(&root, &present_git.id).unwrap();
        assert!(present_marker.is_file());
        fs::remove_file(&present_marker).unwrap();
        store
            .conn
            .execute(
                "UPDATE hosted_repos SET state = 'purging' WHERE id = ?1",
                [&present_git.id.0],
            )
            .unwrap();
        store
            .finish_hosted_purge(&root, &present_git.id, Some(now))
            .unwrap();
        assert!(present_path.join("HEAD").is_file());
        let present_count: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM hosted_repos WHERE id = ?1",
                [&present_git.id.0],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(present_count, 0);

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn create_commit_disk_full_cleans_up_git_dir_and_preserves_disk_full_error() {
        let db = temp_db("hosted-create-diskfull");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();

        // Case 1: activation commit fails with DiskFull, cleanup removes .git and 'creating' row.
        let err = store
            .create_hosted_repo_with_activation_hook(
                "Alice",
                NewHostedRepo {
                    owner: "Alice",
                    name: "Alpha",
                    visibility: RepoVisibility::default(),
                    description: "first",
                },
                limits,
                10,
                |_| {
                    Err(StoreError::DiskFull {
                        message: "simulated commit full disk".into(),
                    })
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, HostedRepoError::Store(StoreError::DiskFull { .. })),
            "expected DiskFull, got {err:?}"
        );
        let root = store.hosted_root();
        let git_dirs: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().ends_with(".git"))
            .collect();
        assert!(git_dirs.is_empty(), "orphaned .git dirs left: {git_dirs:?}");
        // Name is immediately reusable because cleanup DELETE succeeded.
        create(&mut store, "Alpha", limits).unwrap();

        // Case 2: activation commit fails with DiskFull AND cleanup DELETE also fails;
        // .git is still removed and the original DiskFull error is preserved.
        store
            .conn
            .execute_batch(
                "CREATE TRIGGER fail_creating_delete
                 BEFORE DELETE ON hosted_repos
                 WHEN OLD.state = 'creating'
                 BEGIN
                     SELECT RAISE(ABORT, 'simulated cleanup write failure');
                 END;",
            )
            .unwrap();
        let err = store
            .create_hosted_repo_with_activation_hook(
                "Alice",
                NewHostedRepo {
                    owner: "Alice",
                    name: "Beta",
                    visibility: RepoVisibility::default(),
                    description: "second",
                },
                limits,
                20,
                |_| {
                    Err(StoreError::DiskFull {
                        message: "simulated commit full disk".into(),
                    })
                },
            )
            .unwrap_err();
        assert!(
            matches!(err, HostedRepoError::Store(StoreError::DiskFull { .. })),
            "expected original DiskFull error, got {err:?}"
        );
        let beta_id: String = store
            .conn
            .query_row(
                "SELECT id FROM hosted_repos WHERE canonical_name = 'beta' AND state = 'creating'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!repo_path(&root, &HostedRepoId(beta_id)).unwrap().exists());

        // Once disk space returns (trigger dropped), reconcile releases the reserved name.
        store
            .conn
            .execute_batch("DROP TRIGGER fail_creating_delete;")
            .unwrap();
        store.reconcile_hosted_repos().unwrap();
        create(&mut store, "Beta", limits).unwrap();

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn open_succeeds_when_transitional_recovery_hits_disk_full() {
        let db = temp_db("hosted-open-diskfull");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let deleting = create(&mut store, "Deleting", limits).unwrap();
        let expired = create(&mut store, "Expired", limits).unwrap();
        let now = now_ms();
        store
            .delete_hosted_repo("Alice", "Alice", "Expired", now - RECOVERY_WINDOW_MS - 1)
            .unwrap();
        store
            .conn
            .execute(
                "UPDATE hosted_repos SET state = 'deleting', updated_at_ms = ?2 WHERE id = ?1",
                params![deleting.id.0, now],
            )
            .unwrap();
        // Force any UPDATE on hosted_repos to allocate pages so max_page_count triggers SQLITE_FULL.
        store
            .conn
            .execute_batch(
                "CREATE TABLE disk_full_pad (blob_data BLOB);
                 CREATE TRIGGER pad_on_hosted_update
                 AFTER UPDATE ON hosted_repos
                 BEGIN
                     INSERT INTO disk_full_pad VALUES (zeroblob(262144));
                 END;",
            )
            .unwrap();
        let pages: i64 = store
            .conn
            .query_row("PRAGMA page_count", [], |row| row.get(0))
            .unwrap();
        drop(store);

        // Writer open succeeds even though transitional recovery hits StoreError::DiskFull,
        // and expired repositories are not purged on open.
        let mut store = SqliteStore::open_for_test_with_reconcile_hook(&db, |conn| {
            conn.execute_batch(&format!("PRAGMA max_page_count = {pages};"))?;
            Ok(())
        })
        .unwrap();
        let err = store.reconcile_hosted_repos().unwrap_err();
        assert!(matches!(err, StoreError::DiskFull { .. }), "got {err:?}");
        assert!(
            repo_path(&store.hosted_root(), &expired.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn purge_expired_defers_on_forward_clock_jump_and_purges_after_recovery_window() {
        let db = temp_db("hosted-clock-watermark");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let repo = create(&mut store, "Clocked", limits).unwrap();
        let root = store.hosted_root();
        let path = repo_path(&root, &repo.id).unwrap();
        let t0 = 1_700_000_000_000_i64;
        store
            .delete_hosted_repo("Alice", "Alice", "Clocked", t0)
            .unwrap();

        // A sudden forward wall-clock jump beyond MAX_CLOCK_JUMP_MS defers purge.
        let jumped = t0 + MAX_CLOCK_JUMP_MS + 1;
        assert_eq!(store.purge_expired_hosted_repos(jumped).unwrap(), 0);
        assert!(path.join("HEAD").is_file());
        assert_eq!(store.list_hosted_repos("Alice", true).unwrap().len(), 1);

        // The watermark persists across store reopens, so reopening after a jump still defers.
        drop(store);
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        assert_eq!(store.purge_expired_hosted_repos(jumped).unwrap(), 0);
        assert!(path.join("HEAD").is_file());

        // Backward clock jump also defers and does not regress the watermark.
        assert_eq!(store.purge_expired_hosted_repos(t0 - 1_000).unwrap(), 0);
        assert!(path.join("HEAD").is_file());

        // Normal progression within bound advances the watermark and purges once RECOVERY_WINDOW_MS elapses.
        let halfway = t0 + RECOVERY_WINDOW_MS / 2;
        assert_eq!(store.purge_expired_hosted_repos(halfway).unwrap(), 0);
        assert!(path.join("HEAD").is_file());

        let expired = t0 + RECOVERY_WINDOW_MS + 1;
        assert_eq!(store.purge_expired_hosted_repos(expired).unwrap(), 1);
        assert!(!path.exists());
        assert!(store.list_hosted_repos("Alice", true).unwrap().is_empty());

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn limits_cover_creation_and_measured_growth() {
        let db = temp_db("hosted-limits");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits {
            max_repos: 1,
            ..RepoLimits::default()
        };
        let repo = create(&mut store, "Alpha", limits).unwrap();
        assert!(matches!(
            create(&mut store, "Beta", limits),
            Err(HostedRepoError::Rule(RepoRuleError::CountLimit))
        ));
        let root = store.hosted_root();
        let path = repo_path(&root, &repo.id).unwrap();
        fs::write(path.join("growth"), b"extra").unwrap();
        let limits = RepoLimits {
            max_repo_bytes: repo.size_bytes,
            ..limits
        };
        assert!(matches!(
            store.measure_hosted_repo_size("Alice", &repo.id, limits),
            Err(HostedRepoError::Rule(RepoRuleError::SizeLimit))
        ));
        assert_eq!(
            store
                .get_hosted_repo_by_id("Alice", &repo.id)
                .unwrap()
                .size_bytes,
            repo.size_bytes + 5
        );
        drop(store);
        cleanup(&db);
    }
}
