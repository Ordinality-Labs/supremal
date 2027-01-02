//! Hosted repository lifecycle. The writer lock serializes SQLite and disk changes.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, HostedRepoMember, RECOVERY_WINDOW_MS, RepoLimits, RepoLookup,
    RepoRuleError, RepoState, RepoVisibility, can_access_with_role, can_archive,
    can_change_visibility, can_edit_description, can_manage_members, can_owner_manage,
    canonical_key, check_repo_count_limit, check_repo_size_limit, effective_role, validate_owner,
    validate_repo_name,
};
use forge_core::write_policy::ActorRole;
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{BareGitDataStore, SqliteStore, StoreError};

#[derive(Debug)]
pub enum HostedRepoError {
    NotFound,
    Forbidden,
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
                Self::Forbidden => "insufficient repository permissions",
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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HostedRepoSettingsUpdate<'a> {
    pub description: Option<&'a str>,
    pub visibility: Option<RepoVisibility>,
}

pub enum RestoreTarget<'a> {
    Name { owner: &'a str, name: &'a str },
    Id(&'a HostedRepoId),
}

const COLUMNS: &str = "r.id, r.owner, r.name, r.canonical_name, r.visibility, r.state,
    r.description, r.size_bytes, r.created_at_ms, r.updated_at_ms, r.deleted_at_ms, r.purge_after_ms";

const RESERVED: &str = "('creating', 'active', 'archived', 'deleting')";

impl SqliteStore {
    pub fn create_hosted_repo(
        &mut self,
        actor: &str,
        input: NewHostedRepo<'_>,
        limits: RepoLimits,
        now: i64,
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
                self.remove_transitional_repo(&root, &id)?;
                return Err(error);
            }
        };
        let tx = self.conn.transaction()?;
        remove_redirect(&tx, &owner, &name)?;
        tx.execute(
            "UPDATE hosted_repos SET state = 'active', size_bytes = ?2 WHERE id = ?1",
            params![id.0, to_sql_size(size)?],
        )?;
        tx.commit()?;
        self.get_hosted_repo_by_id(actor, &id)
    }

    pub fn get_hosted_repo(&self, actor: &str, owner: &str, name: &str) -> Result<RepoLookup> {
        validate_owner(owner)?;
        validate_repo_name(name)?;
        let Some(lookup) = self.lookup_hosted_repo(owner, name)? else {
            return Err(HostedRepoError::NotFound);
        };
        if self.can_access_hosted_repo(&lookup.repo, actor)? {
            Ok(lookup)
        } else {
            Err(HostedRepoError::NotFound)
        }
    }

    pub fn get_hosted_repo_by_id(&self, actor: &str, id: &HostedRepoId) -> Result<HostedRepo> {
        if self.schema_version()? < crate::migrations::HOSTED_REPOS_SCHEMA_VERSION {
            return Err(HostedRepoError::NotFound);
        }
        let Some(repo) = self
            .conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM hosted_repos r WHERE id = ?1 AND state IN ('active', 'archived')"
                ),
                [&id.0],
                read_repo,
            )
            .optional()?
        else {
            return Err(HostedRepoError::NotFound);
        };
        if self.can_access_hosted_repo(&repo, actor)? {
            Ok(repo)
        } else {
            Err(HostedRepoError::NotFound)
        }
    }

    pub fn effective_hosted_repo_role(
        &self,
        repo: &HostedRepo,
        actor: &str,
    ) -> Result<Option<ActorRole>> {
        let member_role = self.member_role(&repo.id, actor)?;
        Ok(effective_role(repo, actor, member_role))
    }

    pub fn list_hosted_repos(&self, actor: &str, include_deleted: bool) -> Result<Vec<HostedRepo>> {
        let version = self.schema_version()?;
        if version < crate::migrations::HOSTED_REPOS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let sql = if version >= crate::migrations::HOSTED_REPO_MEMBERS_SCHEMA_VERSION {
            format!(
                "SELECT {COLUMNS} FROM hosted_repos r
                 WHERE (
                     r.state IN ('active', 'archived')
                     AND (
                         r.visibility = 'public'
                         OR r.owner_canonical = ?1
                         OR EXISTS (
                             SELECT 1 FROM hosted_repo_members m
                             WHERE m.repo_id = r.id AND m.actor_canonical = ?1
                         )
                     )
                 ) OR (
                     ?2 AND r.state = 'deleted'
                     AND (
                         r.owner_canonical = ?1
                         OR EXISTS (
                             SELECT 1 FROM hosted_repo_members m
                             WHERE m.repo_id = r.id AND m.actor_canonical = ?1 AND m.role = 'owner'
                         )
                     )
                 )
                 ORDER BY r.owner_canonical, r.canonical_name, r.created_at_ms, r.id"
            )
        } else {
            format!(
                "SELECT {COLUMNS} FROM hosted_repos r
                 WHERE (state IN ('active', 'archived') AND (visibility = 'public' OR owner_canonical = ?1))
                    OR (?2 AND state = 'deleted' AND owner_canonical = ?1)
                 ORDER BY owner_canonical, canonical_name, created_at_ms, id"
            )
        };
        let mut query = self.conn.prepare(&sql)?;
        Ok(query
            .query_map(params![canonical_key(actor), include_deleted], read_repo)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn update_hosted_repo_settings(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        update: HostedRepoSettingsUpdate<'_>,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        validate_owner(owner)?;
        validate_repo_name(name)?;
        let Some(lookup) = self.lookup_hosted_repo(owner, name)? else {
            if let Some(repo) = self.lookup_non_active_hosted_repo(owner, name)? {
                let role = self.effective_hosted_repo_role(&repo, actor)?;
                let allowed = if update.visibility.is_some() {
                    can_change_visibility(role)
                } else {
                    can_edit_description(role)
                };
                if allowed {
                    return Err(HostedRepoError::InvalidState);
                }
            }
            return Err(HostedRepoError::NotFound);
        };
        let repo = lookup.repo;
        let role = self.effective_hosted_repo_role(&repo, actor)?;
        if role.is_none() {
            return Err(HostedRepoError::NotFound);
        }
        if update.visibility.is_some() && !can_change_visibility(role) {
            return Err(HostedRepoError::Forbidden);
        }
        if !can_edit_description(role) {
            return Err(HostedRepoError::Forbidden);
        }
        let next_description = update.description.unwrap_or(&repo.description);
        let next_visibility = update.visibility.unwrap_or(repo.visibility);
        self.conn.execute(
            "UPDATE hosted_repos SET description = ?2, visibility = ?3, updated_at_ms = ?4 WHERE id = ?1",
            params![repo.id.0, next_description, next_visibility.as_str(), now],
        )?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    pub fn list_hosted_repo_members(
        &self,
        actor: &str,
        owner: &str,
        name: &str,
    ) -> Result<Vec<HostedRepoMember>> {
        let lookup = self.get_hosted_repo(actor, owner, name)?;
        if self.schema_version()? < crate::migrations::HOSTED_REPO_MEMBERS_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT repo_id, actor, role, added_at_ms, updated_at_ms
             FROM hosted_repo_members
             WHERE repo_id = ?1
             ORDER BY actor_canonical",
        )?;
        Ok(stmt
            .query_map([&lookup.repo.id.0], read_member)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn upsert_hosted_repo_member(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        member_actor: &str,
        role: ActorRole,
        now: i64,
    ) -> Result<HostedRepoMember> {
        self.require_hosted_writer()?;
        validate_owner(owner)?;
        validate_repo_name(name)?;
        validate_owner(member_actor)?;
        let repo = self.owner_repo_for_mutation(actor, owner, name)?;
        if member_actor.eq_ignore_ascii_case(&repo.owner) && role != ActorRole::Owner {
            return Err(HostedRepoError::Forbidden);
        }
        let member_key = canonical_key(member_actor);
        self.conn.execute(
            "INSERT INTO hosted_repo_members (repo_id, actor, actor_canonical, role, added_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)
             ON CONFLICT(repo_id, actor_canonical) DO UPDATE SET
                actor = excluded.actor,
                role = excluded.role,
                updated_at_ms = excluded.updated_at_ms",
            params![repo.id.0, member_actor, member_key, role.as_str(), now],
        )?;
        self.conn
            .query_row(
                "SELECT repo_id, actor, role, added_at_ms, updated_at_ms
                 FROM hosted_repo_members
                 WHERE repo_id = ?1 AND actor_canonical = ?2",
                params![repo.id.0, member_key],
                read_member,
            )
            .map_err(HostedRepoError::from)
    }

    pub fn remove_hosted_repo_member(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        member_actor: &str,
    ) -> Result<()> {
        self.require_hosted_writer()?;
        validate_owner(owner)?;
        validate_repo_name(name)?;
        validate_owner(member_actor)?;
        let repo = self.owner_repo_for_mutation(actor, owner, name)?;
        if member_actor.eq_ignore_ascii_case(&repo.owner) {
            return Err(HostedRepoError::Forbidden);
        }
        let removed = self.conn.execute(
            "DELETE FROM hosted_repo_members WHERE repo_id = ?1 AND actor_canonical = ?2",
            params![repo.id.0, canonical_key(member_actor)],
        )?;
        if removed == 0 {
            return Err(HostedRepoError::NotFound);
        }
        Ok(())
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
        let marker = deletion_marker(&self.ensure_hosted_root()?, &repo.id)?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE hosted_repos SET restore_state = state, state = 'deleting',
             updated_at_ms = ?2, deleted_at_ms = ?2, purge_after_ms = ?3 WHERE id = ?1",
            params![repo.id.0, now, now.saturating_add(RECOVERY_WINDOW_MS)],
        )?;
        use std::io::Write;
        let mut file = fs::File::create(marker).map_err(StoreError::from)?;
        file.write_all(&now.to_le_bytes())
            .map_err(StoreError::from)?;
        file.sync_all().map_err(StoreError::from)?;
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
            RestoreTarget::Id(id) => {
                let Some(repo) = self.read_deleted_repo(id)? else {
                    return Err(HostedRepoError::NotFound);
                };
                if !can_owner_manage(self.effective_hosted_repo_role(&repo, actor)?) {
                    return Err(HostedRepoError::NotFound);
                }
                repo
            }
            RestoreTarget::Name { owner, name } => {
                validate_owner(owner)?;
                validate_repo_name(name)?;
                let mut stmt = self.conn.prepare(&format!(
                    "SELECT {COLUMNS} FROM hosted_repos r WHERE state = 'deleted'
                     AND owner_canonical = ?1 AND canonical_name = ?2"
                ))?;
                let candidates: Vec<HostedRepo> = stmt
                    .query_map(
                        params![canonical_key(owner), canonical_key(name)],
                        read_repo,
                    )?
                    .collect::<rusqlite::Result<_>>()?;
                let mut owned = Vec::new();
                for candidate in candidates {
                    if can_owner_manage(self.effective_hosted_repo_role(&candidate, actor)?) {
                        owned.push(candidate);
                    }
                }
                match owned.len() {
                    0 => return Err(HostedRepoError::NotFound),
                    1 => owned.into_iter().next().unwrap(),
                    _ => return Err(HostedRepoError::AmbiguousDeletedName),
                }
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
        tx.commit()?;
        remove_deletion_marker(&marker)?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    pub fn purge_expired_hosted_repos(&mut self, now: i64) -> Result<usize> {
        self.require_hosted_writer()?;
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
        self.reconcile_hosted_repos_at(now_ms())
    }

    fn reconcile_hosted_repos_at(&mut self, now: i64) -> std::result::Result<(), StoreError> {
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
        self.purge_expired(now)?;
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
        let lookup = self.get_hosted_repo(actor, owner, name)?;
        let role = self.effective_hosted_repo_role(&lookup.repo, actor)?;
        if !can_owner_manage(role) {
            return Err(HostedRepoError::Forbidden);
        }
        Ok(lookup.repo)
    }

    fn owner_repo_for_mutation(&self, actor: &str, owner: &str, name: &str) -> Result<HostedRepo> {
        let Some(lookup) = self.lookup_hosted_repo(owner, name)? else {
            if let Some(repo) = self.lookup_non_active_hosted_repo(owner, name)?
                && can_manage_members(self.effective_hosted_repo_role(&repo, actor)?)
            {
                return Err(HostedRepoError::InvalidState);
            }
            return Err(HostedRepoError::NotFound);
        };
        let role = self.effective_hosted_repo_role(&lookup.repo, actor)?;
        if role.is_none() {
            return Err(HostedRepoError::NotFound);
        }
        if !can_manage_members(role) {
            return Err(HostedRepoError::Forbidden);
        }
        Ok(lookup.repo)
    }

    fn lookup_non_active_hosted_repo(&self, owner: &str, name: &str) -> Result<Option<HostedRepo>> {
        if self.schema_version()? < crate::migrations::HOSTED_REPOS_SCHEMA_VERSION {
            return Ok(None);
        }
        Ok(self
            .conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM hosted_repos r
                     WHERE r.owner_canonical = ?1 AND r.canonical_name = ?2
                       AND r.state IN ('creating', 'deleting', 'deleted', 'purging')
                     ORDER BY r.updated_at_ms DESC
                     LIMIT 1"
                ),
                params![canonical_key(owner), canonical_key(name)],
                read_repo,
            )
            .optional()?)
    }

    fn member_role(&self, repo_id: &HostedRepoId, actor: &str) -> Result<Option<ActorRole>> {
        if self.schema_version()? < crate::migrations::HOSTED_REPO_MEMBERS_SCHEMA_VERSION {
            return Ok(None);
        }
        let raw: Option<String> = self
            .conn
            .query_row(
                "SELECT role FROM hosted_repo_members WHERE repo_id = ?1 AND actor_canonical = ?2",
                params![repo_id.0, canonical_key(actor)],
                |row| row.get(0),
            )
            .optional()?;
        match raw {
            Some(value) => ActorRole::parse(&value)
                .map(Some)
                .ok_or_else(|| rusqlite::Error::InvalidQuery.into()),
            None => Ok(None),
        }
    }

    fn can_access_hosted_repo(&self, repo: &HostedRepo, actor: &str) -> Result<bool> {
        let member_role = self.member_role(&repo.id, actor)?;
        Ok(can_access_with_role(repo, actor, member_role))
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
        let lookup = self.get_hosted_repo(actor, owner, name)?;
        let role = self.effective_hosted_repo_role(&lookup.repo, actor)?;
        if !can_archive(role) {
            return Err(HostedRepoError::Forbidden);
        }
        let repo = lookup.repo;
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
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        self.conn.execute(
            "DELETE FROM hosted_repos WHERE id = ?1 AND state = 'purging'",
            [&id.0],
        )?;
        Ok(())
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for real hosted repository expiry"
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
        Ok(()) => Ok(()),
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

fn read_member(row: &Row<'_>) -> rusqlite::Result<HostedRepoMember> {
    let role = ActorRole::parse(row.get_ref(2)?.as_str()?).ok_or(rusqlite::Error::InvalidQuery)?;
    Ok(HostedRepoMember {
        repo_id: HostedRepoId(row.get(0)?),
        actor: row.get(1)?,
        role,
        added_at_ms: row.get(3)?,
        updated_at_ms: row.get(4)?,
    })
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

        let store = SqliteStore::open_for_test(&db).unwrap();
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

    #[test]
    fn settings_updates_and_role_based_collaborators() {
        let db = temp_db("hosted-settings-members");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let repo = create(&mut store, "Alpha", limits).unwrap();

        // Owner updates description and visibility
        let updated = store
            .update_hosted_repo_settings(
                "Alice",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: Some("Updated docs"),
                    visibility: Some(RepoVisibility::Public),
                },
                20,
            )
            .unwrap();
        assert_eq!(updated.description, "Updated docs");
        assert_eq!(updated.visibility, RepoVisibility::Public);

        // Toggle back to private
        let private = store
            .update_hosted_repo_settings(
                "Alice",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: None,
                    visibility: Some(RepoVisibility::Private),
                },
                25,
            )
            .unwrap();
        assert_eq!(private.visibility, RepoVisibility::Private);
        assert_eq!(private.description, "Updated docs");

        // Outsider cannot see or mutate private repo (NotFound)
        assert!(matches!(
            store.get_hosted_repo("Bob", "Alice", "Alpha"),
            Err(HostedRepoError::NotFound)
        ));
        assert!(matches!(
            store.update_hosted_repo_settings(
                "Bob",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: Some("nope"),
                    visibility: None,
                },
                30,
            ),
            Err(HostedRepoError::NotFound)
        ));

        // Add Bob as Reader, Carol as Maintainer, Dave as Owner
        let bob = store
            .upsert_hosted_repo_member("Alice", "Alice", "Alpha", "Bob", ActorRole::Reader, 30)
            .unwrap();
        assert_eq!(bob.role, ActorRole::Reader);
        store
            .upsert_hosted_repo_member(
                "Alice",
                "Alice",
                "Alpha",
                "Carol",
                ActorRole::Maintainer,
                31,
            )
            .unwrap();
        store
            .upsert_hosted_repo_member("Alice", "Alice", "Alpha", "Dave", ActorRole::Owner, 32)
            .unwrap();

        // Primary owner cannot be demoted or removed
        assert!(matches!(
            store.upsert_hosted_repo_member(
                "Dave",
                "Alice",
                "Alpha",
                "alice",
                ActorRole::Maintainer,
                33
            ),
            Err(HostedRepoError::Forbidden)
        ));
        assert!(matches!(
            store.remove_hosted_repo_member("Dave", "Alice", "Alpha", "alice"),
            Err(HostedRepoError::Forbidden)
        ));

        // Reader can read and list, cannot mutate
        assert_eq!(
            store
                .get_hosted_repo("Bob", "Alice", "Alpha")
                .unwrap()
                .repo
                .id,
            repo.id
        );
        assert_eq!(store.list_hosted_repos("Bob", false).unwrap().len(), 1);
        assert!(matches!(
            store.update_hosted_repo_settings(
                "Bob",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: Some("blocked"),
                    visibility: None,
                },
                35,
            ),
            Err(HostedRepoError::Forbidden)
        ));
        assert!(matches!(
            store.archive_hosted_repo("Bob", "Alice", "Alpha", 35),
            Err(HostedRepoError::Forbidden)
        ));

        // Maintainer can update description and archive/unarchive, cannot change visibility/delete/manage members
        let maintained = store
            .update_hosted_repo_settings(
                "Carol",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: Some("Maintainer note"),
                    visibility: None,
                },
                40,
            )
            .unwrap();
        assert_eq!(maintained.description, "Maintainer note");
        assert!(matches!(
            store.update_hosted_repo_settings(
                "Carol",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: None,
                    visibility: Some(RepoVisibility::Public),
                },
                41,
            ),
            Err(HostedRepoError::Forbidden)
        ));
        assert!(matches!(
            store.upsert_hosted_repo_member(
                "Carol",
                "Alice",
                "Alpha",
                "Eve",
                ActorRole::Reader,
                42
            ),
            Err(HostedRepoError::Forbidden)
        ));
        assert!(matches!(
            store.delete_hosted_repo("Carol", "Alice", "Alpha", 42),
            Err(HostedRepoError::Forbidden)
        ));
        assert_eq!(
            store
                .archive_hosted_repo("Carol", "Alice", "Alpha", 43)
                .unwrap()
                .state,
            RepoState::Archived
        );
        assert_eq!(
            store
                .unarchive_hosted_repo("Carol", "Alice", "Alpha", 44)
                .unwrap()
                .state,
            RepoState::Active
        );

        // Removing Bob revokes private read access
        store
            .remove_hosted_repo_member("Alice", "Alice", "Alpha", "Bob")
            .unwrap();
        assert!(matches!(
            store.get_hosted_repo("Bob", "Alice", "Alpha"),
            Err(HostedRepoError::NotFound)
        ));
        assert!(store.list_hosted_repos("Bob", false).unwrap().is_empty());

        // Deleted repo rejects settings updates with InvalidState for Owner/Maintainer
        store
            .delete_hosted_repo("Dave", "Alice", "Alpha", 50)
            .unwrap();
        assert!(matches!(
            store.update_hosted_repo_settings(
                "Alice",
                "Alice",
                "Alpha",
                HostedRepoSettingsUpdate {
                    description: Some("after delete"),
                    visibility: None,
                },
                51,
            ),
            Err(HostedRepoError::InvalidState)
        ));
        // Explicit Owner collaborator can list and restore deleted repo
        assert_eq!(store.list_hosted_repos("Dave", true).unwrap().len(), 1);
        assert!(store.list_hosted_repos("Carol", true).unwrap().is_empty());
        assert_eq!(
            store
                .restore_hosted_repo(
                    "Dave",
                    RestoreTarget::Name {
                        owner: "Alice",
                        name: "Alpha"
                    },
                    None,
                    limits,
                    55
                )
                .unwrap()
                .state,
            RepoState::Active
        );

        drop(store);
        cleanup(&db);
    }
}
