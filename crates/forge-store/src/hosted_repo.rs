//! Hosted repository lifecycle. The writer lock serializes SQLite and disk changes.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::action::{
    ActionActors, ActionClass, ActionKind, ActionState, ActorRole, Grant, validate_grant_create,
};
use forge_core::hosted_repo::{
    HostedRepo, HostedRepoId, RECOVERY_WINDOW_MS, RepoLimits, RepoLookup, RepoRuleError, RepoState,
    RepoVisibility, can_access, canonical_key, check_repo_count_limit, check_repo_size_limit,
    validate_owner, validate_repo_name,
};
use rusqlite::{Connection, OptionalExtension, Row, TransactionBehavior, params};

use crate::{
    BareGitDataStore, GrantRecord, NewActionLogEntry, SqliteStore, StoreError, insert_action_log,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedRepoContext {
    pub actors: ActionActors,
    pub grant_id: Option<String>,
}

impl HostedRepoContext {
    pub fn new(actors: ActionActors, grant_id: Option<String>) -> Self {
        Self { actors, grant_id }
    }

    pub fn system() -> Self {
        Self {
            actors: ActionActors {
                initiator: "system".to_owned(),
                agent: None,
                executor: "sup reconcile".to_owned(),
                account: "local".to_owned(),
            },
            grant_id: None,
        }
    }
}

#[derive(Debug)]
pub enum HostedRepoError {
    NotFound,
    NameTaken,
    InvalidState,
    RecoveryExpired,
    AmbiguousDeletedName,
    AutomationStopped,
    GrantRequired,
    InvalidIdentity,
    Rule(RepoRuleError),
    Store(StoreError),
}

impl HostedRepoError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::NameTaken => "name_taken",
            Self::InvalidState => "invalid_state",
            Self::RecoveryExpired => "recovery_expired",
            Self::AmbiguousDeletedName => "ambiguous_name",
            Self::AutomationStopped => "automation_stopped",
            Self::GrantRequired => "grant_required",
            Self::InvalidIdentity => "invalid_identity",
            Self::Rule(RepoRuleError::InvalidName) => "invalid_name",
            Self::Rule(RepoRuleError::CountLimit) => "count_limit",
            Self::Rule(RepoRuleError::SizeLimit) => "size_limit",
            Self::Store(_) => "store_error",
        }
    }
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
                Self::AutomationStopped => "automation is stopped",
                Self::GrantRequired => "no matching unexpired grant",
                Self::InvalidIdentity => "incomplete or invalid action identity",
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

impl SqliteStore {
    pub fn create_hosted_repo(
        &mut self,
        context: &HostedRepoContext,
        input: NewHostedRepo<'_>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let target = format!("{}/{}", input.owner, input.name);
        self.authorize_hosted_mutation(context, ActionKind::CreateHostedRepo, &target, now)?;
        let actor = context.actors.initiator.as_str();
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
        let entry = self.build_action_log_entry(
            context,
            ActionKind::CreateHostedRepo,
            ActionState::Confirmed,
            &target,
            format!("created hosted repository {target} (id={})", id.0),
            now,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if crate::automation::is_stopped(&tx, &self.path)? {
            drop(tx);
            self.remove_transitional_repo(&root, &id)?;
            self.record_refused(
                context,
                ActionKind::CreateHostedRepo,
                &target,
                "automation is stopped",
                now,
            )?;
            return Err(HostedRepoError::AutomationStopped);
        }
        remove_redirect(&tx, &owner, &name)?;
        tx.execute(
            "UPDATE hosted_repos SET state = 'active', size_bytes = ?2 WHERE id = ?1",
            params![id.0, to_sql_size(size)?],
        )?;
        insert_action_log(&tx, &entry)?;
        tx.commit()?;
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
        context: &HostedRepoContext,
        owner: &str,
        name: &str,
        new_name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let target = format!("{owner}/{name}");
        self.authorize_hosted_mutation(context, ActionKind::RenameHostedRepo, &target, now)?;
        let actor = context.actors.initiator.as_str();
        let repo = self.owned_hosted_repo(actor, owner, name)?;
        validate_repo_name(new_name)?;
        let owner = canonical_key(owner);
        let key = canonical_key(new_name);
        ensure_available(&self.conn, &owner, &key)?;
        let entry = self.build_action_log_entry(
            context,
            ActionKind::RenameHostedRepo,
            ActionState::Confirmed,
            &target,
            format!(
                "renamed hosted repository {}/{} to {new_name} (id={})",
                repo.owner, repo.name, repo.id.0
            ),
            now,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        insert_action_log(&tx, &entry)?;
        tx.commit()?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    pub fn archive_hosted_repo(
        &mut self,
        context: &HostedRepoContext,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.set_hosted_archive(context, owner, name, now, true)
    }

    pub fn unarchive_hosted_repo(
        &mut self,
        context: &HostedRepoContext,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.set_hosted_archive(context, owner, name, now, false)
    }

    pub fn delete_hosted_repo(
        &mut self,
        context: &HostedRepoContext,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let target = format!("{owner}/{name}");
        self.authorize_hosted_mutation(context, ActionKind::DeleteHostedRepo, &target, now)?;
        let actor = context.actors.initiator.as_str();
        let repo = self.owned_hosted_repo(actor, owner, name)?;
        let marker = deletion_marker(&self.ensure_hosted_root()?, &repo.id)?;
        let entry = self.build_action_log_entry(
            context,
            ActionKind::DeleteHostedRepo,
            ActionState::Confirmed,
            &target,
            format!(
                "deleted hosted repository {}/{} (id={})",
                repo.owner, repo.name, repo.id.0
            ),
            now,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        insert_action_log(&tx, &entry)?;
        tx.commit()?;
        self.finish_hosted_delete(&repo.id, now)?;
        self.read_deleted_repo(&repo.id)?
            .ok_or(HostedRepoError::NotFound)
    }

    pub fn restore_hosted_repo(
        &mut self,
        context: &HostedRepoContext,
        target: RestoreTarget<'_>,
        new_name: Option<&str>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let pre_target = match target {
            RestoreTarget::Name { owner, name } => format!("{owner}/{name}"),
            RestoreTarget::Id(id) => format!("id:{}", id.0),
        };
        self.validate_context_and_stop(context, ActionKind::RestoreHostedRepo, &pre_target, now)?;
        match target {
            RestoreTarget::Name { owner, name } => {
                let repo_target = format!("{owner}/{name}");
                self.validate_agent_grant(
                    context,
                    ActionKind::RestoreHostedRepo,
                    Some(&repo_target),
                    now,
                )?;
            }
            RestoreTarget::Id(_) => {
                self.validate_agent_grant(context, ActionKind::RestoreHostedRepo, None, now)?;
            }
        }
        let actor = context.actors.initiator.as_str();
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
        let resolved_target = format!("{}/{}", repo.owner, repo.name);
        if matches!(target, RestoreTarget::Id(_)) {
            self.validate_agent_grant(
                context,
                ActionKind::RestoreHostedRepo,
                Some(&resolved_target),
                now,
            )?;
        }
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
        let entry = self.build_action_log_entry(
            context,
            ActionKind::RestoreHostedRepo,
            ActionState::Confirmed,
            &resolved_target,
            format!(
                "restored hosted repository {resolved_target} as {name} (id={})",
                repo.id.0
            ),
            now,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        remove_redirect(&tx, &owner, &key)?;
        tx.execute(
            "UPDATE hosted_repos SET name = ?2, canonical_name = ?3, state = restore_state,
                updated_at_ms = ?4, deleted_at_ms = NULL, purge_after_ms = NULL WHERE id = ?1",
            params![repo.id.0, name, key, now],
        )?;
        insert_action_log(&tx, &entry)?;
        tx.commit()?;
        remove_deletion_marker(&marker)?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    pub fn purge_expired_hosted_repos(
        &mut self,
        context: &HostedRepoContext,
        now: i64,
    ) -> Result<usize> {
        self.require_hosted_writer()?;
        self.validate_context_and_stop(context, ActionKind::PurgeHostedRepo, "*", now)?;
        self.purge_expired_with_context(context, now)
    }

    fn purge_expired_with_context(
        &mut self,
        context: &HostedRepoContext,
        now: i64,
    ) -> Result<usize> {
        let expired: Vec<_> = {
            let mut stmt = self.conn.prepare(
                "SELECT id, owner, name, deleted_at_ms FROM hosted_repos WHERE state = 'deleted' AND purge_after_ms < ?1",
            )?;
            stmt.query_map([now], |row| {
                Ok((
                    HostedRepoId(row.get(0)?),
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<i64>>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<_>>()?
        };
        if context.actors.agent.is_some() {
            if expired.is_empty() {
                self.validate_agent_grant(context, ActionKind::PurgeHostedRepo, None, now)?;
            } else {
                for (_, owner, name, _) in &expired {
                    let target = format!("{owner}/{name}");
                    self.validate_agent_grant(
                        context,
                        ActionKind::PurgeHostedRepo,
                        Some(&target),
                        now,
                    )?;
                }
            }
        }
        if !expired.is_empty() {
            let root = self.hosted_root();
            if root.try_exists().map_err(StoreError::from)? && !self.owns_hosted_root()? {
                return Err(root_conflict().into());
            }
            for (id, owner, name, deleted_at) in &expired {
                let target = format!("{owner}/{name}");
                let entry = self.build_action_log_entry(
                    context,
                    ActionKind::PurgeHostedRepo,
                    ActionState::Confirmed,
                    &target,
                    format!("purged expired hosted repository {target} (id={})", id.0),
                    now,
                )?;
                self.conn.execute(
                    "UPDATE hosted_repos SET state = 'purging' WHERE id = ?1",
                    [&id.0],
                )?;
                self.finish_hosted_purge_with_log(&root, id, *deleted_at, Some(&entry))?;
            }
        }
        Ok(expired.len())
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
                    self.finish_hosted_purge_with_log(&root, id, *deleted_at, None)?;
                }
                "creating" if owned_root || !root.try_exists()? => {
                    self.remove_transitional_repo(&root, id)?
                }
                "creating" | "purging" => return Err(root_conflict()),
                _ => (),
            }
        }
        if !self.is_automation_stopped()? {
            let context = HostedRepoContext::system();
            self.purge_expired_with_context(&context, now)
                .map_err(|err| match err {
                    HostedRepoError::Store(store_err) => store_err,
                    other => StoreError::InvalidInput(other.to_string()),
                })?;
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
        context: &HostedRepoContext,
        owner: &str,
        name: &str,
        now: i64,
        archive: bool,
    ) -> Result<HostedRepo> {
        self.require_hosted_writer()?;
        let kind = if archive {
            ActionKind::ArchiveHostedRepo
        } else {
            ActionKind::UnarchiveHostedRepo
        };
        let target = format!("{owner}/{name}");
        self.authorize_hosted_mutation(context, kind, &target, now)?;
        let actor = context.actors.initiator.as_str();
        let repo = self.owned_hosted_repo(actor, owner, name)?;
        let (expected, next, verb) = if archive {
            (RepoState::Active, RepoState::Archived, "archived")
        } else {
            (RepoState::Archived, RepoState::Active, "unarchived")
        };
        if repo.state != expected {
            return Err(HostedRepoError::InvalidState);
        }
        let entry = self.build_action_log_entry(
            context,
            kind,
            ActionState::Confirmed,
            &target,
            format!(
                "{verb} hosted repository {}/{} (id={})",
                repo.owner, repo.name, repo.id.0
            ),
            now,
        )?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE hosted_repos SET state = ?2, updated_at_ms = ?3 WHERE id = ?1",
            params![repo.id.0, next.as_str(), now],
        )?;
        insert_action_log(&tx, &entry)?;
        tx.commit()?;
        self.get_hosted_repo_by_id(actor, &repo.id)
    }

    fn authorize_hosted_mutation(
        &self,
        context: &HostedRepoContext,
        kind: ActionKind,
        target_repo: &str,
        now: i64,
    ) -> Result<()> {
        self.validate_context_and_stop(context, kind, target_repo, now)?;
        self.validate_agent_grant(context, kind, Some(target_repo), now)
    }

    fn validate_context_and_stop(
        &self,
        context: &HostedRepoContext,
        kind: ActionKind,
        target: &str,
        now: i64,
    ) -> Result<()> {
        if context.actors.initiator.trim().is_empty()
            || context.actors.executor.trim().is_empty()
            || context.actors.account.trim().is_empty()
            || context
                .actors
                .agent
                .as_deref()
                .is_some_and(|agent| agent.trim().is_empty())
        {
            self.record_refused(
                context,
                kind,
                target,
                "incomplete or invalid action identity",
                now,
            )?;
            return Err(HostedRepoError::InvalidIdentity);
        }
        if self.is_automation_stopped()? {
            self.record_refused(context, kind, target, "automation is stopped", now)?;
            return Err(HostedRepoError::AutomationStopped);
        }
        Ok(())
    }

    fn validate_agent_grant(
        &self,
        context: &HostedRepoContext,
        kind: ActionKind,
        target_repo: Option<&str>,
        now: i64,
    ) -> Result<()> {
        if context.actors.agent.is_none() {
            return Ok(());
        }
        let target_label = target_repo.unwrap_or("*");
        let Some(grant_id) = context
            .grant_id
            .as_deref()
            .filter(|id| !id.trim().is_empty())
        else {
            self.record_refused(
                context,
                kind,
                target_label,
                "no matching unexpired grant",
                now,
            )?;
            return Err(HostedRepoError::GrantRequired);
        };
        let Some(record) = self.get_grant(grant_id)? else {
            self.record_refused(
                context,
                kind,
                target_label,
                "no matching unexpired grant",
                now,
            )?;
            return Err(HostedRepoError::GrantRequired);
        };
        let Some(grant) = parse_grant_record(record) else {
            self.record_refused(
                context,
                kind,
                target_label,
                "no matching unexpired grant",
                now,
            )?;
            return Err(HostedRepoError::GrantRequired);
        };
        let valid = validate_grant_create(&grant).is_ok()
            && grant.actor == context.actors.requesting_actor()
            && target_repo.is_none_or(|repo| grant.repository.eq_ignore_ascii_case(repo))
            && grant.max_class >= kind.class()
            && grant.kinds.contains(&kind)
            && grant.expires_at_ms > now;
        if !valid {
            self.record_refused(
                context,
                kind,
                target_label,
                "no matching unexpired grant",
                now,
            )?;
            return Err(HostedRepoError::GrantRequired);
        }
        let recent = self.count_hosted_grant_actions_since(
            &grant.id,
            now.saturating_sub(grant.rate_limit_window_ms),
        )?;
        if recent >= u64::from(grant.rate_limit_count) {
            self.record_refused(context, kind, target_label, "grant rate limit reached", now)?;
            return Err(HostedRepoError::GrantRequired);
        }
        Ok(())
    }

    fn count_hosted_grant_actions_since(&self, grant_id: &str, since_ms: i64) -> Result<u64> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT action_id)
               FROM action_log
              WHERE grant_id = ?1
                AND state IN ('sending', 'confirmed')
                AND created_at_ms > ?2",
            params![grant_id, since_ms],
            |row| row.get(0),
        )?;
        Ok(count.cast_unsigned())
    }

    fn build_action_log_entry(
        &self,
        context: &HostedRepoContext,
        kind: ActionKind,
        state: ActionState,
        target: &str,
        detail: String,
        now: i64,
    ) -> Result<NewActionLogEntry> {
        let action_id = format!("hosted-repo-{}", self.new_action_id()?);
        Ok(NewActionLogEntry {
            idempotency_key: format!("hosted_repo:{}:{}:{action_id}", kind.as_str(), target),
            action_id,
            event_kind: kind.as_str().to_owned(),
            state: state.as_str().to_owned(),
            initiator: context.actors.initiator.clone(),
            agent: context.actors.agent.clone(),
            executor: context.actors.executor.clone(),
            account: context.actors.account.clone(),
            grant_id: context.grant_id.clone(),
            detail,
            created_at_ms: now,
        })
    }

    fn record_refused(
        &self,
        context: &HostedRepoContext,
        kind: ActionKind,
        target: &str,
        reason: &str,
        now: i64,
    ) -> Result<()> {
        let entry = self.build_action_log_entry(
            context,
            kind,
            ActionState::Refused,
            target,
            format!("{target}: {reason}"),
            now,
        )?;
        insert_action_log(&self.conn, &entry)?;
        Ok(())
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

    fn finish_hosted_purge_with_log(
        &mut self,
        root: &Path,
        id: &HostedRepoId,
        deleted_at: Option<i64>,
        entry: Option<&NewActionLogEntry>,
    ) -> std::result::Result<(), StoreError> {
        let marker = deletion_marker(root, id)?;
        match fs::read(&marker) {
            Ok(bytes) if deleted_at.is_some_and(|time| bytes == time.to_le_bytes()) => {
                let path = repo_path(root, id)?;
                match fs::remove_dir_all(path) {
                    Ok(()) => (),
                    Err(err) if err.kind() == io::ErrorKind::NotFound => (),
                    Err(err) => return Err(err.into()),
                }
                let tx = self
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)?;
                tx.execute(
                    "DELETE FROM hosted_repos WHERE id = ?1 AND state IN ('creating', 'purging')",
                    [&id.0],
                )?;
                if let Some(entry) = entry {
                    insert_action_log(&tx, entry)?;
                }
                tx.commit()?;
                return remove_deletion_marker(&marker);
            }
            Ok(_) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM hosted_repos WHERE id = ?1 AND state = 'purging'",
            [&id.0],
        )?;
        if let Some(entry) = entry {
            insert_action_log(&tx, entry)?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn parse_grant_record(record: GrantRecord) -> Option<Grant> {
    Some(Grant {
        id: record.id,
        actor: record.actor,
        repository: record.repository,
        max_class: ActionClass::parse(&record.max_class)?,
        kinds: record
            .kinds
            .split(',')
            .map(ActionKind::parse)
            .collect::<Option<Vec<_>>>()?,
        expires_at_ms: record.expires_at_ms,
        rate_limit_count: record.rate_limit_count,
        rate_limit_window_ms: record.rate_limit_window_ms,
        issued_by: record.issued_by,
        issued_by_role: ActorRole::Human,
    })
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

    fn human_ctx(actor: &str) -> HostedRepoContext {
        HostedRepoContext::new(
            ActionActors {
                initiator: actor.to_owned(),
                agent: None,
                executor: "test".to_owned(),
                account: format!("local:{actor}"),
            },
            None,
        )
    }

    fn create(store: &mut SqliteStore, name: &str, limits: RepoLimits) -> Result<HostedRepo> {
        store.create_hosted_repo(
            &human_ctx("Alice"),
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
        let alice = human_ctx("Alice");
        assert!(store.list_hosted_repos("Alice", true).unwrap().is_empty());
        let repo = create(&mut store, "Alpha", limits).unwrap();
        assert!(matches!(
            create(&mut store, "alpha", limits),
            Err(HostedRepoError::NameTaken)
        ));
        assert!(matches!(
            store.rename_hosted_repo(&alice, "Alice", "Alpha", "alpha", 20),
            Err(HostedRepoError::NameTaken)
        ));
        let renamed = store
            .rename_hosted_repo(&alice, "alice", "Alpha", "Beta", 20)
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
        let alice = human_ctx("Alice");
        let bob = human_ctx("Bob");
        store
            .archive_hosted_repo(&alice, "Alice", "Alpha", 15)
            .unwrap();
        let deleted = store
            .delete_hosted_repo(&alice, "Alice", "Alpha", 20)
            .unwrap();
        assert_eq!(deleted.state, RepoState::Deleted);
        assert!(store.list_hosted_repos("Bob", true).unwrap().is_empty());
        assert!(store.list_hosted_repos("Alice", false).unwrap().is_empty());
        assert_eq!(store.list_hosted_repos("Alice", true).unwrap(), [deleted]);
        create(&mut store, "Alpha", limits).unwrap();
        let deadline = 20 + RECOVERY_WINDOW_MS;
        let target = || RestoreTarget::Id(&repo.id);
        assert!(matches!(
            store.restore_hosted_repo(&bob, target(), None, limits, deadline),
            Err(HostedRepoError::NotFound)
        ));
        assert!(matches!(
            store.restore_hosted_repo(&alice, target(), None, limits, deadline),
            Err(HostedRepoError::NameTaken)
        ));
        assert!(matches!(
            store.restore_hosted_repo(
                &alice,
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
        assert_eq!(
            store.purge_expired_hosted_repos(&alice, deadline).unwrap(),
            0
        );
        let restored = store
            .restore_hosted_repo(&alice, target(), Some("Recovered"), limits, deadline)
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
            .delete_hosted_repo(&alice, "Alice", "Recovered", deadline)
            .unwrap();
        let expired = deadline + RECOVERY_WINDOW_MS + 1;
        assert!(matches!(
            store.restore_hosted_repo(&alice, target(), None, limits, expired),
            Err(HostedRepoError::RecoveryExpired)
        ));
        assert_eq!(
            store.purge_expired_hosted_repos(&alice, expired).unwrap(),
            1
        );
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
        let alice = human_ctx("Alice");
        store
            .delete_hosted_repo(&alice, "Alice", "Purging", now)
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
        let alice = human_ctx("Alice");
        store
            .delete_hosted_repo(&alice, "Alice", "Restored", now)
            .unwrap();
        assert!(marker.is_file());
        drop(store);
        fs::copy(&db, &backup).unwrap();

        let mut store = SqliteStore::open_for_test(&db).unwrap();
        store
            .restore_hosted_repo(&alice, RestoreTarget::Id(&repo.id), None, limits, now)
            .unwrap();
        assert!(!marker.exists());
        drop(store);
        fs::copy(&backup, &db).unwrap();

        let mut store = SqliteStore::open_for_test(&db).unwrap();
        assert_eq!(
            store
                .purge_expired_hosted_repos(&alice, now + RECOVERY_WINDOW_MS + 1)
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
        let alice = human_ctx("Alice");
        store
            .delete_hosted_repo(&alice, "Alice", "Expired", now - RECOVERY_WINDOW_MS - 1)
            .unwrap();
        let kept = store
            .delete_hosted_repo(&alice, "Alice", "Recoverable", now)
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
        let purge_logs: Vec<_> = store
            .list_all_action_log()
            .unwrap()
            .into_iter()
            .filter(|row| row.entry.event_kind == ActionKind::PurgeHostedRepo.as_str())
            .collect();
        assert_eq!(purge_logs.len(), 1);
        assert_eq!(purge_logs[0].entry.state, "confirmed");
        assert_eq!(purge_logs[0].entry.initiator, "system");
        assert_eq!(purge_logs[0].entry.executor, "sup reconcile");
        assert_eq!(purge_logs[0].entry.account, "local");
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
    fn emergency_stop_blocks_all_hosted_repo_mutations_and_reconcile_purge() {
        let db = temp_db("hosted-stop");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let alice = human_ctx("Alice");
        let now = now_ms();
        let active = create(&mut store, "Active", limits).unwrap();
        let archived = create(&mut store, "Archived", limits).unwrap();
        store
            .archive_hosted_repo(&alice, "Alice", "Archived", now)
            .unwrap();
        let deleted = create(&mut store, "Deleted", limits).unwrap();
        store
            .delete_hosted_repo(&alice, "Alice", "Deleted", now - RECOVERY_WINDOW_MS - 10)
            .unwrap();
        let root = store.hosted_root();
        let initial_logs = store.list_all_action_log().unwrap().len();

        SqliteStore::stop_at_path(&db, now, "operator", "incident")
            .unwrap()
            .unwrap();
        assert!(store.is_automation_stopped().unwrap());

        assert!(matches!(
            store.create_hosted_repo(
                &alice,
                NewHostedRepo {
                    owner: "Alice",
                    name: "Blocked",
                    visibility: RepoVisibility::Private,
                    description: "",
                },
                limits,
                now,
            ),
            Err(HostedRepoError::AutomationStopped)
        ));
        assert!(matches!(
            store.rename_hosted_repo(&alice, "Alice", "Active", "Renamed", now),
            Err(HostedRepoError::AutomationStopped)
        ));
        assert!(matches!(
            store.archive_hosted_repo(&alice, "Alice", "Active", now),
            Err(HostedRepoError::AutomationStopped)
        ));
        assert!(matches!(
            store.unarchive_hosted_repo(&alice, "Alice", "Archived", now),
            Err(HostedRepoError::AutomationStopped)
        ));
        assert!(matches!(
            store.delete_hosted_repo(&alice, "Alice", "Active", now),
            Err(HostedRepoError::AutomationStopped)
        ));
        assert!(matches!(
            store.restore_hosted_repo(&alice, RestoreTarget::Id(&deleted.id), None, limits, now),
            Err(HostedRepoError::AutomationStopped)
        ));
        assert!(matches!(
            store.purge_expired_hosted_repos(&alice, now),
            Err(HostedRepoError::AutomationStopped)
        ));

        let logs = store.list_all_action_log().unwrap();
        assert_eq!(logs.len(), initial_logs + 7);
        for row in &logs[initial_logs..] {
            assert_eq!(row.entry.state, "refused");
            assert_eq!(row.entry.initiator, "Alice");
            assert_eq!(row.entry.executor, "test");
            assert_eq!(row.entry.account, "local:Alice");
            assert!(row.entry.detail.contains("automation is stopped"));
        }
        assert!(repo_path(&root, &active.id).unwrap().join("HEAD").is_file());
        assert!(
            repo_path(&root, &archived.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        assert!(
            repo_path(&root, &deleted.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        drop(store);

        // Re-opening while stopped must NOT purge expired repositories.
        let reopened = SqliteStore::open_for_test(&db).unwrap();
        assert!(
            repo_path(&root, &deleted.id)
                .unwrap()
                .join("HEAD")
                .is_file()
        );
        assert!(
            reopened
                .list_hosted_repos("Alice", true)
                .unwrap()
                .iter()
                .any(|repo| repo.id == deleted.id && repo.state == RepoState::Deleted)
        );
        drop(reopened);
        cleanup(&db);
    }

    #[test]
    fn agent_mutations_require_matching_unexpired_grant_and_log_attribution() {
        let db = temp_db("hosted-grants");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let limits = RepoLimits::default();
        let now = 1_000;
        let agent_no_grant = HostedRepoContext::new(
            ActionActors {
                initiator: "Alice".to_owned(),
                agent: Some("ci-bot".to_owned()),
                executor: "sup serve".to_owned(),
                account: "github:github.com:42".to_owned(),
            },
            None,
        );
        assert!(matches!(
            store.create_hosted_repo(
                &agent_no_grant,
                NewHostedRepo {
                    owner: "Alice",
                    name: "Auto",
                    visibility: RepoVisibility::Private,
                    description: "",
                },
                limits,
                now,
            ),
            Err(HostedRepoError::GrantRequired)
        ));
        assert!(store.list_hosted_repos("Alice", true).unwrap().is_empty());

        // Save an expired grant and a mismatched-repo grant.
        store
            .save_grant(&GrantRecord {
                id: "expired-grant".to_owned(),
                actor: "ci-bot".to_owned(),
                repository: "Alice/Auto".to_owned(),
                max_class: "A2".to_owned(),
                kinds: "create_hosted_repo".to_owned(),
                expires_at_ms: now,
                rate_limit_count: 5,
                rate_limit_window_ms: 60_000,
                issued_by: "Alice".to_owned(),
                created_at_ms: 1,
            })
            .unwrap();
        let expired_ctx = HostedRepoContext::new(
            agent_no_grant.actors.clone(),
            Some("expired-grant".to_owned()),
        );
        assert!(matches!(
            store.create_hosted_repo(
                &expired_ctx,
                NewHostedRepo {
                    owner: "Alice",
                    name: "Auto",
                    visibility: RepoVisibility::Private,
                    description: "",
                },
                limits,
                now,
            ),
            Err(HostedRepoError::GrantRequired)
        ));

        // Save a valid A3 grant covering create and delete for Alice/Auto.
        store
            .save_grant(&GrantRecord {
                id: "valid-grant".to_owned(),
                actor: "ci-bot".to_owned(),
                repository: "Alice/Auto".to_owned(),
                max_class: "A3".to_owned(),
                kinds: "create_hosted_repo,delete_hosted_repo".to_owned(),
                expires_at_ms: now + 60_000,
                rate_limit_count: 5,
                rate_limit_window_ms: 60_000,
                issued_by: "Alice".to_owned(),
                created_at_ms: 1,
            })
            .unwrap();
        let valid_ctx = HostedRepoContext::new(
            agent_no_grant.actors.clone(),
            Some("valid-grant".to_owned()),
        );
        // Wrong repo must still fail.
        assert!(matches!(
            store.create_hosted_repo(
                &valid_ctx,
                NewHostedRepo {
                    owner: "Alice",
                    name: "Other",
                    visibility: RepoVisibility::Private,
                    description: "",
                },
                limits,
                now,
            ),
            Err(HostedRepoError::GrantRequired)
        ));

        // Matching repo and kind succeeds.
        let created = store
            .create_hosted_repo(
                &valid_ctx,
                NewHostedRepo {
                    owner: "Alice",
                    name: "Auto",
                    visibility: RepoVisibility::Private,
                    description: "",
                },
                limits,
                now,
            )
            .unwrap();
        assert_eq!(created.name, "Auto");
        // Unallowed kind (archive) fails.
        assert!(matches!(
            store.archive_hosted_repo(&valid_ctx, "Alice", "Auto", now + 1),
            Err(HostedRepoError::GrantRequired)
        ));
        // Allowed delete succeeds.
        let deleted = store
            .delete_hosted_repo(&valid_ctx, "Alice", "Auto", now + 2)
            .unwrap();
        assert_eq!(deleted.state, RepoState::Deleted);

        let logs = store.list_all_action_log().unwrap();
        assert_eq!(logs.len(), 6);
        assert_eq!(logs[0].entry.state, "refused");
        assert_eq!(logs[1].entry.state, "refused");
        assert_eq!(logs[2].entry.state, "refused");
        assert_eq!(logs[3].entry.state, "confirmed");
        assert_eq!(logs[3].entry.event_kind, "create_hosted_repo");
        assert_eq!(logs[3].entry.initiator, "Alice");
        assert_eq!(logs[3].entry.agent.as_deref(), Some("ci-bot"));
        assert_eq!(logs[3].entry.executor, "sup serve");
        assert_eq!(logs[3].entry.account, "github:github.com:42");
        assert_eq!(logs[3].entry.grant_id.as_deref(), Some("valid-grant"));
        assert_eq!(logs[4].entry.state, "refused");
        assert_eq!(logs[5].entry.state, "confirmed");
        assert_eq!(logs[5].entry.event_kind, "delete_hosted_repo");
        drop(store);
        cleanup(&db);
    }
}
