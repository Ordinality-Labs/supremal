//! SQLite persistence and write fencing for repository authority switches.

use std::fmt;
use std::path::Path;

use forge_core::authority_switch::{
    SwitchError, SwitchState, SwitchStep, WritableAuthority, advance_switch, rollback_switch,
};
use forge_core::hosted_repo::{HostedRepoId, canonical_key};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::hosted_repo::hosted_repo_id_from_path;
use crate::migrations::{
    AUTHORITY_SWITCH_SCHEMA_VERSION, HOSTED_REPOS_SCHEMA_VERSION, MIRROR_SCHEMA_VERSION,
    read_user_version,
};
use crate::{SqliteStore, StoreError};

/// Persisted authority switch record for a hosted repository.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryAuthoritySwitch {
    pub hosted_repo_id: HostedRepoId,
    pub state: SwitchState,
    pub updated_at_ms: i64,
}

#[derive(Debug)]
pub enum AuthoritySwitchError {
    NotFound,
    AlreadyExists,
    Switch(SwitchError),
    Store(StoreError),
}

impl fmt::Display for AuthoritySwitchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("authority switch not found for repository"),
            Self::AlreadyExists => f.write_str("authority switch already exists for repository"),
            Self::Switch(err) => err.fmt(f),
            Self::Store(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for AuthoritySwitchError {}

impl From<SwitchError> for AuthoritySwitchError {
    fn from(err: SwitchError) -> Self {
        Self::Switch(err)
    }
}

impl From<StoreError> for AuthoritySwitchError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<rusqlite::Error> for AuthoritySwitchError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

impl SqliteStore {
    /// Read the persisted authority switch state for a hosted repository, if any.
    pub fn get_authority_switch(
        &self,
        hosted_repo_id: &HostedRepoId,
    ) -> Result<Option<RepositoryAuthoritySwitch>, StoreError> {
        if self.schema_version()? < AUTHORITY_SWITCH_SCHEMA_VERSION {
            return Ok(None);
        }
        read_switch_row(&self.conn, hosted_repo_id)
    }

    /// Initialize an authority switch record for a hosted repository.
    pub fn init_authority_switch(
        &mut self,
        hosted_repo_id: &HostedRepoId,
        state: SwitchState,
        now_ms: i64,
    ) -> Result<RepositoryAuthoritySwitch, AuthoritySwitchError> {
        let tx = self.conn.transaction()?;
        if read_switch_row(&tx, hosted_repo_id)?.is_some() {
            return Err(AuthoritySwitchError::AlreadyExists);
        }
        insert_authority_switch_tx(&tx, hosted_repo_id, state, now_ms)?;
        tx.commit()?;
        Ok(RepositoryAuthoritySwitch {
            hosted_repo_id: hosted_repo_id.clone(),
            state,
            updated_at_ms: now_ms,
        })
    }

    /// Atomically advance a hosted repository's authority switch using [`advance_switch`].
    pub fn advance_authority_switch(
        &mut self,
        hosted_repo_id: &HostedRepoId,
        next: SwitchStep,
        refs_matched: bool,
        human_approved: bool,
        now_ms: i64,
    ) -> Result<RepositoryAuthoritySwitch, AuthoritySwitchError> {
        let tx = self.conn.transaction()?;
        let current =
            read_switch_row(&tx, hosted_repo_id)?.ok_or(AuthoritySwitchError::NotFound)?;
        let updated = advance_switch(current.state, next, refs_matched, human_approved)?;
        update_authority_switch_tx(&tx, hosted_repo_id, updated, now_ms)?;
        tx.commit()?;
        Ok(RepositoryAuthoritySwitch {
            hosted_repo_id: hosted_repo_id.clone(),
            state: updated,
            updated_at_ms: now_ms,
        })
    }

    /// Atomically roll back an unsealed authority switch using [`rollback_switch`].
    pub fn rollback_authority_switch(
        &mut self,
        hosted_repo_id: &HostedRepoId,
        writes_carried_back: bool,
        human_approved: bool,
        now_ms: i64,
    ) -> Result<RepositoryAuthoritySwitch, AuthoritySwitchError> {
        let tx = self.conn.transaction()?;
        let current =
            read_switch_row(&tx, hosted_repo_id)?.ok_or(AuthoritySwitchError::NotFound)?;
        let updated = rollback_switch(current.state, writes_carried_back, human_approved)?;
        update_authority_switch_tx(&tx, hosted_repo_id, updated, now_ms)?;
        tx.commit()?;
        Ok(RepositoryAuthoritySwitch {
            hosted_repo_id: hosted_repo_id.clone(),
            state: updated,
            updated_at_ms: now_ms,
        })
    }

    /// Enforce `SwitchState::allow_write` and incoming mirror refusal for a repository write.
    ///
    /// Returns `Ok(Some(epoch))` if a persisted switch state allowed the write at `epoch`,
    /// or `Ok(None)` if the repository has no authority switch or incoming mirror configured.
    pub fn check_write_fencing(
        &self,
        repo_name: Option<&str>,
        local_path: Option<&Path>,
        client_epoch: Option<u64>,
    ) -> Result<Option<u64>, AuthoritySwitchError> {
        check_write_fencing_conn(
            &self.conn,
            Some(self.path()),
            repo_name,
            local_path,
            client_epoch,
        )
    }
}

pub(crate) fn insert_authority_switch_tx(
    conn: &Connection,
    hosted_repo_id: &HostedRepoId,
    state: SwitchState,
    now_ms: i64,
) -> Result<(), StoreError> {
    let epoch = i64::try_from(state.epoch)
        .map_err(|_| StoreError::InvalidInput("epoch exceeds SQLite integer range".into()))?;
    conn.execute(
        "INSERT INTO repository_authority_switches
            (hosted_repo_id, step, authority, epoch, sealed, refs_matched, human_approved, updated_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            hosted_repo_id.0,
            state.step.as_str(),
            state.authority.as_str(),
            epoch,
            i64::from(state.sealed),
            i64::from(state.refs_matched),
            i64::from(state.human_approved),
            now_ms,
        ],
    )?;
    Ok(())
}

fn update_authority_switch_tx(
    conn: &Connection,
    hosted_repo_id: &HostedRepoId,
    state: SwitchState,
    now_ms: i64,
) -> Result<(), StoreError> {
    let epoch = i64::try_from(state.epoch)
        .map_err(|_| StoreError::InvalidInput("epoch exceeds SQLite integer range".into()))?;
    let updated = conn.execute(
        "UPDATE repository_authority_switches
         SET step = ?2, authority = ?3, epoch = ?4, sealed = ?5,
             refs_matched = ?6, human_approved = ?7, updated_at_ms = ?8
         WHERE hosted_repo_id = ?1",
        params![
            hosted_repo_id.0,
            state.step.as_str(),
            state.authority.as_str(),
            epoch,
            i64::from(state.sealed),
            i64::from(state.refs_matched),
            i64::from(state.human_approved),
            now_ms,
        ],
    )?;
    if updated != 1 {
        return Err(StoreError::InvalidInput(
            "authority switch record not found".into(),
        ));
    }
    Ok(())
}

fn read_switch_row(
    conn: &Connection,
    hosted_repo_id: &HostedRepoId,
) -> Result<Option<RepositoryAuthoritySwitch>, StoreError> {
    Ok(conn
        .query_row(
            "SELECT hosted_repo_id, step, authority, epoch, sealed, refs_matched, human_approved, updated_at_ms
             FROM repository_authority_switches WHERE hosted_repo_id = ?1",
            [&hosted_repo_id.0],
            parse_switch_row,
        )
        .optional()?)
}

fn parse_switch_row(row: &Row<'_>) -> rusqlite::Result<RepositoryAuthoritySwitch> {
    let step_str: String = row.get(1)?;
    let step = SwitchStep::parse(&step_str).ok_or(rusqlite::Error::InvalidQuery)?;
    let auth_str: String = row.get(2)?;
    let authority = WritableAuthority::parse(&auth_str).ok_or(rusqlite::Error::InvalidQuery)?;
    let epoch = u64::try_from(row.get::<_, i64>(3)?).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let sealed = row.get::<_, i64>(4)? != 0;
    let refs_matched = row.get::<_, i64>(5)? != 0;
    let human_approved = row.get::<_, i64>(6)? != 0;
    Ok(RepositoryAuthoritySwitch {
        hosted_repo_id: HostedRepoId(row.get(0)?),
        state: SwitchState {
            step,
            authority,
            epoch,
            sealed,
            refs_matched,
            human_approved,
        },
        updated_at_ms: row.get(7)?,
    })
}

/// Connection-level write fencing check used by both `PushRepository` (under its
/// repository lock and SQLite transaction) and `GitHttpServer` (via read-only store).
pub(crate) fn check_write_fencing_conn(
    conn: &Connection,
    db_path: Option<&Path>,
    repo_name: Option<&str>,
    local_path: Option<&Path>,
    client_epoch: Option<u64>,
) -> Result<Option<u64>, AuthoritySwitchError> {
    let version = read_user_version(conn)?;
    if version < MIRROR_SCHEMA_VERSION {
        return Ok(None);
    }

    let has_switch_schema = version >= AUTHORITY_SWITCH_SCHEMA_VERSION;
    let mut mirror_direction: Option<String> = None;
    let mut hosted_repo_id: Option<HostedRepoId> = None;

    // 1. Look up mirror by local_path (raw, canonicalized, and Windows non-verbatim) or repo_id.
    if let Some(path) = local_path {
        let mut candidates = Vec::new();
        let mut push_candidate = |candidate: &str| {
            if !candidates.iter().any(|existing| existing == candidate) {
                candidates.push(candidate.to_owned());
            }
            if let Some(stripped) = strip_windows_verbatim_str(candidate)
                && !candidates.iter().any(|existing| existing == &stripped)
            {
                candidates.push(stripped);
            }
        };
        if let Some(raw) = path.to_str() {
            push_candidate(raw);
        }
        if let Ok(canon) = path.canonicalize()
            && let Some(canon_str) = canon.to_str()
        {
            push_candidate(canon_str);
        }
        for candidate in &candidates {
            if let Some((dir, linked_id)) =
                lookup_mirror_by_path(conn, candidate, has_switch_schema)?
            {
                mirror_direction = Some(dir);
                hosted_repo_id = linked_id;
                break;
            }
        }
    }
    if mirror_direction.is_none()
        && let Some(name) = repo_name
        && let Some((dir, linked_id)) = lookup_mirror_by_repo_id(conn, name, has_switch_schema)?
    {
        mirror_direction = Some(dir);
        if hosted_repo_id.is_none() {
            hosted_repo_id = linked_id;
        }
    }

    // 2. Resolve hosted_repo_id from bare directory path or repo_name if not yet known.
    if hosted_repo_id.is_none()
        && let (Some(db), Some(path)) = (db_path, local_path)
    {
        hosted_repo_id = hosted_repo_id_from_path(db, path);
    }
    if hosted_repo_id.is_none()
        && version >= HOSTED_REPOS_SCHEMA_VERSION
        && let Some(name) = repo_name
    {
        hosted_repo_id = lookup_hosted_repo_id(conn, name)?;
    }

    // 3. If we have a hosted_repo_id, check repository_authority_switches first.
    if has_switch_schema && let Some(ref id) = hosted_repo_id {
        if let Some(switch) = read_switch_row(conn, id)? {
            let effective_epoch = client_epoch.unwrap_or(switch.state.epoch);
            switch
                .state
                .allow_write(WritableAuthority::Supremal, effective_epoch)?;
            return Ok(Some(switch.state.epoch));
        }
        if mirror_direction.is_none() {
            mirror_direction = conn
                .query_row(
                    "SELECT direction FROM repository_mirrors WHERE hosted_repo_id = ?1",
                    [&id.0],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
        }
    }

    // 4. Reject direct writes to any incoming mirror (even standalone mirrors without a switch row).
    if mirror_direction.as_deref() == Some("incoming") {
        let state = SwitchState::new(0);
        let effective_epoch = client_epoch.unwrap_or(0);
        state.allow_write(WritableAuthority::Supremal, effective_epoch)?;
    }

    Ok(None)
}

fn lookup_mirror_by_path(
    conn: &Connection,
    local_path: &str,
    has_hosted_repo_id: bool,
) -> Result<Option<(String, Option<HostedRepoId>)>, StoreError> {
    if has_hosted_repo_id {
        Ok(conn
            .query_row(
                "SELECT direction, hosted_repo_id FROM repository_mirrors WHERE local_path = ?1",
                [local_path],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?.map(HostedRepoId),
                    ))
                },
            )
            .optional()?)
    } else {
        Ok(conn
            .query_row(
                "SELECT direction FROM repository_mirrors WHERE local_path = ?1",
                [local_path],
                |row| Ok((row.get::<_, String>(0)?, None)),
            )
            .optional()?)
    }
}

fn lookup_mirror_by_repo_id(
    conn: &Connection,
    repo_id: &str,
    has_hosted_repo_id: bool,
) -> Result<Option<(String, Option<HostedRepoId>)>, StoreError> {
    if has_hosted_repo_id {
        Ok(conn
            .query_row(
                "SELECT direction, hosted_repo_id FROM repository_mirrors WHERE repo_id = ?1",
                [repo_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?.map(HostedRepoId),
                    ))
                },
            )
            .optional()?)
    } else {
        Ok(conn
            .query_row(
                "SELECT direction FROM repository_mirrors WHERE repo_id = ?1",
                [repo_id],
                |row| Ok((row.get::<_, String>(0)?, None)),
            )
            .optional()?)
    }
}

fn lookup_hosted_repo_id(
    conn: &Connection,
    name: &str,
) -> Result<Option<HostedRepoId>, StoreError> {
    if name.len() == 32
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Ok(conn
            .query_row(
                "SELECT id FROM hosted_repos WHERE id = ?1 AND state IN ('active', 'archived')",
                [name],
                |row| row.get::<_, String>(0).map(HostedRepoId),
            )
            .optional()?);
    }
    let Some((owner, repo)) = name.split_once('/') else {
        return Ok(None);
    };
    let owner = canonical_key(owner);
    let repo = canonical_key(repo);
    Ok(conn
        .query_row(
            "SELECT r.id FROM hosted_repos r
                WHERE r.owner_canonical = ?1 AND r.canonical_name = ?2 AND r.state IN ('active', 'archived')
             UNION ALL
             SELECT r.id FROM hosted_repo_redirects d
                JOIN hosted_repos r ON r.id = d.repo_id
                WHERE d.owner_canonical = ?1 AND d.canonical_name = ?2 AND r.state IN ('active', 'archived')
             LIMIT 1",
            [owner, repo],
            |row| row.get::<_, String>(0).map(HostedRepoId),
        )
        .optional()?)
}

fn strip_windows_verbatim_str(raw: &str) -> Option<String> {
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{unc}"));
    }
    let rest = raw.strip_prefix(r"\\?\")?;
    let bytes = rest.as_bytes();
    if bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':') {
        return Some(rest.to_owned());
    }
    None
}
