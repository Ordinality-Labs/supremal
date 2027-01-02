//! SQLite persistence for SSH personal/deploy keys, host-key rotation windows,
//! and SSH audit events.

use std::fmt;
use std::path::Path;

use forge_core::git_http::{GitAction, validate_repo_path};
use forge_core::git_ssh::{
    HostKeyEntry, SshAuditEvent, SshKey, SshKeyOwnerKind, SshRefusal, is_host_key_active,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::{SqliteStore, StoreError};

/// Error returned by SSH key, host-key, and audit store operations.
#[derive(Debug)]
pub enum SshStoreError {
    NotFound,
    DuplicateFingerprint,
    InvalidInput(String),
    Store(StoreError),
}

impl fmt::Display for SshStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("SSH key not found"),
            Self::DuplicateFingerprint => {
                f.write_str("an SSH key with this fingerprint already exists")
            }
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::Store(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for SshStoreError {}

impl From<StoreError> for SshStoreError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<rusqlite::Error> for SshStoreError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(code, _) = &err
            && code.code == rusqlite::ErrorCode::ConstraintViolation
        {
            return Self::DuplicateFingerprint;
        }
        Self::Store(err.into())
    }
}

type Result<T> = std::result::Result<T, SshStoreError>;

/// Persisted SSH personal or machine deploy key record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshKeyRecord {
    pub id: String,
    pub owner: String,
    pub owner_kind: SshKeyOwnerKind,
    pub title: String,
    pub fingerprint: String,
    pub public_key: String,
    pub allowed_repos: Vec<String>,
    pub allowed_action: GitAction,
    pub created_at_ms: u64,
    pub expires_at_ms: Option<u64>,
    pub revoked_at_ms: Option<u64>,
    pub last_used_at_ms: Option<u64>,
    pub rotated_from_id: Option<String>,
}

impl SshKeyRecord {
    /// Borrow this record as a [`forge_core::git_ssh::SshKey`] for policy evaluation.
    pub fn as_core<'a>(&'a self, repo_refs: &'a [&'a str]) -> SshKey<'a> {
        SshKey {
            id: &self.id,
            owner: &self.owner,
            owner_kind: self.owner_kind,
            fingerprint: &self.fingerprint,
            allowed_repos: repo_refs,
            allowed_action: self.allowed_action,
            expires_at_ms: self.expires_at_ms,
            revoked_at_ms: self.revoked_at_ms,
            last_used_at_ms: self.last_used_at_ms,
        }
    }
}

/// Input for creating a new SSH personal or deploy key.
pub struct NewSshKey<'a> {
    pub owner: &'a str,
    pub owner_kind: SshKeyOwnerKind,
    pub title: &'a str,
    pub fingerprint: &'a str,
    pub public_key: &'a str,
    pub allowed_repos: &'a [&'a str],
    pub allowed_action: GitAction,
    pub expires_at_ms: Option<u64>,
}

/// Persisted SSH server host-key entry supporting rotation windows.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostKeyRecord {
    pub id: String,
    pub fingerprint: String,
    pub algorithm: String,
    pub key_path: String,
    pub active_from_ms: u64,
    pub retire_after_ms: Option<u64>,
    pub created_at_ms: u64,
}

impl HostKeyRecord {
    /// Borrow this record as a [`forge_core::git_ssh::HostKeyEntry`].
    pub fn as_core(&self) -> HostKeyEntry<'_> {
        HostKeyEntry {
            id: &self.id,
            fingerprint: &self.fingerprint,
            active_from_ms: self.active_from_ms,
            retire_after_ms: self.retire_after_ms,
        }
    }
}

/// Input for registering a server SSH host key.
pub struct NewHostKey<'a> {
    pub id: Option<&'a str>,
    pub fingerprint: &'a str,
    pub algorithm: &'a str,
    pub key_path: &'a str,
    pub active_from_ms: u64,
    pub retire_after_ms: Option<u64>,
}

/// Persisted SSH audit event record (never contains raw key material).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SshAuditRecord {
    pub seq: i64,
    pub timestamp_ms: u64,
    pub remote_addr: Option<String>,
    pub key_id: Option<String>,
    pub actor: Option<String>,
    pub repo: Option<String>,
    pub action: Option<GitAction>,
    pub allowed: bool,
    pub refusal: Option<String>,
}

pub fn owner_kind_str(kind: SshKeyOwnerKind) -> &'static str {
    match kind {
        SshKeyOwnerKind::Person => "person",
        SshKeyOwnerKind::Machine => "machine",
    }
}

pub fn parse_owner_kind(value: &str) -> Option<SshKeyOwnerKind> {
    match value {
        "person" => Some(SshKeyOwnerKind::Person),
        "machine" => Some(SshKeyOwnerKind::Machine),
        _ => None,
    }
}

pub fn git_action_str(action: GitAction) -> &'static str {
    match action {
        GitAction::Read => "read",
        GitAction::Write => "write",
    }
}

pub fn parse_git_action(value: &str) -> Option<GitAction> {
    match value {
        "read" => Some(GitAction::Read),
        "write" => Some(GitAction::Write),
        _ => None,
    }
}

pub fn refusal_code(refusal: SshRefusal) -> &'static str {
    match refusal {
        SshRefusal::ShellDisallowed => "shell_disallowed",
        SshRefusal::ForwardingDisallowed => "forwarding_disallowed",
        SshRefusal::SubsystemDisallowed => "subsystem_disallowed",
        SshRefusal::CommandDisallowed => "command_disallowed",
        SshRefusal::InvalidRepositoryPath => "invalid_repository_path",
        SshRefusal::KeyUnknown => "key_unknown",
        SshRefusal::KeyRevoked => "key_revoked",
        SshRefusal::KeyExpired => "key_expired",
        SshRefusal::ForbiddenRepository => "forbidden_repository",
        SshRefusal::ForbiddenAction => "forbidden_action",
    }
}

fn to_sql_ms(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| SshStoreError::InvalidInput("timestamp out of range".into()))
}

fn from_sql_ms(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn validate_repos(repos: &[&str]) -> Result<Vec<String>> {
    if repos.is_empty() {
        return Err(SshStoreError::InvalidInput(
            "at least one allowed repository is required".into(),
        ));
    }
    let mut normalized = Vec::with_capacity(repos.len());
    for raw in repos {
        let Some(repo) = validate_repo_path(raw.trim()) else {
            return Err(SshStoreError::InvalidInput(format!(
                "invalid repository scope: {raw}"
            )));
        };
        if !normalized.iter().any(|existing| existing == repo) {
            normalized.push(repo.to_owned());
        }
    }
    normalized.sort();
    Ok(normalized)
}

fn validate_key_fields(
    owner: &str,
    title: &str,
    fingerprint: &str,
    public_key: &str,
) -> Result<()> {
    if owner.trim().is_empty() || owner.chars().any(char::is_control) {
        return Err(SshStoreError::InvalidInput(
            "key owner must not be empty or contain control characters".into(),
        ));
    }
    if title.trim().is_empty() || title.chars().any(char::is_control) {
        return Err(SshStoreError::InvalidInput(
            "key title must not be empty or contain control characters".into(),
        ));
    }
    if !fingerprint.starts_with("SHA256:") || fingerprint.len() <= "SHA256:".len() {
        return Err(SshStoreError::InvalidInput(
            "key fingerprint must be a SHA256 OpenSSH fingerprint".into(),
        ));
    }
    if public_key.trim().is_empty() || public_key.contains("PRIVATE KEY") {
        return Err(SshStoreError::InvalidInput(
            "expected a public SSH key, not private key material".into(),
        ));
    }
    Ok(())
}

impl SqliteStore {
    /// Create a new personal or machine deploy SSH key in SQLite.
    pub fn create_ssh_key(&mut self, input: NewSshKey<'_>, now_ms: u64) -> Result<SshKeyRecord> {
        validate_key_fields(
            input.owner,
            input.title,
            input.fingerprint,
            input.public_key,
        )?;
        let repos = validate_repos(input.allowed_repos)?;
        let created_at = to_sql_ms(now_ms)?;
        let expires_at = input.expires_at_ms.map(to_sql_ms).transpose()?;
        let id: String = self
            .conn
            .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO ssh_keys
                (id, owner, owner_kind, title, fingerprint, public_key, allowed_action,
                 created_at_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, rotated_from_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, NULL)",
            params![
                id,
                input.owner.trim(),
                owner_kind_str(input.owner_kind),
                input.title.trim(),
                input.fingerprint,
                input.public_key.trim(),
                git_action_str(input.allowed_action),
                created_at,
                expires_at,
            ],
        )?;
        for repo in &repos {
            tx.execute(
                "INSERT INTO ssh_key_repos (key_id, repo) VALUES (?1, ?2)",
                params![id, repo],
            )?;
        }
        tx.commit()?;
        self.get_ssh_key(&id)?.ok_or(SshStoreError::NotFound)
    }

    /// Look up an SSH key by its ID.
    pub fn get_ssh_key(&self, id: &str) -> Result<Option<SshKeyRecord>> {
        let Some(mut record) = self
            .conn
            .query_row(
                "SELECT id, owner, owner_kind, title, fingerprint, public_key, allowed_action,
                        created_at_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, rotated_from_id
                   FROM ssh_keys
                  WHERE id = ?1",
                [id],
                ssh_key_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        record.allowed_repos = load_key_repos(&self.conn, &record.id)?;
        Ok(Some(record))
    }

    /// Look up an SSH key by its canonical SHA256 fingerprint.
    pub fn get_ssh_key_by_fingerprint(&self, fingerprint: &str) -> Result<Option<SshKeyRecord>> {
        let Some(mut record) = self
            .conn
            .query_row(
                "SELECT id, owner, owner_kind, title, fingerprint, public_key, allowed_action,
                        created_at_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, rotated_from_id
                   FROM ssh_keys
                  WHERE fingerprint = ?1",
                [fingerprint],
                ssh_key_row,
            )
            .optional()?
        else {
            return Ok(None);
        };
        record.allowed_repos = load_key_repos(&self.conn, &record.id)?;
        Ok(Some(record))
    }

    /// List SSH keys with optional owner, owner_kind, repo, and revocation filters.
    pub fn list_ssh_keys(
        &self,
        owner: Option<&str>,
        owner_kind: Option<SshKeyOwnerKind>,
        repo: Option<&str>,
        include_revoked: bool,
    ) -> Result<Vec<SshKeyRecord>> {
        let kind_str = owner_kind.map(owner_kind_str);
        let mut records = if let Some(repo) = repo {
            let Some(repo) = validate_repo_path(repo.trim()) else {
                return Err(SshStoreError::InvalidInput(format!(
                    "invalid repository scope: {repo}"
                )));
            };
            let mut stmt = self.conn.prepare(
                "SELECT k.id, k.owner, k.owner_kind, k.title, k.fingerprint, k.public_key,
                        k.allowed_action, k.created_at_ms, k.expires_at_ms, k.revoked_at_ms,
                        k.last_used_at_ms, k.rotated_from_id
                   FROM ssh_keys k
                   JOIN ssh_key_repos r ON r.key_id = k.id
                  WHERE r.repo = ?1
                    AND (?2 IS NULL OR k.owner = ?2)
                    AND (?3 IS NULL OR k.owner_kind = ?3)
                    AND (?4 = 1 OR k.revoked_at_ms IS NULL)
                  ORDER BY k.created_at_ms ASC, k.id ASC",
            )?;
            let rows = stmt.query_map(
                params![repo, owner, kind_str, i64::from(include_revoked)],
                ssh_key_row,
            )?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, owner, owner_kind, title, fingerprint, public_key, allowed_action,
                        created_at_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, rotated_from_id
                   FROM ssh_keys
                  WHERE (?1 IS NULL OR owner = ?1)
                    AND (?2 IS NULL OR owner_kind = ?2)
                    AND (?3 = 1 OR revoked_at_ms IS NULL)
                  ORDER BY created_at_ms ASC, id ASC",
            )?;
            let rows = stmt.query_map(
                params![owner, kind_str, i64::from(include_revoked)],
                ssh_key_row,
            )?;
            rows.collect::<std::result::Result<Vec<_>, _>>()?
        };
        for record in &mut records {
            record.allowed_repos = load_key_repos(&self.conn, &record.id)?;
        }
        Ok(records)
    }

    /// Rotate an existing SSH key to new public key material, preserving owner,
    /// owner kind, title, allowed repositories, and allowed action.
    pub fn rotate_ssh_key(
        &mut self,
        id: &str,
        new_fingerprint: &str,
        new_public_key: &str,
        new_expires_at_ms: Option<u64>,
        revoke_old: bool,
        now_ms: u64,
    ) -> Result<SshKeyRecord> {
        let existing = self.get_ssh_key(id)?.ok_or(SshStoreError::NotFound)?;
        validate_key_fields(
            &existing.owner,
            &existing.title,
            new_fingerprint,
            new_public_key,
        )?;
        let created_at = to_sql_ms(now_ms)?;
        let expires_at = new_expires_at_ms
            .or(existing.expires_at_ms)
            .map(to_sql_ms)
            .transpose()?;
        let new_id: String =
            self.conn
                .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?;

        let tx = self.conn.transaction()?;
        if revoke_old {
            tx.execute(
                "UPDATE ssh_keys SET revoked_at_ms = COALESCE(revoked_at_ms, ?1) WHERE id = ?2",
                params![created_at, existing.id],
            )?;
        }
        tx.execute(
            "INSERT INTO ssh_keys
                (id, owner, owner_kind, title, fingerprint, public_key, allowed_action,
                 created_at_ms, expires_at_ms, revoked_at_ms, last_used_at_ms, rotated_from_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, NULL, ?10)",
            params![
                new_id,
                existing.owner,
                owner_kind_str(existing.owner_kind),
                existing.title,
                new_fingerprint,
                new_public_key.trim(),
                git_action_str(existing.allowed_action),
                created_at,
                expires_at,
                existing.id,
            ],
        )?;
        for repo in &existing.allowed_repos {
            tx.execute(
                "INSERT INTO ssh_key_repos (key_id, repo) VALUES (?1, ?2)",
                params![new_id, repo],
            )?;
        }
        tx.commit()?;
        self.get_ssh_key(&new_id)?.ok_or(SshStoreError::NotFound)
    }

    /// Immediately revoke an SSH key by setting `revoked_at_ms`.
    pub fn revoke_ssh_key(&mut self, id: &str, now_ms: u64) -> Result<SshKeyRecord> {
        let now = to_sql_ms(now_ms)?;
        let changed = self.conn.execute(
            "UPDATE ssh_keys SET revoked_at_ms = COALESCE(revoked_at_ms, ?1) WHERE id = ?2",
            params![now, id],
        )?;
        if changed == 0 {
            return Err(SshStoreError::NotFound);
        }
        self.get_ssh_key(id)?.ok_or(SshStoreError::NotFound)
    }

    /// Permanently delete an SSH key and its repository scopes.
    pub fn delete_ssh_key(&mut self, id: &str) -> Result<bool> {
        let changed = self
            .conn
            .execute("DELETE FROM ssh_keys WHERE id = ?1", [id])?;
        Ok(changed > 0)
    }

    /// Update `last_used_at_ms` for an SSH key without holding the exclusive writer lock.
    pub fn record_ssh_key_used_at(path: &Path, id: &str, now_ms: u64) -> Result<()> {
        let conn = Self::open_transactional(path)?;
        let now = to_sql_ms(now_ms)?;
        conn.execute(
            "UPDATE ssh_keys SET last_used_at_ms = ?1 WHERE id = ?2",
            params![now, id],
        )?;
        Ok(())
    }

    /// Register a server SSH host key with an optional rotation retirement window.
    pub fn register_ssh_host_key(
        &mut self,
        input: NewHostKey<'_>,
        now_ms: u64,
    ) -> Result<HostKeyRecord> {
        if !input.fingerprint.starts_with("SHA256:") || input.fingerprint.len() <= "SHA256:".len() {
            return Err(SshStoreError::InvalidInput(
                "host key fingerprint must be a SHA256 OpenSSH fingerprint".into(),
            ));
        }
        if input.algorithm.trim().is_empty() || input.key_path.trim().is_empty() {
            return Err(SshStoreError::InvalidInput(
                "host key algorithm and key_path must not be empty".into(),
            ));
        }
        if let Some(retire) = input.retire_after_ms
            && retire <= input.active_from_ms
        {
            return Err(SshStoreError::InvalidInput(
                "retire_after_ms must be greater than active_from_ms".into(),
            ));
        }
        let id = match input.id {
            Some(id) if !id.trim().is_empty() => id.trim().to_owned(),
            Some(_) => {
                return Err(SshStoreError::InvalidInput(
                    "host key id must not be empty".into(),
                ));
            }
            None => self
                .conn
                .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?,
        };
        let active_from = to_sql_ms(input.active_from_ms)?;
        let retire_after = input.retire_after_ms.map(to_sql_ms).transpose()?;
        let created_at = to_sql_ms(now_ms)?;
        self.conn.execute(
            "INSERT INTO ssh_host_keys
                (id, fingerprint, algorithm, key_path, active_from_ms, retire_after_ms, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                input.fingerprint,
                input.algorithm.trim(),
                input.key_path.trim(),
                active_from,
                retire_after,
                created_at,
            ],
        )?;
        self.get_ssh_host_key(&id)?.ok_or(SshStoreError::NotFound)
    }

    /// Fetch a host key by ID.
    pub fn get_ssh_host_key(&self, id: &str) -> Result<Option<HostKeyRecord>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, fingerprint, algorithm, key_path, active_from_ms, retire_after_ms, created_at_ms
                   FROM ssh_host_keys
                  WHERE id = ?1",
                [id],
                host_key_row,
            )
            .optional()?)
    }

    /// Fetch a host key by SHA256 fingerprint.
    pub fn get_ssh_host_key_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> Result<Option<HostKeyRecord>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, fingerprint, algorithm, key_path, active_from_ms, retire_after_ms, created_at_ms
                   FROM ssh_host_keys
                  WHERE fingerprint = ?1",
                [fingerprint],
                host_key_row,
            )
            .optional()?)
    }

    /// List all registered server SSH host keys.
    pub fn list_ssh_host_keys(&self) -> Result<Vec<HostKeyRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, fingerprint, algorithm, key_path, active_from_ms, retire_after_ms, created_at_ms
               FROM ssh_host_keys
              ORDER BY active_from_ms ASC, id ASC",
        )?;
        let rows = stmt.query_map([], host_key_row)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    /// Return all host keys active at `now_ms` according to [`is_host_key_active`].
    pub fn active_ssh_host_keys(&self, now_ms: u64) -> Result<Vec<HostKeyRecord>> {
        Ok(self
            .list_ssh_host_keys()?
            .into_iter()
            .filter(|entry| is_host_key_active(&entry.as_core(), now_ms))
            .collect())
    }

    /// Set or update `retire_after_ms` on an existing host key.
    pub fn retire_ssh_host_key(&mut self, id: &str, retire_after_ms: u64) -> Result<HostKeyRecord> {
        let retire = to_sql_ms(retire_after_ms)?;
        let changed = self.conn.execute(
            "UPDATE ssh_host_keys SET retire_after_ms = ?1 WHERE id = ?2",
            params![retire, id],
        )?;
        if changed == 0 {
            return Err(SshStoreError::NotFound);
        }
        self.get_ssh_host_key(id)?.ok_or(SshStoreError::NotFound)
    }

    /// Append an [`SshAuditEvent`] without holding the exclusive writer lock.
    pub fn record_ssh_audit_event_at(
        path: &Path,
        event: &SshAuditEvent<'_>,
        remote_addr: Option<&str>,
        now_ms: u64,
    ) -> Result<i64> {
        let conn = Self::open_transactional(path)?;
        insert_audit_event(&conn, event, remote_addr, now_ms)
    }

    /// Append an [`SshAuditEvent`] using an existing writer connection.
    pub fn record_ssh_audit_event(
        &mut self,
        event: &SshAuditEvent<'_>,
        remote_addr: Option<&str>,
        now_ms: u64,
    ) -> Result<i64> {
        insert_audit_event(&self.conn, event, remote_addr, now_ms)
    }

    /// List recent SSH audit events ordered newest first.
    pub fn list_ssh_audit_events(&self, limit: u32) -> Result<Vec<SshAuditRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, timestamp_ms, remote_addr, key_id, actor, repo, action, allowed, refusal
               FROM ssh_audit_events
              ORDER BY seq DESC
              LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit], |row| {
            let action_str: Option<String> = row.get(6)?;
            let allowed_int: i64 = row.get(7)?;
            Ok(SshAuditRecord {
                seq: row.get(0)?,
                timestamp_ms: from_sql_ms(row.get(1)?),
                remote_addr: row.get(2)?,
                key_id: row.get(3)?,
                actor: row.get(4)?,
                repo: row.get(5)?,
                action: action_str.as_deref().and_then(parse_git_action),
                allowed: allowed_int != 0,
                refusal: row.get(8)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }
}

fn insert_audit_event(
    conn: &Connection,
    event: &SshAuditEvent<'_>,
    remote_addr: Option<&str>,
    now_ms: u64,
) -> Result<i64> {
    let ts = to_sql_ms(now_ms)?;
    let action = event.action.map(git_action_str);
    let refusal = event.refusal.map(refusal_code);
    conn.execute(
        "INSERT INTO ssh_audit_events
            (timestamp_ms, remote_addr, key_id, actor, repo, action, allowed, refusal)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            ts,
            remote_addr,
            event.key_id,
            event.actor,
            event.repo,
            action,
            i64::from(event.allowed),
            refusal,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

fn load_key_repos(conn: &Connection, key_id: &str) -> rusqlite::Result<Vec<String>> {
    let mut stmt =
        conn.prepare("SELECT repo FROM ssh_key_repos WHERE key_id = ?1 ORDER BY repo ASC")?;
    let rows = stmt.query_map([key_id], |row| row.get::<_, String>(0))?;
    rows.collect()
}

fn ssh_key_row(row: &Row<'_>) -> rusqlite::Result<SshKeyRecord> {
    let kind_str: String = row.get(2)?;
    let action_str: String = row.get(6)?;
    let expires: Option<i64> = row.get(8)?;
    let revoked: Option<i64> = row.get(9)?;
    let last_used: Option<i64> = row.get(10)?;
    Ok(SshKeyRecord {
        id: row.get(0)?,
        owner: row.get(1)?,
        owner_kind: parse_owner_kind(&kind_str).unwrap_or(SshKeyOwnerKind::Person),
        title: row.get(3)?,
        fingerprint: row.get(4)?,
        public_key: row.get(5)?,
        allowed_repos: Vec::new(),
        allowed_action: parse_git_action(&action_str).unwrap_or(GitAction::Read),
        created_at_ms: from_sql_ms(row.get(7)?),
        expires_at_ms: expires.map(from_sql_ms),
        revoked_at_ms: revoked.map(from_sql_ms),
        last_used_at_ms: last_used.map(from_sql_ms),
        rotated_from_id: row.get(11)?,
    })
}

fn host_key_row(row: &Row<'_>) -> rusqlite::Result<HostKeyRecord> {
    let retire: Option<i64> = row.get(5)?;
    Ok(HostKeyRecord {
        id: row.get(0)?,
        fingerprint: row.get(1)?,
        algorithm: row.get(2)?,
        key_path: row.get(3)?,
        active_from_ms: from_sql_ms(row.get(4)?),
        retire_after_ms: retire.map(from_sql_ms),
        created_at_ms: from_sql_ms(row.get(6)?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_key_lifecycle_rotation_revocation_and_repo_filtering() {
        let db = crate::tests::temp_db("ssh-key-lifecycle");
        let mut store = SqliteStore::open_for_test(&db).unwrap();

        let personal = store
            .create_ssh_key(
                NewSshKey {
                    owner: "alice",
                    owner_kind: SshKeyOwnerKind::Person,
                    title: "laptop",
                    fingerprint: "SHA256:alice-key-1",
                    public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest alice@laptop",
                    allowed_repos: &["team/app", "team/docs"],
                    allowed_action: GitAction::Write,
                    expires_at_ms: Some(10_000),
                },
                100,
            )
            .unwrap();
        assert_eq!(personal.allowed_repos, vec!["team/app", "team/docs"]);
        assert_eq!(personal.owner_kind, SshKeyOwnerKind::Person);

        let deploy = store
            .create_ssh_key(
                NewSshKey {
                    owner: "ci-runner",
                    owner_kind: SshKeyOwnerKind::Machine,
                    title: "ci-ro",
                    fingerprint: "SHA256:ci-key-1",
                    public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICiKey ci@runner",
                    allowed_repos: &["team/app"],
                    allowed_action: GitAction::Read,
                    expires_at_ms: Some(5_000),
                },
                150,
            )
            .unwrap();
        assert_eq!(deploy.owner_kind, SshKeyOwnerKind::Machine);

        // Listing deploy keys for team/app returns only the machine key.
        let deploy_keys = store
            .list_ssh_keys(
                None,
                Some(SshKeyOwnerKind::Machine),
                Some("team/app"),
                false,
            )
            .unwrap();
        assert_eq!(deploy_keys.len(), 1);
        assert_eq!(deploy_keys[0].id, deploy.id);

        // Rotating personal key revokes the old key and links rotated_from_id.
        let rotated = store
            .rotate_ssh_key(
                &personal.id,
                "SHA256:alice-key-2",
                "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest2 alice@laptop",
                Some(20_000),
                true,
                500,
            )
            .unwrap();
        assert_eq!(
            rotated.rotated_from_id.as_deref(),
            Some(personal.id.as_str())
        );
        assert_eq!(rotated.allowed_repos, vec!["team/app", "team/docs"]);
        let old = store.get_ssh_key(&personal.id).unwrap().unwrap();
        assert_eq!(old.revoked_at_ms, Some(500));

        // Active list excludes revoked key.
        let active = store
            .list_ssh_keys(Some("alice"), Some(SshKeyOwnerKind::Person), None, false)
            .unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].id, rotated.id);

        // Revoking deploy key sets revoked_at_ms.
        let revoked_deploy = store.revoke_ssh_key(&deploy.id, 600).unwrap();
        assert_eq!(revoked_deploy.revoked_at_ms, Some(600));

        // Deleting removes key cleanly.
        assert!(store.delete_ssh_key(&deploy.id).unwrap());
        assert!(store.get_ssh_key(&deploy.id).unwrap().is_none());

        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn host_key_rotation_window_and_audit_events() {
        let db = crate::tests::temp_db("ssh-host-keys-audit");
        let mut store = SqliteStore::open_for_test(&db).unwrap();

        let old = store
            .register_ssh_host_key(
                NewHostKey {
                    id: Some("hk-old"),
                    fingerprint: "SHA256:host-old",
                    algorithm: "ssh-ed25519",
                    key_path: "/tmp/old.key",
                    active_from_ms: 0,
                    retire_after_ms: Some(1_000),
                },
                0,
            )
            .unwrap();
        let next = store
            .register_ssh_host_key(
                NewHostKey {
                    id: Some("hk-new"),
                    fingerprint: "SHA256:host-new",
                    algorithm: "ecdsa-sha2-nistp256",
                    key_path: "/tmp/new.key",
                    active_from_ms: 800,
                    retire_after_ms: None,
                },
                800,
            )
            .unwrap();
        assert_eq!(old.id, "hk-old");
        assert_eq!(next.id, "hk-new");

        assert_eq!(store.active_ssh_host_keys(500).unwrap().len(), 1);
        assert_eq!(store.active_ssh_host_keys(900).unwrap().len(), 2);
        let after = store.active_ssh_host_keys(1_000).unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].id, "hk-new");

        store
            .record_ssh_audit_event(
                &SshAuditEvent {
                    key_id: Some("key-1"),
                    actor: Some("alice"),
                    repo: Some("team/app"),
                    action: Some(GitAction::Read),
                    allowed: true,
                    refusal: None,
                },
                Some("127.0.0.1:50000"),
                900,
            )
            .unwrap();
        let events = store.list_ssh_audit_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert!(events[0].allowed);
        assert_eq!(events[0].actor.as_deref(), Some("alice"));

        drop(store);
        crate::tests::cleanup(&db);
    }
}
