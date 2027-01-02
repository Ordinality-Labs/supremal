//! Persisted per-repository write policies, ref protection rules, and policy audit events.

use forge_core::hosted_repo::HostedRepoId;
use forge_core::write_policy::{
    AuditOutcome, PolicyAuditEvent, RefProtectionRule, WritePath, WritePolicy,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::migrations::WRITE_POLICY_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

/// Owned, SQLite-persisted representation of [`RefProtectionRule`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredRefProtectionRule {
    pub name: String,
    pub pattern: String,
    pub allow_direct_push: bool,
    pub allow_force_push: bool,
    pub allow_delete: bool,
    pub require_signature: bool,
    pub max_push_bytes: Option<u64>,
    pub max_blob_bytes: Option<u64>,
    pub scan_secrets: bool,
    pub priority: i64,
}

impl StoredRefProtectionRule {
    pub fn as_rule(&self) -> RefProtectionRule<'_> {
        RefProtectionRule {
            name: &self.name,
            pattern: &self.pattern,
            allow_direct_push: self.allow_direct_push,
            allow_force_push: self.allow_force_push,
            allow_delete: self.allow_delete,
            require_signature: self.require_signature,
            max_push_bytes: self.max_push_bytes,
            max_blob_bytes: self.max_blob_bytes,
            scan_secrets: self.scan_secrets,
        }
    }
}

/// Owned, SQLite-persisted representation of [`WritePolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredWritePolicy {
    pub rules: Vec<StoredRefProtectionRule>,
    pub default_max_push_bytes: Option<u64>,
    pub default_max_blob_bytes: Option<u64>,
    pub scan_secrets_globally: bool,
    pub allow_owner_override: bool,
}

impl Default for StoredWritePolicy {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            default_max_push_bytes: None,
            default_max_blob_bytes: None,
            scan_secrets_globally: true,
            allow_owner_override: false,
        }
    }
}

impl StoredWritePolicy {
    /// Borrow the owned rules as a [`WritePolicy`] for evaluation via `evaluate_write`.
    pub fn with_policy<R>(&self, f: impl FnOnce(&WritePolicy<'_>) -> R) -> R {
        let rules: Vec<RefProtectionRule<'_>> = self
            .rules
            .iter()
            .map(StoredRefProtectionRule::as_rule)
            .collect();
        let policy = WritePolicy {
            rules: &rules,
            default_max_push_bytes: self.default_max_push_bytes,
            default_max_blob_bytes: self.default_max_blob_bytes,
            scan_secrets_globally: self.scan_secrets_globally,
            allow_owner_override: self.allow_owner_override,
        };
        f(&policy)
    }
}

/// Owned, SQLite-persisted representation of [`PolicyAuditEvent`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredPolicyAuditEvent {
    pub id: i64,
    pub repo_id: String,
    pub write_path: WritePath,
    pub actor: String,
    pub ref_name: String,
    pub outcome: AuditOutcome,
    pub rule: String,
    pub detail: String,
    pub created_at_ms: i64,
}

impl SqliteStore {
    /// Persist (replace) the write policy defaults and ref protection rules for a hosted repository.
    pub fn set_write_policy(
        &mut self,
        repo_id: &HostedRepoId,
        policy: &StoredWritePolicy,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        if self._writer_lock.is_none() {
            return Err(StoreError::InvalidInput(
                "write policy updates require a writer".into(),
            ));
        }
        let default_max_push = policy.default_max_push_bytes.map(to_sql_u64).transpose()?;
        let default_max_blob = policy.default_max_blob_bytes.map(to_sql_u64).transpose()?;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO repo_write_policies (
                repo_id, default_max_push_bytes, default_max_blob_bytes,
                scan_secrets_globally, allow_owner_override, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (repo_id) DO UPDATE SET
                default_max_push_bytes = excluded.default_max_push_bytes,
                default_max_blob_bytes = excluded.default_max_blob_bytes,
                scan_secrets_globally = excluded.scan_secrets_globally,
                allow_owner_override = excluded.allow_owner_override,
                updated_at_ms = excluded.updated_at_ms",
            params![
                repo_id.0,
                default_max_push,
                default_max_blob,
                i64::from(policy.scan_secrets_globally),
                i64::from(policy.allow_owner_override),
                now_ms
            ],
        )?;
        tx.execute(
            "DELETE FROM repo_ref_protection_rules WHERE repo_id = ?1",
            [&repo_id.0],
        )?;
        for rule in &policy.rules {
            insert_rule(&tx, &repo_id.0, rule)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Insert or update a single [`StoredRefProtectionRule`] for a hosted repository.
    pub fn upsert_ref_protection_rule(
        &mut self,
        repo_id: &HostedRepoId,
        rule: &StoredRefProtectionRule,
    ) -> Result<(), StoreError> {
        if self._writer_lock.is_none() {
            return Err(StoreError::InvalidInput(
                "ref protection rule updates require a writer".into(),
            ));
        }
        insert_rule(&self.conn, &repo_id.0, rule)
    }

    /// Load the persisted [`StoredWritePolicy`] for a hosted repository.
    ///
    /// Returns [`StoredWritePolicy::default`] when no explicit row exists for the repository.
    pub fn get_write_policy(
        &self,
        repo_id: &HostedRepoId,
    ) -> Result<StoredWritePolicy, StoreError> {
        if self.schema_version()? < WRITE_POLICY_SCHEMA_VERSION {
            return Err(StoreError::InvalidInput(
                "database schema does not support write policies".into(),
            ));
        }
        load_write_policy(&self.conn, &repo_id.0)
    }

    /// Append a [`PolicyAuditEvent`] record for a repository.
    pub fn record_policy_audit_event(
        &self,
        repo_id: &str,
        event: &PolicyAuditEvent<'_>,
        now_ms: i64,
    ) -> Result<i64, StoreError> {
        if self._writer_lock.is_none() {
            return Err(StoreError::InvalidInput(
                "recording policy audit events requires a writer".into(),
            ));
        }
        record_policy_audit_event_in_conn(&self.conn, repo_id, event, now_ms)
    }

    /// List all persisted [`StoredPolicyAuditEvent`] records for a repository in chronological order.
    pub fn list_policy_audit_events(
        &self,
        repo_id: &str,
    ) -> Result<Vec<StoredPolicyAuditEvent>, StoreError> {
        if self.schema_version()? < WRITE_POLICY_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT id, repo_id, write_path, actor, ref_name, outcome, rule, detail, created_at_ms
             FROM policy_audit_events
             WHERE repo_id = ?1
             ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([repo_id], |row| {
                let write_path = parse_write_path(row.get_ref(2)?.as_str()?)?;
                let outcome = parse_outcome(row.get_ref(5)?.as_str()?)?;
                Ok(StoredPolicyAuditEvent {
                    id: row.get(0)?,
                    repo_id: row.get(1)?,
                    write_path,
                    actor: row.get(3)?,
                    ref_name: row.get(4)?,
                    outcome,
                    rule: row.get(6)?,
                    detail: row.get(7)?,
                    created_at_ms: row.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

pub(crate) fn load_write_policy(
    conn: &Connection,
    repo_id: &str,
) -> Result<StoredWritePolicy, StoreError> {
    let defaults = conn
        .query_row(
            "SELECT default_max_push_bytes, default_max_blob_bytes,
                    scan_secrets_globally, allow_owner_override
             FROM repo_write_policies
             WHERE repo_id = ?1",
            [repo_id],
            |row| {
                Ok((
                    row.get::<_, Option<i64>>(0)?,
                    row.get::<_, Option<i64>>(1)?,
                    row.get::<_, i64>(2)? != 0,
                    row.get::<_, i64>(3)? != 0,
                ))
            },
        )
        .optional()?;

    let mut policy = StoredWritePolicy::default();
    if let Some((max_push, max_blob, scan_secrets, allow_override)) = defaults {
        policy.default_max_push_bytes = max_push.map(from_sql_u64).transpose()?;
        policy.default_max_blob_bytes = max_blob.map(from_sql_u64).transpose()?;
        policy.scan_secrets_globally = scan_secrets;
        policy.allow_owner_override = allow_override;
    }

    let mut stmt = conn.prepare(
        "SELECT name, pattern, allow_direct_push, allow_force_push, allow_delete,
                require_signature, max_push_bytes, max_blob_bytes, scan_secrets, priority
         FROM repo_ref_protection_rules
         WHERE repo_id = ?1
         ORDER BY priority ASC, id ASC",
    )?;
    let rows = stmt.query_map([repo_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, i64>(2)? != 0,
            row.get::<_, i64>(3)? != 0,
            row.get::<_, i64>(4)? != 0,
            row.get::<_, i64>(5)? != 0,
            row.get::<_, Option<i64>>(6)?,
            row.get::<_, Option<i64>>(7)?,
            row.get::<_, i64>(8)? != 0,
            row.get::<_, i64>(9)?,
        ))
    })?;
    for row in rows {
        let (
            name,
            pattern,
            allow_direct_push,
            allow_force_push,
            allow_delete,
            require_signature,
            max_push_bytes,
            max_blob_bytes,
            scan_secrets,
            priority,
        ) = row?;
        policy.rules.push(StoredRefProtectionRule {
            name,
            pattern,
            allow_direct_push,
            allow_force_push,
            allow_delete,
            require_signature,
            max_push_bytes: max_push_bytes.map(from_sql_u64).transpose()?,
            max_blob_bytes: max_blob_bytes.map(from_sql_u64).transpose()?,
            scan_secrets,
            priority,
        });
    }
    Ok(policy)
}

pub(crate) fn record_policy_audit_event_in_conn(
    conn: &Connection,
    repo_id: &str,
    event: &PolicyAuditEvent<'_>,
    now_ms: i64,
) -> Result<i64, StoreError> {
    conn.execute(
        "INSERT INTO policy_audit_events (
            repo_id, write_path, actor, ref_name, outcome, rule, detail, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![
            repo_id,
            event.write_path.as_str(),
            event.actor,
            event.ref_name,
            outcome_as_str(event.outcome),
            event.rule,
            event.detail,
            now_ms,
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

fn insert_rule(
    conn: &Connection,
    repo_id: &str,
    rule: &StoredRefProtectionRule,
) -> Result<(), StoreError> {
    if rule.name.trim().is_empty() || rule.pattern.trim().is_empty() {
        return Err(StoreError::InvalidInput(
            "ref protection rule name and pattern must be non-empty".into(),
        ));
    }
    let max_push = rule.max_push_bytes.map(to_sql_u64).transpose()?;
    let max_blob = rule.max_blob_bytes.map(to_sql_u64).transpose()?;
    conn.execute(
        "INSERT INTO repo_ref_protection_rules (
            repo_id, name, pattern, allow_direct_push, allow_force_push, allow_delete,
            require_signature, max_push_bytes, max_blob_bytes, scan_secrets, priority
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT (repo_id, name) DO UPDATE SET
            pattern = excluded.pattern,
            allow_direct_push = excluded.allow_direct_push,
            allow_force_push = excluded.allow_force_push,
            allow_delete = excluded.allow_delete,
            require_signature = excluded.require_signature,
            max_push_bytes = excluded.max_push_bytes,
            max_blob_bytes = excluded.max_blob_bytes,
            scan_secrets = excluded.scan_secrets,
            priority = excluded.priority",
        params![
            repo_id,
            rule.name,
            rule.pattern,
            i64::from(rule.allow_direct_push),
            i64::from(rule.allow_force_push),
            i64::from(rule.allow_delete),
            i64::from(rule.require_signature),
            max_push,
            max_blob,
            i64::from(rule.scan_secrets),
            rule.priority,
        ],
    )?;
    Ok(())
}

fn to_sql_u64(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::InvalidInput("policy byte limit exceeds SQLite range".into()))
}

fn from_sql_u64(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value)
        .map_err(|_| StoreError::InvalidInput("negative byte limit in policy store".into()))
}

fn outcome_as_str(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Allowed => "allowed",
        AuditOutcome::Overridden => "overridden",
        AuditOutcome::Refused => "refused",
    }
}

fn parse_outcome(raw: &str) -> rusqlite::Result<AuditOutcome> {
    match raw {
        "allowed" => Ok(AuditOutcome::Allowed),
        "overridden" => Ok(AuditOutcome::Overridden),
        "refused" => Ok(AuditOutcome::Refused),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn parse_write_path(raw: &str) -> rusqlite::Result<WritePath> {
    match raw {
        "git_push" => Ok(WritePath::GitPush),
        "api" => Ok(WritePath::Api),
        "web" => Ok(WritePath::Web),
        "landing_queue" => Ok(WritePath::LandingQueue),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

#[cfg(test)]
mod tests {
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};

    use super::*;
    use crate::hosted_repo::NewHostedRepo;
    use crate::tests::{cleanup, temp_db};

    #[test]
    fn write_policy_rules_and_audit_events_round_trip() {
        let db = temp_db("write-policy-roundtrip");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        let repo = store
            .create_hosted_repo(
                "Alice",
                NewHostedRepo {
                    owner: "Alice",
                    name: "core",
                    visibility: RepoVisibility::Public,
                    description: "test",
                },
                RepoLimits::default(),
                100,
            )
            .unwrap();

        assert_eq!(
            store.get_write_policy(&repo.id).unwrap(),
            StoredWritePolicy::default()
        );

        let policy = StoredWritePolicy {
            rules: vec![StoredRefProtectionRule {
                name: "protect-main".into(),
                pattern: "refs/heads/main".into(),
                allow_direct_push: false,
                allow_force_push: false,
                allow_delete: false,
                require_signature: true,
                max_push_bytes: Some(4096),
                max_blob_bytes: Some(1024),
                scan_secrets: true,
                priority: 1,
            }],
            default_max_push_bytes: Some(10_000),
            default_max_blob_bytes: Some(2_000),
            scan_secrets_globally: true,
            allow_owner_override: true,
        };
        store.set_write_policy(&repo.id, &policy, 200).unwrap();
        assert_eq!(store.get_write_policy(&repo.id).unwrap(), policy);

        let event = PolicyAuditEvent {
            write_path: WritePath::GitPush,
            actor: "Bob",
            ref_name: "refs/heads/main",
            outcome: AuditOutcome::Refused,
            rule: "protect-main",
            detail: "direct updates to this protected ref are not allowed",
        };
        let id = store
            .record_policy_audit_event(&repo.id.0, &event, 300)
            .unwrap();
        let events = store.list_policy_audit_events(&repo.id.0).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].id, id);
        assert_eq!(events[0].outcome, AuditOutcome::Refused);
        assert_eq!(events[0].rule, "protect-main");
        assert_eq!(events[0].actor, "Bob");
        drop(store);
        cleanup(&db);
    }
}
