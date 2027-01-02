//! Persisted read-only repository import runs and fenced authority-switch cutovers.

use std::fmt;

use forge_core::authority_switch::{
    SwitchError, SwitchState, SwitchStep, WritableAuthority, advance_switch, rollback_switch,
};
use forge_core::hosted_repo::canonical_key;
use forge_core::repo_import::{
    ImportLossReport, ImportRecordKind, ImportSource, ImportValidationError, ImportedApproval,
    ImportedAuthor, RecordLossEntry, validate_import_report,
};
use rusqlite::{OptionalExtension, params};

use crate::migrations::MIRROR_SCHEDULER_AND_MIGRATION_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

#[derive(Debug)]
pub enum RepoMigrationError {
    ImportValidation(ImportValidationError),
    Switch(SwitchError),
    InvalidInput(String),
    Store(StoreError),
}

impl fmt::Display for RepoMigrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ImportValidation(ImportValidationError::SourceNotReadOnly) => {
                f.write_str("import source must be read-only")
            }
            Self::ImportValidation(ImportValidationError::ExceedsApiBudget {
                required,
                remaining,
            }) => write!(
                f,
                "estimated API requests ({required}) exceed remaining budget ({remaining})"
            ),
            Self::ImportValidation(ImportValidationError::UnreconciledRecordKind { kind }) => {
                write!(
                    f,
                    "unreconciled import record counts or missing note for {}",
                    kind.as_str()
                )
            }
            Self::Switch(SwitchError::AlreadySealed) => {
                f.write_str("authority switch is already sealed")
            }
            Self::Switch(SwitchError::RefsNotMatched) => {
                f.write_str("refs must be verified as matched before switching or rolling back")
            }
            Self::Switch(SwitchError::ApprovalRequired) => {
                f.write_str("explicit human approval is required for this transition")
            }
            Self::Switch(SwitchError::InvalidStep { current, requested }) => write!(
                f,
                "invalid authority switch transition from {} to {}",
                current.as_str(),
                requested.as_str()
            ),
            Self::Switch(SwitchError::RollbackNotAllowed { step }) => {
                write!(f, "rollback is not allowed from {}", step.as_str())
            }
            Self::Switch(SwitchError::StaleEpoch { presented, current }) => write!(
                f,
                "stale fencing epoch {presented}; current epoch is {current}"
            ),
            Self::Switch(SwitchError::RepositoryFrozen) => {
                f.write_str("repository is frozen during cutover")
            }
            Self::Switch(SwitchError::WrongAuthority { requested, current }) => write!(
                f,
                "write rejected for authority {}; current authority is {}",
                authority_as_str(*requested),
                authority_as_str(*current)
            ),
            Self::InvalidInput(msg) => f.write_str(msg),
            Self::Store(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for RepoMigrationError {}

impl From<ImportValidationError> for RepoMigrationError {
    fn from(err: ImportValidationError) -> Self {
        Self::ImportValidation(err)
    }
}

impl From<SwitchError> for RepoMigrationError {
    fn from(err: SwitchError) -> Self {
        Self::Switch(err)
    }
}

impl From<StoreError> for RepoMigrationError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<rusqlite::Error> for RepoMigrationError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Store(err.into())
    }
}

pub const fn import_source_as_str(source: ImportSource) -> &'static str {
    match source {
        ImportSource::GitHub => "github",
        ImportSource::GitLab => "gitlab",
        ImportSource::Forgejo => "forgejo",
    }
}

pub fn parse_import_source(raw: &str) -> Option<ImportSource> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "github" => Some(ImportSource::GitHub),
        "gitlab" => Some(ImportSource::GitLab),
        "forgejo" => Some(ImportSource::Forgejo),
        _ => None,
    }
}

pub fn parse_record_kind(raw: &str) -> Option<ImportRecordKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "commit" => Some(ImportRecordKind::Commit),
        "branch_or_tag" => Some(ImportRecordKind::BranchOrTag),
        "change" => Some(ImportRecordKind::Change),
        "review" => Some(ImportRecordKind::Review),
        "comment" => Some(ImportRecordKind::Comment),
        "label" => Some(ImportRecordKind::Label),
        "release" => Some(ImportRecordKind::Release),
        "file" => Some(ImportRecordKind::File),
        "setting" => Some(ImportRecordKind::Setting),
        _ => None,
    }
}

pub const fn authority_as_str(authority: WritableAuthority) -> &'static str {
    match authority {
        WritableAuthority::Remote => "remote",
        WritableAuthority::Frozen => "frozen",
        WritableAuthority::Supremal => "supremal",
    }
}

pub fn parse_authority(raw: &str) -> Option<WritableAuthority> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "remote" => Some(WritableAuthority::Remote),
        "frozen" => Some(WritableAuthority::Frozen),
        "supremal" => Some(WritableAuthority::Supremal),
        _ => None,
    }
}

pub fn parse_switch_step(raw: &str) -> Option<SwitchStep> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mirror" => Some(SwitchStep::Mirror),
        "freeze_source" => Some(SwitchStep::FreezeSource),
        "final_sync_and_compare" => Some(SwitchStep::FinalSyncAndCompare),
        "switch" => Some(SwitchStep::Switch),
        "mirror_back" => Some(SwitchStep::MirrorBack),
        "seal" => Some(SwitchStep::Seal),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedLossEntry {
    pub kind: ImportRecordKind,
    pub source_count: u64,
    pub exact_count: u64,
    pub changed_count: u64,
    pub dropped_count: u64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportAuthorInput {
    pub source_name: String,
    pub supremal_account_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportApprovalInput {
    pub source_id: String,
    pub author: ImportAuthorInput,
    pub approved_at_ms: u64,
    pub source_verdict_approved: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewImportRun {
    pub source: ImportSource,
    pub read_only_source: bool,
    pub estimated_duration_secs: u64,
    pub estimated_api_requests: u64,
    pub api_budget_remaining: u64,
    pub entries: Vec<PersistedLossEntry>,
    pub authors: Vec<ImportAuthorInput>,
    pub approvals: Vec<ImportApprovalInput>,
    pub dry_run: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedImportRun {
    pub id: i64,
    pub repo_owner: String,
    pub repo_name: String,
    pub source: ImportSource,
    pub read_only_source: bool,
    pub estimated_duration_secs: u64,
    pub estimated_api_requests: u64,
    pub api_budget_remaining: u64,
    pub approvals_authorizing: bool,
    pub unmapped_authors_count: u64,
    pub status: String,
    pub created_at_ms: i64,
    pub entries: Vec<PersistedLossEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistedSwitchState {
    pub repo_owner: String,
    pub repo_name: String,
    pub state: SwitchState,
    pub updated_at_ms: i64,
}

impl SqliteStore {
    /// Validate an import loss report via `forge_core::repo_import::validate_import_report`
    /// and persist the run and its per-kind counts in SQLite.
    pub fn record_import_run(
        &mut self,
        owner: &str,
        name: &str,
        run: &NewImportRun,
        now_ms: i64,
    ) -> Result<PersistedImportRun, RepoMigrationError> {
        let borrowed_entries: Vec<RecordLossEntry<'_>> = run
            .entries
            .iter()
            .map(|entry| RecordLossEntry {
                kind: entry.kind,
                source_count: entry.source_count,
                exact_count: entry.exact_count,
                changed_count: entry.changed_count,
                dropped_count: entry.dropped_count,
                note: entry.note.as_deref(),
            })
            .collect();
        let report = ImportLossReport {
            source: run.source,
            read_only_source: run.read_only_source,
            estimated_duration_secs: run.estimated_duration_secs,
            estimated_api_requests: run.estimated_api_requests,
            api_budget_remaining: run.api_budget_remaining,
            entries: &borrowed_entries,
        };
        validate_import_report(&report)?;

        let unmapped_authors_count = run
            .authors
            .iter()
            .filter(|author| {
                !ImportedAuthor {
                    source_name: &author.source_name,
                    supremal_account_id: author.supremal_account_id.as_deref(),
                }
                .grants_access()
            })
            .count() as u64;

        let approvals_authorizing = run.approvals.iter().any(|approval| {
            ImportedApproval {
                source_id: &approval.source_id,
                author: ImportedAuthor {
                    source_name: &approval.author.source_name,
                    supremal_account_id: approval.author.supremal_account_id.as_deref(),
                },
                approved_at_ms: approval.approved_at_ms,
                source_verdict_approved: approval.source_verdict_approved,
            }
            .counts_as_current_approval()
        });

        let owner_key = canonical_key(owner);
        let name_key = canonical_key(name);
        let status = if run.dry_run { "dry_run" } else { "completed" };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO repo_import_runs
                (repo_owner, repo_name, source, read_only_source, estimated_duration_secs,
                 estimated_api_requests, api_budget_remaining, approvals_authorizing,
                 unmapped_authors_count, status, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                owner_key,
                name_key,
                import_source_as_str(run.source),
                i64::from(run.read_only_source),
                to_sql_u64(run.estimated_duration_secs, "estimated_duration_secs")?,
                to_sql_u64(run.estimated_api_requests, "estimated_api_requests")?,
                to_sql_u64(run.api_budget_remaining, "api_budget_remaining")?,
                i64::from(approvals_authorizing),
                to_sql_u64(unmapped_authors_count, "unmapped_authors_count")?,
                status,
                now_ms,
            ],
        )?;
        let run_id = tx.last_insert_rowid();
        for entry in &run.entries {
            tx.execute(
                "INSERT INTO repo_import_loss_entries
                    (run_id, kind, source_count, exact_count, changed_count, dropped_count, note)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    run_id,
                    entry.kind.as_str(),
                    to_sql_u64(entry.source_count, "source_count")?,
                    to_sql_u64(entry.exact_count, "exact_count")?,
                    to_sql_u64(entry.changed_count, "changed_count")?,
                    to_sql_u64(entry.dropped_count, "dropped_count")?,
                    entry.note.as_deref(),
                ],
            )?;
        }
        tx.commit()?;

        Ok(PersistedImportRun {
            id: run_id,
            repo_owner: owner_key,
            repo_name: name_key,
            source: run.source,
            read_only_source: run.read_only_source,
            estimated_duration_secs: run.estimated_duration_secs,
            estimated_api_requests: run.estimated_api_requests,
            api_budget_remaining: run.api_budget_remaining,
            approvals_authorizing,
            unmapped_authors_count,
            status: status.to_owned(),
            created_at_ms: now_ms,
            entries: run.entries.clone(),
        })
    }

    /// List persisted import runs for `(owner, name)` newest first.
    pub fn list_import_runs(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<Vec<PersistedImportRun>, StoreError> {
        if self.schema_version()? < MIRROR_SCHEDULER_AND_MIGRATION_SCHEMA_VERSION {
            return Ok(Vec::new());
        }
        let owner_key = canonical_key(owner);
        let name_key = canonical_key(name);
        let mut stmt = self.conn.prepare(
            "SELECT id, repo_owner, repo_name, source, read_only_source,
                    estimated_duration_secs, estimated_api_requests, api_budget_remaining,
                    approvals_authorizing, unmapped_authors_count, status, created_at_ms
             FROM repo_import_runs
             WHERE repo_owner = ?1 AND repo_name = ?2
             ORDER BY created_at_ms DESC, id DESC",
        )?;
        let rows = stmt
            .query_map(params![owner_key, name_key], |row| {
                let source = parse_import_source(&row.get::<_, String>(3)?)
                    .ok_or(rusqlite::Error::InvalidQuery)?;
                Ok(PersistedImportRun {
                    id: row.get(0)?,
                    repo_owner: row.get(1)?,
                    repo_name: row.get(2)?,
                    source,
                    read_only_source: row.get::<_, i64>(4)? != 0,
                    estimated_duration_secs: u64::try_from(row.get::<_, i64>(5)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    estimated_api_requests: u64::try_from(row.get::<_, i64>(6)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    api_budget_remaining: u64::try_from(row.get::<_, i64>(7)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    approvals_authorizing: row.get::<_, i64>(8)? != 0,
                    unmapped_authors_count: u64::try_from(row.get::<_, i64>(9)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    status: row.get(10)?,
                    created_at_ms: row.get(11)?,
                    entries: Vec::new(),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut runs = Vec::with_capacity(rows.len());
        let mut entry_stmt = self.conn.prepare(
            "SELECT kind, source_count, exact_count, changed_count, dropped_count, note
             FROM repo_import_loss_entries
             WHERE run_id = ?1
             ORDER BY kind ASC",
        )?;
        for mut run in rows {
            run.entries = entry_stmt
                .query_map([run.id], |row| {
                    let kind = parse_record_kind(&row.get::<_, String>(0)?)
                        .ok_or(rusqlite::Error::InvalidQuery)?;
                    Ok(PersistedLossEntry {
                        kind,
                        source_count: u64::try_from(row.get::<_, i64>(1)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        exact_count: u64::try_from(row.get::<_, i64>(2)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        changed_count: u64::try_from(row.get::<_, i64>(3)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        dropped_count: u64::try_from(row.get::<_, i64>(4)?)
                            .map_err(|_| rusqlite::Error::InvalidQuery)?,
                        note: row.get(5)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
            runs.push(run);
        }
        Ok(runs)
    }

    /// Read persisted authority-switch state for `(owner, name)`.
    pub fn get_authority_switch(
        &self,
        owner: &str,
        name: &str,
    ) -> Result<Option<PersistedSwitchState>, StoreError> {
        if self.schema_version()? < MIRROR_SCHEDULER_AND_MIGRATION_SCHEMA_VERSION {
            return Ok(None);
        }
        let owner_key = canonical_key(owner);
        let name_key = canonical_key(name);
        Ok(self
            .conn
            .query_row(
                "SELECT repo_owner, repo_name, step, authority, epoch, sealed,
                        refs_matched, human_approved, updated_at_ms
                 FROM repo_authority_switches
                 WHERE repo_owner = ?1 AND repo_name = ?2",
                params![owner_key, name_key],
                |row| {
                    let step = parse_switch_step(&row.get::<_, String>(2)?)
                        .ok_or(rusqlite::Error::InvalidQuery)?;
                    let authority = parse_authority(&row.get::<_, String>(3)?)
                        .ok_or(rusqlite::Error::InvalidQuery)?;
                    let epoch = u64::try_from(row.get::<_, i64>(4)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?;
                    Ok(PersistedSwitchState {
                        repo_owner: row.get(0)?,
                        repo_name: row.get(1)?,
                        state: SwitchState {
                            step,
                            authority,
                            epoch,
                            sealed: row.get::<_, i64>(5)? != 0,
                            refs_matched: row.get::<_, i64>(6)? != 0,
                            human_approved: row.get::<_, i64>(7)? != 0,
                        },
                        updated_at_ms: row.get(8)?,
                    })
                },
            )
            .optional()?)
    }

    /// Advance the repository authority switch by one fenced step and persist it.
    #[allow(clippy::too_many_arguments)]
    pub fn advance_authority_switch(
        &mut self,
        owner: &str,
        name: &str,
        expected_epoch: Option<u64>,
        next: SwitchStep,
        refs_matched: bool,
        human_approved: bool,
        now_ms: i64,
    ) -> Result<PersistedSwitchState, RepoMigrationError> {
        let owner_key = canonical_key(owner);
        let name_key = canonical_key(name);
        let current = self
            .get_authority_switch(&owner_key, &name_key)?
            .map_or(SwitchState::new(1), |existing| existing.state);
        if let Some(presented) = expected_epoch {
            current.check_epoch(presented)?;
        }
        let updated = advance_switch(current, next, refs_matched, human_approved)?;
        self.save_authority_switch(&owner_key, &name_key, updated, now_ms)
    }

    /// Roll back an unsealed authority switch to remote authority with a higher epoch.
    pub fn rollback_authority_switch(
        &mut self,
        owner: &str,
        name: &str,
        expected_epoch: Option<u64>,
        writes_carried_back: bool,
        human_approved: bool,
        now_ms: i64,
    ) -> Result<PersistedSwitchState, RepoMigrationError> {
        let owner_key = canonical_key(owner);
        let name_key = canonical_key(name);
        let current = self
            .get_authority_switch(&owner_key, &name_key)?
            .map_or(SwitchState::new(1), |existing| existing.state);
        if let Some(presented) = expected_epoch {
            current.check_epoch(presented)?;
        }
        let updated = rollback_switch(current, writes_carried_back, human_approved)?;
        self.save_authority_switch(&owner_key, &name_key, updated, now_ms)
    }

    fn save_authority_switch(
        &mut self,
        owner_key: &str,
        name_key: &str,
        state: SwitchState,
        now_ms: i64,
    ) -> Result<PersistedSwitchState, RepoMigrationError> {
        self.conn.execute(
            "INSERT INTO repo_authority_switches
                (repo_owner, repo_name, step, authority, epoch, sealed,
                 refs_matched, human_approved, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT (repo_owner, repo_name) DO UPDATE SET
                step = excluded.step,
                authority = excluded.authority,
                epoch = excluded.epoch,
                sealed = excluded.sealed,
                refs_matched = excluded.refs_matched,
                human_approved = excluded.human_approved,
                updated_at_ms = excluded.updated_at_ms",
            params![
                owner_key,
                name_key,
                state.step.as_str(),
                authority_as_str(state.authority),
                to_sql_u64(state.epoch, "epoch")?,
                i64::from(state.sealed),
                i64::from(state.refs_matched),
                i64::from(state.human_approved),
                now_ms,
            ],
        )?;
        Ok(PersistedSwitchState {
            repo_owner: owner_key.to_owned(),
            repo_name: name_key.to_owned(),
            state,
            updated_at_ms: now_ms,
        })
    }
}

fn to_sql_u64(value: u64, field: &str) -> Result<i64, RepoMigrationError> {
    i64::try_from(value)
        .map_err(|_| RepoMigrationError::InvalidInput(format!("{field} exceeds SQLite range")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persists_validated_import_run_and_rejects_invalid_reports() {
        let db = crate::tests::temp_db("repo-import-store");
        let mut store = SqliteStore::open_for_test(&db).unwrap();

        let valid = NewImportRun {
            source: ImportSource::GitHub,
            read_only_source: true,
            estimated_duration_secs: 45,
            estimated_api_requests: 120,
            api_budget_remaining: 4_000,
            entries: vec![
                PersistedLossEntry {
                    kind: ImportRecordKind::Commit,
                    source_count: 50,
                    exact_count: 50,
                    changed_count: 0,
                    dropped_count: 0,
                    note: None,
                },
                PersistedLossEntry {
                    kind: ImportRecordKind::Review,
                    source_count: 4,
                    exact_count: 0,
                    changed_count: 4,
                    dropped_count: 0,
                    note: Some("historical only".into()),
                },
            ],
            authors: vec![
                ImportAuthorInput {
                    source_name: "former-dev".into(),
                    supremal_account_id: None,
                },
                ImportAuthorInput {
                    source_name: "active-dev".into(),
                    supremal_account_id: Some("acct-1".into()),
                },
            ],
            approvals: vec![ImportApprovalInput {
                source_id: "rev-1".into(),
                author: ImportAuthorInput {
                    source_name: "former-dev".into(),
                    supremal_account_id: None,
                },
                approved_at_ms: 1_700_000_000_000,
                source_verdict_approved: true,
            }],
            dry_run: false,
        };
        let saved = store
            .record_import_run("Local", "Demo", &valid, 1000)
            .unwrap();
        assert!(!saved.approvals_authorizing);
        assert_eq!(saved.unmapped_authors_count, 1);
        assert_eq!(saved.entries.len(), 2);

        let listed = store.list_import_runs("local", "demo").unwrap();
        assert_eq!(listed, vec![saved]);

        let mut non_ro = valid.clone();
        non_ro.read_only_source = false;
        assert!(matches!(
            store.record_import_run("local", "demo", &non_ro, 2000),
            Err(RepoMigrationError::ImportValidation(
                ImportValidationError::SourceNotReadOnly
            ))
        ));

        let mut over_budget = valid;
        over_budget.estimated_api_requests = 5_000;
        assert!(matches!(
            store.record_import_run("local", "demo", &over_budget, 2000),
            Err(RepoMigrationError::ImportValidation(
                ImportValidationError::ExceedsApiBudget { .. }
            ))
        ));

        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn persists_fenced_authority_switch_lifecycle_and_blocks_post_seal_rollback() {
        let db = crate::tests::temp_db("authority-switch-store");
        let mut store = SqliteStore::open_for_test(&db).unwrap();

        assert!(
            store
                .get_authority_switch("local", "app")
                .unwrap()
                .is_none()
        );

        // Freeze source: epoch 1 -> 2
        let s1 = store
            .advance_authority_switch(
                "local",
                "app",
                Some(1),
                SwitchStep::FreezeSource,
                false,
                false,
                10,
            )
            .unwrap();
        assert_eq!(s1.state.step, SwitchStep::FreezeSource);
        assert_eq!(s1.state.authority, WritableAuthority::Frozen);
        assert_eq!(s1.state.epoch, 2);

        // Stale epoch rejected
        assert!(matches!(
            store.advance_authority_switch(
                "local",
                "app",
                Some(1),
                SwitchStep::FinalSyncAndCompare,
                true,
                false,
                20
            ),
            Err(RepoMigrationError::Switch(SwitchError::StaleEpoch {
                presented: 1,
                current: 2
            }))
        ));

        let s2 = store
            .advance_authority_switch(
                "local",
                "app",
                Some(2),
                SwitchStep::FinalSyncAndCompare,
                true,
                false,
                20,
            )
            .unwrap();
        assert_eq!(s2.state.epoch, 2);

        // Switch without approval rejected
        assert!(matches!(
            store.advance_authority_switch(
                "local",
                "app",
                Some(2),
                SwitchStep::Switch,
                true,
                false,
                30
            ),
            Err(RepoMigrationError::Switch(SwitchError::ApprovalRequired))
        ));

        let s3 = store
            .advance_authority_switch("local", "app", Some(2), SwitchStep::Switch, true, true, 30)
            .unwrap();
        assert_eq!(s3.state.authority, WritableAuthority::Supremal);
        assert_eq!(s3.state.epoch, 3);

        // Rollback before seal increments epoch and restores remote authority
        let rolled = store
            .rollback_authority_switch("local", "app", Some(3), true, true, 40)
            .unwrap();
        assert_eq!(rolled.state.step, SwitchStep::Mirror);
        assert_eq!(rolled.state.authority, WritableAuthority::Remote);
        assert_eq!(rolled.state.epoch, 4);

        // Advance all the way to Seal
        let s = store
            .advance_authority_switch(
                "local",
                "app",
                Some(4),
                SwitchStep::FreezeSource,
                false,
                false,
                50,
            )
            .unwrap();
        let s = store
            .advance_authority_switch(
                "local",
                "app",
                Some(s.state.epoch),
                SwitchStep::FinalSyncAndCompare,
                true,
                false,
                60,
            )
            .unwrap();
        let s = store
            .advance_authority_switch(
                "local",
                "app",
                Some(s.state.epoch),
                SwitchStep::Switch,
                true,
                true,
                70,
            )
            .unwrap();
        let s = store
            .advance_authority_switch(
                "local",
                "app",
                Some(s.state.epoch),
                SwitchStep::MirrorBack,
                true,
                false,
                80,
            )
            .unwrap();
        let sealed = store
            .advance_authority_switch(
                "local",
                "app",
                Some(s.state.epoch),
                SwitchStep::Seal,
                true,
                true,
                90,
            )
            .unwrap();
        assert!(sealed.state.sealed);
        assert_eq!(sealed.state.epoch, 7);

        // Rollback after seal is blocked
        assert!(matches!(
            store.rollback_authority_switch("local", "app", Some(7), true, true, 100),
            Err(RepoMigrationError::Switch(SwitchError::AlreadySealed))
        ));

        drop(store);
        crate::tests::cleanup(&db);
    }
}
