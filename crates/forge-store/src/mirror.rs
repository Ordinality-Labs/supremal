//! Persist direction, sync observations, retention, and outgoing leases.

use forge_core::authority_switch::{SwitchState, SwitchStep, WritableAuthority};
use forge_core::hosted_repo::HostedRepoId;
use forge_core::mirror::{MirrorConfig, MirrorState, Refs, RepositoryAuthority};
use rusqlite::{OptionalExtension, Row, params};

use crate::authority_switch::insert_authority_switch_tx;
use crate::migrations::AUTHORITY_SWITCH_SCHEMA_VERSION;
use crate::{SqliteStore, StoreError};

pub fn mirror_repository_name(repo_id: &str) -> String {
    format!(
        "repository-mirrors/{}.git",
        crate::sha256_hex(repo_id.as_bytes())
    )
}

const SELECT: &str = "SELECT repo_id, direction, remote_address, local_path, retention_secs,
    state, stopped_reason, last_attempt_at_ms, last_success_at_ms, last_source_commit_at_ms,
    refs_behind, hosted_repo_id FROM repository_mirrors";

const SELECT_LEGACY: &str = "SELECT repo_id, direction, remote_address, local_path, retention_secs,
    state, stopped_reason, last_attempt_at_ms, last_success_at_ms, last_source_commit_at_ms,
    refs_behind, NULL FROM repository_mirrors";

#[derive(Debug, PartialEq, Eq)]
pub struct RepositoryMirror {
    pub repo_id: String,
    pub hosted_repo_id: Option<HostedRepoId>,
    pub config: MirrorConfig,
    pub local_path: String,
    pub retention_secs: u64,
    pub state: MirrorState,
    pub last_attempt_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_source_commit_at_ms: Option<i64>,
    pub refs_behind: Option<usize>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RetainedCommit {
    pub ref_name: String,
    pub old_oid: String,
    pub change_kind: String,
    pub retention_ref: String,
    pub retained_at_ms: i64,
    pub expires_at_ms: i64,
}

impl SqliteStore {
    pub fn create_mirror(
        &self,
        repo_id: &str,
        config: &MirrorConfig,
        local_path: &str,
        retention_secs: u64,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let retention_secs = i64::try_from(retention_secs).map_err(|_| {
            StoreError::InvalidInput("retention exceeds SQLite integer range".into())
        })?;
        let authority = match config.authority() {
            RepositoryAuthority::Remote { .. } => "remote",
            RepositoryAuthority::Local => "local",
        };
        self.conn.execute(
            "INSERT INTO repository_mirrors
                (repo_id, direction, authority_kind, remote_address, local_path, retention_secs,
                 state, lag_reason, created_at_ms, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'never_synced', 'mirror has never synced', ?7, ?7)",
            params![
                repo_id,
                config.direction().as_str(),
                authority,
                config.remote_address(),
                local_path,
                retention_secs,
                now_ms
            ],
        )?;
        Ok(())
    }

    pub fn create_hosted_mirror(
        &mut self,
        repo_id: &str,
        hosted_repo_id: &HostedRepoId,
        config: &MirrorConfig,
        local_path: &str,
        retention_secs: u64,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let retention_secs = i64::try_from(retention_secs).map_err(|_| {
            StoreError::InvalidInput("retention exceeds SQLite integer range".into())
        })?;
        let authority = match config.authority() {
            RepositoryAuthority::Remote { .. } => "remote",
            RepositoryAuthority::Local => "local",
        };
        let initial_switch = match config {
            MirrorConfig::Incoming { .. } => SwitchState::new(1),
            MirrorConfig::Outgoing { .. } => SwitchState {
                step: SwitchStep::MirrorBack,
                authority: WritableAuthority::Supremal,
                epoch: 1,
                sealed: false,
                refs_matched: true,
                human_approved: true,
            },
        };
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO repository_mirrors
                (repo_id, direction, authority_kind, remote_address, local_path, retention_secs,
                 state, lag_reason, created_at_ms, updated_at_ms, hosted_repo_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'never_synced', 'mirror has never synced', ?7, ?7, ?8)",
            params![
                repo_id,
                config.direction().as_str(),
                authority,
                config.remote_address(),
                local_path,
                retention_secs,
                now_ms,
                hosted_repo_id.0,
            ],
        )?;
        let switch_exists: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM repository_authority_switches WHERE hosted_repo_id = ?1)",
            [&hosted_repo_id.0],
            |row| row.get(0),
        )?;
        if !switch_exists {
            insert_authority_switch_tx(&tx, hosted_repo_id, initial_switch, now_ms)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn update_mirror_direction(
        &mut self,
        repo_id: &str,
        config: &MirrorConfig,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        let authority = match config.authority() {
            RepositoryAuthority::Remote { .. } => "remote",
            RepositoryAuthority::Local => "local",
        };
        let tx = self.conn.transaction()?;
        let updated = tx.execute(
            "UPDATE repository_mirrors
             SET direction = ?2, authority_kind = ?3, remote_address = ?4, updated_at_ms = ?5
             WHERE repo_id = ?1",
            params![
                repo_id,
                config.direction().as_str(),
                authority,
                config.remote_address(),
                now_ms,
            ],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidInput("mirror not found".into()));
        }
        tx.commit()?;
        Ok(())
    }

    pub fn get_mirror(&self, repo_id: &str) -> Result<Option<RepositoryMirror>, StoreError> {
        let select = if self.schema_version()? >= AUTHORITY_SWITCH_SCHEMA_VERSION {
            SELECT
        } else {
            SELECT_LEGACY
        };
        Ok(self
            .conn
            .query_row(
                &format!("{select} WHERE repo_id = ?1"),
                [repo_id],
                read_mirror,
            )
            .optional()?)
    }

    pub fn get_mirror_by_hosted_repo_id(
        &self,
        hosted_repo_id: &HostedRepoId,
    ) -> Result<Option<RepositoryMirror>, StoreError> {
        if self.schema_version()? < AUTHORITY_SWITCH_SCHEMA_VERSION {
            return Ok(None);
        }
        Ok(self
            .conn
            .query_row(
                &format!("{SELECT} WHERE hosted_repo_id = ?1"),
                [&hosted_repo_id.0],
                read_mirror,
            )
            .optional()?)
    }

    pub fn list_mirrors(&self) -> Result<Vec<RepositoryMirror>, StoreError> {
        let select = if self.schema_version()? >= AUTHORITY_SWITCH_SCHEMA_VERSION {
            SELECT
        } else {
            SELECT_LEGACY
        };
        let mut statement = self.conn.prepare(&format!("{select} ORDER BY repo_id"))?;
        Ok(statement
            .query_map([], read_mirror)?
            .collect::<Result<Vec<_>, _>>()?)
    }

    pub fn record_mirror_success(
        &mut self,
        repo_id: &str,
        now_ms: i64,
        source_commit_at_ms: Option<i64>,
        retained: &[RetainedCommit],
        outgoing_remote_refs: Option<&Refs>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        let updated = tx.execute(
            "UPDATE repository_mirrors SET state = 'active', stopped_reason = NULL, lag_reason = NULL,
                refs_behind = 0, last_attempt_at_ms = ?2, last_success_at_ms = ?2,
                last_source_commit_at_ms = ?3, updated_at_ms = ?2
             WHERE repo_id = ?1 AND direction = ?4",
            params![repo_id, now_ms, source_commit_at_ms,
                if outgoing_remote_refs.is_some() { "outgoing" } else { "incoming" }],
        )?;
        if updated != 1 {
            return Err(StoreError::InvalidInput(
                "mirror not found or sync outcome direction does not match".into(),
            ));
        }
        for commit in retained {
            tx.execute(
                "INSERT INTO mirror_retained_commits
                    (repo_id, ref_name, old_oid, change_kind, retention_ref, retained_at_ms, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (repo_id, retention_ref) DO UPDATE SET
                    ref_name = excluded.ref_name, old_oid = excluded.old_oid, change_kind = excluded.change_kind,
                    retained_at_ms = excluded.retained_at_ms, expires_at_ms = excluded.expires_at_ms",
                params![repo_id, commit.ref_name, commit.old_oid, commit.change_kind,
                    commit.retention_ref, commit.retained_at_ms, commit.expires_at_ms],
            )?;
        }
        if let Some(refs) = outgoing_remote_refs {
            tx.execute(
                "DELETE FROM mirror_remote_refs WHERE repo_id = ?1",
                [repo_id],
            )?;
            let mut insert = tx.prepare(
                "INSERT INTO mirror_remote_refs (repo_id, ref_name, last_known_oid) VALUES (?1, ?2, ?3)"
            )?;
            for (name, oid) in refs {
                insert.execute(params![repo_id, name, oid])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_mirror_stop(
        &self,
        repo_id: &str,
        now_ms: i64,
        reason: &str,
        refs_behind: Option<usize>,
    ) -> Result<(), StoreError> {
        let refs_behind = refs_behind.map(i64::try_from).transpose().map_err(|_| {
            StoreError::InvalidInput("ref count exceeds SQLite integer range".into())
        })?;
        let count = self.conn.execute(
            "UPDATE repository_mirrors SET state = 'stopped', stopped_reason = ?3,
                lag_reason = ?3, refs_behind = ?4, last_attempt_at_ms = ?2, updated_at_ms = ?2
             WHERE repo_id = ?1",
            params![repo_id, now_ms, reason, refs_behind],
        )?;
        if count != 1 {
            return Err(StoreError::InvalidInput("mirror not found".into()));
        }
        Ok(())
    }

    pub fn mirror_remote_refs(&self, repo_id: &str) -> Result<Refs, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT ref_name, last_known_oid FROM mirror_remote_refs WHERE repo_id = ?1",
        )?;
        Ok(statement
            .query_map([repo_id], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Refs, _>>()?)
    }

    pub fn list_retained_mirror_commits(
        &self,
        repo_id: &str,
    ) -> Result<Vec<RetainedCommit>, StoreError> {
        let mut statement = self.conn.prepare(
            "SELECT ref_name, old_oid, change_kind, retention_ref, retained_at_ms, expires_at_ms
             FROM mirror_retained_commits WHERE repo_id = ?1 ORDER BY expires_at_ms, id",
        )?;
        Ok(statement
            .query_map([repo_id], |row| {
                Ok(RetainedCommit {
                    ref_name: row.get(0)?,
                    old_oid: row.get(1)?,
                    change_kind: row.get(2)?,
                    retention_ref: row.get(3)?,
                    retained_at_ms: row.get(4)?,
                    expires_at_ms: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?)
    }

    pub fn prune_retained_mirror_commits(
        &self,
        repo_id: &str,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        Ok(self.conn.execute(
            "DELETE FROM mirror_retained_commits WHERE repo_id = ?1 AND expires_at_ms <= ?2",
            params![repo_id, now_ms],
        )?)
    }
}

fn read_mirror(row: &Row<'_>) -> rusqlite::Result<RepositoryMirror> {
    let address = row.get(2)?;
    let config = match row.get::<_, String>(1)?.as_str() {
        "incoming" => MirrorConfig::Incoming { source: address },
        "outgoing" => MirrorConfig::Outgoing {
            destination: address,
        },
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    let state = match row.get::<_, String>(5)?.as_str() {
        "never_synced" => MirrorState::NeverSynced,
        "active" => MirrorState::Active,
        "stopped" => MirrorState::Stopped {
            reason: row.get(6)?,
        },
        _ => return Err(rusqlite::Error::InvalidQuery),
    };
    Ok(RepositoryMirror {
        repo_id: row.get(0)?,
        hosted_repo_id: row.get::<_, Option<String>>(11)?.map(HostedRepoId),
        config,
        local_path: row.get(3)?,
        retention_secs: u64::try_from(row.get::<_, i64>(4)?)
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
        state,
        last_attempt_at_ms: row.get(7)?,
        last_success_at_ms: row.get(8)?,
        last_source_commit_at_ms: row.get(9)?,
        refs_behind: row
            .get::<_, Option<i64>>(10)?
            .map(usize::try_from)
            .transpose()
            .map_err(|_| rusqlite::Error::InvalidQuery)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations::{
        CURRENT_SCHEMA_VERSION, RUNNER_REPORT_SCHEMA_VERSION, backup_path_for,
    };

    #[test]
    fn migrates_runner_database_and_persists_one_authority() {
        let db = crate::tests::temp_db("mirror-migration");
        let store = SqliteStore::open_for_test(&db).unwrap();
        store
            .conn
            .execute_batch(
                "DROP TABLE mirror_remote_refs; DROP TABLE mirror_retained_commits;
             DROP TABLE repository_mirrors;
             DROP TABLE IF EXISTS push_outbox; DROP TABLE IF EXISTS push_record_refs;
             DROP TABLE IF EXISTS push_records; DROP TABLE IF EXISTS repo_refs;
             DROP TABLE IF EXISTS rate_budgets;
             DELETE FROM schema_migrations WHERE version >= 20;
             PRAGMA user_version = 19;
             INSERT INTO runner_report_deliveries (stream_id, attempt, payload_id, tries)
             VALUES ('preserved', 1, 'payload', 1);",
            )
            .unwrap();
        drop(store);

        let store = SqliteStore::open_for_test(&db).unwrap();
        assert!(backup_path_for(&db, RUNNER_REPORT_SCHEMA_VERSION).exists());
        assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(store.latest_runner_delivery("preserved").unwrap().is_some());
        assert!(store.list_mirrors().unwrap().is_empty());
        let config = MirrorConfig::Incoming {
            source: "source".into(),
        };
        store.create_mirror("a", &config, "path", 10, 1).unwrap();
        assert_eq!(store.get_mirror("a").unwrap().unwrap().config, config);
        assert!(store.get_mirror("missing").unwrap().is_none());
        assert!(store.create_mirror("b", &config, "path", 10, 2).is_err());
        assert!(
            store
                .conn
                .execute("UPDATE repository_mirrors SET authority_kind = 'local'", [])
                .is_err()
        );
    }

    #[test]
    fn records_success_expiry_and_stops_without_losing_history() {
        let db = crate::tests::temp_db("mirror-retention");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        store
            .create_mirror(
                "a",
                &MirrorConfig::Incoming {
                    source: "remote".into(),
                },
                "path",
                10,
                0,
            )
            .unwrap();
        let commit = RetainedCommit {
            ref_name: "refs/heads/main".into(),
            old_oid: "old".into(),
            change_kind: "force_push".into(),
            retention_ref: "refs/supremal/retained/10001/0".into(),
            retained_at_ms: 1,
            expires_at_ms: 10_001,
        };
        store
            .record_mirror_success("a", 1, Some(0), &[commit], None)
            .unwrap();
        store
            .record_mirror_stop("a", 2, "source lost", None)
            .unwrap();
        let mirror = store.get_mirror("a").unwrap().unwrap();
        assert_eq!(
            mirror.state,
            MirrorState::Stopped {
                reason: "source lost".into()
            }
        );
        assert_eq!(mirror.last_success_at_ms, Some(1));
        assert_eq!(mirror.last_attempt_at_ms, Some(2));
        assert_eq!(mirror.last_source_commit_at_ms, Some(0));
        assert_eq!(store.prune_retained_mirror_commits("a", 10_000).unwrap(), 0);
        assert_eq!(store.list_retained_mirror_commits("a").unwrap().len(), 1);
        assert_eq!(store.prune_retained_mirror_commits("a", 10_001).unwrap(), 1);
        assert!(store.list_retained_mirror_commits("a").unwrap().is_empty());
    }

    #[test]
    fn advances_outgoing_leases_only_on_success() {
        let db = crate::tests::temp_db("mirror-leases");
        let mut store = SqliteStore::open_for_test(&db).unwrap();
        store
            .create_mirror(
                "a",
                &MirrorConfig::Outgoing {
                    destination: "remote".into(),
                },
                "path",
                10,
                0,
            )
            .unwrap();
        assert!(store.mirror_remote_refs("a").unwrap().is_empty());
        let refs = [("refs/heads/main".into(), "old".into())].into();
        assert!(
            store
                .record_mirror_success("a", 1, None, &[], None)
                .is_err()
        );
        store
            .record_mirror_success("a", 1, None, &[], Some(&refs))
            .unwrap();
        store
            .record_mirror_stop("a", 2, "diverged", Some(2))
            .unwrap();
        assert_eq!(store.mirror_remote_refs("a").unwrap(), refs);
        assert_eq!(store.get_mirror("a").unwrap().unwrap().refs_behind, Some(2));
        store
            .record_mirror_success("a", 3, None, &[], Some(&Refs::new()))
            .unwrap();
        assert!(store.mirror_remote_refs("a").unwrap().is_empty());
        assert_eq!(
            store.get_mirror("a").unwrap().unwrap().state,
            MirrorState::Active
        );
    }
}
