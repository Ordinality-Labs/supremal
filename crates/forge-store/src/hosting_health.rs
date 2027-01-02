//! Read-only SQLite hosting health snapshot for `doctor`.

use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::mirror::MirrorState;

use crate::migrations::{HOSTED_REPOS_SCHEMA_VERSION, MIRROR_SCHEMA_VERSION, PUSH_SCHEMA_VERSION};
use crate::{SqliteStore, StoreError};

/// Read-only snapshot of hosting tables (`repository_mirrors`, `push_records`,
/// and `hosted_repos`), gated by the database schema version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostingHealth {
    pub schema_version: u32,
    pub mirrors: Option<MirrorHealth>,
    pub pushes: Option<PushHealth>,
    pub hosted_repos: Option<HostedRepoHealth>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MirrorHealth {
    pub total: usize,
    pub active: usize,
    pub stopped: Vec<StoppedMirror>,
    pub never_synced: Vec<NeverSyncedMirror>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedMirror {
    pub repo_id: String,
    pub direction: String,
    pub reason: String,
    pub refs_behind: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeverSyncedMirror {
    pub repo_id: String,
    pub direction: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PushHealth {
    pub pending: Vec<PendingPush>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingPush {
    pub id: i64,
    pub repository: String,
    pub actor: Option<String>,
    pub git_pid: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostedRepoHealth {
    pub active: usize,
    pub archived: usize,
    pub deleted: usize,
    pub transitional: Vec<TransitionalHostedRepo>,
    pub expired_deleted: Vec<ExpiredDeletedHostedRepo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionalHostedRepo {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpiredDeletedHostedRepo {
    pub id: String,
    pub owner: String,
    pub name: String,
    pub purge_after_ms: i64,
}

impl SqliteStore {
    /// Inspect hosting tables read-only using the current wall-clock time.
    ///
    /// Never acquires the writer lock, reconciles state, or spawns Git.
    pub fn hosting_health(&self) -> Result<HostingHealth, StoreError> {
        self.hosting_health_at(now_ms())
    }

    /// Inspect hosting tables read-only at an explicit timestamp in milliseconds.
    pub fn hosting_health_at(&self, now_ms: i64) -> Result<HostingHealth, StoreError> {
        let schema_version = self.schema_version()?;
        let pushes = if schema_version >= PUSH_SCHEMA_VERSION {
            Some(self.push_health()?)
        } else {
            None
        };
        let mirrors = if schema_version >= MIRROR_SCHEMA_VERSION {
            Some(self.mirror_health()?)
        } else {
            None
        };
        let hosted_repos = if schema_version >= HOSTED_REPOS_SCHEMA_VERSION {
            Some(self.hosted_repo_health_at(now_ms)?)
        } else {
            None
        };
        Ok(HostingHealth {
            schema_version,
            mirrors,
            pushes,
            hosted_repos,
        })
    }

    fn mirror_health(&self) -> Result<MirrorHealth, StoreError> {
        let mirrors = self.list_mirrors()?;
        let mut health = MirrorHealth {
            total: mirrors.len(),
            ..MirrorHealth::default()
        };
        for mirror in mirrors {
            let direction = mirror.config.direction().as_str().to_owned();
            match mirror.state {
                MirrorState::Active => health.active += 1,
                MirrorState::Stopped { reason } => health.stopped.push(StoppedMirror {
                    repo_id: mirror.repo_id,
                    direction,
                    reason,
                    refs_behind: mirror.refs_behind,
                }),
                MirrorState::NeverSynced => health.never_synced.push(NeverSyncedMirror {
                    repo_id: mirror.repo_id,
                    direction,
                }),
            }
        }
        Ok(health)
    }

    fn push_health(&self) -> Result<PushHealth, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, repository, actor, git_pid
               FROM push_records
              WHERE accepted = 0
              ORDER BY repository, id",
        )?;
        let pending = stmt
            .query_map([], |row| {
                Ok(PendingPush {
                    id: row.get(0)?,
                    repository: row.get(1)?,
                    actor: row.get(2)?,
                    git_pid: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(PushHealth { pending })
    }

    fn hosted_repo_health_at(&self, now_ms: i64) -> Result<HostedRepoHealth, StoreError> {
        let mut health = HostedRepoHealth::default();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT state, COUNT(*) FROM hosted_repos GROUP BY state")?;
            let counts = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?
                .collect::<Result<Vec<_>, _>>()?;
            for (state, count) in counts {
                let count = usize::try_from(count).unwrap_or(0);
                match state.as_str() {
                    "active" => health.active = count,
                    "archived" => health.archived = count,
                    "deleted" => health.deleted = count,
                    _ => {}
                }
            }
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, owner, name, state
                   FROM hosted_repos
                  WHERE state IN ('creating', 'deleting', 'purging')
                  ORDER BY owner_canonical, canonical_name, id",
            )?;
            health.transitional = stmt
                .query_map([], |row| {
                    Ok(TransitionalHostedRepo {
                        id: row.get(0)?,
                        owner: row.get(1)?,
                        name: row.get(2)?,
                        state: row.get(3)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
        }
        {
            let mut stmt = self.conn.prepare(
                "SELECT id, owner, name, purge_after_ms
                   FROM hosted_repos
                  WHERE state = 'deleted' AND purge_after_ms < ?1
                  ORDER BY owner_canonical, canonical_name, id",
            )?;
            health.expired_deleted = stmt
                .query_map([now_ms], |row| {
                    Ok(ExpiredDeletedHostedRepo {
                        id: row.get(0)?,
                        owner: row.get(1)?,
                        name: row.get(2)?,
                        purge_after_ms: row.get(3)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;
        }
        Ok(health)
    }
}

/// Read hosting health without creating a database or taking the writer lock.
pub fn hosting_health() -> Result<Option<HostingHealth>, StoreError> {
    let Some(path) = SqliteStore::configured_path() else {
        return Ok(None);
    };
    if !path.try_exists()? {
        return Ok(None);
    }
    Ok(Some(SqliteStore::open_readonly(path)?.hosting_health()?))
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for read-only hosting health checks"
)]
fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_core::mirror::MirrorConfig;
    use rusqlite::params;

    use crate::hosted_repo::NewHostedRepo;
    use crate::migrations::CURRENT_SCHEMA_VERSION;

    #[test]
    fn healthy_store_reports_clean_hosting_health() {
        let db = crate::tests::temp_db("hosting-health-clean");
        let mut store = SqliteStore::open(&db).unwrap();
        let config = MirrorConfig::Incoming {
            source: "https://example.invalid/org/repo.git".into(),
        };
        store
            .create_mirror("org/repo", &config, "/tmp/mirror.git", 60, 1_000, None)
            .unwrap();
        store
            .record_mirror_success("org/repo", 2_000, Some(1_500), &[], None)
            .unwrap();
        store
            .create_hosted_repo(
                "alice",
                NewHostedRepo {
                    owner: "alice",
                    name: "app",
                    visibility: RepoVisibility::Private,
                    description: "demo",
                },
                RepoLimits::default(),
                1_000,
            )
            .unwrap();
        store
            .conn
            .execute(
                "INSERT INTO push_records (repository, actor, accepted, git_pid) VALUES (?1, ?2, 1, NULL)",
                params!["alice/app", "alice"],
            )
            .unwrap();

        // Keep the writer open and verify read-only inspection succeeds.
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let health = readonly.hosting_health_at(5_000).unwrap();
        assert_eq!(health.schema_version, CURRENT_SCHEMA_VERSION);

        let mirrors = health.mirrors.expect("mirrors checked");
        assert_eq!(mirrors.total, 1);
        assert_eq!(mirrors.active, 1);
        assert!(mirrors.stopped.is_empty());
        assert!(mirrors.never_synced.is_empty());

        let pushes = health.pushes.expect("pushes checked");
        assert!(pushes.pending.is_empty());

        let repos = health.hosted_repos.expect("hosted repos checked");
        assert_eq!(repos.active, 1);
        assert_eq!(repos.archived, 0);
        assert_eq!(repos.deleted, 0);
        assert!(repos.transitional.is_empty());
        assert!(repos.expired_deleted.is_empty());
    }

    #[test]
    fn reports_stopped_and_never_synced_mirrors_pending_pushes_and_stuck_repos_readonly() {
        let db = crate::tests::temp_db("hosting-health-degraded");
        let store = SqliteStore::open(&db).unwrap();

        // Stopped and never_synced mirrors
        let incoming = MirrorConfig::Incoming {
            source: "https://example.invalid/org/a.git".into(),
        };
        let outgoing = MirrorConfig::Outgoing {
            destination: "https://example.invalid/org/b.git".into(),
        };
        store
            .create_mirror("org/a", &incoming, "/tmp/a.git", 60, 1_000, None)
            .unwrap();
        store
            .record_mirror_stop("org/a", 2_000, "remote rejected auth", Some(4))
            .unwrap();
        store
            .create_mirror("org/b", &outgoing, "/tmp/b.git", 60, 1_000, None)
            .unwrap();

        // Pending push record (accepted = 0)
        store
            .conn
            .execute(
                "INSERT INTO push_records (repository, actor, accepted, git_pid) VALUES (?1, ?2, 0, ?3)",
                params!["alice/stuck-push", "alice", 4242_i64],
            )
            .unwrap();

        // Transitional and expired deleted hosted_repos rows
        for (id, name, state, deleted_at, purge_after) in [
            (
                "00000000000000000000000000000001",
                "creating-repo",
                "creating",
                None,
                None,
            ),
            (
                "00000000000000000000000000000002",
                "deleting-repo",
                "deleting",
                None,
                None,
            ),
            (
                "00000000000000000000000000000003",
                "purging-repo",
                "purging",
                Some(1_000_i64),
                Some(2_000_i64),
            ),
            (
                "00000000000000000000000000000004",
                "expired-repo",
                "deleted",
                Some(1_000_i64),
                Some(4_000_i64),
            ),
            (
                "00000000000000000000000000000005",
                "recoverable-repo",
                "deleted",
                Some(1_000_i64),
                Some(9_000_i64),
            ),
        ] {
            store
                .conn
                .execute(
                    "INSERT INTO hosted_repos
                        (id, owner, owner_canonical, name, canonical_name, visibility, state,
                         description, size_bytes, created_at_ms, updated_at_ms, deleted_at_ms, purge_after_ms)
                     VALUES (?1, 'alice', 'alice', ?2, ?2, 'private', ?3, '', 0, 1000, 1000, ?4, ?5)",
                    params![id, name, state, deleted_at, purge_after],
                )
                .unwrap();
        }

        // Open read-only while writer holds the lock.
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let health = readonly.hosting_health_at(5_000).unwrap();

        let mirrors = health.mirrors.unwrap();
        assert_eq!(mirrors.total, 2);
        assert_eq!(mirrors.active, 0);
        assert_eq!(
            mirrors.stopped,
            vec![StoppedMirror {
                repo_id: "org/a".into(),
                direction: "incoming".into(),
                reason: "remote rejected auth".into(),
                refs_behind: Some(4),
            }]
        );
        assert_eq!(
            mirrors.never_synced,
            vec![NeverSyncedMirror {
                repo_id: "org/b".into(),
                direction: "outgoing".into(),
            }]
        );

        let pushes = health.pushes.unwrap();
        assert_eq!(pushes.pending.len(), 1);
        assert_eq!(pushes.pending[0].repository, "alice/stuck-push");
        assert_eq!(pushes.pending[0].actor.as_deref(), Some("alice"));
        assert_eq!(pushes.pending[0].git_pid, Some(4242));

        let repos = health.hosted_repos.unwrap();
        assert_eq!(repos.deleted, 2);
        assert_eq!(repos.transitional.len(), 3);
        assert_eq!(
            repos
                .transitional
                .iter()
                .map(|r| (r.name.as_str(), r.state.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("creating-repo", "creating"),
                ("deleting-repo", "deleting"),
                ("purging-repo", "purging"),
            ]
        );
        assert_eq!(
            repos.expired_deleted,
            vec![ExpiredDeletedHostedRepo {
                id: "00000000000000000000000000000004".into(),
                owner: "alice".into(),
                name: "expired-repo".into(),
                purge_after_ms: 4_000,
            }]
        );

        // Verify read-only inspection did not mutate transitional or expired rows.
        let count: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM hosted_repos", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 5);
    }

    #[test]
    fn gates_queries_on_schema_version_for_older_databases() {
        let db = crate::tests::temp_db("hosting-health-legacy");
        let store = SqliteStore::open(&db).unwrap();

        // Simulate pre-v21 database (drop v21, v22, v23 tables and rewind user_version = 20)
        store
            .conn
            .execute_batch(
                "DROP TABLE hosted_repo_redirects;
                 DROP TABLE hosted_repos;
                 DROP TABLE mirror_remote_refs;
                 DROP TABLE mirror_retained_commits;
                 DROP TABLE repository_mirrors;
                 DROP TABLE push_outbox;
                 DROP TABLE push_record_refs;
                 DROP TABLE push_records;
                 DROP TABLE repo_refs;
                 DELETE FROM schema_migrations WHERE version >= 21;
                 PRAGMA user_version = 20;",
            )
            .unwrap();

        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let health = readonly.hosting_health_at(5_000).unwrap();
        assert_eq!(health.schema_version, 20);
        assert!(health.pushes.is_none());
        assert!(health.mirrors.is_none());
        assert!(health.hosted_repos.is_none());

        // Simulate v21 database (only push_records present)
        drop(readonly);
        store
            .conn
            .execute_batch(
                "CREATE TABLE push_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    repository TEXT NOT NULL,
                    actor TEXT,
                    accepted INTEGER NOT NULL CHECK (accepted IN (0, 1)),
                    git_pid INTEGER
                 );
                 PRAGMA user_version = 21;",
            )
            .unwrap();
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let health = readonly.hosting_health_at(5_000).unwrap();
        assert_eq!(health.schema_version, 21);
        assert!(health.pushes.is_some());
        assert!(health.mirrors.is_none());
        assert!(health.hosted_repos.is_none());
    }
}
