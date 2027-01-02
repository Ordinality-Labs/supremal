//! Read-only SQLite hosting health snapshot for `doctor`.

use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::mirror::{
    DEFAULT_STALE_AFTER_SECS, MIRROR_STALE_AFTER_ENV, MirrorState, mirror_freshness,
};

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
    pub stale_after_secs: u64,
    pub oldest_sync_age_secs: Option<u64>,
    pub stale: Vec<StaleMirror>,
    pub stopped: Vec<StoppedMirror>,
    pub never_synced: Vec<NeverSyncedMirror>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleMirror {
    pub repo_id: String,
    pub direction: String,
    pub last_attempt_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_sync_age_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoppedMirror {
    pub repo_id: String,
    pub direction: String,
    pub reason: String,
    pub refs_behind: Option<usize>,
    pub last_attempt_at_ms: Option<i64>,
    pub last_success_at_ms: Option<i64>,
    pub last_sync_age_secs: Option<u64>,
    pub stale: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeverSyncedMirror {
    pub repo_id: String,
    pub direction: String,
    pub last_attempt_at_ms: Option<i64>,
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
        self.hosting_health_at(now_ms(), configured_mirror_stale_after_secs()?)
    }

    /// Inspect hosting tables read-only at an explicit timestamp in milliseconds
    /// and mirror staleness threshold in seconds.
    pub fn hosting_health_at(
        &self,
        now_ms: i64,
        stale_after_secs: u64,
    ) -> Result<HostingHealth, StoreError> {
        let schema_version = self.schema_version()?;
        let pushes = if schema_version >= PUSH_SCHEMA_VERSION {
            Some(self.push_health()?)
        } else {
            None
        };
        let mirrors = if schema_version >= MIRROR_SCHEMA_VERSION {
            Some(self.mirror_health_at(now_ms, stale_after_secs)?)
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

    fn mirror_health_at(
        &self,
        now_ms: i64,
        stale_after_secs: u64,
    ) -> Result<MirrorHealth, StoreError> {
        let mirrors = self.list_mirrors()?;
        let mut health = MirrorHealth {
            total: mirrors.len(),
            stale_after_secs,
            ..MirrorHealth::default()
        };
        for mirror in mirrors {
            let direction = mirror.config.direction().as_str().to_owned();
            let freshness = mirror_freshness(mirror.last_success_at_ms, now_ms, stale_after_secs);
            if let Some(age) = freshness.last_sync_age_secs {
                health.oldest_sync_age_secs = Some(
                    health
                        .oldest_sync_age_secs
                        .map_or(age, |prev| prev.max(age)),
                );
            }
            match mirror.state {
                MirrorState::Active => {
                    health.active += 1;
                    if freshness.stale {
                        health.stale.push(StaleMirror {
                            repo_id: mirror.repo_id,
                            direction,
                            last_attempt_at_ms: mirror.last_attempt_at_ms,
                            last_success_at_ms: mirror.last_success_at_ms,
                            last_sync_age_secs: freshness.last_sync_age_secs.unwrap_or(0),
                        });
                    }
                }
                MirrorState::Stopped { reason } => health.stopped.push(StoppedMirror {
                    repo_id: mirror.repo_id,
                    direction,
                    reason,
                    refs_behind: mirror.refs_behind,
                    last_attempt_at_ms: mirror.last_attempt_at_ms,
                    last_success_at_ms: mirror.last_success_at_ms,
                    last_sync_age_secs: freshness.last_sync_age_secs,
                    stale: freshness.stale,
                }),
                MirrorState::NeverSynced => health.never_synced.push(NeverSyncedMirror {
                    repo_id: mirror.repo_id,
                    direction,
                    last_attempt_at_ms: mirror.last_attempt_at_ms,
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

/// Read the configured mirror staleness threshold from `SUP_MIRROR_STALE_AFTER_SECS`,
/// falling back to [`DEFAULT_STALE_AFTER_SECS`].
pub fn configured_mirror_stale_after_secs() -> Result<u64, StoreError> {
    match std::env::var(MIRROR_STALE_AFTER_ENV) {
        Ok(raw) if raw.trim().is_empty() => Ok(DEFAULT_STALE_AFTER_SECS),
        Ok(raw) => raw.trim().parse::<u64>().map_err(|_| {
            StoreError::InvalidInput(format!(
                "{MIRROR_STALE_AFTER_ENV} must be a nonnegative integer number of seconds"
            ))
        }),
        Err(std::env::VarError::NotPresent) => Ok(DEFAULT_STALE_AFTER_SECS),
        Err(std::env::VarError::NotUnicode(_)) => Err(StoreError::InvalidInput(format!(
            "{MIRROR_STALE_AFTER_ENV} must be valid UTF-8"
        ))),
    }
}

/// Read hosting health without creating a database or taking the writer lock.
pub fn hosting_health() -> Result<Option<HostingHealth>, StoreError> {
    hosting_health_with_options(None, None)
}

/// Read hosting health without creating a database or taking the writer lock,
/// allowing optional deterministic timestamp and staleness threshold overrides.
pub fn hosting_health_with_options(
    now_ms_override: Option<i64>,
    stale_after_secs_override: Option<u64>,
) -> Result<Option<HostingHealth>, StoreError> {
    let stale_after_secs = match stale_after_secs_override {
        Some(secs) => secs,
        None => configured_mirror_stale_after_secs()?,
    };
    let Some(path) = SqliteStore::configured_path() else {
        return Ok(None);
    };
    if !path.try_exists()? {
        return Ok(None);
    }
    let timestamp = now_ms_override.unwrap_or_else(now_ms);
    Ok(Some(
        SqliteStore::open_readonly(path)?.hosting_health_at(timestamp, stale_after_secs)?,
    ))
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
            .create_mirror("org/repo", &config, "/tmp/mirror.git", 60, 1_000)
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
        let health = readonly
            .hosting_health_at(5_000, DEFAULT_STALE_AFTER_SECS)
            .unwrap();
        assert_eq!(health.schema_version, CURRENT_SCHEMA_VERSION);

        let mirrors = health.mirrors.expect("mirrors checked");
        assert_eq!(mirrors.total, 1);
        assert_eq!(mirrors.active, 1);
        assert_eq!(mirrors.stale_after_secs, DEFAULT_STALE_AFTER_SECS);
        assert_eq!(mirrors.oldest_sync_age_secs, Some(3));
        assert!(mirrors.stale.is_empty());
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
            .create_mirror("org/a", &incoming, "/tmp/a.git", 60, 1_000)
            .unwrap();
        store
            .record_mirror_stop("org/a", 2_000, "remote rejected auth", Some(4))
            .unwrap();
        store
            .create_mirror("org/b", &outgoing, "/tmp/b.git", 60, 1_000)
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
        let health = readonly
            .hosting_health_at(5_000, DEFAULT_STALE_AFTER_SECS)
            .unwrap();

        let mirrors = health.mirrors.unwrap();
        assert_eq!(mirrors.total, 2);
        assert_eq!(mirrors.active, 0);
        assert_eq!(mirrors.stale_after_secs, DEFAULT_STALE_AFTER_SECS);
        assert_eq!(mirrors.oldest_sync_age_secs, None);
        assert!(mirrors.stale.is_empty());
        assert_eq!(
            mirrors.stopped,
            vec![StoppedMirror {
                repo_id: "org/a".into(),
                direction: "incoming".into(),
                reason: "remote rejected auth".into(),
                refs_behind: Some(4),
                last_attempt_at_ms: Some(2_000),
                last_success_at_ms: None,
                last_sync_age_secs: None,
                stale: false,
            }]
        );
        assert_eq!(
            mirrors.never_synced,
            vec![NeverSyncedMirror {
                repo_id: "org/b".into(),
                direction: "outgoing".into(),
                last_attempt_at_ms: None,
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
        let health = readonly
            .hosting_health_at(5_000, DEFAULT_STALE_AFTER_SECS)
            .unwrap();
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
        let health = readonly
            .hosting_health_at(5_000, DEFAULT_STALE_AFTER_SECS)
            .unwrap();
        assert_eq!(health.schema_version, 21);
        assert!(health.pushes.is_some());
        assert!(health.mirrors.is_none());
        assert!(health.hosted_repos.is_none());
    }

    #[test]
    fn hosting_health_at_tracks_stale_active_and_offline_stopped_sync_ages_readonly() {
        let db = crate::tests::temp_db("hosting-health-stale");
        let mut store = SqliteStore::open(&db).unwrap();

        let incoming_stale = MirrorConfig::Incoming {
            source: "https://example.invalid/org/stale.git".into(),
        };
        let incoming_fresh = MirrorConfig::Incoming {
            source: "https://example.invalid/org/fresh.git".into(),
        };
        let incoming_stopped = MirrorConfig::Incoming {
            source: "https://example.invalid/org/offline.git".into(),
        };

        store
            .create_mirror("org/stale", &incoming_stale, "/tmp/stale.git", 60, 1_000)
            .unwrap();
        store
            .record_mirror_success("org/stale", 10_000, Some(9_000), &[], None)
            .unwrap();

        store
            .create_mirror("org/fresh", &incoming_fresh, "/tmp/fresh.git", 60, 1_000)
            .unwrap();
        let three_days_ms = 3 * 86_400 * 1_000;
        let now = 10_000 + three_days_ms;
        store
            .record_mirror_success("org/fresh", now - 60_000, Some(now - 65_000), &[], None)
            .unwrap();

        store
            .create_mirror(
                "org/offline",
                &incoming_stopped,
                "/tmp/offline.git",
                60,
                1_000,
            )
            .unwrap();
        store
            .record_mirror_success(
                "org/offline",
                10_000 + 86_400 * 1_000,
                Some(9_000),
                &[],
                None,
            )
            .unwrap();
        store
            .record_mirror_stop("org/offline", now - 5_000, "lost access to source", None)
            .unwrap();

        // Writer lock remains held; read-only inspection must succeed.
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let health = readonly
            .hosting_health_at(now, DEFAULT_STALE_AFTER_SECS)
            .unwrap();
        let mirrors = health.mirrors.expect("mirrors checked");
        assert_eq!(mirrors.total, 3);
        assert_eq!(mirrors.active, 2);
        assert_eq!(mirrors.stale_after_secs, DEFAULT_STALE_AFTER_SECS);
        assert_eq!(mirrors.oldest_sync_age_secs, Some(3 * 86_400));
        assert_eq!(
            mirrors.stale,
            vec![StaleMirror {
                repo_id: "org/stale".into(),
                direction: "incoming".into(),
                last_attempt_at_ms: Some(10_000),
                last_success_at_ms: Some(10_000),
                last_sync_age_secs: 3 * 86_400,
            }]
        );
        assert_eq!(
            mirrors.stopped,
            vec![StoppedMirror {
                repo_id: "org/offline".into(),
                direction: "incoming".into(),
                reason: "lost access to source".into(),
                refs_behind: None,
                last_attempt_at_ms: Some(now - 5_000),
                last_success_at_ms: Some(10_000 + 86_400 * 1_000),
                last_sync_age_secs: Some(2 * 86_400),
                stale: true,
            }]
        );

        // Weekly threshold override (7 days) clears stale warnings for active mirrors.
        let weekly = readonly.hosting_health_at(now, 7 * 86_400).unwrap();
        let weekly_mirrors = weekly.mirrors.unwrap();
        assert_eq!(weekly_mirrors.stale_after_secs, 7 * 86_400);
        assert!(weekly_mirrors.stale.is_empty());
        assert_eq!(weekly_mirrors.stopped.len(), 1);
        assert!(!weekly_mirrors.stopped[0].stale);
        assert_eq!(
            weekly_mirrors.stopped[0].last_sync_age_secs,
            Some(2 * 86_400)
        );
    }
}
