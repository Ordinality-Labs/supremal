//! Configuration-driven storage factory producing role and domain trait objects.

use std::path::{Path, PathBuf};

use forge_core::action::ActorRole;

use crate::roles::{
    ActionStore, ApiEventStore, AutomationControlStore, CiEvidenceStore, ClaimLedgerStore,
    CredentialRefStore, DispatchedRunStore, FileStore, FullRecordsStore, GitDataStore, GrantStore,
    HostedRepoStore, MirrorStore, ProfileStore, QueuePauseStore, RateBudgetRecordStore,
    RecordsStore, RehearsalCacheStore, RelationshipStore, ResultApplicabilityStore, ReviewStore,
    RunnerReportStore, RunnerStore, SearchStore, SpendingBudgetStore, StorageRole,
    ViewMaintenanceStore,
};
use crate::{
    BareGitDataStore, FilesystemFileStore, SqliteRelationshipStore, SqliteSearchStore, SqliteStore,
    StopStoreSummary, StorageConfig, StoreError, budget::BudgetStore,
};

/// Validated storage configuration and factory for role and domain sub-trait handles.
#[derive(Debug, Clone)]
pub struct StorageBundle {
    config: StorageConfig,
    data_root: PathBuf,
    records_path: PathBuf,
}

impl StorageBundle {
    /// Construct a bundle after validating backend guarantee declarations for all six storage roles.
    pub fn from_config(
        config: StorageConfig,
        data_root: impl Into<PathBuf>,
        records_path: impl Into<PathBuf>,
    ) -> Result<Self, StoreError> {
        config.validate()?;
        Ok(Self {
            config,
            data_root: data_root.into(),
            records_path: records_path.into(),
        })
    }

    /// Load `StorageConfig` for the given records location, validate all six roles, and build a bundle.
    pub fn open_for_database(database: impl AsRef<Path>) -> Result<Self, StoreError> {
        let records_path = database.as_ref().to_path_buf();
        let data_root = StorageConfig::data_root(Some(&records_path));
        let config = StorageConfig::load(&data_root)?;
        Self::from_config(config, data_root, records_path)
    }

    /// Resolve the configured records path from `SUP_STORE_PATH`, if set.
    pub fn configured_records_path() -> Option<PathBuf> {
        SqliteStore::configured_path()
    }

    /// Read queue pause warnings for the configured store path without creating a store or taking a write lock.
    pub fn configured_queue_pause_warnings() -> Result<Vec<String>, StoreError> {
        let Some(path) = Self::configured_records_path() else {
            return Ok(Vec::new());
        };
        if !path.try_exists()? {
            return Ok(Vec::new());
        }
        Self::open_for_database(path)?.queue_pause_warnings()
    }

    pub fn config(&self) -> &StorageConfig {
        &self.config
    }

    pub fn data_root(&self) -> &Path {
        &self.data_root
    }

    pub fn records_path(&self) -> &Path {
        &self.records_path
    }

    fn open_sqlite_rw(&self) -> Result<SqliteStore, StoreError> {
        match self.config.records.as_str() {
            "sqlite" => SqliteStore::open(&self.records_path),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    fn open_sqlite_ro(&self) -> Result<SqliteStore, StoreError> {
        match self.config.records.as_str() {
            "sqlite" => SqliteStore::open_readonly(&self.records_path),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_records(&self) -> Result<Box<dyn FullRecordsStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_records_readonly(&self) -> Result<Box<dyn FullRecordsStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_records_role(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_api_events_readonly(&self) -> Result<Box<dyn ApiEventStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_view_maintenance(&self) -> Result<Box<dyn ViewMaintenanceStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_view_maintenance_readonly(
        &self,
    ) -> Result<Box<dyn ViewMaintenanceStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_actions(&self) -> Result<Box<dyn ActionStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_actions_readonly(&self) -> Result<Box<dyn ActionStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_grants(&self) -> Result<Box<dyn GrantStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_rate_budgets(&self) -> Result<Box<dyn RateBudgetRecordStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_budgets(&self) -> Result<Box<dyn SpendingBudgetStore>, StoreError> {
        match self.config.records.as_str() {
            "sqlite" => Ok(Box::new(BudgetStore::open(&self.records_path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_claims(&self) -> Result<Box<dyn ClaimLedgerStore>, StoreError> {
        match self.config.records.as_str() {
            "sqlite" => Ok(Box::new(SqliteStore::open_claims(&self.records_path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_reviews(&self) -> Result<Box<dyn ReviewStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_reviews_readonly(&self) -> Result<Box<dyn ReviewStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_profiles(&self) -> Result<Box<dyn ProfileStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_profiles_readonly(&self) -> Result<Box<dyn ProfileStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_credentials(&self) -> Result<Box<dyn CredentialRefStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_ci_evidence(&self) -> Result<Box<dyn CiEvidenceStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_result_applicability(
        &self,
    ) -> Result<Box<dyn ResultApplicabilityStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_result_applicability_readonly(
        &self,
    ) -> Result<Box<dyn ResultApplicabilityStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_queue_pauses(&self) -> Result<Box<dyn QueuePauseStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_queue_pauses_readonly(&self) -> Result<Box<dyn QueuePauseStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_automation_control(&self) -> Result<Box<dyn AutomationControlStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_rehearsal_cache(&self) -> Result<Box<dyn RehearsalCacheStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_dispatched_runs(&self) -> Result<Box<dyn DispatchedRunStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_mirrors(&self) -> Result<Box<dyn MirrorStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_hosted_repos(&self) -> Result<Box<dyn HostedRepoStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_hosted_repos_readonly(&self) -> Result<Box<dyn HostedRepoStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_ro()?))
    }

    pub fn open_runners(&self) -> Result<Box<dyn RunnerStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn open_runner_reports(&self) -> Result<Box<dyn RunnerReportStore>, StoreError> {
        Ok(Box::new(self.open_sqlite_rw()?))
    }

    pub fn queue_pause_warnings(&self) -> Result<Vec<String>, StoreError> {
        self.open_queue_pauses_readonly()?.queue_pause_warnings()
    }

    pub fn stop_automation(
        &self,
        at_ms: i64,
        operator: &str,
        reason: &str,
    ) -> Result<Result<StopStoreSummary, StoreError>, StoreError> {
        match self.config.records.as_str() {
            "sqlite" => SqliteStore::stop_at_path(&self.records_path, at_ms, operator, reason),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_stop_report(&self) -> Result<Box<dyn FullRecordsStore>, StoreError> {
        match self.config.records.as_str() {
            "sqlite" => Ok(Box::new(SqliteStore::open_stop_report(&self.records_path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn resume_automation(&self, role: ActorRole) -> Result<(), StoreError> {
        match self.config.records.as_str() {
            "sqlite" => SqliteStore::resume_at_path(&self.records_path, role),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_git_data(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<Box<dyn GitDataStore>, StoreError> {
        match self.config.git_data.as_str() {
            "bare-git" => Ok(Box::new(BareGitDataStore::open(path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::GitData,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_files(&self, path: impl AsRef<Path>) -> Result<Box<dyn FileStore>, StoreError> {
        match self.config.files.as_str() {
            "filesystem" => Ok(Box::new(FilesystemFileStore::open(path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Files,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_relationships(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<Box<dyn RelationshipStore>, StoreError> {
        match self.config.relationships.as_str() {
            "sqlite-tables" => Ok(Box::new(SqliteRelationshipStore::open(path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Relationships,
                backend: other.to_owned(),
            }),
        }
    }

    pub fn open_search(&self, path: impl AsRef<Path>) -> Result<Box<dyn SearchStore>, StoreError> {
        match self.config.search.as_str() {
            "sqlite-fts" => Ok(Box::new(SqliteSearchStore::open(path)?)),
            other => Err(StoreError::UnknownBackend {
                role: StorageRole::Search,
                backend: other.to_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GrantRecord;
    use crate::budget::JobRequest;
    use crate::hosted_repo::NewHostedRepo;
    use forge_core::account::AccountId;
    use forge_core::action::ActorRole;
    use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
    use forge_core::budget::{Limits, Period, Scope as BudgetScope};
    use forge_core::claim::{Actor, Delegation, Scope as ClaimScope, Work};
    use forge_core::hosted_repo::{RepoLimits, RepoVisibility};
    use forge_core::review::{ReviewAccount, ReviewDraft, ReviewTarget};
    use forge_core::runner::{RunnerConstraints, RunnerRecord, RunnerStatus};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static INDEX: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "sup-bundle-{label}-{}-{}",
                std::process::id(),
                INDEX.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn db_path(&self) -> PathBuf {
            self.0.join("supremal.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn storage_bundle_validates_all_six_roles_and_rejects_unknown_backends() {
        let dir = TempDir::new("validate");
        let default = StorageConfig::local_defaults();
        let bundle =
            StorageBundle::from_config(default.clone(), dir.0.clone(), dir.db_path()).unwrap();
        assert_eq!(bundle.config(), &default);

        let mut bad_records = default.clone();
        bad_records.records = "postgres".into();
        assert!(matches!(
            StorageBundle::from_config(bad_records, dir.0.clone(), dir.db_path()),
            Err(StoreError::UnknownBackend {
                role: StorageRole::Records,
                ..
            })
        ));

        let mut bad_git = default.clone();
        bad_git.git_data = "s3".into();
        assert!(matches!(
            StorageBundle::from_config(bad_git, dir.0.clone(), dir.db_path()),
            Err(StoreError::UnknownBackend {
                role: StorageRole::GitData,
                ..
            })
        ));

        let mut bad_files = default.clone();
        bad_files.files = "gcs".into();
        assert!(matches!(
            StorageBundle::from_config(bad_files, dir.0.clone(), dir.db_path()),
            Err(StoreError::UnknownBackend {
                role: StorageRole::Files,
                ..
            })
        ));

        let mut bad_rel = default.clone();
        bad_rel.relationships = "neo4j".into();
        assert!(matches!(
            StorageBundle::from_config(bad_rel, dir.0.clone(), dir.db_path()),
            Err(StoreError::UnknownBackend {
                role: StorageRole::Relationships,
                ..
            })
        ));

        let mut bad_search = default.clone();
        bad_search.search = "meilisearch".into();
        assert!(matches!(
            StorageBundle::from_config(bad_search, dir.0.clone(), dir.db_path()),
            Err(StoreError::UnknownBackend {
                role: StorageRole::Search,
                ..
            })
        ));

        let mut bad_secrets = default;
        bad_secrets.secrets = "vault".into();
        assert!(matches!(
            StorageBundle::from_config(bad_secrets, dir.0.clone(), dir.db_path()),
            Err(StoreError::UnknownBackend {
                role: StorageRole::Secrets,
                ..
            })
        ));
    }

    #[test]
    fn domain_subtraits_round_trip_through_storage_bundle() {
        let dir = TempDir::new("subtraits");
        let bundle = StorageBundle::open_for_database(dir.db_path()).unwrap();

        // Grants
        let mut grants = bundle.open_grants().unwrap();
        let grant = GrantRecord {
            id: "g-1".into(),
            actor: "agent-a".into(),
            repository: "org/repo".into(),
            max_class: "A1".into(),
            kinds: r#"["add_label"]"#.into(),
            expires_at_ms: 9_000_000,
            rate_limit_count: 5,
            rate_limit_window_ms: 60_000,
            issued_by: "alice".into(),
            created_at_ms: 1_000,
        };
        grants.save_grant(&grant).unwrap();
        assert_eq!(grants.list_grants().unwrap().len(), 1);
        drop(grants);

        // Claims
        let mut claims = bundle.open_claims().unwrap();
        let work = Work {
            repository: "org/repo".into(),
            scope: ClaimScope::Change,
            target: "pr/1".into(),
        };
        let delegation = Delegation {
            id: "d-1".into(),
            agent: "agent-a".into(),
            work: work.clone(),
            expires_at_ms: 9_000_000,
            max_attempts: 2,
        };
        let mut clock = || 1_000_i64;
        claims
            .issue_delegation(
                Actor {
                    name: "alice",
                    role: ActorRole::Human,
                },
                &delegation,
                &mut clock,
            )
            .unwrap();
        let claim = claims
            .claim_work(
                Actor {
                    name: "agent-a",
                    role: ActorRole::Agent,
                },
                &work,
                "d-1",
                30_000,
                &mut clock,
            )
            .unwrap();
        assert_eq!(claim.owner, "agent-a");
        assert_eq!(claims.list_claims(2_000).unwrap().len(), 1);
        drop(claims);

        // Spending budgets
        let mut budgets = bundle.open_budgets().unwrap();
        budgets
            .set_budget(
                BudgetScope {
                    period: Period::AllTime,
                    repository: Some("org/repo"),
                    provider: None,
                    agent: None,
                },
                Limits {
                    money: Some(1_000),
                    minutes: Some(60),
                },
            )
            .unwrap();
        let mut budget_clock = || Ok(1_000_i64);
        let job = budgets
            .reserve_job(
                JobRequest {
                    id: "job-1",
                    repository: "org/repo",
                    provider: "github",
                    account: "acct",
                    agent: "agent-a",
                    list_money: Some(100),
                    minutes: Some(5),
                    quota_minutes: None,
                },
                &mut budget_clock,
            )
            .unwrap();
        assert_eq!(job.id, "job-1");
        drop(budgets);

        // Reviews
        let reviews = bundle.open_reviews().unwrap();
        let draft = ReviewDraft {
            id: "draft-1".into(),
            target: ReviewTarget {
                source: ReviewAccount {
                    provider: "github".into(),
                    instance: "github.com".into(),
                    account: "alice".into(),
                },
                repository: "org/repo".into(),
                change: "1".into(),
            },
            revision: "abc".into(),
            body: "looks good".into(),
        };
        reviews.save_review_draft(&draft).unwrap();
        assert_eq!(reviews.get_review_draft("draft-1").unwrap(), Some(draft));
        drop(reviews);

        // Credentials
        let mut creds = bundle.open_credentials().unwrap();
        let cred = CredentialRef {
            id: "cred-1".into(),
            provider: Provider::GitHub,
            instance: "https://github.com".into(),
            provider_user_id: "42".into(),
            login: "octocat".into(),
            scopes: "read:user".into(),
            store_backend: "os".into(),
            expires_at_ms: Some(9_000_000),
            status: CredentialStatus::Active,
            created_at_ms: 1_000,
            updated_at_ms: 1_000,
        };
        creds.save_credential_ref(&cred).unwrap();
        assert_eq!(creds.credential_ref("cred-1").unwrap(), Some(cred));
        drop(creds);

        // Profiles
        let mut profiles = bundle.open_profiles().unwrap();
        let account = AccountId::new("github", "github.com", "42").unwrap();
        profiles.activate_account(&account).unwrap();
        profiles.bind_repository("org/repo", &account).unwrap();
        assert_eq!(
            profiles
                .resolve_repository_account(&account, "org/repo")
                .unwrap(),
            account
        );
        drop(profiles);

        // Result applicability
        let results = bundle.open_result_applicability().unwrap();
        assert!(!results.result_reuse_policy("unit").unwrap().enabled);
        assert!(results.check_input_declaration("unit").unwrap().is_none());
        assert!(results.result_reuse_log(None).unwrap().is_empty());
        drop(results);

        // Hosted repos
        let mut repos = bundle.open_hosted_repos().unwrap();
        let created = repos
            .create_hosted_repo(
                "alice",
                NewHostedRepo {
                    owner: "alice",
                    name: "demo",
                    visibility: RepoVisibility::Private,
                    description: "test",
                },
                RepoLimits::default(),
                1_000,
            )
            .unwrap();
        assert_eq!(created.name, "demo");
        drop(repos);

        // Runners
        let mut runners = bundle.open_runners().unwrap();
        let runner = runners
            .register_runner(RunnerRecord {
                id: "r-1".into(),
                status: RunnerStatus::Pending,
                trust_class: forge_core::routing::TrustClass::Trusted,
                capabilities: RunnerConstraints {
                    platform: "linux".into(),
                    arch: "x86_64".into(),
                    tools: vec!["cargo".into()],
                },
            })
            .unwrap();
        assert_eq!(runner.id, "r-1");
        drop(runners);

        // Queue pauses & remaining sub-trait / role handles
        assert!(bundle.queue_pause_warnings().unwrap().is_empty());
        let _ = bundle.open_api_events_readonly().unwrap();
        let _ = bundle.open_actions().unwrap();
        let _ = bundle.open_rate_budgets().unwrap();
        let _ = bundle.open_ci_evidence().unwrap();
        let _ = bundle.open_automation_control().unwrap();
        let _ = bundle.open_rehearsal_cache().unwrap();
        let _ = bundle.open_dispatched_runs().unwrap();
        let _ = bundle.open_mirrors().unwrap();
        let _ = bundle.open_runner_reports().unwrap();
        let _ = bundle.open_git_data(dir.0.join("git")).unwrap();
        let _ = bundle.open_files(dir.0.join("files")).unwrap();
        let _ = bundle.open_relationships(dir.0.join("rel.db")).unwrap();
        let _ = bundle.open_search(dir.0.join("search.db")).unwrap();
    }
}
