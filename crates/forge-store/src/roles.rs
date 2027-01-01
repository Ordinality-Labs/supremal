use std::fmt;
use std::path::Path;

use forge_core::account::AccountId;
use forge_core::action::ActorRole;
use forge_core::auth::{CredentialRef, Provider};
use forge_core::budget::{Cost, Credit, Limits, Scope};
use forge_core::ci_evidence::CiResult;
use forge_core::claim::{Actor, Claim, Delegation, Work};
use forge_core::hosted_repo::{HostedRepo, HostedRepoId, RepoLimits, RepoLookup};
use forge_core::mirror::{MirrorConfig, Refs};
use forge_core::result_applicability::{
    Applicability, CandidateSpec, CheckInputDeclaration, HistoricalRun, ResultBinding,
    ReuseLogEntry, ReusePolicy,
};
use forge_core::review::{ReviewAccount, ReviewDraft, ReviewInboxItem};
use forge_core::runner::{
    HashedBlobRef, JobLease, JobResultSubmission, JobSpec, LogChunk, RunnerRecord,
};

use crate::budget::{BudgetUsage, Job, JobRequest};
use crate::ci_evidence::CiScope;
use crate::claim::{ClaimError, DelegationRecord};
use crate::dispatch::DispatchedRunRecord;
use crate::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use crate::mirror::{RepositoryMirror, RetainedCommit};
use crate::profile::CachedRepository;
use crate::result_applicability::SaveDeclarationError;
use crate::runner::{IsolatedBlobStore, LeaseClaim, RunnerJob, RunnerStoreError};
use crate::runner_report::{Delivery, StartDelivery};
use crate::{
    ActionLogEntry, ActionRecord, ApiEvent, AutomationFence, CachedMerge, DerivedRecord,
    GrantRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, PersistedQueuePause,
    QueuePauseUpdate, RateBudgetRecord, RecordKind, RehearsalKey, StoreError, ViewMeta,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRole {
    Records,
    GitData,
    Files,
    Relationships,
    Search,
    Secrets,
}

impl StorageRole {
    pub const ALL: [Self; 6] = [
        Self::Records,
        Self::GitData,
        Self::Files,
        Self::Relationships,
        Self::Search,
        Self::Secrets,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Records => "records",
            Self::GitData => "git_data",
            Self::Files => "files",
            Self::Relationships => "relationships",
            Self::Search => "search",
            Self::Secrets => "secrets",
        }
    }

    pub const fn authoritative(self) -> bool {
        !matches!(self, Self::Relationships | Self::Search)
    }

    pub const fn required_guarantees(self) -> &'static [Guarantee] {
        use Guarantee::*;
        match self {
            Self::Records => &[
                AtomicMultiRecordCommit,
                CompareAndSet,
                UniqueKeys,
                ReadYourOwnWrites,
                OrderedAppend,
            ],
            Self::GitData => &[ObjectsDurableBeforeRefs, AtomicRefUpdatesWithExpectedValues],
            Self::Files => &[ContentAddressed, WriteOnce, RangeReads, Checksums],
            Self::Relationships | Self::Search => &[RepeatableUpsert, TaggedWithSourceRevision],
            Self::Secrets => &[OsProtected],
        }
    }
}

impl fmt::Display for StorageRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guarantee {
    AtomicMultiRecordCommit,
    CompareAndSet,
    UniqueKeys,
    ReadYourOwnWrites,
    OrderedAppend,
    ObjectsDurableBeforeRefs,
    AtomicRefUpdatesWithExpectedValues,
    ContentAddressed,
    WriteOnce,
    RangeReads,
    Checksums,
    RepeatableUpsert,
    TaggedWithSourceRevision,
    OsProtected,
}

impl fmt::Display for Guarantee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendDescriptor {
    pub role: StorageRole,
    pub name: &'static str,
    pub guarantees: &'static [Guarantee],
}

impl BackendDescriptor {
    pub fn validate(self) -> Result<(), StoreError> {
        validate_backend(self.role, self.name, self.guarantees)
    }
}

pub fn validate_backend(
    role: StorageRole,
    backend_name: &str,
    declared_guarantees: &[Guarantee],
) -> Result<(), StoreError> {
    for &guarantee in role.required_guarantees() {
        if !declared_guarantees.contains(&guarantee) {
            return Err(StoreError::MissingGuarantee {
                role,
                backend: backend_name.into(),
                guarantee,
            });
        }
    }
    Ok(())
}

pub trait RecordsStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError>;
    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError>;
    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError>;
    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError>;
    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError>;
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError>;
    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError>;
    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitObjectKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObject {
    pub kind: GitObjectKind,
    pub bytes: Vec<u8>,
}

pub trait GitDataStore {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError>;
    fn read_object(&self, id: &str) -> Result<GitObject, StoreError>;
    fn read_ref(&self, name: &str) -> Result<Option<String>, StoreError>;
    fn update_ref_if_expected(
        &self,
        name: &str,
        expected: Option<&str>,
        id: &str,
    ) -> Result<(), StoreError>;
    fn list_refs(&self) -> Result<Vec<(String, String)>, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest(String);

impl FileDigest {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for FileDigest {
    type Err = StoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            Ok(Self(value.into()))
        } else {
            Err(StoreError::InvalidInput(
                "expected a lowercase SHA-256 digest".into(),
            ))
        }
    }
}

pub trait FileStore {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError>;
    /// Return content only after its checksum matches the requested digest.
    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError>;
    /// Verify the whole object before returning any bytes from the requested range.
    fn read_range(&self, digest: &FileDigest, offset: u64, len: u64)
    -> Result<Vec<u8>, StoreError>;
    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError>;
    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub source_revision: u64,
}

pub trait RelationshipStore {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError>;
    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError>;
    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError>;
    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError>;
    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchDocument {
    pub id: String,
    pub text: String,
    pub source_revision: u64,
}

pub trait SearchStore {
    fn upsert_document(&mut self, doc: &SearchDocument) -> Result<(), StoreError>;
    fn search_terms(&self, terms: &[&str], limit: u32) -> Result<Vec<SearchDocument>, StoreError>;
    fn delete_document(&mut self, id: &str) -> Result<(), StoreError>;
    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError>;
}

pub const SYSTEM_SECRET_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::Secrets,
    name: "system-credential-store",
    guarantees: &[Guarantee::OsProtected],
};

pub trait SecretStore {
    fn store_secret(&self, key: &str, secret: &str) -> Result<(), StoreError>;
    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError>;
    fn delete_secret(&self, key: &str) -> Result<(), StoreError>;
}

pub trait ApiEventStore {
    fn api_events_after(&self, after: i64, limit: u32) -> Result<Vec<ApiEvent>, StoreError>;
    fn latest_api_event(&self) -> Result<i64, StoreError>;
}

pub trait ViewMaintenanceStore {
    fn schema_version(&self) -> Result<u32, StoreError>;
    fn observation_count(&self) -> Result<i64, StoreError>;
    fn list_observations(&self) -> Result<Vec<Observation>, StoreError>;
    fn rebuild_views(
        &mut self,
        view_version: u32,
        projector: &dyn Fn(&Observation) -> Vec<DerivedRecord>,
    ) -> Result<ViewMeta, StoreError>;
    fn clear_views(&mut self) -> Result<(), StoreError>;
    fn list_view_records(&self, kind: RecordKind) -> Result<Vec<DerivedRecord>, StoreError>;
    fn integrity_check(&self) -> Result<bool, StoreError>;
}

pub trait ActionStore {
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError>;
    fn record_action_with_log(
        &mut self,
        action: &NewAction,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError>;
    fn get_action(&self, id: &str) -> Result<Option<ActionRecord>, StoreError>;
    fn get_action_by_idempotency_key(&self, key: &str) -> Result<Option<ActionRecord>, StoreError>;
    fn update_action_state(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError>;
    fn list_actions(&self) -> Result<Vec<ActionRecord>, StoreError>;
    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError>;
    fn list_action_log(&self, action_id: &str) -> Result<Vec<ActionLogEntry>, StoreError>;
}

pub trait GrantStore {
    fn save_grant(&mut self, grant: &GrantRecord) -> Result<(), StoreError>;
    fn save_grant_for_generation(
        &mut self,
        grant: &GrantRecord,
        generation: i64,
    ) -> Result<(), StoreError>;
    fn get_grant(&self, id: &str) -> Result<Option<GrantRecord>, StoreError>;
    fn list_grants(&self) -> Result<Vec<GrantRecord>, StoreError>;
    fn count_grant_actions_since(&self, id: &str, since_ms: i64) -> Result<u64, StoreError>;
}

pub trait RateBudgetRecordStore {
    fn load_rate_budget(
        &self,
        provider: &str,
        instance: &str,
        account: &str,
    ) -> Result<Option<RateBudgetRecord>, StoreError>;
    fn upsert_rate_budget(&mut self, record: &RateBudgetRecord) -> Result<(), StoreError>;
    fn list_rate_budgets(&self) -> Result<Vec<RateBudgetRecord>, StoreError>;
}

pub trait SpendingBudgetStore {
    fn set_budget(&mut self, scope: Scope<'_>, limits: Limits) -> Result<i64, StoreError>;
    fn list_budgets(&mut self, day: i64) -> Result<Vec<BudgetUsage>, StoreError>;
    fn set_credit(
        &mut self,
        provider: &str,
        account: &str,
        credit: Credit,
        billed_jobs: &[&str],
    ) -> Result<(), StoreError>;
    fn credit(&self, provider: &str, account: &str) -> Result<Option<Credit>, StoreError>;
    fn job_status(&self, id: &str) -> Result<Option<Job>, StoreError>;
    fn reserve_job(
        &mut self,
        job: JobRequest<'_>,
        now: &mut dyn FnMut() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError>;
    fn approve_job(
        &mut self,
        id: &str,
        ceilings: Limits,
        now: &mut dyn FnMut() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError>;
    fn deny_job(&mut self, id: &str) -> Result<Job, StoreError>;
    fn cancel_job(&mut self, id: &str) -> Result<Job, StoreError>;
    fn settle_job(&mut self, id: &str, actual: Cost, net_money: u64) -> Result<Job, StoreError>;
}

pub trait ClaimLedgerStore {
    fn issue_delegation(
        &mut self,
        issuer: Actor<'_>,
        delegation: &Delegation,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<DelegationRecord, ClaimError>;
    fn delegation(&self, id: &str) -> Result<Option<DelegationRecord>, StoreError>;
    fn claim_work(
        &mut self,
        actor: Actor<'_>,
        work: &Work,
        delegation_id: &str,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError>;
    fn heartbeat_claim(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError>;
    fn release_claim(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<(), ClaimError>;
    fn takeover_claim(
        &mut self,
        human: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError>;
    fn list_claims(&self, now_ms: i64) -> Result<Vec<Claim>, StoreError>;
}

pub trait ReviewStore {
    fn replace_review_items(
        &mut self,
        source: &ReviewAccount,
        items: &[ReviewInboxItem],
    ) -> Result<(), StoreError>;
    fn list_review_items(&self) -> Result<Vec<ReviewInboxItem>, StoreError>;
    fn save_review_draft(&self, draft: &ReviewDraft) -> Result<(), StoreError>;
    fn get_review_draft(&self, id: &str) -> Result<Option<ReviewDraft>, StoreError>;
    fn list_review_drafts(&self) -> Result<Vec<ReviewDraft>, StoreError>;
    fn delete_review_draft(&self, id: &str) -> Result<bool, StoreError>;
}

pub trait ProfileStore {
    fn store_location(&self) -> Option<&Path>;
    fn prepare_account_credential(&mut self, account: &AccountId) -> Result<String, StoreError>;
    fn account_credential_key(&self, account: &AccountId) -> Result<Option<String>, StoreError>;
    fn clear_account_credential(&mut self, account: &AccountId) -> Result<(), StoreError>;
    fn activate_account(&mut self, account: &AccountId) -> Result<(), StoreError>;
    fn is_account_active(&self, account: &AccountId) -> Result<bool, StoreError>;
    fn disconnect_account(&mut self, account: &AccountId) -> Result<(), StoreError>;
    fn bind_repository(&mut self, repository: &str, account: &AccountId) -> Result<(), StoreError>;
    fn resolve_repository_account(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<AccountId, StoreError>;
    fn cache_repository(&mut self, row: &CachedRepository) -> Result<(), StoreError>;
    fn cached_repository(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<Option<CachedRepository>, StoreError>;
    fn search_cached_repositories(&self, text: &str) -> Result<Vec<CachedRepository>, StoreError>;
}

pub trait CredentialRefStore {
    fn credential_refs(&self) -> Result<Vec<CredentialRef>, StoreError>;
    fn credential_ref(&self, id: &str) -> Result<Option<CredentialRef>, StoreError>;
    fn credential_ref_for_account(
        &self,
        provider: Provider,
        instance: &str,
        provider_user_id: &str,
    ) -> Result<Option<CredentialRef>, StoreError>;
    fn save_credential_ref(&mut self, row: &CredentialRef) -> Result<(), StoreError>;
    fn update_credential_status(&mut self, row: &CredentialRef) -> Result<(), StoreError>;
    fn delete_credential_ref(&mut self, id: &str) -> Result<(), StoreError>;
}

pub trait CiEvidenceStore {
    fn append_ci_result(&self, scope: CiScope<'_>, result: &CiResult) -> Result<(), StoreError>;
    fn list_ci_results(&self, scope: CiScope<'_>) -> Result<Vec<CiResult>, StoreError>;
}

pub trait ResultApplicabilityStore {
    fn save_check_input_declaration(
        &self,
        declaration: &CheckInputDeclaration,
        history: &[HistoricalRun],
    ) -> Result<(), SaveDeclarationError>;
    fn check_input_declaration(
        &self,
        check_name: &str,
    ) -> Result<Option<CheckInputDeclaration>, StoreError>;
    fn result_reuse_policy(&self, check_name: &str) -> Result<ReusePolicy, StoreError>;
    fn set_result_reuse_policy(
        &self,
        check_name: &str,
        policy: ReusePolicy,
    ) -> Result<(), StoreError>;
    fn explain_result(
        &self,
        result: &ResultBinding,
        candidate: &CandidateSpec,
    ) -> Result<Applicability, StoreError>;
    fn result_reuse_log(&self, check_name: Option<&str>) -> Result<Vec<ReuseLogEntry>, StoreError>;
}

pub trait QueuePauseStore {
    fn update_action_state_and_queue_pause(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
        update: QueuePauseUpdate<'_>,
    ) -> Result<(), StoreError>;
    fn queue_pause(&self, repository: &str) -> Result<Option<PersistedQueuePause>, StoreError>;
    fn record_queue_pause(
        &mut self,
        repository: &str,
        incident_reason: &str,
        deadline_ms: i64,
    ) -> Result<String, StoreError>;
    fn confirm_queue_pause(
        &mut self,
        repository: &str,
        host_paused_at: &str,
    ) -> Result<(), StoreError>;
    fn clear_queue_pause(&mut self, repository: &str) -> Result<(), StoreError>;
    fn list_queue_pauses(&self) -> Result<Vec<PersistedQueuePause>, StoreError>;
    fn queue_pause_warnings(&self) -> Result<Vec<String>, StoreError>;
}

pub trait AutomationControlStore {
    fn new_action_id(&self) -> Result<String, StoreError>;
    fn is_automation_stopped(&self) -> Result<bool, StoreError>;
    fn automation_generation(&self) -> Result<i64, StoreError>;
    fn automation_fence(&self, generation: i64) -> Result<AutomationFence, StoreError>;
    fn writer_is_open(&self) -> Result<bool, StoreError>;
    fn record_stop_read_back(
        &mut self,
        action: &ActionRecord,
        state: &str,
        now_ms: i64,
        queue: Option<QueuePauseUpdate<'_>>,
    ) -> Result<(), StoreError>;
    fn resume_automation(&mut self, role: ActorRole) -> Result<(), StoreError>;
}

pub trait RehearsalCacheStore {
    fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError>;
    fn put_rehearsal_batch(
        &mut self,
        entries: &[(RehearsalKey<'_>, &CachedMerge)],
    ) -> Result<(), StoreError>;
}

pub trait DispatchedRunStore {
    fn upsert_dispatched_run(&self, record: &DispatchedRunRecord) -> Result<(), StoreError>;
    fn get_dispatched_run(&self, id: &str) -> Result<Option<DispatchedRunRecord>, StoreError>;
    fn list_dispatched_runs(
        &self,
        repository: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError>;
    fn list_active_dispatched_runs(
        &self,
        repository: &str,
        target_ref: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError>;
    fn record_run_cancellation(
        &self,
        github_run_id: u64,
        superseded_by: &str,
        duration_secs: u64,
        minutes_used: u64,
        updated_at_ms: i64,
    ) -> Result<usize, StoreError>;
}

pub trait MirrorStore {
    fn create_mirror(
        &self,
        repo_id: &str,
        config: &MirrorConfig,
        local_path: &str,
        retention_secs: u64,
        now_ms: i64,
    ) -> Result<(), StoreError>;
    fn get_mirror(&self, repo_id: &str) -> Result<Option<RepositoryMirror>, StoreError>;
    fn list_mirrors(&self) -> Result<Vec<RepositoryMirror>, StoreError>;
    fn record_mirror_success(
        &mut self,
        repo_id: &str,
        now_ms: i64,
        source_commit_at_ms: Option<i64>,
        retained: &[RetainedCommit],
        outgoing_remote_refs: Option<&Refs>,
    ) -> Result<(), StoreError>;
    fn record_mirror_stop(
        &self,
        repo_id: &str,
        now_ms: i64,
        reason: &str,
        refs_behind: Option<usize>,
    ) -> Result<(), StoreError>;
    fn mirror_remote_refs(&self, repo_id: &str) -> Result<Refs, StoreError>;
    fn list_retained_mirror_commits(
        &self,
        repo_id: &str,
    ) -> Result<Vec<RetainedCommit>, StoreError>;
    fn prune_retained_mirror_commits(
        &self,
        repo_id: &str,
        now_ms: i64,
    ) -> Result<usize, StoreError>;
}

pub trait HostedRepoStore {
    fn create_hosted_repo(
        &mut self,
        actor: &str,
        input: NewHostedRepo<'_>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn get_hosted_repo(
        &self,
        actor: &str,
        owner: &str,
        name: &str,
    ) -> Result<RepoLookup, HostedRepoError>;
    fn get_hosted_repo_by_id(
        &self,
        actor: &str,
        id: &HostedRepoId,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn list_hosted_repos(
        &self,
        actor: &str,
        include_deleted: bool,
    ) -> Result<Vec<HostedRepo>, HostedRepoError>;
    fn rename_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        new_name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn archive_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn unarchive_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn delete_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn restore_hosted_repo(
        &mut self,
        actor: &str,
        target: RestoreTarget<'_>,
        new_name: Option<&str>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError>;
    fn purge_expired_hosted_repos(&mut self, now: i64) -> Result<usize, HostedRepoError>;
    fn reconcile_hosted_repos(&mut self) -> Result<(), StoreError>;
    fn measure_hosted_repo_size(
        &mut self,
        actor: &str,
        id: &HostedRepoId,
        limits: RepoLimits,
    ) -> Result<u64, HostedRepoError>;
}

pub trait RunnerStore {
    fn register_runner(&mut self, runner: RunnerRecord) -> Result<RunnerRecord, RunnerStoreError>;
    fn approve_runner(&mut self, id: &str) -> Result<RunnerRecord, RunnerStoreError>;
    fn drain_runner(&mut self, id: &str) -> Result<RunnerRecord, RunnerStoreError>;
    fn revoke_runner(&mut self, id: &str) -> Result<RunnerRecord, RunnerStoreError>;
    fn get_runner(&self, id: &str) -> Result<Option<RunnerRecord>, RunnerStoreError>;
    fn list_runners(&self) -> Result<Vec<RunnerRecord>, RunnerStoreError>;
    fn enqueue_runner_job(&mut self, spec: JobSpec) -> Result<RunnerJob, RunnerStoreError>;
    fn get_runner_job(&self, id: &str) -> Result<Option<RunnerJob>, RunnerStoreError>;
    fn list_runner_jobs(&self) -> Result<Vec<RunnerJob>, RunnerStoreError>;
    fn expire_runner_leases(&mut self, now_ms: u64) -> Result<(), RunnerStoreError>;
    fn lease_runner_job(
        &mut self,
        runner_id: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<Option<RunnerJob>, RunnerStoreError>;
    fn renew_runner_lease(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<JobLease, RunnerStoreError>;
    fn append_runner_log(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        chunk: &LogChunk,
    ) -> Result<(), RunnerStoreError>;
    fn list_runner_logs(
        &self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
    ) -> Result<Vec<LogChunk>, RunnerStoreError>;
    fn list_finished_runner_logs(&self, job_id: &str) -> Result<Vec<LogChunk>, RunnerStoreError>;
    fn read_finished_runner_artifact(
        &self,
        job_id: &str,
        artifact: &HashedBlobRef,
    ) -> Result<Option<Vec<u8>>, RunnerStoreError>;
    fn submit_runner_result(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        result: JobResultSubmission,
    ) -> Result<RunnerJob, RunnerStoreError>;
    fn runner_blobs(
        &self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
    ) -> Result<IsolatedBlobStore<'_>, RunnerStoreError>;
}

pub trait RunnerReportStore {
    fn latest_runner_delivery(&self, stream_id: &str) -> Result<Option<Delivery>, StoreError>;
    fn start_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        payload_id: &str,
    ) -> Result<StartDelivery, StoreError>;
    fn finish_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        error: Option<&str>,
    ) -> Result<(), StoreError>;
}

/// Composite records-role handle exposing all domain sub-traits backed by a single records store.
pub trait FullRecordsStore:
    RecordsStore
    + ApiEventStore
    + ViewMaintenanceStore
    + ActionStore
    + GrantStore
    + RateBudgetRecordStore
    + ReviewStore
    + ProfileStore
    + CredentialRefStore
    + CiEvidenceStore
    + ResultApplicabilityStore
    + QueuePauseStore
    + AutomationControlStore
    + RehearsalCacheStore
    + DispatchedRunStore
    + MirrorStore
    + HostedRepoStore
    + RunnerStore
    + RunnerReportStore
{
}

impl<T> FullRecordsStore for T where
    T: RecordsStore
        + ApiEventStore
        + ViewMaintenanceStore
        + ActionStore
        + GrantStore
        + RateBudgetRecordStore
        + ReviewStore
        + ProfileStore
        + CredentialRefStore
        + CiEvidenceStore
        + ResultApplicabilityStore
        + QueuePauseStore
        + AutomationControlStore
        + RehearsalCacheStore
        + DispatchedRunStore
        + MirrorStore
        + HostedRepoStore
        + RunnerStore
        + RunnerReportStore
        + ?Sized
{
}

impl<T: CredentialRefStore + ?Sized> CredentialRefStore for Box<T> {
    fn credential_refs(&self) -> Result<Vec<CredentialRef>, StoreError> {
        (**self).credential_refs()
    }
    fn credential_ref(&self, id: &str) -> Result<Option<CredentialRef>, StoreError> {
        (**self).credential_ref(id)
    }
    fn credential_ref_for_account(
        &self,
        provider: Provider,
        instance: &str,
        provider_user_id: &str,
    ) -> Result<Option<CredentialRef>, StoreError> {
        (**self).credential_ref_for_account(provider, instance, provider_user_id)
    }
    fn save_credential_ref(&mut self, row: &CredentialRef) -> Result<(), StoreError> {
        (**self).save_credential_ref(row)
    }
    fn update_credential_status(&mut self, row: &CredentialRef) -> Result<(), StoreError> {
        (**self).update_credential_status(row)
    }
    fn delete_credential_ref(&mut self, id: &str) -> Result<(), StoreError> {
        (**self).delete_credential_ref(id)
    }
}

impl<T: ClaimLedgerStore + ?Sized> ClaimLedgerStore for Box<T> {
    fn issue_delegation(
        &mut self,
        issuer: Actor<'_>,
        delegation: &Delegation,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<DelegationRecord, ClaimError> {
        (**self).issue_delegation(issuer, delegation, clock)
    }
    fn delegation(&self, id: &str) -> Result<Option<DelegationRecord>, StoreError> {
        (**self).delegation(id)
    }
    fn claim_work(
        &mut self,
        actor: Actor<'_>,
        work: &Work,
        delegation_id: &str,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError> {
        (**self).claim_work(actor, work, delegation_id, ttl_ms, clock)
    }
    fn heartbeat_claim(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError> {
        (**self).heartbeat_claim(actor, id, ttl_ms, clock)
    }
    fn release_claim(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<(), ClaimError> {
        (**self).release_claim(actor, id, clock)
    }
    fn takeover_claim(
        &mut self,
        human: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError> {
        (**self).takeover_claim(human, id, ttl_ms, clock)
    }
    fn list_claims(&self, now_ms: i64) -> Result<Vec<Claim>, StoreError> {
        (**self).list_claims(now_ms)
    }
}

impl<T: ProfileStore + ?Sized> ProfileStore for Box<T> {
    fn store_location(&self) -> Option<&Path> {
        (**self).store_location()
    }
    fn prepare_account_credential(&mut self, account: &AccountId) -> Result<String, StoreError> {
        (**self).prepare_account_credential(account)
    }
    fn account_credential_key(&self, account: &AccountId) -> Result<Option<String>, StoreError> {
        (**self).account_credential_key(account)
    }
    fn clear_account_credential(&mut self, account: &AccountId) -> Result<(), StoreError> {
        (**self).clear_account_credential(account)
    }
    fn activate_account(&mut self, account: &AccountId) -> Result<(), StoreError> {
        (**self).activate_account(account)
    }
    fn is_account_active(&self, account: &AccountId) -> Result<bool, StoreError> {
        (**self).is_account_active(account)
    }
    fn disconnect_account(&mut self, account: &AccountId) -> Result<(), StoreError> {
        (**self).disconnect_account(account)
    }
    fn bind_repository(&mut self, repository: &str, account: &AccountId) -> Result<(), StoreError> {
        (**self).bind_repository(repository, account)
    }
    fn resolve_repository_account(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<AccountId, StoreError> {
        (**self).resolve_repository_account(host, repository)
    }
    fn cache_repository(&mut self, row: &CachedRepository) -> Result<(), StoreError> {
        (**self).cache_repository(row)
    }
    fn cached_repository(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<Option<CachedRepository>, StoreError> {
        (**self).cached_repository(host, repository)
    }
    fn search_cached_repositories(&self, text: &str) -> Result<Vec<CachedRepository>, StoreError> {
        (**self).search_cached_repositories(text)
    }
}

impl<T: ActionStore + ?Sized> ActionStore for Box<T> {
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        (**self).record_action(action)
    }
    fn record_action_with_log(
        &mut self,
        action: &NewAction,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError> {
        (**self).record_action_with_log(action, entry)
    }
    fn get_action(&self, id: &str) -> Result<Option<ActionRecord>, StoreError> {
        (**self).get_action(id)
    }
    fn get_action_by_idempotency_key(&self, key: &str) -> Result<Option<ActionRecord>, StoreError> {
        (**self).get_action_by_idempotency_key(key)
    }
    fn update_action_state(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError> {
        (**self).update_action_state(previous_state, outcome, entry)
    }
    fn list_actions(&self) -> Result<Vec<ActionRecord>, StoreError> {
        (**self).list_actions()
    }
    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        (**self).append_action_log(entry)
    }
    fn list_action_log(&self, action_id: &str) -> Result<Vec<ActionLogEntry>, StoreError> {
        (**self).list_action_log(action_id)
    }
}

impl<T: GrantStore + ?Sized> GrantStore for Box<T> {
    fn save_grant(&mut self, grant: &GrantRecord) -> Result<(), StoreError> {
        (**self).save_grant(grant)
    }
    fn save_grant_for_generation(
        &mut self,
        grant: &GrantRecord,
        generation: i64,
    ) -> Result<(), StoreError> {
        (**self).save_grant_for_generation(grant, generation)
    }
    fn get_grant(&self, id: &str) -> Result<Option<GrantRecord>, StoreError> {
        (**self).get_grant(id)
    }
    fn list_grants(&self) -> Result<Vec<GrantRecord>, StoreError> {
        (**self).list_grants()
    }
    fn count_grant_actions_since(&self, id: &str, since_ms: i64) -> Result<u64, StoreError> {
        (**self).count_grant_actions_since(id, since_ms)
    }
}

impl<T: AutomationControlStore + ?Sized> AutomationControlStore for Box<T> {
    fn new_action_id(&self) -> Result<String, StoreError> {
        (**self).new_action_id()
    }
    fn is_automation_stopped(&self) -> Result<bool, StoreError> {
        (**self).is_automation_stopped()
    }
    fn automation_generation(&self) -> Result<i64, StoreError> {
        (**self).automation_generation()
    }
    fn automation_fence(&self, generation: i64) -> Result<AutomationFence, StoreError> {
        (**self).automation_fence(generation)
    }
    fn writer_is_open(&self) -> Result<bool, StoreError> {
        (**self).writer_is_open()
    }
    fn record_stop_read_back(
        &mut self,
        action: &ActionRecord,
        state: &str,
        now_ms: i64,
        queue: Option<QueuePauseUpdate<'_>>,
    ) -> Result<(), StoreError> {
        (**self).record_stop_read_back(action, state, now_ms, queue)
    }
    fn resume_automation(&mut self, role: ActorRole) -> Result<(), StoreError> {
        (**self).resume_automation(role)
    }
}

impl<T: QueuePauseStore + ?Sized> QueuePauseStore for Box<T> {
    fn update_action_state_and_queue_pause(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
        update: QueuePauseUpdate<'_>,
    ) -> Result<(), StoreError> {
        (**self).update_action_state_and_queue_pause(previous_state, outcome, entry, update)
    }
    fn queue_pause(&self, repository: &str) -> Result<Option<PersistedQueuePause>, StoreError> {
        (**self).queue_pause(repository)
    }
    fn record_queue_pause(
        &mut self,
        repository: &str,
        incident_reason: &str,
        deadline_ms: i64,
    ) -> Result<String, StoreError> {
        (**self).record_queue_pause(repository, incident_reason, deadline_ms)
    }
    fn confirm_queue_pause(
        &mut self,
        repository: &str,
        host_paused_at: &str,
    ) -> Result<(), StoreError> {
        (**self).confirm_queue_pause(repository, host_paused_at)
    }
    fn clear_queue_pause(&mut self, repository: &str) -> Result<(), StoreError> {
        (**self).clear_queue_pause(repository)
    }
    fn list_queue_pauses(&self) -> Result<Vec<PersistedQueuePause>, StoreError> {
        (**self).list_queue_pauses()
    }
    fn queue_pause_warnings(&self) -> Result<Vec<String>, StoreError> {
        (**self).queue_pause_warnings()
    }
}

impl<T: ReviewStore + ?Sized> ReviewStore for Box<T> {
    fn replace_review_items(
        &mut self,
        source: &ReviewAccount,
        items: &[ReviewInboxItem],
    ) -> Result<(), StoreError> {
        (**self).replace_review_items(source, items)
    }
    fn list_review_items(&self) -> Result<Vec<ReviewInboxItem>, StoreError> {
        (**self).list_review_items()
    }
    fn save_review_draft(&self, draft: &ReviewDraft) -> Result<(), StoreError> {
        (**self).save_review_draft(draft)
    }
    fn get_review_draft(&self, id: &str) -> Result<Option<ReviewDraft>, StoreError> {
        (**self).get_review_draft(id)
    }
    fn list_review_drafts(&self) -> Result<Vec<ReviewDraft>, StoreError> {
        (**self).list_review_drafts()
    }
    fn delete_review_draft(&self, id: &str) -> Result<bool, StoreError> {
        (**self).delete_review_draft(id)
    }
}

impl<T: CiEvidenceStore + ?Sized> CiEvidenceStore for Box<T> {
    fn append_ci_result(&self, scope: CiScope<'_>, result: &CiResult) -> Result<(), StoreError> {
        (**self).append_ci_result(scope, result)
    }
    fn list_ci_results(&self, scope: CiScope<'_>) -> Result<Vec<CiResult>, StoreError> {
        (**self).list_ci_results(scope)
    }
}

impl<T: DispatchedRunStore + ?Sized> DispatchedRunStore for Box<T> {
    fn upsert_dispatched_run(&self, record: &DispatchedRunRecord) -> Result<(), StoreError> {
        (**self).upsert_dispatched_run(record)
    }
    fn get_dispatched_run(&self, id: &str) -> Result<Option<DispatchedRunRecord>, StoreError> {
        (**self).get_dispatched_run(id)
    }
    fn list_dispatched_runs(
        &self,
        repository: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        (**self).list_dispatched_runs(repository)
    }
    fn list_active_dispatched_runs(
        &self,
        repository: &str,
        target_ref: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        (**self).list_active_dispatched_runs(repository, target_ref)
    }
    fn record_run_cancellation(
        &self,
        github_run_id: u64,
        superseded_by: &str,
        duration_secs: u64,
        minutes_used: u64,
        updated_at_ms: i64,
    ) -> Result<usize, StoreError> {
        (**self).record_run_cancellation(
            github_run_id,
            superseded_by,
            duration_secs,
            minutes_used,
            updated_at_ms,
        )
    }
}

impl<T: RunnerReportStore + ?Sized> RunnerReportStore for Box<T> {
    fn latest_runner_delivery(&self, stream_id: &str) -> Result<Option<Delivery>, StoreError> {
        (**self).latest_runner_delivery(stream_id)
    }
    fn start_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        payload_id: &str,
    ) -> Result<StartDelivery, StoreError> {
        (**self).start_runner_delivery(stream_id, attempt, payload_id)
    }
    fn finish_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        (**self).finish_runner_delivery(stream_id, attempt, error)
    }
}
