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
use rusqlite::{Connection, OptionalExtension, params};

use crate::budget::{BudgetStore, BudgetUsage, Job, JobRequest};
use crate::ci_evidence::CiScope;
use crate::claim::{ClaimError, ClaimStore, DelegationRecord};
use crate::dispatch::DispatchedRunRecord;
use crate::hosted_repo::{HostedRepoError, NewHostedRepo, RestoreTarget};
use crate::mirror::{RepositoryMirror, RetainedCommit};
use crate::profile::CachedRepository;
use crate::result_applicability::SaveDeclarationError;
use crate::roles::{
    ActionStore, ApiEventStore, AutomationControlStore, BackendDescriptor, CiEvidenceStore,
    ClaimLedgerStore, CredentialRefStore, DispatchedRunStore, GrantStore, Guarantee,
    HostedRepoStore, MirrorStore, ProfileStore, QueuePauseStore, RateBudgetRecordStore,
    RecordsStore, RehearsalCacheStore, RelationshipEdge, RelationshipStore,
    ResultApplicabilityStore, ReviewStore, RunnerReportStore, RunnerStore, SearchDocument,
    SearchStore, SpendingBudgetStore, StorageRole, ViewMaintenanceStore,
};
use crate::runner::{IsolatedBlobStore, LeaseClaim, RunnerJob, RunnerStoreError};
use crate::runner_report::{Delivery, StartDelivery};
use crate::{
    ActionLogEntry, ActionRecord, ApiEvent, AutomationFence, CachedMerge, DerivedRecord,
    GrantRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, PersistedQueuePause,
    QueuePauseUpdate, RateBudgetRecord, RecordKind, RehearsalKey, SqliteStore, StoreError,
    ViewMeta, automation,
};

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(inner, msg) = &err
            && inner.code == rusqlite::ErrorCode::DiskFull
        {
            return Self::DiskFull {
                message: msg.clone().unwrap_or_else(|| inner.to_string()),
            };
        }
        Self::Backend {
            backend: SqliteStore::descriptor().name.into(),
            message: err.to_string(),
        }
    }
}

impl SqliteStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        use Guarantee::*;
        &[
            AtomicMultiRecordCommit,
            CompareAndSet,
            UniqueKeys,
            ReadYourOwnWrites,
            OrderedAppend,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Records,
            name: "sqlite",
            guarantees: Self::declared_guarantees(),
        }
    }
}

pub(crate) const fn record_kind_table_name(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Repository => "view_repositories",
        RecordKind::Change => "view_changes",
        RecordKind::Revision => "view_revisions",
        RecordKind::Proposal => "view_proposals",
        RecordKind::Candidate => "view_candidates",
        RecordKind::Check => "view_checks",
        RecordKind::Verdict => "view_verdicts",
        RecordKind::Attempt => "view_attempts",
        RecordKind::Incident => "view_incidents",
        RecordKind::Landing => "view_landings",
        RecordKind::Grant => "view_grants",
        RecordKind::Claim => "view_claims",
    }
}

pub(super) fn upsert_derived(conn: &Connection, record: &DerivedRecord) -> Result<(), StoreError> {
    let sql = format!(
        "INSERT INTO {} (id, source_seq, payload) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET source_seq = excluded.source_seq, payload = excluded.payload",
        record_kind_table_name(record.kind)
    );
    conn.execute(&sql, params![record.id, record.source_seq, record.payload])?;
    Ok(())
}

impl RecordsStore for SqliteStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        SqliteStore::append_observation(self, input)
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        self.read_observations(Some(after))
    }

    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        if record.kind != RecordKind::Claim
            || automation::claim_is_current(&tx, &self.path, record.source_seq)?
        {
            upsert_derived(&tx, record)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        SqliteStore::view_meta(self)
    }

    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        if kind == RecordKind::Claim && self.is_automation_stopped()? {
            return Ok(None);
        }
        let sql = format!(
            "SELECT source_seq, payload FROM {} WHERE id = ?1",
            record_kind_table_name(kind)
        );
        Ok(self
            .conn
            .query_row(&sql, [id], |row| {
                Ok(DerivedRecord {
                    kind,
                    id: id.into(),
                    source_seq: row.get(0)?,
                    payload: row.get(1)?,
                })
            })
            .optional()?)
    }

    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        SqliteStore::record_action(self, action)
    }

    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        SqliteStore::append_action_log(self, entry)
    }

    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        self.commit_traced(expected, next, records, |_| Ok(()))
    }
}

impl ApiEventStore for SqliteStore {
    fn api_events_after(&self, after: i64, limit: u32) -> Result<Vec<ApiEvent>, StoreError> {
        SqliteStore::api_events_after(self, after, limit)
    }

    fn latest_api_event(&self) -> Result<i64, StoreError> {
        SqliteStore::latest_api_event(self)
    }
}

impl ViewMaintenanceStore for SqliteStore {
    fn schema_version(&self) -> Result<u32, StoreError> {
        SqliteStore::schema_version(self)
    }

    fn observation_count(&self) -> Result<i64, StoreError> {
        SqliteStore::observation_count(self)
    }

    fn list_observations(&self) -> Result<Vec<Observation>, StoreError> {
        SqliteStore::list_observations(self)
    }

    fn rebuild_views(
        &mut self,
        view_version: u32,
        projector: &dyn Fn(&Observation) -> Vec<DerivedRecord>,
    ) -> Result<ViewMeta, StoreError> {
        SqliteStore::rebuild_views(self, view_version, projector)
    }

    fn clear_views(&mut self) -> Result<(), StoreError> {
        SqliteStore::clear_views(self)
    }

    fn list_view_records(&self, kind: RecordKind) -> Result<Vec<DerivedRecord>, StoreError> {
        SqliteStore::list_view_records(self, kind)
    }

    fn integrity_check(&self) -> Result<bool, StoreError> {
        SqliteStore::integrity_check(self)
    }
}

impl ActionStore for SqliteStore {
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        SqliteStore::record_action(self, action)
    }

    fn record_action_with_log(
        &mut self,
        action: &NewAction,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError> {
        SqliteStore::record_action_with_log(self, action, entry)
    }

    fn get_action(&self, id: &str) -> Result<Option<ActionRecord>, StoreError> {
        SqliteStore::get_action(self, id)
    }

    fn get_action_by_idempotency_key(&self, key: &str) -> Result<Option<ActionRecord>, StoreError> {
        SqliteStore::get_action_by_idempotency_key(self, key)
    }

    fn update_action_state(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
    ) -> Result<(), StoreError> {
        SqliteStore::update_action_state(self, previous_state, outcome, entry)
    }

    fn list_actions(&self) -> Result<Vec<ActionRecord>, StoreError> {
        SqliteStore::list_actions(self)
    }

    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        SqliteStore::append_action_log(self, entry)
    }

    fn list_action_log(&self, action_id: &str) -> Result<Vec<ActionLogEntry>, StoreError> {
        SqliteStore::list_action_log(self, action_id)
    }
}

impl GrantStore for SqliteStore {
    fn save_grant(&mut self, grant: &GrantRecord) -> Result<(), StoreError> {
        SqliteStore::save_grant(self, grant)
    }

    fn save_grant_for_generation(
        &mut self,
        grant: &GrantRecord,
        generation: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::save_grant_for_generation(self, grant, generation)
    }

    fn get_grant(&self, id: &str) -> Result<Option<GrantRecord>, StoreError> {
        SqliteStore::get_grant(self, id)
    }

    fn list_grants(&self) -> Result<Vec<GrantRecord>, StoreError> {
        SqliteStore::list_grants(self)
    }

    fn count_grant_actions_since(&self, id: &str, since_ms: i64) -> Result<u64, StoreError> {
        SqliteStore::count_grant_actions_since(self, id, since_ms)
    }
}

impl RateBudgetRecordStore for SqliteStore {
    fn load_rate_budget(
        &self,
        provider: &str,
        instance: &str,
        account: &str,
    ) -> Result<Option<RateBudgetRecord>, StoreError> {
        SqliteStore::load_rate_budget(self, provider, instance, account)
    }

    fn upsert_rate_budget(&mut self, record: &RateBudgetRecord) -> Result<(), StoreError> {
        SqliteStore::upsert_rate_budget(self, record)
    }

    fn list_rate_budgets(&self) -> Result<Vec<RateBudgetRecord>, StoreError> {
        SqliteStore::list_rate_budgets(self)
    }
}

impl SpendingBudgetStore for BudgetStore {
    fn set_budget(&mut self, scope: Scope<'_>, limits: Limits) -> Result<i64, StoreError> {
        BudgetStore::set_budget(self, scope, limits)
    }

    fn list_budgets(&mut self, day: i64) -> Result<Vec<BudgetUsage>, StoreError> {
        BudgetStore::list(self, day)
    }

    fn set_credit(
        &mut self,
        provider: &str,
        account: &str,
        credit: Credit,
        billed_jobs: &[&str],
    ) -> Result<(), StoreError> {
        BudgetStore::set_credit(self, provider, account, credit, billed_jobs)
    }

    fn credit(&self, provider: &str, account: &str) -> Result<Option<Credit>, StoreError> {
        BudgetStore::credit(self, provider, account)
    }

    fn job_status(&self, id: &str) -> Result<Option<Job>, StoreError> {
        BudgetStore::status(self, id)
    }

    fn reserve_job(
        &mut self,
        job: JobRequest<'_>,
        now: &mut dyn FnMut() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        BudgetStore::reserve(self, job, now)
    }

    fn approve_job(
        &mut self,
        id: &str,
        ceilings: Limits,
        now: &mut dyn FnMut() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        BudgetStore::approve(self, id, ceilings, now)
    }

    fn deny_job(&mut self, id: &str) -> Result<Job, StoreError> {
        BudgetStore::deny(self, id)
    }

    fn cancel_job(&mut self, id: &str) -> Result<Job, StoreError> {
        BudgetStore::cancel(self, id)
    }

    fn settle_job(&mut self, id: &str, actual: Cost, net_money: u64) -> Result<Job, StoreError> {
        BudgetStore::settle(self, id, actual, net_money)
    }
}

impl ClaimLedgerStore for ClaimStore {
    fn issue_delegation(
        &mut self,
        issuer: Actor<'_>,
        delegation: &Delegation,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<DelegationRecord, ClaimError> {
        ClaimStore::issue_delegation(self, issuer, delegation, clock)
    }

    fn delegation(&self, id: &str) -> Result<Option<DelegationRecord>, StoreError> {
        ClaimStore::delegation(self, id)
    }

    fn claim_work(
        &mut self,
        actor: Actor<'_>,
        work: &Work,
        delegation_id: &str,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError> {
        ClaimStore::claim(self, actor, work, delegation_id, ttl_ms, clock)
    }

    fn heartbeat_claim(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError> {
        ClaimStore::heartbeat(self, actor, id, ttl_ms, clock)
    }

    fn release_claim(
        &mut self,
        actor: Actor<'_>,
        id: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<(), ClaimError> {
        ClaimStore::release(self, actor, id, clock)
    }

    fn takeover_claim(
        &mut self,
        human: Actor<'_>,
        id: i64,
        ttl_ms: i64,
        clock: &mut dyn FnMut() -> i64,
    ) -> Result<Claim, ClaimError> {
        ClaimStore::takeover(self, human, id, ttl_ms, clock)
    }

    fn list_claims(&self, now_ms: i64) -> Result<Vec<Claim>, StoreError> {
        ClaimStore::list_claims(self, now_ms)
    }
}

impl ReviewStore for SqliteStore {
    fn replace_review_items(
        &mut self,
        source: &ReviewAccount,
        items: &[ReviewInboxItem],
    ) -> Result<(), StoreError> {
        SqliteStore::replace_review_items(self, source, items)
    }

    fn list_review_items(&self) -> Result<Vec<ReviewInboxItem>, StoreError> {
        SqliteStore::list_review_items(self)
    }

    fn save_review_draft(&self, draft: &ReviewDraft) -> Result<(), StoreError> {
        SqliteStore::save_review_draft(self, draft)
    }

    fn get_review_draft(&self, id: &str) -> Result<Option<ReviewDraft>, StoreError> {
        SqliteStore::get_review_draft(self, id)
    }

    fn list_review_drafts(&self) -> Result<Vec<ReviewDraft>, StoreError> {
        SqliteStore::list_review_drafts(self)
    }

    fn delete_review_draft(&self, id: &str) -> Result<bool, StoreError> {
        SqliteStore::delete_review_draft(self, id)
    }
}

impl ProfileStore for SqliteStore {
    fn store_location(&self) -> Option<&Path> {
        Some(SqliteStore::path(self))
    }

    fn prepare_account_credential(&mut self, account: &AccountId) -> Result<String, StoreError> {
        SqliteStore::prepare_account_credential(self, account)
    }

    fn account_credential_key(&self, account: &AccountId) -> Result<Option<String>, StoreError> {
        SqliteStore::account_credential_key(self, account)
    }

    fn clear_account_credential(&mut self, account: &AccountId) -> Result<(), StoreError> {
        SqliteStore::clear_account_credential(self, account)
    }

    fn activate_account(&mut self, account: &AccountId) -> Result<(), StoreError> {
        SqliteStore::activate_account(self, account)
    }

    fn is_account_active(&self, account: &AccountId) -> Result<bool, StoreError> {
        SqliteStore::is_account_active(self, account)
    }

    fn disconnect_account(&mut self, account: &AccountId) -> Result<(), StoreError> {
        SqliteStore::disconnect_account(self, account)
    }

    fn bind_repository(&mut self, repository: &str, account: &AccountId) -> Result<(), StoreError> {
        SqliteStore::bind_repository(self, repository, account)
    }

    fn resolve_repository_account(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<AccountId, StoreError> {
        SqliteStore::resolve_repository_account(self, host, repository)
    }

    fn cache_repository(&mut self, row: &CachedRepository) -> Result<(), StoreError> {
        SqliteStore::cache_repository(self, row)
    }

    fn cached_repository(
        &self,
        host: &AccountId,
        repository: &str,
    ) -> Result<Option<CachedRepository>, StoreError> {
        SqliteStore::cached_repository(self, host, repository)
    }

    fn search_cached_repositories(&self, text: &str) -> Result<Vec<CachedRepository>, StoreError> {
        SqliteStore::search_cached_repositories(self, text)
    }
}

impl CredentialRefStore for SqliteStore {
    fn credential_refs(&self) -> Result<Vec<CredentialRef>, StoreError> {
        SqliteStore::credential_refs(self)
    }

    fn credential_ref(&self, id: &str) -> Result<Option<CredentialRef>, StoreError> {
        SqliteStore::credential_ref(self, id)
    }

    fn credential_ref_for_account(
        &self,
        provider: Provider,
        instance: &str,
        provider_user_id: &str,
    ) -> Result<Option<CredentialRef>, StoreError> {
        SqliteStore::credential_ref_for_account(self, provider, instance, provider_user_id)
    }

    fn save_credential_ref(&mut self, row: &CredentialRef) -> Result<(), StoreError> {
        SqliteStore::save_credential_ref(self, row)
    }

    fn update_credential_status(&mut self, row: &CredentialRef) -> Result<(), StoreError> {
        SqliteStore::update_credential_status(self, row)
    }

    fn delete_credential_ref(&mut self, id: &str) -> Result<(), StoreError> {
        SqliteStore::delete_credential_ref(self, id)
    }
}

impl CiEvidenceStore for SqliteStore {
    fn append_ci_result(&self, scope: CiScope<'_>, result: &CiResult) -> Result<(), StoreError> {
        SqliteStore::append_ci_result(self, scope, result)
    }

    fn list_ci_results(&self, scope: CiScope<'_>) -> Result<Vec<CiResult>, StoreError> {
        SqliteStore::list_ci_results(self, scope)
    }
}

impl ResultApplicabilityStore for SqliteStore {
    fn save_check_input_declaration(
        &self,
        declaration: &CheckInputDeclaration,
        history: &[HistoricalRun],
    ) -> Result<(), SaveDeclarationError> {
        SqliteStore::save_check_input_declaration(self, declaration, history)
    }

    fn check_input_declaration(
        &self,
        check_name: &str,
    ) -> Result<Option<CheckInputDeclaration>, StoreError> {
        SqliteStore::check_input_declaration(self, check_name)
    }

    fn result_reuse_policy(&self, check_name: &str) -> Result<ReusePolicy, StoreError> {
        SqliteStore::result_reuse_policy(self, check_name)
    }

    fn set_result_reuse_policy(
        &self,
        check_name: &str,
        policy: ReusePolicy,
    ) -> Result<(), StoreError> {
        SqliteStore::set_result_reuse_policy(self, check_name, policy)
    }

    fn explain_result(
        &self,
        result: &ResultBinding,
        candidate: &CandidateSpec,
    ) -> Result<Applicability, StoreError> {
        SqliteStore::explain_result(self, result, candidate)
    }

    fn result_reuse_log(&self, check_name: Option<&str>) -> Result<Vec<ReuseLogEntry>, StoreError> {
        SqliteStore::result_reuse_log(self, check_name)
    }
}

impl QueuePauseStore for SqliteStore {
    fn update_action_state_and_queue_pause(
        &mut self,
        previous_state: &str,
        outcome: Option<&str>,
        entry: &NewActionLogEntry,
        update: QueuePauseUpdate<'_>,
    ) -> Result<(), StoreError> {
        SqliteStore::update_action_state_and_queue_pause(
            self,
            previous_state,
            outcome,
            entry,
            update,
        )
    }

    fn queue_pause(&self, repository: &str) -> Result<Option<PersistedQueuePause>, StoreError> {
        SqliteStore::queue_pause(self, repository)
    }

    fn record_queue_pause(
        &mut self,
        repository: &str,
        incident_reason: &str,
        deadline_ms: i64,
    ) -> Result<String, StoreError> {
        SqliteStore::record_queue_pause(self, repository, incident_reason, deadline_ms)
    }

    fn confirm_queue_pause(
        &mut self,
        repository: &str,
        host_paused_at: &str,
    ) -> Result<(), StoreError> {
        SqliteStore::confirm_queue_pause(self, repository, host_paused_at)
    }

    fn clear_queue_pause(&mut self, repository: &str) -> Result<(), StoreError> {
        SqliteStore::clear_queue_pause(self, repository)
    }

    fn list_queue_pauses(&self) -> Result<Vec<PersistedQueuePause>, StoreError> {
        SqliteStore::list_queue_pauses(self)
    }

    fn queue_pause_warnings(&self) -> Result<Vec<String>, StoreError> {
        SqliteStore::queue_pause_warnings(self)
    }
}

impl AutomationControlStore for SqliteStore {
    fn new_action_id(&self) -> Result<String, StoreError> {
        SqliteStore::new_action_id(self)
    }

    fn is_automation_stopped(&self) -> Result<bool, StoreError> {
        SqliteStore::is_automation_stopped(self)
    }

    fn automation_generation(&self) -> Result<i64, StoreError> {
        SqliteStore::automation_generation(self)
    }

    fn automation_fence(&self, generation: i64) -> Result<AutomationFence, StoreError> {
        SqliteStore::automation_fence(self, generation)
    }

    fn writer_is_open(&self) -> Result<bool, StoreError> {
        SqliteStore::writer_is_open(self)
    }

    fn record_stop_read_back(
        &mut self,
        action: &ActionRecord,
        state: &str,
        now_ms: i64,
        queue: Option<QueuePauseUpdate<'_>>,
    ) -> Result<(), StoreError> {
        SqliteStore::record_stop_read_back(self, action, state, now_ms, queue)
    }

    fn resume_automation(&mut self, role: ActorRole) -> Result<(), StoreError> {
        SqliteStore::resume_automation(self, role)
    }
}

impl RehearsalCacheStore for SqliteStore {
    fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        SqliteStore::get_rehearsal(self, key)
    }

    fn put_rehearsal_batch(
        &mut self,
        entries: &[(RehearsalKey<'_>, &CachedMerge)],
    ) -> Result<(), StoreError> {
        SqliteStore::put_rehearsal_batch(self, entries.iter().copied())
    }
}

impl DispatchedRunStore for SqliteStore {
    fn upsert_dispatched_run(&self, record: &DispatchedRunRecord) -> Result<(), StoreError> {
        SqliteStore::upsert_dispatched_run(self, record)
    }

    fn get_dispatched_run(&self, id: &str) -> Result<Option<DispatchedRunRecord>, StoreError> {
        SqliteStore::get_dispatched_run(self, id)
    }

    fn list_dispatched_runs(
        &self,
        repository: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        SqliteStore::list_dispatched_runs(self, repository)
    }

    fn list_active_dispatched_runs(
        &self,
        repository: &str,
        target_ref: &str,
    ) -> Result<Vec<DispatchedRunRecord>, StoreError> {
        SqliteStore::list_active_dispatched_runs(self, repository, target_ref)
    }

    fn record_run_cancellation(
        &self,
        github_run_id: u64,
        superseded_by: &str,
        duration_secs: u64,
        minutes_used: u64,
        updated_at_ms: i64,
    ) -> Result<usize, StoreError> {
        SqliteStore::record_run_cancellation(
            self,
            github_run_id,
            superseded_by,
            duration_secs,
            minutes_used,
            updated_at_ms,
        )
    }
}

impl MirrorStore for SqliteStore {
    fn create_mirror(
        &self,
        repo_id: &str,
        config: &MirrorConfig,
        local_path: &str,
        retention_secs: u64,
        now_ms: i64,
    ) -> Result<(), StoreError> {
        SqliteStore::create_mirror(self, repo_id, config, local_path, retention_secs, now_ms)
    }

    fn get_mirror(&self, repo_id: &str) -> Result<Option<RepositoryMirror>, StoreError> {
        SqliteStore::get_mirror(self, repo_id)
    }

    fn list_mirrors(&self) -> Result<Vec<RepositoryMirror>, StoreError> {
        SqliteStore::list_mirrors(self)
    }

    fn record_mirror_success(
        &mut self,
        repo_id: &str,
        now_ms: i64,
        source_commit_at_ms: Option<i64>,
        retained: &[RetainedCommit],
        outgoing_remote_refs: Option<&Refs>,
    ) -> Result<(), StoreError> {
        SqliteStore::record_mirror_success(
            self,
            repo_id,
            now_ms,
            source_commit_at_ms,
            retained,
            outgoing_remote_refs,
        )
    }

    fn record_mirror_stop(
        &self,
        repo_id: &str,
        now_ms: i64,
        reason: &str,
        refs_behind: Option<usize>,
    ) -> Result<(), StoreError> {
        SqliteStore::record_mirror_stop(self, repo_id, now_ms, reason, refs_behind)
    }

    fn mirror_remote_refs(&self, repo_id: &str) -> Result<Refs, StoreError> {
        SqliteStore::mirror_remote_refs(self, repo_id)
    }

    fn list_retained_mirror_commits(
        &self,
        repo_id: &str,
    ) -> Result<Vec<RetainedCommit>, StoreError> {
        SqliteStore::list_retained_mirror_commits(self, repo_id)
    }

    fn prune_retained_mirror_commits(
        &self,
        repo_id: &str,
        now_ms: i64,
    ) -> Result<usize, StoreError> {
        SqliteStore::prune_retained_mirror_commits(self, repo_id, now_ms)
    }
}

impl HostedRepoStore for SqliteStore {
    fn create_hosted_repo(
        &mut self,
        actor: &str,
        input: NewHostedRepo<'_>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::create_hosted_repo(self, actor, input, limits, now)
    }

    fn get_hosted_repo(
        &self,
        actor: &str,
        owner: &str,
        name: &str,
    ) -> Result<RepoLookup, HostedRepoError> {
        SqliteStore::get_hosted_repo(self, actor, owner, name)
    }

    fn get_hosted_repo_by_id(
        &self,
        actor: &str,
        id: &HostedRepoId,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::get_hosted_repo_by_id(self, actor, id)
    }

    fn list_hosted_repos(
        &self,
        actor: &str,
        include_deleted: bool,
    ) -> Result<Vec<HostedRepo>, HostedRepoError> {
        SqliteStore::list_hosted_repos(self, actor, include_deleted)
    }

    fn rename_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        new_name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::rename_hosted_repo(self, actor, owner, name, new_name, now)
    }

    fn archive_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::archive_hosted_repo(self, actor, owner, name, now)
    }

    fn unarchive_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::unarchive_hosted_repo(self, actor, owner, name, now)
    }

    fn delete_hosted_repo(
        &mut self,
        actor: &str,
        owner: &str,
        name: &str,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::delete_hosted_repo(self, actor, owner, name, now)
    }

    fn restore_hosted_repo(
        &mut self,
        actor: &str,
        target: RestoreTarget<'_>,
        new_name: Option<&str>,
        limits: RepoLimits,
        now: i64,
    ) -> Result<HostedRepo, HostedRepoError> {
        SqliteStore::restore_hosted_repo(self, actor, target, new_name, limits, now)
    }

    fn purge_expired_hosted_repos(&mut self, now: i64) -> Result<usize, HostedRepoError> {
        SqliteStore::purge_expired_hosted_repos(self, now)
    }

    fn reconcile_hosted_repos(&mut self) -> Result<(), StoreError> {
        SqliteStore::reconcile_hosted_repos(self)
    }

    fn measure_hosted_repo_size(
        &mut self,
        actor: &str,
        id: &HostedRepoId,
        limits: RepoLimits,
    ) -> Result<u64, HostedRepoError> {
        SqliteStore::measure_hosted_repo_size(self, actor, id, limits)
    }
}

impl RunnerStore for SqliteStore {
    fn register_runner(&mut self, runner: RunnerRecord) -> Result<RunnerRecord, RunnerStoreError> {
        SqliteStore::register_runner(self, runner)
    }

    fn approve_runner(&mut self, id: &str) -> Result<RunnerRecord, RunnerStoreError> {
        SqliteStore::approve_runner(self, id)
    }

    fn drain_runner(&mut self, id: &str) -> Result<RunnerRecord, RunnerStoreError> {
        SqliteStore::drain_runner(self, id)
    }

    fn revoke_runner(&mut self, id: &str) -> Result<RunnerRecord, RunnerStoreError> {
        SqliteStore::revoke_runner(self, id)
    }

    fn get_runner(&self, id: &str) -> Result<Option<RunnerRecord>, RunnerStoreError> {
        SqliteStore::get_runner(self, id)
    }

    fn list_runners(&self) -> Result<Vec<RunnerRecord>, RunnerStoreError> {
        SqliteStore::list_runners(self)
    }

    fn enqueue_runner_job(&mut self, spec: JobSpec) -> Result<RunnerJob, RunnerStoreError> {
        SqliteStore::enqueue_runner_job(self, spec)
    }

    fn get_runner_job(&self, id: &str) -> Result<Option<RunnerJob>, RunnerStoreError> {
        SqliteStore::get_runner_job(self, id)
    }

    fn list_runner_jobs(&self) -> Result<Vec<RunnerJob>, RunnerStoreError> {
        SqliteStore::list_runner_jobs(self)
    }

    fn expire_runner_leases(&mut self, now_ms: u64) -> Result<(), RunnerStoreError> {
        SqliteStore::expire_runner_leases(self, now_ms)
    }

    fn lease_runner_job(
        &mut self,
        runner_id: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<Option<RunnerJob>, RunnerStoreError> {
        SqliteStore::lease_runner_job(self, runner_id, now_ms, duration_ms)
    }

    fn renew_runner_lease(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<JobLease, RunnerStoreError> {
        SqliteStore::renew_runner_lease(self, claim, now_ms, duration_ms)
    }

    fn append_runner_log(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        chunk: &LogChunk,
    ) -> Result<(), RunnerStoreError> {
        SqliteStore::append_runner_log(self, claim, now_ms, chunk)
    }

    fn list_runner_logs(
        &self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
    ) -> Result<Vec<LogChunk>, RunnerStoreError> {
        SqliteStore::list_runner_logs(self, claim, now_ms)
    }

    fn list_finished_runner_logs(&self, job_id: &str) -> Result<Vec<LogChunk>, RunnerStoreError> {
        SqliteStore::list_finished_runner_logs(self, job_id)
    }

    fn read_finished_runner_artifact(
        &self,
        job_id: &str,
        artifact: &HashedBlobRef,
    ) -> Result<Option<Vec<u8>>, RunnerStoreError> {
        SqliteStore::read_finished_runner_artifact(self, job_id, artifact)
    }

    fn submit_runner_result(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        result: JobResultSubmission,
    ) -> Result<RunnerJob, RunnerStoreError> {
        SqliteStore::submit_runner_result(self, claim, now_ms, result)
    }

    fn runner_blobs(
        &self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
    ) -> Result<IsolatedBlobStore<'_>, RunnerStoreError> {
        SqliteStore::runner_blobs(self, claim, now_ms)
    }
}

impl RunnerReportStore for SqliteStore {
    fn latest_runner_delivery(&self, stream_id: &str) -> Result<Option<Delivery>, StoreError> {
        SqliteStore::latest_runner_delivery(self, stream_id)
    }

    fn start_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        payload_id: &str,
    ) -> Result<StartDelivery, StoreError> {
        SqliteStore::start_runner_delivery(self, stream_id, attempt, payload_id)
    }

    fn finish_runner_delivery(
        &mut self,
        stream_id: &str,
        attempt: u32,
        error: Option<&str>,
    ) -> Result<(), StoreError> {
        SqliteStore::finish_runner_delivery(self, stream_id, attempt, error)
    }
}

impl SqliteStore {
    pub(crate) fn commit_traced(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
        mut checkpoint: impl FnMut(crate::WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        if expected == Some(next) {
            return Err(StoreError::InvalidInput(
                "a derived commit must change the view revision".into(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if super::read_view_meta(&tx)?.as_ref() != expected {
            return Ok(false);
        }
        for record in records {
            if record.kind != RecordKind::Claim
                || automation::claim_is_current(&tx, &self.path, record.source_seq)?
            {
                upsert_derived(&tx, record)?;
            }
        }
        tx.execute(
            "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET view_version = excluded.view_version,
                 last_observation_seq = excluded.last_observation_seq",
            params![next.view_version, next.last_observation_seq],
        )?;
        checkpoint(crate::WriteBoundary::Prepared)?;
        tx.commit()?;
        checkpoint(crate::WriteBoundary::Durable)?;
        Ok(true)
    }
}

pub struct SqliteRelationshipStore(Connection);

impl SqliteRelationshipStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::RepeatableUpsert,
            Guarantee::TaggedWithSourceRevision,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Relationships,
            name: "sqlite-tables",
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS relationship_edges (
                source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
                revision BLOB NOT NULL, PRIMARY KEY (source, target, kind)
             );
             CREATE INDEX IF NOT EXISTS relationship_edges_target ON relationship_edges (target);
             CREATE INDEX IF NOT EXISTS relationship_edges_revision ON relationship_edges (revision);",
        ).map_err(|err| index_error(Self::descriptor(), err))?;
        Ok(Self(conn))
    }

    fn edges(&self, column: &str, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        let sql = format!(
            "SELECT source, target, kind, revision FROM relationship_edges
            WHERE {column} = ?1 ORDER BY source, target, kind"
        );
        let mut stmt = self.0.prepare(&sql)?;
        Ok(stmt
            .query_map([id], |row| {
                Ok(RelationshipEdge {
                    from: row.get(0)?,
                    to: row.get(1)?,
                    kind: row.get(2)?,
                    source_revision: u64::from_be_bytes(row.get(3)?),
                })
            })?
            .collect::<Result<_, _>>()?)
    }
}

impl RelationshipStore for SqliteRelationshipStore {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError> {
        self.0.execute(
            "INSERT INTO relationship_edges (source, target, kind, revision) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(source, target, kind) DO UPDATE SET revision = excluded.revision",
            params![edge.from, edge.to, edge.kind, edge.source_revision.to_be_bytes()],
        )?;
        Ok(())
    }

    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.edges("source", id)
    }

    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.edges("target", id)
    }

    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError> {
        self.0.execute(
            "DELETE FROM relationship_edges WHERE revision = ?1",
            [revision.to_be_bytes()],
        )?;
        Ok(())
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        latest_revision(&self.0, "SELECT MAX(revision) FROM relationship_edges")
    }
}

pub struct SqliteSearchStore(Connection);

impl SqliteSearchStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::RepeatableUpsert,
            Guarantee::TaggedWithSourceRevision,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Search,
            name: "sqlite-fts",
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS search_documents (
                rowid INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, revision BLOB NOT NULL
             );
             CREATE VIRTUAL TABLE IF NOT EXISTS search_terms USING fts5(body);",
        )
        .map_err(|err| index_error(Self::descriptor(), err))?;
        Ok(Self(conn))
    }
}

impl SearchStore for SqliteSearchStore {
    fn upsert_document(&mut self, doc: &SearchDocument) -> Result<(), StoreError> {
        let tx = self.0.transaction()?;
        let rowid: i64 = tx.query_row(
            "INSERT INTO search_documents (id, revision) VALUES (?1, ?2)
             ON CONFLICT(id) DO UPDATE SET revision = excluded.revision RETURNING rowid",
            params![doc.id, doc.source_revision.to_be_bytes()],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO search_terms (rowid, body) VALUES (?1, ?2)",
            params![rowid, doc.text],
        )?;
        tx.commit()?;
        Ok(())
    }

    fn search_terms(&self, terms: &[&str], limit: u32) -> Result<Vec<SearchDocument>, StoreError> {
        let query = terms
            .iter()
            .filter(|term| !term.trim().is_empty())
            .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" AND ");
        if query.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self.0.prepare(
            "SELECT d.id, s.body, d.revision FROM search_terms s
             JOIN search_documents d ON d.rowid = s.rowid
             WHERE search_terms MATCH ?1 ORDER BY s.rank, d.id LIMIT ?2",
        )?;
        Ok(stmt
            .query_map(params![query, limit], |row| {
                Ok(SearchDocument {
                    id: row.get(0)?,
                    text: row.get(1)?,
                    source_revision: u64::from_be_bytes(row.get(2)?),
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    fn delete_document(&mut self, id: &str) -> Result<(), StoreError> {
        let tx = self.0.transaction()?;
        let rowid: Option<i64> = tx
            .query_row(
                "DELETE FROM search_documents WHERE id = ?1 RETURNING rowid",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(rowid) = rowid {
            tx.execute("DELETE FROM search_terms WHERE rowid = ?1", [rowid])?;
        }
        tx.commit()?;
        Ok(())
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        latest_revision(&self.0, "SELECT MAX(revision) FROM search_documents")
    }
}

fn latest_revision(conn: &Connection, sql: &str) -> Result<Option<u64>, StoreError> {
    let revision: Option<[u8; 8]> = conn.query_row(sql, [], |row| row.get(0))?;
    Ok(revision.map(u64::from_be_bytes))
}

fn index_error(descriptor: BackendDescriptor, error: rusqlite::Error) -> StoreError {
    match StoreError::from(error) {
        StoreError::Backend { message, .. } => StoreError::Backend {
            backend: descriptor.name.into(),
            message,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_derived_commit_rolls_back_all_records_and_metadata() {
        let path = crate::tests::temp_db("derived-rollback");
        let mut store = SqliteStore::open(&path).unwrap();
        store
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_change BEFORE INSERT ON view_changes
             BEGIN SELECT RAISE(ABORT, 'cannot write change'); END;",
            )
            .unwrap();
        let records: &mut dyn RecordsStore = &mut store;
        let repo = DerivedRecord {
            kind: RecordKind::Repository,
            id: "repo".into(),
            source_seq: 1,
            payload: "{}".into(),
        };
        let change = DerivedRecord {
            kind: RecordKind::Change,
            id: "change".into(),
            ..repo.clone()
        };
        let next = ViewMeta {
            view_version: 1,
            last_observation_seq: 1,
        };
        let error = records
            .commit_derived_if_revision(None, &next, &[repo, change])
            .unwrap_err();
        assert!(matches!(error, StoreError::Backend { backend, .. } if backend == "sqlite"));
        assert_eq!(
            records.get_derived(RecordKind::Repository, "repo").unwrap(),
            None
        );
        assert_eq!(records.view_meta().unwrap(), None);
        drop(store);
        crate::tests::cleanup(&path);
    }
}
