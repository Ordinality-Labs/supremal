//! Local operator interface to the runner coordinator.

mod blobs;
pub mod wire;

use forge_core::budget::Cost;
use forge_core::routing::TrustClass;
use forge_core::runner::{
    HashedBlobRef, JobLease, JobResultSubmission, JobSpec, JobStatus, LogChunk, RunnerError,
    RunnerRecord, RunnerStatus, expired_job_status, lease_deadline, lease_eligible, validate_lease,
};
use rusqlite::{
    Connection, OptionalExtension, Row, ToSql, Transaction, TransactionBehavior, params,
};

pub use self::blobs::IsolatedBlobStore;
use crate::automation::is_stopped;
use crate::budget::{self, JobRequest, JobState, ReserveOptions};
use crate::{SqliteStore, StoreError};

pub const NATIVE_RUNNER_PROVIDER: &str = "native";
const NATIVE_RUNNER_AGENT: &str = "native-runner";

#[derive(Debug)]
pub enum RunnerStoreError {
    Domain(RunnerError),
    Store(StoreError),
}

impl std::fmt::Display for RunnerStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Domain(err) => err.fmt(f),
            Self::Store(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for RunnerStoreError {}

impl From<RunnerError> for RunnerStoreError {
    fn from(err: RunnerError) -> Self {
        Self::Domain(err)
    }
}

impl From<StoreError> for RunnerStoreError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<rusqlite::Error> for RunnerStoreError {
    fn from(err: rusqlite::Error) -> Self {
        StoreError::from(err).into()
    }
}

impl From<std::io::Error> for RunnerStoreError {
    fn from(err: std::io::Error) -> Self {
        StoreError::from(err).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerJob {
    pub spec: JobSpec,
    pub status: JobStatus,
    pub current_fence: u64,
    pub lease: Option<JobLease>,
    pub result: Option<JobResultSubmission>,
}

#[derive(Clone, Copy, Debug)]
pub struct LeaseClaim<'a> {
    pub job_id: &'a str,
    pub runner_id: &'a str,
    pub fence: u64,
}

impl<'a> From<&'a JobLease> for LeaseClaim<'a> {
    fn from(lease: &'a JobLease) -> Self {
        Self {
            job_id: &lease.job_id,
            runner_id: &lease.runner_id,
            fence: lease.fence,
        }
    }
}

type Result<T> = std::result::Result<T, RunnerStoreError>;

impl SqliteStore {
    pub fn register_runner(&mut self, mut runner: RunnerRecord) -> Result<RunnerRecord> {
        if runner.id.is_empty() || !valid_constraints(&runner.capabilities) {
            return Err(RunnerError::IneligibleRunner.into());
        }
        let price = runner.price_per_min_micro_usd.map(sql_u64).transpose()?;
        runner.status = RunnerStatus::Pending;
        let inserted = self.conn.execute(
            "INSERT INTO runners (id, status, trust_class, capabilities, secrets_allowed, price_per_min_micro_usd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT (id) DO NOTHING",
            params![
                runner.id,
                wire::runner_status(runner.status),
                wire::trust(runner.trust_class),
                wire::constraints(&runner.capabilities).to_string(),
                runner.secrets_allowed,
                price
            ],
        )?;
        if inserted == 0 {
            return Err(RunnerError::DuplicateRunner.into());
        }
        Ok(runner)
    }

    pub fn approve_runner(&mut self, id: &str) -> Result<RunnerRecord> {
        self.transition_runner(id, RunnerStatus::Approved)
    }

    pub fn drain_runner(&mut self, id: &str) -> Result<RunnerRecord> {
        self.transition_runner(id, RunnerStatus::Draining)
    }

    pub fn revoke_runner(&mut self, id: &str) -> Result<RunnerRecord> {
        self.transition_runner(id, RunnerStatus::Revoked)
    }

    fn transition_runner(&mut self, id: &str, next: RunnerStatus) -> Result<RunnerRecord> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut runner = get_runner(&tx, id)?.ok_or(RunnerError::UnknownRunner)?;
        if !runner.status.permits_transition(next) {
            return Err(RunnerError::InvalidTransition.into());
        }
        tx.execute(
            "UPDATE runners SET status = ?1 WHERE id = ?2",
            (wire::runner_status(next), id),
        )?;
        if next == RunnerStatus::Revoked {
            expire_leases(&tx, "runner_id = ?1", &id)?;
        }
        tx.commit()?;
        runner.status = next;
        Ok(runner)
    }

    pub fn get_runner(&self, id: &str) -> Result<Option<RunnerRecord>> {
        get_runner(&self.conn, id)
    }

    pub fn list_runners(&self) -> Result<Vec<RunnerRecord>> {
        let mut stmt = self
            .conn
            .prepare(&format!("{SELECT_RUNNERS} ORDER BY id"))?;
        Ok(stmt
            .query_map([], read_runner)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn enqueue_runner_job(&mut self, spec: JobSpec) -> Result<RunnerJob> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped.into());
        }
        let policy = &spec.policy.effective;
        if spec.id.is_empty()
            || spec.repository.is_empty()
            || policy.checks.is_empty()
            || policy.checks.iter().any(String::is_empty)
            || !valid_constraints(&policy.runner)
            || policy.budget.max_duration_secs == 0
            || !spec.has_required_publish_trust()
            || (policy.trust_class == TrustClass::Untrusted && !policy.secrets.is_empty())
        {
            return Err(RunnerError::InvalidJob.into());
        }
        if let Some(action_id) = spec.approval_action_id.as_deref()
            && !has_verified_approval(&self.conn, &spec, action_id)?
        {
            return Err(RunnerError::InvalidJob.into());
        }
        let inserted = self.conn.execute(
            "INSERT INTO runner_jobs (id, repository, policy, publishes, protected_approved, approval_action_id, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'queued') ON CONFLICT (id) DO NOTHING",
            params![
                spec.id,
                spec.repository,
                wire::resolved_policy(&spec.policy).to_string(),
                spec.publishes,
                spec.approval_action_id.is_some(),
                spec.approval_action_id
            ],
        )?;
        if inserted == 0 {
            return Err(RunnerError::DuplicateJob.into());
        }
        Ok(RunnerJob {
            spec,
            status: JobStatus::Queued,
            current_fence: 0,
            lease: None,
            result: None,
        })
    }

    /// Link a verified `ActionPipeline` human approval record to a queued runner job.
    pub fn link_runner_job_approval(
        &mut self,
        job_id: &str,
        approval_action_id: &str,
    ) -> Result<RunnerJob> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if is_stopped(&tx, &self.path)? {
            return Err(StoreError::AutomationStopped.into());
        }
        let mut job = get_job(&tx, job_id)?.ok_or(RunnerError::UnknownJob)?;
        if job.status != JobStatus::Queued {
            return Err(RunnerError::InvalidTransition.into());
        }
        if !has_verified_approval(&tx, &job.spec, approval_action_id)? {
            return Err(RunnerError::InvalidJob.into());
        }
        tx.execute(
            "UPDATE runner_jobs SET approval_action_id = ?1, protected_approved = 1 WHERE id = ?2",
            params![approval_action_id, job_id],
        )?;
        tx.commit()?;
        job.spec.approval_action_id = Some(approval_action_id.to_owned());
        Ok(job)
    }

    pub fn get_runner_job(&self, id: &str) -> Result<Option<RunnerJob>> {
        get_job(&self.conn, id)
    }

    pub fn list_runner_jobs(&self) -> Result<Vec<RunnerJob>> {
        let mut stmt = self.conn.prepare(&format!("{SELECT_JOBS} ORDER BY seq"))?;
        Ok(stmt
            .query_map([], read_job)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn expire_runner_leases(&mut self, now_ms: u64) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        expire_timed_out_leases(&tx, now_ms)?;
        tx.commit()?;
        Ok(())
    }

    pub fn lease_runner_job(
        &mut self,
        runner_id: &str,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<Option<RunnerJob>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if is_stopped(&tx, &self.path)? {
            return Err(StoreError::AutomationStopped.into());
        }
        let runner = get_runner(&tx, runner_id)?.ok_or(RunnerError::UnknownRunner)?;
        if runner.status != RunnerStatus::Approved {
            return Err(RunnerError::IneligibleRunner.into());
        }
        expire_timed_out_leases(&tx, now_ms)?;
        let queued: Vec<RunnerJob> = {
            let mut stmt = tx.prepare(&format!(
                "{SELECT_JOBS} WHERE status = 'queued' ORDER BY current_fence, seq, id"
            ))?;
            stmt.query_map([], read_job)?
                .collect::<rusqlite::Result<_>>()?
        };
        let now_i64 = sql_ms(now_ms)?;
        let mut selected = None;
        for job in queued {
            if !lease_eligible(&runner, &job.spec) {
                continue;
            }
            if job.spec.policy.effective.trust_class == TrustClass::Protected {
                let Some(action_id) = job.spec.approval_action_id.as_deref() else {
                    continue;
                };
                if !has_verified_approval(&tx, &job.spec, action_id)? {
                    continue;
                }
            }
            let expires_at_ms = lease_deadline(
                now_ms,
                now_ms,
                duration_ms,
                job.spec.policy.effective.budget,
            )?;
            let fence = signed_fence(job.current_fence)?
                .checked_add(1)
                .ok_or(RunnerError::StaleFence)?;
            let budget_job_id = budget_job_id_for(&job.spec.id, fence as u64);
            let admitted = if let Some(existing) = budget::read_job_in_tx(&tx, &budget_job_id)? {
                existing.state == JobState::Reserved
                    && existing.provider == NATIVE_RUNNER_PROVIDER
                    && existing.account == runner.id
            } else {
                let estimate_minutes = job
                    .spec
                    .policy
                    .effective
                    .budget
                    .max_duration_secs
                    .div_ceil(60);
                let estimate_money = runner
                    .price_per_min_micro_usd
                    .map(|price| price.saturating_mul(estimate_minutes));
                let reserved = budget::reserve_in_tx(
                    &tx,
                    JobRequest {
                        id: &budget_job_id,
                        repository: &job.spec.repository,
                        provider: NATIVE_RUNNER_PROVIDER,
                        agent: NATIVE_RUNNER_AGENT,
                        account: &runner.id,
                        list_money: estimate_money,
                        minutes: Some(estimate_minutes),
                        quota_minutes: Some(u64::MAX),
                    },
                    now_i64,
                    ReserveOptions {
                        max_cost_micro_usd: Some(
                            job.spec.policy.effective.budget.max_cost_micro_usd,
                        ),
                        assume_zero_credit_if_missing: true,
                        require_configured_limits: false,
                    },
                )?;
                reserved.state == JobState::Reserved
            };
            if admitted {
                selected = Some((job, expires_at_ms, fence, budget_job_id));
                break;
            }
        }
        let Some((mut job, expires_at_ms, fence, budget_job_id)) = selected else {
            tx.commit()?;
            return Ok(None);
        };
        tx.execute(
            "UPDATE runner_jobs SET status = 'leased', current_fence = ?1, runner_id = ?2,
                    leased_at_ms = ?3, expires_at_ms = ?4, budget_job_id = ?5 WHERE id = ?6",
            params![
                fence,
                runner_id,
                now_i64,
                sql_ms(expires_at_ms)?,
                budget_job_id,
                job.spec.id
            ],
        )?;
        tx.commit()?;
        job.status = JobStatus::Leased;
        job.current_fence = fence as u64;
        job.lease = Some(JobLease {
            job_id: job.spec.id.clone(),
            runner_id: runner_id.into(),
            fence: job.current_fence,
            leased_at_ms: now_ms,
            expires_at_ms,
        });
        Ok(Some(job))
    }

    pub fn renew_runner_lease(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        duration_ms: u64,
    ) -> Result<JobLease> {
        let tx = self.conn.transaction()?;
        let (job, mut lease, _, _) = active_lease(&tx, claim, now_ms)?;
        let expires = lease_deadline(
            lease.leased_at_ms,
            now_ms,
            duration_ms,
            job.spec.policy.effective.budget,
        )?;
        lease.expires_at_ms = lease.expires_at_ms.max(expires);
        tx.execute(
            "UPDATE runner_jobs SET expires_at_ms = ?1 WHERE id = ?2",
            (sql_ms(lease.expires_at_ms)?, claim.job_id),
        )?;
        tx.commit()?;
        Ok(lease)
    }

    pub fn append_runner_log(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        chunk: &LogChunk,
    ) -> Result<()> {
        let tx = self.conn.transaction()?;
        active_lease(&tx, claim, now_ms)?;
        tx.execute(
            "INSERT INTO runner_job_logs (job_id, fence, stream, text) VALUES (?1, ?2, ?3, ?4)",
            params![
                claim.job_id,
                signed_fence(claim.fence)?,
                wire::stream(chunk.stream),
                chunk.text
            ],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn list_runner_logs(&self, claim: LeaseClaim<'_>, now_ms: u64) -> Result<Vec<LogChunk>> {
        active_lease(&self.conn, claim, now_ms)?;
        read_logs(&self.conn, claim.job_id, claim.fence)
    }

    /// Read the final attempt's logs from the trusted local operator interface.
    pub fn list_finished_runner_logs(&self, job_id: &str) -> Result<Vec<LogChunk>> {
        let job = finished_job(&self.conn, job_id)?;
        read_logs(&self.conn, job_id, job.current_fence)
    }

    /// Read a submitted artifact from the trusted local operator interface.
    pub fn read_finished_runner_artifact(
        &self,
        job_id: &str,
        artifact: &HashedBlobRef,
    ) -> Result<Option<Vec<u8>>> {
        let job = finished_job(&self.conn, job_id)?;
        if !job
            .result
            .as_ref()
            .is_some_and(|result| result.artifacts.contains(artifact))
        {
            return Ok(None);
        }
        let blobs = IsolatedBlobStore::new(self.runner_blob_root(), &job.spec, job.current_fence);
        Ok(Some(blobs.read_artifact(artifact)?))
    }

    pub fn submit_runner_result(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        result: JobResultSubmission,
    ) -> Result<RunnerJob> {
        use forge_core::runner::JobOutcome;
        let root = self.runner_blob_root();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut job, lease, runner, budget_job_id) = active_lease(&tx, claim, now_ms)?;
        let blobs = IsolatedBlobStore::new(root, &job.spec, lease.fence);
        for artifact in &result.artifacts {
            blobs.read_artifact(artifact)?;
        }
        job.status = match result.outcome {
            JobOutcome::Passed => JobStatus::Completed,
            JobOutcome::Failed => JobStatus::Failed,
            _ if job.spec.publishes => JobStatus::Uncertain,
            _ => JobStatus::Failed,
        };
        tx.execute(
            "UPDATE runner_jobs SET status = ?1, result = ?2, runner_id = NULL,
                    leased_at_ms = NULL, expires_at_ms = NULL, budget_job_id = NULL WHERE id = ?3",
            params![
                wire::job_status(job.status),
                wire::result(&result).to_string(),
                claim.job_id
            ],
        )?;
        if let Some(budget_id) = budget_job_id {
            let elapsed_ms = now_ms.saturating_sub(lease.leased_at_ms);
            let actual_minutes = elapsed_ms.div_ceil(60_000);
            let actual_money = runner
                .price_per_min_micro_usd
                .unwrap_or(0)
                .saturating_mul(actual_minutes);
            let available_credit = budget::available_credit_in_tx(
                &tx,
                NATIVE_RUNNER_PROVIDER,
                &runner.id,
                sql_ms(now_ms)?,
            )?;
            let net_money = actual_money.saturating_sub(available_credit);
            budget::settle_in_tx(
                &tx,
                &budget_id,
                Cost {
                    money: actual_money,
                    minutes: actual_minutes,
                },
                net_money,
            )?;
        }
        tx.commit()?;
        job.result = Some(result);
        Ok(job)
    }

    /// Scope blob operations to a lease the local coordinator has authorized.
    pub fn runner_blobs(
        &self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
    ) -> Result<IsolatedBlobStore<'_>> {
        if self._writer_lock.is_none() {
            return Err(
                StoreError::InvalidInput("runner blobs require a writer store".into()).into(),
            );
        }
        let (job, lease, _, _) = active_lease(&self.conn, claim, now_ms)?;
        Ok(IsolatedBlobStore::new(
            self.runner_blob_root(),
            &job.spec,
            lease.fence,
        ))
    }

    fn runner_blob_root(&self) -> std::path::PathBuf {
        let mut path = self.path.as_os_str().to_owned();
        path.push(".runner-blobs");
        path.into()
    }
}

fn budget_job_id_for(job_id: &str, fence: u64) -> String {
    if fence <= 1 {
        job_id.to_owned()
    } else {
        format!("{job_id}:{fence}")
    }
}

fn valid_constraints(constraints: &forge_core::runner::RunnerConstraints) -> bool {
    !constraints.platform.is_empty()
        && !constraints.arch.is_empty()
        && !constraints.tools.iter().any(String::is_empty)
        && constraints
            .region
            .as_ref()
            .is_none_or(|region| !region.trim().is_empty())
        && constraints
            .licence
            .as_ref()
            .is_none_or(|licence| !licence.trim().is_empty())
}

fn sql_ms(ms: u64) -> Result<i64> {
    i64::try_from(ms).map_err(|_| RunnerError::InvalidDuration.into())
}

fn sql_u64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| RunnerError::IneligibleRunner.into())
}

fn signed_fence(fence: u64) -> Result<i64> {
    i64::try_from(fence).map_err(|_| RunnerError::StaleFence.into())
}

fn has_verified_approval(conn: &Connection, spec: &JobSpec, action_id: &str) -> Result<bool> {
    if action_id.trim().is_empty() {
        return Ok(false);
    }
    let Some((action_class, state, payload)) = conn
        .query_row(
            "SELECT action_class, state, payload FROM actions WHERE id = ?1",
            [action_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(false);
    };
    if action_class != "A3" || !matches!(state.as_str(), "approved" | "confirmed") {
        return Ok(false);
    }
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&payload) else {
        return Ok(false);
    };
    let expected_subject = format!("runner-job:{}", spec.id);
    let payload_matches = json.get("class").and_then(serde_json::Value::as_str) == Some("A3")
        && json.get("repository").and_then(serde_json::Value::as_str)
            == Some(spec.repository.as_str())
        && json.get("subject").and_then(serde_json::Value::as_str)
            == Some(expected_subject.as_str())
        && json
            .get("approval")
            .and_then(|approval| approval.get("human"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && json
            .get("approval")
            .and_then(|approval| approval.get("same_preview"))
            .and_then(serde_json::Value::as_bool)
            == Some(true)
        && json
            .get("approval")
            .and_then(|approval| approval.get("approver"))
            .and_then(serde_json::Value::as_str)
            .is_some_and(|approver| !approver.trim().is_empty());
    if !payload_matches {
        return Ok(false);
    }
    let logged: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM action_log WHERE action_id = ?1 AND state = 'approved')",
        [action_id],
        |row| row.get(0),
    )?;
    Ok(logged)
}

fn finished_job(conn: &Connection, id: &str) -> Result<RunnerJob> {
    let job = get_job(conn, id)?.ok_or(RunnerError::UnknownJob)?;
    if !matches!(job.status, JobStatus::Completed | JobStatus::Failed) {
        return Err(RunnerError::JobNotFinished.into());
    }
    Ok(job)
}

fn read_logs(conn: &Connection, job_id: &str, fence: u64) -> Result<Vec<LogChunk>> {
    let mut stmt = conn.prepare(
        "SELECT stream, text FROM runner_job_logs WHERE job_id = ?1 AND fence = ?2 ORDER BY seq",
    )?;
    Ok(stmt
        .query_map((job_id, signed_fence(fence)?), |row| {
            Ok(LogChunk {
                stream: parse_text(row, 0, wire::parse_stream)?,
                text: row.get(1)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?)
}

fn expire_timed_out_leases(tx: &Transaction<'_>, now_ms: u64) -> Result<()> {
    let cutoff = sql_ms(now_ms)?;
    expire_leases(tx, "expires_at_ms <= ?1", &cutoff)
}

fn expire_leases(tx: &Transaction<'_>, predicate: &str, arg: &dyn ToSql) -> Result<()> {
    let budget_ids: Vec<String> = {
        let mut stmt = tx.prepare(&format!(
            "SELECT budget_job_id FROM runner_jobs
             WHERE status = 'leased' AND budget_job_id IS NOT NULL AND {predicate}"
        ))?;
        stmt.query_map([arg], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?
    };
    let uncertain = wire::job_status(expired_job_status(true));
    let queued = wire::job_status(expired_job_status(false));
    tx.execute(
        &format!(
            "UPDATE runner_jobs SET status = CASE WHEN publishes THEN '{uncertain}' ELSE '{queued}' END,
             runner_id = NULL, leased_at_ms = NULL, expires_at_ms = NULL, budget_job_id = NULL
             WHERE status = 'leased' AND {predicate}"
        ),
        [arg],
    )?;
    for budget_id in budget_ids {
        if budget::read_job_in_tx(tx, &budget_id)?
            .is_some_and(|job| job.state == JobState::Reserved)
        {
            budget::cancel_in_tx(tx, &budget_id)?;
        }
    }
    Ok(())
}

fn active_lease(
    conn: &Connection,
    claim: LeaseClaim<'_>,
    now_ms: u64,
) -> Result<(RunnerJob, JobLease, RunnerRecord, Option<String>)> {
    let (mut job, budget_job_id) =
        get_job_with_budget(conn, claim.job_id)?.ok_or(RunnerError::UnknownJob)?;
    if claim.fence != job.current_fence {
        return Err(RunnerError::StaleFence.into());
    }
    let lease = job.lease.take().ok_or(RunnerError::InactiveLease)?;
    if claim.runner_id != lease.runner_id {
        return Err(RunnerError::WrongRunner.into());
    }
    let runner = get_runner(conn, claim.runner_id)?.ok_or(RunnerError::UnknownRunner)?;
    validate_lease(&lease, &runner, claim.fence, now_ms)?;
    Ok((job, lease, runner, budget_job_id))
}

const SELECT_RUNNERS: &str = "SELECT id, status, trust_class, capabilities, secrets_allowed, price_per_min_micro_usd FROM runners";

const SELECT_JOBS: &str = "SELECT id, repository, policy, publishes, approval_action_id, status,
    current_fence, runner_id, leased_at_ms, expires_at_ms, result, budget_job_id FROM runner_jobs";

fn get_job(conn: &Connection, id: &str) -> Result<Option<RunnerJob>> {
    Ok(get_job_with_budget(conn, id)?.map(|(job, _)| job))
}

fn get_job_with_budget(conn: &Connection, id: &str) -> Result<Option<(RunnerJob, Option<String>)>> {
    Ok(conn
        .query_row(&format!("{SELECT_JOBS} WHERE id = ?1"), [id], read_job_row)
        .optional()?)
}

fn get_runner(conn: &Connection, id: &str) -> Result<Option<RunnerRecord>> {
    Ok(conn
        .query_row(
            &format!("{SELECT_RUNNERS} WHERE id = ?1"),
            [id],
            read_runner,
        )
        .optional()?)
}

fn read_runner(row: &Row<'_>) -> rusqlite::Result<RunnerRecord> {
    Ok(RunnerRecord {
        id: row.get(0)?,
        status: parse_text(row, 1, wire::parse_runner_status)?,
        trust_class: parse_text(row, 2, wire::parse_trust)?,
        capabilities: parse_text(row, 3, |raw| {
            wire::parse_constraints(&serde_json::from_str(raw).ok()?)
        })?,
        secrets_allowed: row.get(4)?,
        price_per_min_micro_usd: optional_unsigned_integer(row, 5)?,
    })
}

fn read_job(row: &Row<'_>) -> rusqlite::Result<RunnerJob> {
    read_job_row(row).map(|(job, _)| job)
}

fn read_job_row(row: &Row<'_>) -> rusqlite::Result<(RunnerJob, Option<String>)> {
    let id: String = row.get(0)?;
    let current_fence = unsigned_integer(row, 6)?;
    let lease = if let Some(runner_id) = row.get(7)? {
        Some(JobLease {
            job_id: id.clone(),
            runner_id,
            fence: current_fence,
            leased_at_ms: unsigned_integer(row, 8)?,
            expires_at_ms: unsigned_integer(row, 9)?,
        })
    } else {
        None
    };
    let result = if row.get_ref(10)?.data_type() == rusqlite::types::Type::Null {
        None
    } else {
        Some(parse_text(row, 10, |raw| {
            wire::parse_result(&serde_json::from_str(raw).ok()?)
        })?)
    };
    let budget_job_id: Option<String> = row.get(11)?;
    Ok((
        RunnerJob {
            spec: JobSpec {
                id,
                repository: row.get(1)?,
                policy: parse_text(row, 2, |raw| {
                    wire::parse_resolved_policy(&serde_json::from_str(raw).ok()?)
                })?,
                publishes: row.get(3)?,
                approval_action_id: row.get(4)?,
            },
            status: parse_text(row, 5, wire::parse_job_status)?,
            current_fence,
            lease,
            result,
        },
        budget_job_id,
    ))
}

fn optional_unsigned_integer(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| {
            u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
        })
        .transpose()
}

fn unsigned_integer(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn parse_text<T>(
    row: &Row<'_>,
    index: usize,
    parse: impl FnOnce(&str) -> Option<T>,
) -> rusqlite::Result<T> {
    let value = row
        .get_ref(index)?
        .as_str()
        .map_err(|_| invalid_record(index))?;
    parse(value).ok_or_else(|| invalid_record(index))
}

fn invalid_record(index: usize) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        index,
        rusqlite::types::Type::Text,
        Box::new(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid runner record",
        )),
    )
}
