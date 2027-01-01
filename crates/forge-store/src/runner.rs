//! Local operator interface to the runner coordinator.

mod blobs;
pub mod wire;

use forge_core::runner::{
    HashedBlobRef, JobLease, JobOutcome, JobResultSubmission, JobSpec, JobStatus, LogChunk,
    RunnerError, RunnerRecord, RunnerStatus, budget_exhausted, estimated_lease_cost_micro_usd,
    expired_job_status_for_budget, lease_deadline, lease_eligible, validate_lease,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub use self::blobs::IsolatedBlobStore;
use crate::{SqliteStore, StoreError};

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
    pub elapsed_ms: u64,
    pub cost_micro_usd: u64,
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
        runner.status = RunnerStatus::Pending;
        let inserted = self.conn.execute(
            "INSERT INTO runners (id, status, trust_class, capabilities) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT (id) DO NOTHING",
            params![
                runner.id,
                wire::runner_status(runner.status),
                wire::trust(runner.trust_class),
                wire::constraints(&runner.capabilities).to_string()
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
        let tx = self.conn.transaction()?;
        let mut runner = get_runner(&tx, id)?.ok_or(RunnerError::UnknownRunner)?;
        if !runner.status.permits_transition(next) {
            return Err(RunnerError::InvalidTransition.into());
        }
        tx.execute(
            "UPDATE runners SET status = ?1 WHERE id = ?2",
            (wire::runner_status(next), id),
        )?;
        if next == RunnerStatus::Revoked {
            expire_leases(&tx, "runner_id = ?1", [id])?;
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
            .prepare("SELECT id, status, trust_class, capabilities FROM runners ORDER BY id")?;
        Ok(stmt
            .query_map([], read_runner)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn enqueue_runner_job(&mut self, spec: JobSpec) -> Result<RunnerJob> {
        let policy = &spec.policy.effective;
        if spec.id.is_empty()
            || spec.repository.is_empty()
            || policy.checks.is_empty()
            || policy.checks.iter().any(String::is_empty)
            || !valid_constraints(&policy.runner)
            || policy.budget.max_duration_secs == 0
            || policy.budget.max_cost_micro_usd == 0
            || policy.budget.max_attempts == 0
            || !spec.has_required_publish_trust()
            || (policy.trust_class == forge_core::routing::TrustClass::Untrusted
                && !policy.secrets.is_empty())
        {
            return Err(RunnerError::InvalidJob.into());
        }
        let inserted = self.conn.execute(
            "INSERT INTO runner_jobs (id, repository, policy, publishes, protected_approved, status)
             VALUES (?1, ?2, ?3, ?4, ?5, 'queued') ON CONFLICT (id) DO NOTHING",
            params![spec.id, spec.repository, wire::resolved_policy(&spec.policy).to_string(), spec.publishes, spec.protected_approved],
        )?;
        if inserted == 0 {
            return Err(RunnerError::DuplicateJob.into());
        }
        Ok(RunnerJob {
            spec,
            status: JobStatus::Queued,
            current_fence: 0,
            elapsed_ms: 0,
            cost_micro_usd: 0,
            lease: None,
            result: None,
        })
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
        let tx = self.conn.transaction()?;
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
        let tx = self.conn.transaction()?;
        let runner = get_runner(&tx, runner_id)?.ok_or(RunnerError::UnknownRunner)?;
        if runner.status != RunnerStatus::Approved {
            return Err(RunnerError::IneligibleRunner.into());
        }
        expire_timed_out_leases(&tx, now_ms)?;
        let (candidate, exhausted_ids) = {
            let mut stmt = tx.prepare(&format!(
                "{SELECT_JOBS} WHERE status = 'queued' ORDER BY current_fence, seq, id"
            ))?;
            let mut rows = stmt.query([])?;
            let mut candidate = None;
            let mut exhausted_ids = Vec::new();
            while let Some(row) = rows.next()? {
                let job = read_job(row)?;
                let budget = job.spec.policy.effective.budget;
                if budget_exhausted(
                    job.current_fence,
                    job.elapsed_ms,
                    job.cost_micro_usd,
                    budget,
                ) {
                    exhausted_ids.push(job.spec.id);
                    continue;
                }
                if lease_eligible(&runner, &job.spec) {
                    candidate = Some(job);
                    break;
                }
            }
            (candidate, exhausted_ids)
        };
        if !exhausted_ids.is_empty() {
            let quota_result = wire::result(&JobResultSubmission {
                outcome: JobOutcome::Quota,
                artifacts: Vec::new(),
                cost_micro_usd: None,
            })
            .to_string();
            for id in exhausted_ids {
                tx.execute(
                    "UPDATE runner_jobs SET status = ?1, result = ?2 WHERE id = ?3 AND status = 'queued'",
                    params![wire::job_status(JobStatus::Failed), quota_result, id],
                )?;
            }
        }
        let Some(mut job) = candidate else {
            tx.commit()?;
            return Ok(None);
        };
        let expires_at_ms = lease_deadline(
            now_ms,
            now_ms,
            duration_ms,
            job.elapsed_ms,
            job.spec.policy.effective.budget,
        )?;
        let fence = signed_fence(job.current_fence)?
            .checked_add(1)
            .ok_or(RunnerError::StaleFence)?;
        tx.execute(
            "UPDATE runner_jobs SET status = 'leased', current_fence = ?1, runner_id = ?2,
                    leased_at_ms = ?3, expires_at_ms = ?4 WHERE id = ?5",
            params![
                fence,
                runner_id,
                sql_ms(now_ms)?,
                sql_ms(expires_at_ms)?,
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
        let (job, mut lease) = active_lease(&tx, claim, now_ms)?;
        let budget = job.spec.policy.effective.budget;
        if job.current_fence > budget.max_attempts
            || job.elapsed_ms >= budget.max_duration_ms()
            || job.cost_micro_usd >= budget.max_cost_micro_usd
        {
            return Err(RunnerError::InvalidDuration.into());
        }
        let remaining_ms = budget.max_duration_ms().saturating_sub(job.elapsed_ms);
        let deadline = lease.leased_at_ms.saturating_add(remaining_ms);
        if now_ms.saturating_add(duration_ms) > deadline && lease.expires_at_ms >= deadline {
            return Err(RunnerError::InvalidDuration.into());
        }
        let expires = lease_deadline(
            lease.leased_at_ms,
            now_ms,
            duration_ms,
            job.elapsed_ms,
            budget,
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
        mut result: JobResultSubmission,
    ) -> Result<RunnerJob> {
        let root = self.runner_blob_root();
        let tx = self.conn.transaction()?;
        let (mut job, lease) = active_lease(&tx, claim, now_ms)?;
        let blobs = IsolatedBlobStore::new(root, &job.spec, lease.fence);
        for artifact in &result.artifacts {
            blobs.read_artifact(artifact)?;
        }
        let budget = job.spec.policy.effective.budget;
        let attempt_elapsed_ms = now_ms.saturating_sub(lease.leased_at_ms);
        let new_elapsed_ms = job
            .elapsed_ms
            .saturating_add(attempt_elapsed_ms)
            .min(i64::MAX as u64);
        let cumulative_cost = job
            .cost_micro_usd
            .saturating_add(result.cost_micro_usd.unwrap_or(0));
        let stored_cost = cumulative_cost.min(i64::MAX as u64);
        if cumulative_cost > budget.max_cost_micro_usd {
            result.outcome = JobOutcome::Quota;
            job.status = JobStatus::Failed;
        } else {
            job.status = match result.outcome {
                JobOutcome::Passed => JobStatus::Completed,
                JobOutcome::Failed => JobStatus::Failed,
                _ if job.spec.publishes => JobStatus::Uncertain,
                _ => JobStatus::Failed,
            };
        }
        tx.execute(
            "UPDATE runner_jobs SET status = ?1, result = ?2, elapsed_ms = ?3, cost_micro_usd = ?4,
                    runner_id = NULL, leased_at_ms = NULL, expires_at_ms = NULL WHERE id = ?5",
            params![
                wire::job_status(job.status),
                wire::result(&result).to_string(),
                sql_ms(new_elapsed_ms)?,
                sql_ms(stored_cost)?,
                claim.job_id
            ],
        )?;
        tx.commit()?;
        job.elapsed_ms = new_elapsed_ms;
        job.cost_micro_usd = stored_cost;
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
        let (job, lease) = active_lease(&self.conn, claim, now_ms)?;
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

fn valid_constraints(constraints: &forge_core::runner::RunnerConstraints) -> bool {
    !constraints.platform.is_empty()
        && !constraints.arch.is_empty()
        && !constraints.tools.iter().any(String::is_empty)
}

fn sql_ms(ms: u64) -> Result<i64> {
    i64::try_from(ms).map_err(|_| RunnerError::InvalidDuration.into())
}

fn signed_fence(fence: u64) -> Result<i64> {
    i64::try_from(fence).map_err(|_| RunnerError::StaleFence.into())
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

fn expire_timed_out_leases(conn: &Connection, now_ms: u64) -> Result<()> {
    expire_leases(conn, "expires_at_ms <= ?1", [sql_ms(now_ms)?])
}

fn expire_leases(conn: &Connection, predicate: &str, args: impl rusqlite::Params) -> Result<()> {
    let expired: Vec<RunnerJob> = {
        let mut stmt = conn.prepare(&format!(
            "{SELECT_JOBS} WHERE status = 'leased' AND {predicate}"
        ))?;
        stmt.query_map(args, read_job)?
            .collect::<rusqlite::Result<_>>()?
    };
    let quota_result = wire::result(&JobResultSubmission {
        outcome: JobOutcome::Quota,
        artifacts: Vec::new(),
        cost_micro_usd: None,
    })
    .to_string();
    for job in expired {
        let window_ms = job.lease.as_ref().map_or(0, |lease| {
            lease.expires_at_ms.saturating_sub(lease.leased_at_ms)
        });
        let budget = job.spec.policy.effective.budget;
        let new_elapsed_ms = job
            .elapsed_ms
            .saturating_add(window_ms)
            .min(i64::MAX as u64);
        let estimated_cost = estimated_lease_cost_micro_usd(window_ms, budget);
        let new_cost_micro_usd = job
            .cost_micro_usd
            .saturating_add(estimated_cost)
            .min(i64::MAX as u64);
        let next_status = expired_job_status_for_budget(
            job.spec.publishes,
            job.current_fence,
            new_elapsed_ms,
            new_cost_micro_usd,
            budget,
        );
        let result_json = (next_status == JobStatus::Failed).then_some(quota_result.as_str());
        conn.execute(
            "UPDATE runner_jobs SET status = ?1, result = ?2, elapsed_ms = ?3, cost_micro_usd = ?4,
                    runner_id = NULL, leased_at_ms = NULL, expires_at_ms = NULL
             WHERE id = ?5 AND status = 'leased'",
            params![
                wire::job_status(next_status),
                result_json,
                sql_ms(new_elapsed_ms)?,
                sql_ms(new_cost_micro_usd)?,
                job.spec.id
            ],
        )?;
    }
    Ok(())
}

fn active_lease(
    conn: &Connection,
    claim: LeaseClaim<'_>,
    now_ms: u64,
) -> Result<(RunnerJob, JobLease)> {
    let mut job = get_job(conn, claim.job_id)?.ok_or(RunnerError::UnknownJob)?;
    if claim.fence != job.current_fence {
        return Err(RunnerError::StaleFence.into());
    }
    let lease = job.lease.take().ok_or(RunnerError::InactiveLease)?;
    if claim.runner_id != lease.runner_id {
        return Err(RunnerError::WrongRunner.into());
    }
    let runner = get_runner(conn, claim.runner_id)?.ok_or(RunnerError::UnknownRunner)?;
    validate_lease(&lease, &runner, claim.fence, now_ms)?;
    Ok((job, lease))
}

const SELECT_JOBS: &str = "SELECT id, repository, policy, publishes, protected_approved, status,
    current_fence, runner_id, leased_at_ms, expires_at_ms, result, elapsed_ms, cost_micro_usd FROM runner_jobs";

fn get_job(conn: &Connection, id: &str) -> Result<Option<RunnerJob>> {
    Ok(conn
        .query_row(&format!("{SELECT_JOBS} WHERE id = ?1"), [id], read_job)
        .optional()?)
}

fn get_runner(conn: &Connection, id: &str) -> Result<Option<RunnerRecord>> {
    Ok(conn
        .query_row(
            "SELECT id, status, trust_class, capabilities FROM runners WHERE id = ?1",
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
    })
}

fn read_job(row: &Row<'_>) -> rusqlite::Result<RunnerJob> {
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
    let elapsed_ms = unsigned_integer(row, 11)?;
    let cost_micro_usd = unsigned_integer(row, 12)?;
    Ok(RunnerJob {
        spec: JobSpec {
            id,
            repository: row.get(1)?,
            policy: parse_text(row, 2, |raw| {
                wire::parse_resolved_policy(&serde_json::from_str(raw).ok()?)
            })?,
            publishes: row.get(3)?,
            protected_approved: row.get(4)?,
        },
        status: parse_text(row, 5, wire::parse_job_status)?,
        current_fence,
        elapsed_ms,
        cost_micro_usd,
        lease,
        result,
    })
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
