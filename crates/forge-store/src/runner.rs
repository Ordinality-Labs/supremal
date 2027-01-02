//! Local operator interface to the runner coordinator.

mod blobs;
pub mod wire;

use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use forge_core::runner::{
    HashedBlobRef, JobLease, JobOutcome, JobResultSubmission, JobSpec, JobStatus, LogChunk,
    RunnerError, RunnerRecord, RunnerStatus, expired_job_status, lease_deadline, lease_eligible,
    validate_lease,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub use self::blobs::IsolatedBlobStore;
use crate::ci_evidence::{CiScope, insert_ci_result};
use crate::{SqliteStore, StoreError};

pub const RUNNER_CI_PROVIDER: &str = "supremal-runner";
pub const RUNNER_CI_INSTANCE: &str = "local";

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
    pub completed_runner_id: Option<String>,
    pub completed_fence: Option<u64>,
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
            || !valid_binding_token(&spec.commit_oid)
            || !valid_binding_token(&spec.tree_oid)
            || !valid_binding_token(&spec.base_oid)
            || !valid_binding_token(&spec.workflow_digest)
            || policy.checks.is_empty()
            || policy.checks.iter().any(String::is_empty)
            || !valid_constraints(&policy.runner)
            || policy.budget.max_duration_secs == 0
            || !spec.has_required_publish_trust()
            || (policy.trust_class == forge_core::routing::TrustClass::Untrusted
                && !policy.secrets.is_empty())
        {
            return Err(RunnerError::InvalidJob.into());
        }
        let inserted = self.conn.execute(
            "INSERT INTO runner_jobs (
                id, repository, commit_oid, tree_oid, base_oid, workflow_digest,
                policy, publishes, protected_approved, status
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'queued') ON CONFLICT (id) DO NOTHING",
            params![
                spec.id,
                spec.repository,
                spec.commit_oid,
                spec.tree_oid,
                spec.base_oid,
                spec.workflow_digest,
                wire::resolved_policy(&spec.policy).to_string(),
                spec.publishes,
                spec.protected_approved,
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
            completed_runner_id: None,
            completed_fence: None,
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
        expire_timed_out_leases(&self.conn, now_ms)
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
        let candidate = {
            let mut stmt = tx.prepare(&format!(
                "{SELECT_JOBS} WHERE status = 'queued' ORDER BY current_fence, seq, id"
            ))?;
            let mut rows = stmt.query([])?;
            let mut candidate = None;
            while let Some(row) = rows.next()? {
                let job = read_job(row)?;
                if lease_eligible(&runner, &job.spec) {
                    candidate = Some(job);
                    break;
                }
            }
            candidate
        };
        let Some(mut job) = candidate else {
            tx.commit()?;
            return Ok(None);
        };
        let expires_at_ms = lease_deadline(
            now_ms,
            now_ms,
            duration_ms,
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
        let root = self.runner_blob_root();
        let tx = self.conn.transaction()?;
        let (mut job, lease) = active_lease(&tx, claim, now_ms)?;
        let blobs = IsolatedBlobStore::new(root, &job.spec, lease.fence);
        for artifact in &result.artifacts {
            blobs.read_artifact(artifact)?;
        }
        let attempt = u32::try_from(lease.fence)
            .ok()
            .filter(|attempt| *attempt > 0)
            .ok_or(RunnerError::StaleFence)?;
        job.status = match result.outcome {
            JobOutcome::Passed => JobStatus::Completed,
            JobOutcome::Failed => JobStatus::Failed,
            _ if job.spec.publishes => JobStatus::Uncertain,
            JobOutcome::Infrastructure => JobStatus::Infrastructure,
            JobOutcome::Quota => JobStatus::Quota,
            JobOutcome::Canceled => JobStatus::Canceled,
        };
        tx.execute(
            "UPDATE runner_jobs SET status = ?1, result = ?2, runner_id = NULL,
                    leased_at_ms = NULL, expires_at_ms = NULL,
                    completed_runner_id = ?3, completed_fence = ?4 WHERE id = ?5",
            params![
                wire::job_status(job.status),
                wire::result(&result).to_string(),
                lease.runner_id,
                signed_fence(lease.fence)?,
                claim.job_id
            ],
        )?;
        let conclusion = match result.outcome {
            JobOutcome::Passed => "success",
            JobOutcome::Failed => "failure",
            JobOutcome::Infrastructure => "infrastructure",
            JobOutcome::Quota => "quota",
            JobOutcome::Canceled => "cancelled",
        };
        let environment = job.spec.policy.effective.runner.environment_label();
        let scope = CiScope {
            provider: RUNNER_CI_PROVIDER,
            instance: RUNNER_CI_INSTANCE,
            repository: &job.spec.repository,
        };
        for check in &job.spec.policy.effective.checks {
            let ci_result = CiResult {
                binding: CheckBinding {
                    tree: non_empty(&job.spec.tree_oid),
                    commit: non_empty(&job.spec.commit_oid),
                    base: non_empty(&job.spec.base_oid),
                    check: non_empty(check),
                    workflow_digest: non_empty(&job.spec.workflow_digest),
                    environment: non_empty(&environment),
                    reporter: non_empty(&lease.runner_id),
                },
                reporter_trust: ReporterTrust::Trusted,
                attempt: Some(attempt),
                conclusion: Some(conclusion.into()),
            };
            insert_ci_result(&tx, scope, &ci_result)?;
        }
        tx.commit()?;
        job.result = Some(result);
        job.completed_runner_id = Some(lease.runner_id);
        job.completed_fence = Some(lease.fence);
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

fn valid_binding_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

fn non_empty(value: &str) -> Option<String> {
    let trimmed = value.trim();
    (!trimmed.is_empty()).then(|| trimmed.into())
}

fn sql_ms(ms: u64) -> Result<i64> {
    i64::try_from(ms).map_err(|_| RunnerError::InvalidDuration.into())
}

fn signed_fence(fence: u64) -> Result<i64> {
    i64::try_from(fence).map_err(|_| RunnerError::StaleFence.into())
}

fn finished_job(conn: &Connection, id: &str) -> Result<RunnerJob> {
    let job = get_job(conn, id)?.ok_or(RunnerError::UnknownJob)?;
    if !matches!(
        job.status,
        JobStatus::Completed
            | JobStatus::Failed
            | JobStatus::Infrastructure
            | JobStatus::Quota
            | JobStatus::Canceled
    ) {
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
    let uncertain = wire::job_status(expired_job_status(true));
    let queued = wire::job_status(expired_job_status(false));
    conn.execute(
        &format!("UPDATE runner_jobs SET status = CASE WHEN publishes THEN '{uncertain}' ELSE '{queued}' END,
             runner_id = NULL, leased_at_ms = NULL, expires_at_ms = NULL WHERE status = 'leased' AND {predicate}"),
        args,
    )?;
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
    current_fence, runner_id, leased_at_ms, expires_at_ms, result,
    commit_oid, tree_oid, base_oid, workflow_digest,
    completed_runner_id, completed_fence FROM runner_jobs";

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
    let completed_runner_id: Option<String> = row.get(15)?;
    let completed_fence = if row.get_ref(16)?.data_type() == rusqlite::types::Type::Null {
        None
    } else {
        Some(unsigned_integer(row, 16)?)
    };
    Ok(RunnerJob {
        spec: JobSpec {
            id,
            repository: row.get(1)?,
            commit_oid: row.get::<_, Option<String>>(11)?.unwrap_or_default(),
            tree_oid: row.get::<_, Option<String>>(12)?.unwrap_or_default(),
            base_oid: row.get::<_, Option<String>>(13)?.unwrap_or_default(),
            workflow_digest: row.get::<_, Option<String>>(14)?.unwrap_or_default(),
            policy: parse_text(row, 2, |raw| {
                wire::parse_resolved_policy(&serde_json::from_str(raw).ok()?)
            })?,
            publishes: row.get(3)?,
            protected_approved: row.get(4)?,
        },
        status: parse_text(row, 5, wire::parse_job_status)?,
        current_fence,
        lease,
        result,
        completed_runner_id,
        completed_fence,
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
