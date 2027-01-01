//! Local operator interface to the runner coordinator.

mod blobs;
pub mod wire;

use forge_core::budget::Cost;
use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use forge_core::runner::{
    HashedBlobRef, JobLease, JobOutcome, JobResultSubmission, JobSpec, JobStatus, LogChunk,
    RunnerError, RunnerRecord, RunnerStatus, expired_job_status, lease_deadline, lease_eligible,
    validate_lease,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub use self::blobs::IsolatedBlobStore;
use crate::ci_evidence::{CiScope, NATIVE_RUNNER_CI_INSTANCE, NATIVE_RUNNER_CI_PROVIDER};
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
    pub lease: Option<JobLease>,
    pub result: Option<JobResultSubmission>,
    pub enqueued_at_ms: Option<u64>,
    pub completed_runner_id: Option<String>,
    pub started_at_ms: Option<u64>,
    pub finished_at_ms: Option<u64>,
    pub actual_cost_micro_usd: Option<u64>,
    pub actual_net_micro_usd: Option<u64>,
}

impl RunnerJob {
    /// Queue wait time in milliseconds (`started_at_ms - enqueued_at_ms`).
    pub fn wait_time_ms(&self) -> Option<u64> {
        let enqueued = self.enqueued_at_ms?;
        let started = self
            .started_at_ms
            .or_else(|| self.lease.as_ref().map(|lease| lease.leased_at_ms))?;
        Some(started.saturating_sub(enqueued))
    }

    /// Execution duration in milliseconds (`finished_at_ms - started_at_ms`).
    pub fn run_duration_ms(&self) -> Option<u64> {
        let started = self.started_at_ms?;
        let finished = self.finished_at_ms?;
        Some(finished.saturating_sub(started))
    }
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
        self.enqueue_runner_job_at(spec, 0)
    }

    pub fn enqueue_runner_job_at(
        &mut self,
        spec: JobSpec,
        enqueued_at_ms: u64,
    ) -> Result<RunnerJob> {
        let policy = &spec.policy.effective;
        let has_empty_optional = [
            spec.commit_oid.as_deref(),
            spec.tree_oid.as_deref(),
            spec.base_oid.as_deref(),
            spec.workflow_digest.as_deref(),
            spec.budget_job_id.as_deref(),
        ]
        .into_iter()
        .flatten()
        .any(|value| value.trim().is_empty());
        if spec.id.is_empty()
            || spec.repository.is_empty()
            || policy.checks.is_empty()
            || policy.checks.iter().any(String::is_empty)
            || !valid_constraints(&policy.runner)
            || policy.budget.max_duration_secs == 0
            || !spec.has_required_publish_trust()
            || (policy.trust_class == forge_core::routing::TrustClass::Untrusted
                && !policy.secrets.is_empty())
            || has_empty_optional
            || (spec.commit_oid.is_some() != spec.tree_oid.is_some())
        {
            return Err(RunnerError::InvalidJob.into());
        }
        let enqueued_sql = sql_ms(enqueued_at_ms)?;
        let inserted = self.conn.execute(
            "INSERT INTO runner_jobs (
                id, repository, policy, publishes, protected_approved, status,
                enqueued_at_ms, commit_oid, tree_oid, base_oid, workflow_digest, budget_job_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, 'queued', ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT (id) DO NOTHING",
            params![
                spec.id,
                spec.repository,
                wire::resolved_policy(&spec.policy).to_string(),
                spec.publishes,
                spec.protected_approved,
                enqueued_sql,
                spec.commit_oid,
                spec.tree_oid,
                spec.base_oid,
                spec.workflow_digest,
                spec.budget_job_id,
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
            enqueued_at_ms: Some(enqueued_at_ms),
            completed_runner_id: None,
            started_at_ms: None,
            finished_at_ms: None,
            actual_cost_micro_usd: None,
            actual_net_micro_usd: None,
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
        let (actual_cost, actual_net) =
            match (result.actual_cost_micro_usd, result.actual_net_micro_usd) {
                (Some(cost), Some(net)) => {
                    if net > cost {
                        return Err(StoreError::InvalidInput(
                            "net money cannot exceed the actual list price".into(),
                        )
                        .into());
                    }
                    (Some(cost), Some(net))
                }
                (Some(cost), None) => (Some(cost), Some(cost)),
                (None, Some(net)) => {
                    if net > 0 {
                        return Err(StoreError::InvalidInput(
                            "net money cannot exceed the actual list price".into(),
                        )
                        .into());
                    }
                    (Some(0), Some(0))
                }
                (None, None) if job.spec.budget_job_id.is_some() => (Some(0), Some(0)),
                (None, None) => (None, None),
            };
        let actual_cost_sql = actual_cost.map(sql_cost).transpose()?;
        let actual_net_sql = actual_net.map(sql_cost).transpose()?;
        job.status = match result.outcome {
            JobOutcome::Passed => JobStatus::Completed,
            JobOutcome::Failed => JobStatus::Failed,
            _ if job.spec.publishes => JobStatus::Uncertain,
            _ => JobStatus::Failed,
        };
        tx.execute(
            "UPDATE runner_jobs
             SET status = ?1,
                 result = ?2,
                 runner_id = NULL,
                 leased_at_ms = NULL,
                 expires_at_ms = NULL,
                 completed_runner_id = ?3,
                 started_at_ms = ?4,
                 finished_at_ms = ?5,
                 actual_cost_micro_usd = ?6,
                 actual_net_micro_usd = ?7
             WHERE id = ?8",
            params![
                wire::job_status(job.status),
                wire::result(&result).to_string(),
                lease.runner_id,
                sql_ms(lease.leased_at_ms)?,
                sql_ms(now_ms)?,
                actual_cost_sql,
                actual_net_sql,
                claim.job_id
            ],
        )?;
        if let Some(budget_job_id) = job.spec.budget_job_id.as_deref() {
            let run_duration_ms = now_ms.saturating_sub(lease.leased_at_ms);
            let actual_minutes = run_duration_ms.div_ceil(60_000);
            let money = actual_cost.unwrap_or(0);
            let net_money = actual_net.unwrap_or(money);
            crate::budget::settle_in_connection(
                &tx,
                budget_job_id,
                Cost {
                    money,
                    minutes: actual_minutes,
                },
                net_money,
            )?;
        }
        if job.spec.commit_oid.is_some() && job.spec.tree_oid.is_some() {
            let attempt = u32::try_from(lease.fence).map_err(|_| RunnerError::StaleFence)?;
            let conclusion = match result.outcome {
                JobOutcome::Passed => "success",
                JobOutcome::Failed => "failure",
                JobOutcome::Canceled => "cancelled",
                JobOutcome::Infrastructure => "infrastructure",
                JobOutcome::Quota => "quota",
            };
            let runner_env = format!(
                "{}/{}",
                job.spec.policy.effective.runner.platform, job.spec.policy.effective.runner.arch
            );
            let reporter = format!("supremal-runner:{}", lease.runner_id);
            let scope = CiScope {
                provider: NATIVE_RUNNER_CI_PROVIDER,
                instance: NATIVE_RUNNER_CI_INSTANCE,
                repository: &job.spec.repository,
            };
            for check in &job.spec.policy.effective.checks {
                let evidence = CiResult {
                    binding: CheckBinding {
                        tree: job.spec.tree_oid.clone(),
                        commit: job.spec.commit_oid.clone(),
                        base: job.spec.base_oid.clone(),
                        check: Some(check.clone()),
                        workflow_digest: job.spec.workflow_digest.clone(),
                        environment: Some(runner_env.clone()),
                        reporter: Some(reporter.clone()),
                    },
                    reporter_trust: ReporterTrust::Trusted,
                    attempt: Some(attempt),
                    conclusion: Some(conclusion.into()),
                };
                crate::ci_evidence::append_ci_result_in_connection(&tx, scope, &evidence)?;
            }
        }
        tx.commit()?;
        job.completed_runner_id = Some(lease.runner_id);
        job.started_at_ms = Some(lease.leased_at_ms);
        job.finished_at_ms = Some(now_ms);
        job.actual_cost_micro_usd = actual_cost;
        job.actual_net_micro_usd = actual_net;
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

fn sql_cost(value: u64) -> Result<i64> {
    i64::try_from(value)
        .map_err(|_| StoreError::InvalidInput("amount exceeds the storage range".into()).into())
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
    enqueued_at_ms, completed_runner_id, started_at_ms, finished_at_ms,
    commit_oid, tree_oid, base_oid, workflow_digest, budget_job_id,
    actual_cost_micro_usd, actual_net_micro_usd FROM runner_jobs";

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
    Ok(RunnerJob {
        spec: JobSpec {
            id,
            repository: row.get(1)?,
            policy: parse_text(row, 2, |raw| {
                wire::parse_resolved_policy(&serde_json::from_str(raw).ok()?)
            })?,
            publishes: row.get(3)?,
            protected_approved: row.get(4)?,
            commit_oid: row.get(15)?,
            tree_oid: row.get(16)?,
            base_oid: row.get(17)?,
            workflow_digest: row.get(18)?,
            budget_job_id: row.get(19)?,
        },
        status: parse_text(row, 5, wire::parse_job_status)?,
        current_fence,
        lease,
        result,
        enqueued_at_ms: optional_unsigned_integer(row, 11)?,
        completed_runner_id: row.get(12)?,
        started_at_ms: optional_unsigned_integer(row, 13)?,
        finished_at_ms: optional_unsigned_integer(row, 14)?,
        actual_cost_micro_usd: optional_unsigned_integer(row, 20)?,
        actual_net_micro_usd: optional_unsigned_integer(row, 21)?,
    })
}

fn unsigned_integer(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value: i64 = row.get(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn optional_unsigned_integer(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| {
            u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
        })
        .transpose()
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
