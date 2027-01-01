//! Local operator interface to the runner coordinator.

mod blobs;
pub mod wire;

use forge_core::runner::{
    HashedBlobRef, JobLease, JobResultSubmission, JobSpec, JobStatus, LogChunk, RunnerError,
    RunnerRecord, RunnerStatus, expired_job_status, lease_deadline, lease_eligible, validate_lease,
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
        use forge_core::runner::JobOutcome;
        let root = self.runner_blob_root();
        let tx = self.conn.transaction()?;
        let (mut job, lease) = active_lease(&tx, claim, now_ms)?;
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
                    leased_at_ms = NULL, expires_at_ms = NULL WHERE id = ?3",
            params![
                wire::job_status(job.status),
                wire::result(&result).to_string(),
                claim.job_id
            ],
        )?;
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
    current_fence, runner_id, leased_at_ms, expires_at_ms, result FROM runner_jobs";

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
        },
        status: parse_text(row, 5, wire::parse_job_status)?,
        current_fence,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{cleanup, temp_db};
    use forge_core::routing::TrustClass;
    use forge_core::runner::{
        ChangeRequest, JobBudget, JobOutcome, LogStream, RunnerConstraints, TrunkPolicy,
        resolve_job_policy,
    };

    fn test_constraints() -> RunnerConstraints {
        RunnerConstraints {
            platform: "linux".into(),
            arch: "x86_64".into(),
            tools: vec!["cargo".into()],
        }
    }

    fn test_runner(store: &mut SqliteStore, id: &str, trust_class: TrustClass) {
        store
            .register_runner(RunnerRecord {
                id: id.into(),
                status: RunnerStatus::Pending,
                trust_class,
                capabilities: test_constraints(),
            })
            .unwrap();
        store.approve_runner(id).unwrap();
    }

    fn test_job(id: &str, publishes: bool, max_duration_secs: u64) -> JobSpec {
        let trust_class = if publishes {
            TrustClass::Protected
        } else {
            TrustClass::Untrusted
        };
        let policy = TrunkPolicy {
            checks: vec!["test".into()],
            trust_class,
            runner: test_constraints(),
            budget: JobBudget {
                max_duration_secs,
                max_cost_micro_usd: 100,
            },
            secrets: vec![],
        };
        JobSpec {
            id: id.into(),
            repository: "owner/repo".into(),
            policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
            publishes,
            protected_approved: publishes,
        }
    }

    #[test]
    fn wall_clock_jumps_forward_and_backward_preserve_runner_lease_fencing() {
        let db = temp_db("runner-clock-jumps");
        let mut store = SqliteStore::open(&db).unwrap();
        test_runner(&mut store, "r1", TrustClass::Untrusted);
        test_runner(&mut store, "r2", TrustClass::Untrusted);
        test_runner(&mut store, "pub-r", TrustClass::Protected);

        store
            .enqueue_runner_job(test_job("job-1", false, 2))
            .unwrap();
        store
            .enqueue_runner_job(test_job("job-pub", true, 2))
            .unwrap();

        // Lease job-1 at t = 1_000 for 500ms -> expires_at_ms = 1_500, hard budget deadline = 3_000.
        let lease = store
            .lease_runner_job("r1", 1_000, 500)
            .unwrap()
            .unwrap()
            .lease
            .unwrap();
        assert_eq!(lease.expires_at_ms, 1_500);
        assert_eq!(lease.fence, 1);

        // Backward clock jump (1_000 -> 800):
        // - expire_runner_leases(800) must not drop the active lease.
        // - r2 cannot steal the lease.
        // - renew_runner_lease(800, 500) must keep expires_at_ms monotonic (>= 1_500).
        // - renew_runner_lease(800, 100_000) must still cap at leased_at + max_duration (3_000).
        store.expire_runner_leases(800).unwrap();
        assert!(store.lease_runner_job("r2", 800, 500).unwrap().is_none());
        let renewed = store.renew_runner_lease((&lease).into(), 800, 500).unwrap();
        assert_eq!(renewed.expires_at_ms, 1_500);
        let capped = store
            .renew_runner_lease((&lease).into(), 800, 100_000)
            .unwrap();
        assert_eq!(capped.expires_at_ms, 3_000);
        store
            .append_runner_log(
                (&lease).into(),
                800,
                &LogChunk {
                    stream: LogStream::Stdout,
                    text: "logged during backward jump".into(),
                },
            )
            .unwrap();

        // Forward clock jump (800 -> 10_000, past 3_000 deadline):
        // - r1's old lease is rejected as expired / stale fence.
        // - r2 immediately receives job-1 with incremented fence = 2.
        assert!(matches!(
            store.renew_runner_lease((&lease).into(), 10_000, 500),
            Err(RunnerStoreError::Domain(RunnerError::ExpiredLease))
        ));
        let replacement = store
            .lease_runner_job("r2", 10_000, 500)
            .unwrap()
            .unwrap()
            .lease
            .unwrap();
        assert_eq!(replacement.fence, 2);
        assert!(matches!(
            store.submit_runner_result(
                (&lease).into(),
                10_050,
                JobResultSubmission {
                    outcome: JobOutcome::Passed,
                    artifacts: vec![],
                }
            ),
            Err(RunnerStoreError::Domain(RunnerError::StaleFence))
        ));
        assert_eq!(
            store
                .submit_runner_result(
                    (&replacement).into(),
                    10_050,
                    JobResultSubmission {
                        outcome: JobOutcome::Passed,
                        artifacts: vec![],
                    }
                )
                .unwrap()
                .status,
            JobStatus::Completed
        );

        // Publishing job leased at t = 10_000 becomes Uncertain (never silently re-run) on forward jump.
        let pub_lease = store
            .lease_runner_job("pub-r", 10_000, 500)
            .unwrap()
            .unwrap()
            .lease
            .unwrap();
        assert_eq!(pub_lease.expires_at_ms, 10_500);
        store.expire_runner_leases(20_000).unwrap();
        assert_eq!(
            store.get_runner_job("job-pub").unwrap().unwrap().status,
            JobStatus::Uncertain
        );

        drop(store);
        cleanup(&db);
    }
}
