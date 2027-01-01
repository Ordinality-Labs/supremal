//! Local operator interface to the runner coordinator.

mod blobs;
pub mod wire;

use forge_core::ci_evidence::{CheckBinding, CiResult, ReporterTrust};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    CacheLookupOutcome, DEFAULT_MAX_ATTEMPTS, HashedBlobRef, JobBinding, JobLease, JobOutcome,
    JobResultSubmission, JobSpec, JobStatus, LogChunk, RunnerError, RunnerRecord, RunnerStatus,
    check_budget, expired_job_status, lease_deadline, lease_eligible, next_job_status,
    validate_lease,
};
use rusqlite::{Connection, OptionalExtension, Row, params};

pub use self::blobs::IsolatedBlobStore;
use crate::records::sha256_hex;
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
    pub spent_cost_micro_usd: u64,
    pub ci_result_seq: Option<i64>,
}

#[derive(Clone, Copy, Debug)]
pub struct LeaseClaim<'a> {
    pub job_id: &'a str,
    pub runner_id: &'a str,
    pub fence: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct VerifiedEvidenceQuery<'a> {
    pub job_id: Option<&'a str>,
    pub repository: &'a str,
    pub commit: &'a str,
    pub tree: &'a str,
    pub check: &'a str,
    pub attempt: u32,
    pub trust_class: TrustClass,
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
    pub fn register_runner(&mut self, runner: RunnerRecord) -> Result<RunnerRecord> {
        let (record, _token) = self.register_runner_with_credential(runner)?;
        Ok(record)
    }

    pub fn register_runner_with_credential(
        &mut self,
        mut runner: RunnerRecord,
    ) -> Result<(RunnerRecord, String)> {
        if runner.id.is_empty() || !valid_constraints(&runner.capabilities) {
            return Err(RunnerError::IneligibleRunner.into());
        }
        runner.status = RunnerStatus::Pending;
        let token = generate_runner_token()?;
        let digest = sha256_hex(token.as_bytes());
        runner.credential_digest = Some(digest.clone());
        let inserted = self.conn.execute(
            "INSERT INTO runners (id, status, trust_class, capabilities, credential_hash)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (id) DO NOTHING",
            params![
                runner.id,
                wire::runner_status(runner.status),
                wire::trust(runner.trust_class),
                wire::constraints(&runner.capabilities).to_string(),
                digest,
            ],
        )?;
        if inserted == 0 {
            return Err(RunnerError::DuplicateRunner.into());
        }
        Ok((runner, token))
    }

    pub fn authenticate_runner(&self, id: &str, token: &str) -> Result<RunnerRecord> {
        if token.is_empty() {
            return Err(RunnerError::Unauthorized.into());
        }
        let runner = get_runner(&self.conn, id)?.ok_or(RunnerError::Unauthorized)?;
        if runner.status == RunnerStatus::Revoked {
            return Err(RunnerError::Unauthorized.into());
        }
        let expected = runner
            .credential_digest
            .as_deref()
            .ok_or(RunnerError::Unauthorized)?;
        let actual = sha256_hex(token.as_bytes());
        if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
            return Err(RunnerError::Unauthorized.into());
        }
        Ok(runner)
    }

    pub fn authenticate_runner_token(&self, token: &str) -> Result<RunnerRecord> {
        if token.is_empty() {
            return Err(RunnerError::Unauthorized.into());
        }
        let digest = sha256_hex(token.as_bytes());
        let runner = self
            .conn
            .query_row(
                "SELECT id, status, trust_class, capabilities, credential_hash
                 FROM runners WHERE credential_hash = ?1",
                [&digest],
                read_runner,
            )
            .optional()?
            .ok_or(RunnerError::Unauthorized)?;
        if runner.status == RunnerStatus::Revoked {
            return Err(RunnerError::Unauthorized.into());
        }
        let expected = runner
            .credential_digest
            .as_deref()
            .ok_or(RunnerError::Unauthorized)?;
        if !constant_time_eq(expected.as_bytes(), digest.as_bytes()) {
            return Err(RunnerError::Unauthorized.into());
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
        if next == RunnerStatus::Revoked {
            tx.execute(
                "UPDATE runners SET status = ?1, credential_hash = NULL WHERE id = ?2",
                (wire::runner_status(next), id),
            )?;
            expire_leases(&tx, "runner_id = ?1", [id])?;
            runner.credential_digest = None;
        } else {
            tx.execute(
                "UPDATE runners SET status = ?1 WHERE id = ?2",
                (wire::runner_status(next), id),
            )?;
        }
        tx.commit()?;
        runner.status = next;
        Ok(runner)
    }

    pub fn get_runner(&self, id: &str) -> Result<Option<RunnerRecord>> {
        get_runner(&self.conn, id)
    }

    pub fn list_runners(&self) -> Result<Vec<RunnerRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, status, trust_class, capabilities, credential_hash FROM runners ORDER BY id",
        )?;
        Ok(stmt
            .query_map([], read_runner)?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn enqueue_runner_job(&mut self, mut spec: JobSpec) -> Result<RunnerJob> {
        let policy = &spec.policy.effective;
        if spec.max_attempts == 0 {
            spec.max_attempts = DEFAULT_MAX_ATTEMPTS;
        }
        if spec.id.is_empty()
            || spec.repository.is_empty()
            || policy.checks.is_empty()
            || policy.checks.iter().any(String::is_empty)
            || !valid_constraints(&policy.runner)
            || policy.budget.max_duration_secs == 0
            || policy.budget.max_cost_micro_usd == 0
            || !spec.has_required_publish_trust()
            || !spec.binding.is_complete()
            || (policy.trust_class == TrustClass::Untrusted && !policy.secrets.is_empty())
        {
            return Err(RunnerError::InvalidJob.into());
        }
        let max_attempts = i64::try_from(spec.max_attempts).map_err(|_| RunnerError::InvalidJob)?;
        let binding_json = wire::binding(&spec.binding).to_string();
        let command_json = spec
            .command
            .as_ref()
            .map(|cmd| wire::command(cmd).to_string());
        let inserted = self.conn.execute(
            "INSERT INTO runner_jobs
             (id, repository, policy, publishes, protected_approved, status, binding, command, max_attempts, spent_cost_micro_usd)
             VALUES (?1, ?2, ?3, ?4, ?5, 'queued', ?6, ?7, ?8, 0) ON CONFLICT (id) DO NOTHING",
            params![
                spec.id,
                spec.repository,
                wire::resolved_policy(&spec.policy).to_string(),
                spec.publishes,
                spec.protected_approved,
                binding_json,
                command_json,
                max_attempts,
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
            spent_cost_micro_usd: 0,
            ci_result_seq: None,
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
                if lease_eligible(&runner, &job.spec)
                    && job.spent_cost_micro_usd
                        < job.spec.policy.effective.budget.max_cost_micro_usd
                {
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
        self.renew_runner_lease_with_spend(claim, now_ms, duration_ms, None)
    }

    pub fn renew_runner_lease_with_spend(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        duration_ms: u64,
        spent_cost_micro_usd: Option<u64>,
    ) -> Result<JobLease> {
        let tx = self.conn.transaction()?;
        let (job, mut lease) = active_lease(&tx, claim, now_ms)?;
        let total_spend = spent_cost_micro_usd
            .map(|spend| spend.max(job.spent_cost_micro_usd))
            .unwrap_or(job.spent_cost_micro_usd);
        let elapsed_ms = now_ms.saturating_sub(lease.leased_at_ms);
        if check_budget(job.spec.policy.effective.budget, elapsed_ms, total_spend).is_err() {
            let quota_result = JobResultSubmission {
                outcome: JobOutcome::Quota,
                artifacts: Vec::new(),
                spent_cost_micro_usd: total_spend,
            };
            let status = if job.spec.publishes {
                JobStatus::Uncertain
            } else {
                JobStatus::Failed
            };
            let ci_seq = record_ci_evidence(&tx, &job, &lease, &quota_result)?;
            tx.execute(
                "UPDATE runner_jobs SET status = ?1, result = ?2, spent_cost_micro_usd = ?3,
                        ci_result_seq = ?4, runner_id = NULL, leased_at_ms = NULL, expires_at_ms = NULL
                 WHERE id = ?5",
                params![
                    wire::job_status(status),
                    wire::result(&quota_result).to_string(),
                    sql_ms(total_spend)?,
                    ci_seq,
                    claim.job_id,
                ],
            )?;
            tx.commit()?;
            return Err(RunnerError::BudgetExceeded.into());
        }
        let expires = lease_deadline(
            lease.leased_at_ms,
            now_ms,
            duration_ms,
            job.spec.policy.effective.budget,
        )?;
        lease.expires_at_ms = lease.expires_at_ms.max(expires);
        tx.execute(
            "UPDATE runner_jobs SET expires_at_ms = ?1, spent_cost_micro_usd = ?2 WHERE id = ?3",
            (
                sql_ms(lease.expires_at_ms)?,
                sql_ms(total_spend)?,
                claim.job_id,
            ),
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
        let blobs =
            IsolatedBlobStore::new_readonly(self.runner_blob_root(), &job.spec, job.current_fence);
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
        let blobs = IsolatedBlobStore::new_readonly(root, &job.spec, lease.fence);
        for artifact in &result.artifacts {
            blobs.read_artifact(artifact)?;
        }
        let total_spend = result.spent_cost_micro_usd.max(job.spent_cost_micro_usd);
        result.spent_cost_micro_usd = total_spend;
        let elapsed_ms = now_ms.saturating_sub(lease.leased_at_ms);
        let budget = job.spec.policy.effective.budget;
        let budget_exhausted = check_budget(budget, elapsed_ms, total_spend).is_err();
        if result.outcome == JobOutcome::Passed && budget_exhausted {
            return Err(RunnerError::BudgetExceeded.into());
        }
        job.status = next_job_status(
            result.outcome,
            job.spec.publishes,
            lease.fence,
            job.spec.max_attempts,
            budget_exhausted,
        );
        let ci_result_seq = record_ci_evidence(&tx, &job, &lease, &result)?;
        tx.execute(
            "UPDATE runner_jobs SET status = ?1, result = ?2, spent_cost_micro_usd = ?3,
                    ci_result_seq = ?4, runner_id = NULL, leased_at_ms = NULL, expires_at_ms = NULL
             WHERE id = ?5",
            params![
                wire::job_status(job.status),
                wire::result(&result).to_string(),
                sql_ms(total_spend)?,
                ci_result_seq,
                claim.job_id,
            ],
        )?;
        tx.commit()?;
        job.spent_cost_micro_usd = total_spend;
        job.ci_result_seq = ci_result_seq;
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
        let (job, _lease) = active_lease(&self.conn, claim, now_ms)?;
        Ok(IsolatedBlobStore::new_leased(
            self.runner_blob_root(),
            &self.conn,
            &job.spec,
            claim,
            now_ms,
        ))
    }

    pub fn put_runner_cache(
        &mut self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        key: &str,
        bytes: &[u8],
    ) -> Result<()> {
        let blobs = self.runner_blobs(claim, now_ms)?;
        blobs.put_cache_at(key, bytes, now_ms)
    }

    pub fn lookup_runner_cache(
        &self,
        claim: LeaseClaim<'_>,
        now_ms: u64,
        key: &str,
    ) -> Result<CacheLookupOutcome> {
        let blobs = self.runner_blobs(claim, now_ms)?;
        blobs.lookup_cache(key)
    }

    /// Look up a verified finished runner job and its trusted `ci_results` evidence.
    pub fn find_verified_runner_evidence(
        &self,
        query: VerifiedEvidenceQuery<'_>,
    ) -> Result<Option<(RunnerJob, CiResult)>> {
        let jobs: Vec<RunnerJob> = if let Some(id) = query.job_id {
            match get_job(&self.conn, id)? {
                Some(job) => vec![job],
                None => return Ok(None),
            }
        } else {
            self.list_runner_jobs()?
        };
        for job in jobs {
            if !matches!(job.status, JobStatus::Completed | JobStatus::Failed) {
                continue;
            }
            if job.spec.repository != query.repository
                || job.spec.policy.effective.trust_class != query.trust_class
                || job.current_fence != u64::from(query.attempt)
                || job.spec.binding.commit != query.commit
                || job.spec.binding.tree != query.tree
                || !job
                    .spec
                    .policy
                    .effective
                    .checks
                    .iter()
                    .any(|c| c == query.check)
            {
                continue;
            }
            let provider = job.spec.binding.provider.as_deref().unwrap_or("supremal");
            let instance = job.spec.binding.instance.as_deref().unwrap_or("local");
            let evidence = self
                .conn
                .query_row(
                    "SELECT tree_oid, commit_oid, base_oid, check_name, workflow_digest, environment,
                            reporter, reporter_trust, attempt, conclusion
                     FROM ci_results
                     WHERE provider = ?1 AND instance = ?2 AND repository = ?3
                       AND commit_oid = ?4 AND tree_oid = ?5 AND check_name = ?6
                       AND attempt = ?7 AND reporter_trust = 'trusted'
                     ORDER BY seq DESC LIMIT 1",
                    params![
                        provider,
                        instance,
                        query.repository,
                        query.commit,
                        query.tree,
                        query.check,
                        query.attempt
                    ],
                    |row| {
                        let reporter_trust = match row.get::<_, String>(7)?.as_str() {
                            "trusted" => ReporterTrust::Trusted,
                            "untrusted" => ReporterTrust::Untrusted,
                            _ => ReporterTrust::Unknown,
                        };
                        Ok(CiResult {
                            binding: CheckBinding {
                                tree: row.get(0)?,
                                commit: row.get(1)?,
                                base: row.get(2)?,
                                check: row.get(3)?,
                                workflow_digest: row.get(4)?,
                                environment: row.get(5)?,
                                reporter: row.get(6)?,
                            },
                            reporter_trust,
                            attempt: row.get(8)?,
                            conclusion: row.get(9)?,
                        })
                    },
                )
                .optional()?;
            if let Some(evidence) = evidence {
                return Ok(Some((job, evidence)));
            }
        }
        Ok(None)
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

pub(super) fn active_lease(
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

fn record_ci_evidence(
    conn: &Connection,
    job: &RunnerJob,
    lease: &JobLease,
    result: &JobResultSubmission,
) -> Result<Option<i64>> {
    if !job.spec.binding.is_complete() {
        return Ok(None);
    }
    let provider = job.spec.binding.provider.as_deref().unwrap_or("supremal");
    let instance = job.spec.binding.instance.as_deref().unwrap_or("local");
    let conclusion = match result.outcome {
        JobOutcome::Passed => "success",
        JobOutcome::Failed => "failure",
        JobOutcome::Canceled => "cancelled",
        JobOutcome::Quota => "quota",
        JobOutcome::Infrastructure => "infrastructure",
    };
    let attempt = u32::try_from(lease.fence).map_err(|_| RunnerError::StaleFence)?;
    let reporter = format!("supremal-runner:{}", lease.runner_id);
    let mut last_seq = None;
    for check in &job.spec.policy.effective.checks {
        conn.execute(
            "INSERT INTO ci_results
             (provider, instance, repository, tree_oid, commit_oid, base_oid, check_name,
              workflow_digest, environment, reporter, reporter_trust, attempt, conclusion)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'trusted', ?11, ?12)",
            params![
                provider,
                instance,
                job.spec.repository,
                job.spec.binding.tree,
                job.spec.binding.commit,
                job.spec.binding.base,
                check,
                job.spec.binding.workflow_digest,
                job.spec.binding.environment,
                reporter,
                attempt,
                conclusion,
            ],
        )?;
        last_seq = Some(conn.last_insert_rowid());
    }
    Ok(last_seq)
}

fn generate_runner_token() -> Result<String> {
    let mut bytes = [0u8; 32];
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut file = std::fs::File::open("/dev/urandom")?;
        file.read_exact(&mut bytes)?;
    }
    #[cfg(not(unix))]
    {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        for chunk in bytes.chunks_exact_mut(8) {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u32(std::process::id());
            chunk.copy_from_slice(&hasher.finish().to_le_bytes());
        }
    }
    Ok(sha256_hex(&bytes))
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

const SELECT_JOBS: &str = "SELECT id, repository, policy, publishes, protected_approved, status,
    current_fence, runner_id, leased_at_ms, expires_at_ms, result, binding, command,
    max_attempts, spent_cost_micro_usd, ci_result_seq FROM runner_jobs";

fn get_job(conn: &Connection, id: &str) -> Result<Option<RunnerJob>> {
    Ok(conn
        .query_row(&format!("{SELECT_JOBS} WHERE id = ?1"), [id], read_job)
        .optional()?)
}

fn get_runner(conn: &Connection, id: &str) -> Result<Option<RunnerRecord>> {
    Ok(conn
        .query_row(
            "SELECT id, status, trust_class, capabilities, credential_hash FROM runners WHERE id = ?1",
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
        credential_digest: row.get(4)?,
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
    let binding = if row.get_ref(11)?.data_type() == rusqlite::types::Type::Null {
        JobBinding::default()
    } else {
        parse_text(row, 11, |raw| {
            wire::parse_binding(&serde_json::from_str(raw).ok()?)
        })?
    };
    let command = if row.get_ref(12)?.data_type() == rusqlite::types::Type::Null {
        None
    } else {
        Some(parse_text(row, 12, |raw| {
            wire::parse_command(&serde_json::from_str(raw).ok()?)
        })?)
    };
    let max_attempts = unsigned_integer(row, 13)?;
    let spent_cost_micro_usd = unsigned_integer(row, 14)?;
    let ci_result_seq: Option<i64> = row.get(15)?;
    Ok(RunnerJob {
        spec: JobSpec {
            id,
            repository: row.get(1)?,
            policy: parse_text(row, 2, |raw| {
                wire::parse_resolved_policy(&serde_json::from_str(raw).ok()?)
            })?,
            publishes: row.get(3)?,
            protected_approved: row.get(4)?,
            binding,
            command,
            max_attempts,
        },
        status: parse_text(row, 5, wire::parse_job_status)?,
        current_fence,
        lease,
        result,
        spent_cost_micro_usd,
        ci_result_seq,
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
