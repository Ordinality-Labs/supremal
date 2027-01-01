//! Atomic admission and accounting for CI and agent jobs.

use std::cell::Cell;
use std::path::Path;
use std::time::{Duration, Instant};

use forge_core::budget::{
    Comparison, Cost, Credit, DAY_MS, Estimate, Limits, Reason, Scope, Usage, approval_reasons,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::clock::{ClockGuard, read_watermark};
use crate::{SqliteStore, StoreError};

pub use forge_core::budget::Period;

/// Default TTL for budget reservations in milliseconds (1 hour).
pub const DEFAULT_RESERVATION_TTL_MS: i64 = 3_600_000;

// SQLite's default busy timeout backs off to 100 ms sleeps. With many
// independent admission connections, that lets each winning writer leave
// the other contenders asleep and can exhaust the deadline despite short
// transactions. Retry promptly under the same five-second wall-clock bound.
const BUSY_BUDGET: Duration = Duration::from_secs(5);
thread_local! {
    static BUSY_STARTED: Cell<Option<Instant>> = const { Cell::new(None) };
}

fn retry_budget_contention(attempt: i32) -> bool {
    retry_contention_until(attempt, BUSY_BUDGET)
}

#[expect(
    clippy::disallowed_methods,
    reason = "SQLite busy-handler I/O adapter waits on a real writer under a wall-clock deadline"
)]
fn retry_contention_until(attempt: i32, budget: Duration) -> bool {
    BUSY_STARTED.with(|state| {
        let started = state.get().filter(|_| attempt != 0).unwrap_or_else(|| {
            let started = Instant::now();
            state.set(Some(started));
            started
        });
        let remaining = budget.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return false;
        }
        std::thread::sleep(remaining.min(Duration::from_millis(1)));
        started.elapsed() < budget
    })
}

pub struct BudgetStore(Connection, ClockGuard);

#[derive(Debug, PartialEq, Eq)]
pub struct Budget {
    pub id: i64,
    pub period: Period,
    pub repository: Option<String>,
    pub provider: Option<String>,
    pub agent: Option<String>,
    pub limits: Limits,
}

#[derive(Debug, PartialEq, Eq)]
pub struct BudgetUsage {
    pub budget: Budget,
    pub spent: Usage,
    pub reserved: Usage,
}

#[derive(Clone, Copy)]
pub struct JobRequest<'a> {
    pub id: &'a str,
    pub repository: &'a str,
    pub provider: &'a str,
    pub agent: &'a str,
    pub account: &'a str,
    pub list_money: Option<u64>,
    pub minutes: Option<u64>,
    pub quota_minutes: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Job {
    pub id: String,
    pub day: i64,
    pub repository: String,
    pub provider: String,
    pub agent: String,
    pub account: String,
    pub state: JobState,
    pub estimate: Estimate,
    pub credit_expires_at_ms: Option<i64>,
    pub reason: Option<String>,
    pub authorization: Option<Cost>,
    pub actual: Option<Cost>,
    pub actual_net_money: Option<u64>,
    pub expires_at_ms: Option<i64>,
}

impl Job {
    pub fn comparison(&self) -> Option<Comparison> {
        Some(self.estimate.compare(self.actual?, self.actual_net_money?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobState {
    PendingApproval,
    Reserved,
    Denied,
    Canceled,
    Settled,
}

impl JobState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Reserved => "reserved",
            Self::Denied => "denied",
            Self::Canceled => "canceled",
            Self::Settled => "settled",
        }
    }
}

impl BudgetStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let mut connection = SqliteStore::open_transactional(path.as_ref())?;
        connection.busy_handler(Some(retry_budget_contention))?;
        Ok(Self(connection, ClockGuard::watermark_only()))
    }

    fn write(&mut self) -> Result<Transaction<'_>, StoreError> {
        Ok(self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    pub fn set_budget(&mut self, scope: Scope<'_>, limits: Limits) -> Result<i64, StoreError> {
        if limits == Limits::default() {
            return Err(invalid("a budget needs a money or minute limit"));
        }
        let (money, minutes) = sql_limits(limits)?;
        let period = match scope.period {
            Period::AllTime => -2,
            Period::Daily => -1,
            Period::Day(day) => day_for_storage(day)?,
        };
        for value in [scope.repository, scope.provider, scope.agent]
            .into_iter()
            .flatten()
        {
            validate_name(value)?;
        }
        Ok(self.0.query_row(
            "INSERT INTO spending_budgets (period, repository, provider, agent, money, minutes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(period, repository, provider, agent) DO UPDATE
             SET money = excluded.money, minutes = excluded.minutes RETURNING id",
            params![
                period,
                scope.repository.unwrap_or_default(),
                scope.provider.unwrap_or_default(),
                scope.agent.unwrap_or_default(),
                money,
                minutes
            ],
            |row| row.get(0),
        )?)
    }

    pub fn list(&mut self, day: i64) -> Result<Vec<BudgetUsage>, StoreError> {
        day_for_storage(day)?;
        let tx = self.0.transaction()?;
        let watermark = read_watermark(&tx)?;
        let now_ms = (watermark > 0).then_some(watermark);
        let results = budgets(&tx)?
            .into_iter()
            .map(|budget| budget_usage(&tx, budget, day, now_ms))
            .collect::<Result<_, _>>()?;
        tx.commit()?;
        Ok(results)
    }

    /// Replace the balance and identify any active jobs whose debits it already includes.
    pub fn set_credit(
        &mut self,
        provider: &str,
        account: &str,
        credit: Credit,
        billed_jobs: &[&str],
    ) -> Result<(), StoreError> {
        validate_name(provider)?;
        validate_name(account)?;
        let balance = sql_amount(credit.balance)?;
        day_at(credit.expires_at_ms)?;
        let tx = self.write()?;
        for id in billed_jobs {
            let updated = tx.execute(
                "UPDATE spending_jobs SET credit_billed = 1
                 WHERE id = ?1 AND provider = ?2 AND account = ?3 AND state = 'reserved'",
                params![id, provider, account],
            )?;
            if updated != 1 {
                return Err(invalid(
                    "billed jobs must have an active reservation on this provider account",
                ));
            }
        }
        tx.execute(
            "INSERT INTO spending_credits (provider, account, balance, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(provider, account) DO UPDATE
             SET balance = excluded.balance, expires_at_ms = excluded.expires_at_ms",
            params![provider, account, balance, credit.expires_at_ms],
        )?;
        Ok(tx.commit()?)
    }

    pub fn credit(&self, provider: &str, account: &str) -> Result<Option<Credit>, StoreError> {
        read_credit(&self.0, provider, account)
    }

    pub fn status(&self, id: &str) -> Result<Option<Job>, StoreError> {
        read_job(&self.0, id)
    }

    /// Read the clock only after acquiring the write transaction.
    pub fn reserve(
        &mut self,
        job: JobRequest<'_>,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        self.reserve_with_ttl(job, DEFAULT_RESERVATION_TTL_MS, now)
    }

    /// Reserve budget capacity with an explicit reservation TTL in milliseconds.
    pub fn reserve_with_ttl(
        &mut self,
        job: JobRequest<'_>,
        ttl_ms: i64,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        for value in [job.id, job.repository, job.provider, job.agent, job.account] {
            validate_name(value)?;
        }
        validate_ttl(ttl_ms)?;
        let (estimate_money, estimate_minutes) = sql_limits(Limits {
            money: job.list_money,
            minutes: job.minutes,
        })?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sample = self.1.advance_in_tx(&tx, now()?)?;
        let now_ms = sample.effective_ms;
        reap_expired_in_tx(&tx, now_ms)?;
        let day = day_at(now_ms)?;
        let expires_at_ms = reservation_expiry(now_ms, ttl_ms)?;
        if read_job(&tx, job.id)?.is_some() {
            return Err(invalid("job ID already exists; check its status"));
        }
        let credit = read_credit(&tx, job.provider, job.account)?;
        let held = account_holds(&tx, job.provider, job.account, now_ms)?;
        let estimate = Estimate::new(
            job.list_money,
            job.minutes,
            credit.map(|credit| credit.available(now_ms, held.money)),
        );
        let matching = budgets(&tx)?
            .into_iter()
            .filter(|budget| {
                budget.scope().matches(forge_core::budget::JobScope {
                    day,
                    repository: job.repository,
                    provider: job.provider,
                    agent: job.agent,
                })
            })
            .map(|budget| {
                let usage = budget_usage(&tx, budget, day, Some(now_ms))?;
                Ok((
                    usage.budget.id,
                    usage.budget.limits,
                    Usage {
                        money: usage.spent.money + usage.reserved.money,
                        minutes: usage.spent.minutes + usage.reserved.minutes,
                    },
                ))
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let reasons = approval_reasons(
            estimate,
            job.quota_minutes,
            held.minutes,
            credit.is_some(),
            matching,
        );
        let (state, reason, money, minutes, job_expiry) = if reasons.is_empty() {
            (
                JobState::Reserved,
                None,
                estimate_money,
                estimate_minutes,
                Some(expires_at_ms),
            )
        } else {
            let reasons: Vec<_> = reasons.into_iter().map(reason_text).collect();
            (
                JobState::PendingApproval,
                Some(reasons.join("; ")),
                None,
                None,
                None,
            )
        };
        tx.execute(
            "INSERT INTO spending_jobs (
                id, day, repository, provider, agent, account, state, estimate_money,
                estimate_minutes, estimate_net, credit_expiry, reason, reserved_money,
                reserved_minutes, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                job.id,
                day,
                job.repository,
                job.provider,
                job.agent,
                job.account,
                state.as_str(),
                estimate_money,
                estimate_minutes,
                estimate.net_money.map(sql_amount).transpose()?,
                credit.map(|credit| credit.expires_at_ms),
                reason,
                money,
                minutes,
                job_expiry
            ],
        )?;
        let result = finish(tx, job.id)?;
        self.1.commit_anchor(sample);
        Ok(result)
    }

    /// Approve this job only. Unknown estimates require explicit ceilings.
    pub fn approve(
        &mut self,
        id: &str,
        ceilings: Limits,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        self.approve_with_ttl(id, ceilings, DEFAULT_RESERVATION_TTL_MS, now)
    }

    /// Approve a pending job with an explicit reservation TTL in milliseconds.
    pub fn approve_with_ttl(
        &mut self,
        id: &str,
        ceilings: Limits,
        ttl_ms: i64,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        validate_ttl(ttl_ms)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sample = self.1.advance_in_tx(&tx, now()?)?;
        let now_ms = sample.effective_ms;
        reap_expired_in_tx(&tx, now_ms)?;
        let day = day_at(now_ms)?;
        let expires_at_ms = reservation_expiry(now_ms, ttl_ms)?;
        let job = require_state(&tx, id, JobState::PendingApproval)?;
        let money = approved_limit(ceilings.money, job.estimate.list_money, "money")?;
        let minutes = approved_limit(ceilings.minutes, job.estimate.minutes, "minutes")?;
        tx.execute(
            "UPDATE spending_jobs SET state = 'reserved', day = ?2,
                 reserved_money = ?3, reserved_minutes = ?4, expires_at_ms = ?5 WHERE id = ?1",
            params![
                id,
                day,
                sql_amount(money)?,
                sql_amount(minutes)?,
                expires_at_ms
            ],
        )?;
        let result = finish(tx, id)?;
        self.1.commit_anchor(sample);
        Ok(result)
    }

    /// Extend an active reservation's expiration timestamp by `ttl_ms` from the
    /// current monotonic time. Does not extend on backward clock jumps.
    pub fn renew_reservation(
        &mut self,
        id: &str,
        ttl_ms: i64,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        validate_ttl(ttl_ms)?;
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sample = self.1.advance_in_tx(&tx, now()?)?;
        let now_ms = sample.effective_ms;
        reap_expired_in_tx(&tx, now_ms)?;
        let job = require_state(&tx, id, JobState::Reserved)?;
        let requested_expiry = reservation_expiry(now_ms, ttl_ms)?;
        let expires_at_ms = if sample.jumped_backward {
            job.expires_at_ms
                .map_or(requested_expiry, |current| current.min(requested_expiry))
        } else {
            requested_expiry
        };
        tx.execute(
            "UPDATE spending_jobs SET expires_at_ms = ?2 WHERE id = ?1",
            params![id, expires_at_ms],
        )?;
        let result = finish(tx, id)?;
        self.1.commit_anchor(sample);
        Ok(result)
    }

    /// Transition all expired `JobState::Reserved` rows to `JobState::Canceled`
    /// and return the number of reaped reservations.
    pub fn reap_expired(
        &mut self,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<usize, StoreError> {
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let sample = self.1.advance_in_tx(&tx, now()?)?;
        let reaped = reap_expired_in_tx(&tx, sample.effective_ms)?;
        tx.commit()?;
        self.1.commit_anchor(sample);
        Ok(reaped)
    }

    pub fn deny(&mut self, id: &str) -> Result<Job, StoreError> {
        self.close(id, JobState::PendingApproval, JobState::Denied)
    }

    pub fn cancel(&mut self, id: &str) -> Result<Job, StoreError> {
        self.close(id, JobState::Reserved, JobState::Canceled)
    }

    fn close(&mut self, id: &str, from: JobState, to: JobState) -> Result<Job, StoreError> {
        let tx = self.write()?;
        require_state(&tx, id, from)?;
        tx.execute(
            "UPDATE spending_jobs SET state = ?2 WHERE id = ?1",
            params![id, to.as_str()],
        )?;
        finish(tx, id)
    }

    pub fn settle(&mut self, id: &str, actual: Cost, net_money: u64) -> Result<Job, StoreError> {
        let money = sql_amount(actual.money)?;
        let minutes = sql_amount(actual.minutes)?;
        if net_money > actual.money {
            return Err(invalid("net money cannot exceed the actual list price"));
        }
        let tx = self.write()?;
        let job = require_state(&tx, id, JobState::Reserved)?;
        tx.execute(
            "UPDATE spending_jobs SET state = 'settled', actual_money = ?2,
                 actual_minutes = ?3, actual_net = ?4 WHERE id = ?1",
            params![id, money, minutes, sql_amount(net_money)?],
        )?;
        tx.execute(
            "UPDATE spending_credits SET balance = MAX(0, balance - ?3)
             WHERE provider = ?1 AND account = ?2
               AND EXISTS (SELECT 1 FROM spending_jobs WHERE id = ?4 AND credit_billed = 0)",
            params![
                job.provider,
                job.account,
                sql_amount(actual.money - net_money)?,
                id
            ],
        )?;
        finish(tx, id)
    }
}

impl Budget {
    fn scope(&self) -> Scope<'_> {
        Scope {
            period: self.period,
            repository: self.repository.as_deref(),
            provider: self.provider.as_deref(),
            agent: self.agent.as_deref(),
        }
    }
}

fn budgets(conn: &Connection) -> Result<Vec<Budget>, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT id, period, NULLIF(repository, ''), NULLIF(provider, ''), NULLIF(agent, ''),
                money, minutes FROM spending_budgets ORDER BY id",
    )?;
    Ok(stmt
        .query_map([], |row| {
            let period = match row.get(1)? {
                -2 => Period::AllTime,
                -1 => Period::Daily,
                day => Period::Day(day),
            };
            Ok(Budget {
                id: row.get(0)?,
                period,
                repository: row.get(2)?,
                provider: row.get(3)?,
                agent: row.get(4)?,
                limits: Limits {
                    money: optional_amount(row, 5)?,
                    minutes: optional_amount(row, 6)?,
                },
            })
        })?
        .collect::<Result<_, _>>()?)
}

fn reap_expired_in_tx(conn: &Connection, now_ms: i64) -> Result<usize, StoreError> {
    Ok(conn.execute(
        "UPDATE spending_jobs
         SET state = 'canceled',
             reason = COALESCE(reason, 'reservation expired')
         WHERE state = 'reserved'
           AND expires_at_ms IS NOT NULL
           AND expires_at_ms <= ?1",
        [now_ms],
    )?)
}

fn validate_ttl(ttl_ms: i64) -> Result<(), StoreError> {
    if ttl_ms <= 0 {
        return Err(invalid("reservation TTL must be positive"));
    }
    Ok(())
}

fn reservation_expiry(now_ms: i64, ttl_ms: i64) -> Result<i64, StoreError> {
    now_ms
        .checked_add(ttl_ms)
        .filter(|expiry| *expiry > now_ms)
        .ok_or_else(|| invalid("reservation expiry overflow"))
}

fn budget_usage(
    conn: &Connection,
    budget: Budget,
    day: i64,
    now_ms: Option<i64>,
) -> Result<BudgetUsage, StoreError> {
    let day = match budget.period {
        Period::AllTime => None,
        Period::Daily => Some(day),
        Period::Day(day) => Some(day),
    };
    let mut stmt = conn.prepare(
        "SELECT state = 'reserved', COALESCE(actual_money, reserved_money),
                COALESCE(actual_minutes, reserved_minutes)
         FROM spending_jobs
         WHERE (state = 'settled'
                OR (state = 'reserved'
                    AND (?5 IS NULL OR expires_at_ms IS NULL OR expires_at_ms > ?5)))
           AND (?1 IS NULL OR day = ?1)
           AND (?2 IS NULL OR repository = ?2)
           AND (?3 IS NULL OR provider = ?3)
           AND (?4 IS NULL OR agent = ?4)",
    )?;
    let mut rows = stmt.query(params![
        day,
        budget.repository,
        budget.provider,
        budget.agent,
        now_ms
    ])?;
    let (mut spent, mut reserved) = (Usage::default(), Usage::default());
    while let Some(row) = rows.next()? {
        let usage = if row.get(0)? {
            &mut reserved
        } else {
            &mut spent
        };
        usage.add(Cost {
            money: required_amount(row, 1)?,
            minutes: required_amount(row, 2)?,
        });
    }
    Ok(BudgetUsage {
        budget,
        spent,
        reserved,
    })
}

fn read_credit(
    conn: &Connection,
    provider: &str,
    account: &str,
) -> Result<Option<Credit>, StoreError> {
    Ok(conn.query_row(
        "SELECT balance, expires_at_ms FROM spending_credits WHERE provider = ?1 AND account = ?2",
        (provider, account),
        |row| Ok(Credit { balance: required_amount(row, 0)?, expires_at_ms: row.get(1)? }),
    ).optional()?)
}

fn account_holds(
    conn: &Connection,
    provider: &str,
    account: &str,
    now_ms: i64,
) -> Result<Usage, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT reserved_minutes, CASE WHEN credit_billed = 0
             THEN reserved_money ELSE 0 END
         FROM spending_jobs
         WHERE provider = ?1 AND account = ?2 AND state = 'reserved'
           AND (expires_at_ms IS NULL OR expires_at_ms > ?3)",
    )?;
    let mut rows = stmt.query(params![provider, account, now_ms])?;
    let mut held = Usage::default();
    while let Some(row) = rows.next()? {
        held.add(Cost {
            minutes: required_amount(row, 0)?,
            money: required_amount(row, 1)?,
        });
    }
    Ok(held)
}

fn read_job(conn: &Connection, id: &str) -> Result<Option<Job>, StoreError> {
    Ok(conn.query_row(
        "SELECT id, day, repository, provider, agent, account, state, estimate_money,
                estimate_minutes, estimate_net, credit_expiry, reason, reserved_money, reserved_minutes,
                actual_money, actual_minutes, actual_net, expires_at_ms
         FROM spending_jobs WHERE id = ?1",
        [id],
        |row| {
            let state = match row.get_ref(6)?.as_str()? {
                "pending_approval" => JobState::PendingApproval,
                "reserved" => JobState::Reserved,
                "denied" => JobState::Denied,
                "canceled" => JobState::Canceled,
                "settled" => JobState::Settled,
                _ => return Err(rusqlite::Error::InvalidQuery),
            };
            Ok(Job {
                id: row.get(0)?,
                day: row.get(1)?,
                repository: row.get(2)?,
                provider: row.get(3)?,
                agent: row.get(4)?,
                account: row.get(5)?,
                state,
                estimate: Estimate {
                    list_money: optional_amount(row, 7)?,
                    minutes: optional_amount(row, 8)?,
                    net_money: optional_amount(row, 9)?,
                },
                credit_expires_at_ms: row.get(10)?,
                reason: row.get(11)?,
                authorization: read_cost(row, 12)?,
                actual: read_cost(row, 14)?,
                actual_net_money: optional_amount(row, 16)?,
                expires_at_ms: row.get(17)?,
            })
        },
    ).optional()?)
}

fn read_cost(row: &Row<'_>, start: usize) -> rusqlite::Result<Option<Cost>> {
    Ok(optional_amount(row, start)?
        .zip(optional_amount(row, start + 1)?)
        .map(|(money, minutes)| Cost { money, minutes }))
}

fn require_state(conn: &Connection, id: &str, expected: JobState) -> Result<Job, StoreError> {
    let job = read_job(conn, id)?.ok_or_else(|| invalid("unknown job ID"))?;
    if job.state != expected {
        return Err(invalid(format!(
            "job is {}; expected {}",
            job.state.as_str(),
            expected.as_str()
        )));
    }
    Ok(job)
}

fn finish(tx: Transaction<'_>, id: &str) -> Result<Job, StoreError> {
    let job = read_job(&tx, id)?.ok_or_else(|| invalid("unknown job ID"))?;
    tx.commit()?;
    Ok(job)
}

fn approved_limit(
    ceiling: Option<u64>,
    estimate: Option<u64>,
    unit: &str,
) -> Result<u64, StoreError> {
    let limit = ceiling.or(estimate).ok_or_else(|| {
        invalid(format!(
            "approval needs a {unit} ceiling because the estimate is unknown"
        ))
    })?;
    if estimate.is_some_and(|estimate| limit < estimate) {
        return Err(invalid(format!(
            "approved {unit} ceiling is below the estimate"
        )));
    }
    Ok(limit)
}

fn sql_limits(limits: Limits) -> Result<(Option<i64>, Option<i64>), StoreError> {
    Ok((
        limits.money.map(sql_amount).transpose()?,
        limits.minutes.map(sql_amount).transpose()?,
    ))
}

fn sql_amount(value: u64) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| invalid("amount exceeds the storage range"))
}

fn optional_amount(row: &Row<'_>, column: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(column)?
        .map(|value| unsigned_amount(column, value))
        .transpose()
}

fn required_amount(row: &Row<'_>, column: usize) -> rusqlite::Result<u64> {
    unsigned_amount(column, row.get(column)?)
}

fn unsigned_amount(column: usize, value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(column, value))
}

fn validate_name(value: &str) -> Result<(), StoreError> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        return Err(invalid(
            "names must be nonempty and contain no control characters",
        ));
    }
    Ok(())
}

fn day_for_storage(day: i64) -> Result<i64, StoreError> {
    (day >= 0)
        .then_some(day)
        .ok_or_else(|| invalid("date is before the Unix epoch"))
}

fn day_at(now_ms: i64) -> Result<i64, StoreError> {
    day_for_storage(now_ms.div_euclid(DAY_MS))
}

fn invalid(message: impl Into<String>) -> StoreError {
    StoreError::InvalidInput(message.into())
}

fn reason_text(reason: Reason) -> String {
    match reason {
        Reason::UnknownPrice => "list price is unknown".into(),
        Reason::UnknownMinutes => "expected minutes are unknown".into(),
        Reason::UnknownQuota => "remaining quota is unknown".into(),
        Reason::UnknownCredit => "credit balance is unknown".into(),
        Reason::InsufficientQuota { excess } => {
            format!("provider account quota exceeded by {excess} minutes")
        }
        Reason::MissingMoneyLimit => "no matching money limit".into(),
        Reason::MissingMinuteLimit => "no matching minute limit".into(),
        Reason::OverMoney { budget, excess } => {
            format!("budget {budget} exceeded by {excess} USD microdollars")
        }
        Reason::OverMinutes { budget, excess } => {
            format!("budget {budget} exceeded by {excess} minutes")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;

    use super::*;
    use crate::tests::{cleanup, temp_db};

    const NOW: i64 = DAY_MS + 20;
    const LIMITS: Limits = Limits {
        money: Some(100),
        minutes: Some(100),
    };
    const DAILY: Scope<'static> = Scope {
        period: Period::Daily,
        repository: Some("org/repo"),
        provider: None,
        agent: None,
    };

    fn job(id: &str) -> JobRequest<'_> {
        JobRequest {
            id,
            repository: "org/repo",
            provider: "ci",
            agent: "bot",
            account: "account",
            list_money: Some(10),
            minutes: Some(7),
            quota_minutes: Some(1000),
        }
    }

    fn credit(balance: u64, expires_at_ms: i64) -> Credit {
        Credit {
            balance,
            expires_at_ms,
        }
    }

    #[test]
    fn approval_holds_newly_available_credit_without_changing_the_original_estimate() {
        let db = temp_db("approval-credit");
        let mut store = BudgetStore::open(&db).unwrap();
        store
            .set_budget(
                DAILY,
                Limits {
                    money: Some(10),
                    ..LIMITS
                },
            )
            .unwrap();
        store
            .set_credit("ci", "account", credit(6, NOW + 40), &[])
            .unwrap();
        let now = || Ok(NOW);
        let first = store.reserve(job("first"), now).unwrap();
        assert_eq!(first.state, JobState::Reserved);
        assert_eq!(first.estimate.net_money, Some(4));
        let pending = store.reserve(job("pending"), now).unwrap();
        assert_eq!(pending.state, JobState::PendingApproval);
        assert_eq!(pending.estimate.net_money, Some(10));

        store.cancel("first").unwrap();
        let approved = store.approve("pending", Limits::default(), now).unwrap();
        assert_eq!(approved.state, JobState::Reserved);
        assert_eq!(approved.estimate, pending.estimate);
        store.set_budget(DAILY, LIMITS).unwrap();
        let later = store.reserve(job("later"), now).unwrap();
        assert_eq!(later.state, JobState::Reserved);
        assert_eq!(later.estimate.net_money, Some(10));
        store.cancel("pending").unwrap();
        store.cancel("later").unwrap();
        assert_eq!(
            store
                .reserve(job("released"), now)
                .unwrap()
                .estimate
                .net_money,
            Some(4)
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn admission_reads_the_new_day_while_holding_the_write_transaction() {
        let db = temp_db("budget-midnight");
        let mut store = BudgetStore::open(&db).unwrap();
        let mut competing_writer = BudgetStore::open(&db).unwrap();
        competing_writer
            .0
            .busy_timeout(std::time::Duration::ZERO)
            .unwrap();
        store.set_budget(DAILY, LIMITS).unwrap();
        store
            .set_budget(
                Scope {
                    period: Period::Day(1),
                    ..DAILY
                },
                Limits {
                    money: Some(0),
                    minutes: None,
                },
            )
            .unwrap();
        store
            .set_credit("ci", "account", credit(0, 0), &[])
            .unwrap();
        let before_midnight = || Ok(2 * DAY_MS - 1);
        assert_eq!(
            store.reserve(job("before"), before_midnight).unwrap().state,
            JobState::PendingApproval
        );

        let after_waiting = || {
            assert!(matches!(
                competing_writer
                    .0
                    .transaction_with_behavior(TransactionBehavior::Immediate),
                Err(rusqlite::Error::SqliteFailure(error, _))
                    if error.code == rusqlite::ErrorCode::DatabaseBusy
            ));
            Ok(2 * DAY_MS)
        };
        let admitted = store.reserve(job("waited"), after_waiting).unwrap();
        assert_eq!((admitted.state, admitted.day), (JobState::Reserved, 2));
        store
            .settle(
                "waited",
                Cost {
                    money: 10,
                    minutes: 7,
                },
                10,
            )
            .unwrap();
        assert_eq!(store.list(1).unwrap()[0].spent, Usage::default());
        assert_eq!(
            store.list(2).unwrap()[0].spent,
            Usage {
                money: 10,
                minutes: 7
            }
        );
        drop((store, competing_writer));
        cleanup(&db);
    }

    #[test]
    fn settlement_does_not_deduct_again_from_a_refreshed_balance_with_the_same_expiry() {
        let db = temp_db("credit-refresh");
        let mut store = BudgetStore::open(&db).unwrap();
        store.set_budget(DAILY, LIMITS).unwrap();
        let expiry = NOW + 40;
        store
            .set_credit("ci", "account", credit(15, expiry), &[])
            .unwrap();
        let reserved = store.reserve(job("first"), || Ok(NOW)).unwrap();
        assert_eq!(reserved.state, JobState::Reserved);
        assert_eq!(reserved.estimate.net_money, Some(0));
        store
            .set_credit("ci", "account", credit(5, expiry), &["first"])
            .unwrap();
        let queued = store.reserve(job("after-refresh"), || Ok(NOW)).unwrap();
        assert_eq!(queued.estimate.net_money, Some(5));
        store.cancel("after-refresh").unwrap();
        store
            .settle(
                "first",
                Cost {
                    money: 10,
                    minutes: 7,
                },
                0,
            )
            .unwrap();
        assert_eq!(
            store.credit("ci", "account").unwrap(),
            Some(credit(5, expiry))
        );
        let next = store.reserve(job("next"), || Ok(NOW)).unwrap();
        assert_eq!(next.estimate.net_money, Some(5));
        store
            .settle(
                "next",
                Cost {
                    money: 10,
                    minutes: 7,
                },
                5,
            )
            .unwrap();
        assert_eq!(
            store.credit("ci", "account").unwrap(),
            Some(credit(0, expiry))
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn refresh_preserves_unbilled_holds_and_still_debits_them_on_settlement() {
        let db = temp_db("credit-refresh-unbilled");
        let mut store = BudgetStore::open(&db).unwrap();
        store.set_budget(DAILY, LIMITS).unwrap();
        let now = || Ok(NOW);
        let expiry = NOW + 40;
        store
            .set_credit("ci", "account", credit(15, expiry), &[])
            .unwrap();
        let running = store.reserve(job("first"), now).unwrap();
        assert_eq!(running.state, JobState::Reserved);
        assert_eq!(running.estimate.net_money, Some(0));

        let invalid_refresh =
            store.set_credit("ci", "account", credit(12, expiry), &["first", "unknown"]);
        assert!(invalid_refresh.is_err());
        assert_eq!(
            store.credit("ci", "account").unwrap(),
            Some(credit(15, expiry))
        );
        store
            .set_credit("ci", "account", credit(12, expiry), &[])
            .unwrap();
        let queued = store.reserve(job("second"), now).unwrap();
        assert_eq!(queued.estimate.net_money, Some(8));
        store.cancel("second").unwrap();
        store
            .settle(
                "first",
                Cost {
                    money: 10,
                    minutes: 7,
                },
                0,
            )
            .unwrap();
        assert_eq!(
            store.credit("ci", "account").unwrap(),
            Some(credit(2, expiry))
        );
        assert_eq!(
            store.reserve(job("third"), now).unwrap().estimate.net_money,
            Some(8)
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn locked_budget_times_out_without_reading_clock_or_reserving_credit() {
        fn short_retry(attempt: i32) -> bool {
            retry_contention_until(attempt, Duration::from_millis(25))
        }
        let db = temp_db("budget-busy-deadline");
        let mut store = BudgetStore::open(&db).unwrap();
        store.set_budget(DAILY, LIMITS).unwrap();
        store
            .set_credit("ci", "account", credit(10, NOW + DAY_MS), &[])
            .unwrap();
        let mut competing = BudgetStore::open(&db).unwrap();
        let held = competing.write().unwrap();
        store.0.busy_handler(Some(short_retry)).unwrap();
        let clock_read = Cell::new(false);
        let started = Instant::now();
        let result = store.reserve(job("blocked"), || {
            clock_read.set(true);
            Ok(NOW)
        });
        assert!(
            matches!(result, Err(StoreError::Backend { backend, message }) if backend == "sqlite" && message.contains("locked"))
        );
        assert!(started.elapsed() >= Duration::from_millis(25));
        assert!(!clock_read.get());
        assert!(store.status("blocked").unwrap().is_none());
        assert_eq!(store.credit("ci", "account").unwrap().unwrap().balance, 10);
        held.rollback().unwrap();
        let admitted = store.reserve(job("blocked"), || Ok(NOW)).unwrap();
        assert_eq!(admitted.state, JobState::Reserved);
        assert_eq!(admitted.estimate.net_money, Some(0));
        drop(competing);
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn fifty_concurrent_requests_cannot_overbook_the_same_budget() {
        let db = temp_db("budget-race");
        let mut store = BudgetStore::open(&db).unwrap();
        store.set_budget(DAILY, LIMITS).unwrap();
        store
            .set_credit("ci", "account", credit(0, NOW), &[])
            .unwrap();
        let barrier = Barrier::new(50);
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..50)
                .map(|id| {
                    let db = &db;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        let store = BudgetStore::open(db);
                        barrier.wait();
                        store
                            .unwrap()
                            .reserve(job(&id.to_string()), || Ok(NOW))
                            .unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(
            results
                .iter()
                .filter(|job| job.state == JobState::Reserved)
                .count(),
            10
        );
        for job in results.iter().filter(|job| job.state != JobState::Reserved) {
            assert_eq!(job.state, JobState::PendingApproval);
            assert!(
                job.reason
                    .as_deref()
                    .unwrap()
                    .contains("budget 1 exceeded by 10 USD microdollars")
            );
            assert!(job.authorization.is_none());
        }
        let usage = &store.list(1).unwrap()[0];
        assert_eq!(
            usage.reserved,
            Usage {
                money: 100,
                minutes: 70
            }
        );
        assert_eq!(usage.spent, Usage::default());
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn changing_a_budget_applies_to_the_next_job_and_settlement_accounts_for_overage() {
        let db = temp_db("budget-change");
        let mut store = BudgetStore::open(&db).unwrap();
        assert!(store.list(1).unwrap().is_empty());
        assert!(store.status("absent").unwrap().is_none());
        let id = store.set_budget(DAILY, LIMITS).unwrap();
        store
            .set_credit("ci", "account", credit(6, NOW + 40), &[])
            .unwrap();
        assert_eq!(
            store.reserve(job("first"), || Ok(NOW)).unwrap().state,
            JobState::Reserved
        );
        assert_eq!(
            store
                .set_budget(
                    DAILY,
                    Limits {
                        money: Some(15),
                        ..LIMITS
                    }
                )
                .unwrap(),
            id
        );
        let pending = store.reserve(job("second"), || Ok(NOW)).unwrap();
        assert_eq!(pending.state, JobState::PendingApproval);
        assert_eq!(
            pending.reason.as_deref(),
            Some("budget 1 exceeded by 5 USD microdollars")
        );
        assert_eq!(pending.estimate, Estimate::new(Some(10), Some(7), Some(0)));
        assert!(store.settle("second", Cost::default(), 0).is_err());
        assert_eq!(store.cancel("first").unwrap().state, JobState::Canceled);
        assert_eq!(
            store
                .approve("second", Limits::default(), || Ok(NOW))
                .unwrap()
                .estimate,
            pending.estimate
        );
        let actual = Cost {
            money: 12,
            minutes: 5,
        };
        let settled = store.settle("second", actual, 9).unwrap();
        assert_eq!(
            settled.comparison(),
            Some(Comparison {
                list_money: Some(2),
                net_money: Some(-1),
                minutes: Some(-2)
            })
        );
        assert!(store.settle("second", actual, 9).is_err());
        assert!(store.reserve(job("second"), || Ok(NOW)).is_err());
        assert_eq!(store.status("second").unwrap(), Some(settled));
        assert_eq!(
            store.credit("ci", "account").unwrap(),
            Some(credit(3, NOW + 40))
        );
        let usage = &store.list(1).unwrap()[0];
        assert_eq!(
            usage.spent,
            Usage {
                money: 12,
                minutes: 5
            }
        );
        assert_eq!(usage.reserved, Usage::default());
        assert_eq!(
            store.reserve(job("another"), || Ok(NOW)).unwrap().state,
            JobState::PendingApproval
        );
        assert_eq!(
            store
                .reserve(job("tomorrow"), || Ok(2 * DAY_MS))
                .unwrap()
                .state,
            JobState::Reserved
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn unknown_inputs_require_approval_and_unknown_prices_require_ceilings() {
        let db = temp_db("budget-unknown");
        let mut store = BudgetStore::open(&db).unwrap();
        let inputs = JobRequest {
            list_money: None,
            quota_minutes: None,
            ..job("unknown")
        };
        let pending = store.reserve(inputs, || Ok(NOW)).unwrap();
        assert_eq!(pending.state, JobState::PendingApproval);
        let reason = pending.reason.unwrap();
        for expected in [
            "list price is unknown",
            "remaining quota is unknown",
            "credit balance is unknown",
        ] {
            assert!(reason.contains(expected), "{reason}");
        }
        assert_eq!(pending.estimate.minutes, Some(7));
        assert_eq!(pending.estimate.net_money, None);
        assert!(
            store
                .approve("unknown", Limits::default(), || Ok(NOW))
                .is_err()
        );
        assert_eq!(
            store.status("unknown").unwrap().unwrap().state,
            JobState::PendingApproval
        );
        assert_eq!(
            store
                .approve(
                    "unknown",
                    Limits {
                        money: Some(15),
                        minutes: None
                    },
                    || Ok(2 * DAY_MS)
                )
                .unwrap()
                .authorization,
            Some(Cost {
                money: 15,
                minutes: 7
            }),
        );
        assert_eq!(store.status("unknown").unwrap().unwrap().day, 2);
        let rejected = store
            .reserve(
                JobRequest {
                    id: "deny",
                    ..inputs
                },
                || Ok(NOW),
            )
            .unwrap();
        assert_eq!(rejected.state, JobState::PendingApproval);
        assert_eq!(store.deny("deny").unwrap().state, JobState::Denied);
        assert!(store.approve("deny", LIMITS, || Ok(NOW)).is_err());
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn dates_and_dimensions_do_not_borrow_budget_or_credits_from_other_scopes() {
        let db = temp_db("budget-scope");
        let mut store = BudgetStore::open(&db).unwrap();
        let scope = Scope {
            period: Period::Day(1),
            repository: Some("org/repo"),
            provider: Some("ci"),
            agent: Some("bot"),
        };
        store.set_budget(scope, LIMITS).unwrap();
        store
            .set_credit("ci", "account", credit(6, NOW + 5), &[])
            .unwrap();
        let first = store.reserve(job("discount"), || Ok(NOW)).unwrap();
        assert_eq!(first.estimate.list_money, Some(10));
        assert_eq!(first.estimate.net_money, Some(4));
        assert_eq!(first.credit_expires_at_ms, Some(NOW + 5));
        assert_eq!(first.state, JobState::Reserved);
        store.cancel("discount").unwrap();
        let expired = store.reserve(job("expired"), || Ok(NOW + 5)).unwrap();
        assert_eq!(expired.estimate.net_money, Some(10));
        assert_eq!(expired.state, JobState::Reserved);
        assert_eq!(
            store
                .reserve(
                    JobRequest {
                        agent: "other",
                        ..job("other-agent")
                    },
                    || Ok(NOW)
                )
                .unwrap()
                .state,
            JobState::PendingApproval
        );
        assert_eq!(
            store
                .reserve(
                    JobRequest {
                        account: "other",
                        ..job("other-account")
                    },
                    || Ok(NOW)
                )
                .unwrap()
                .estimate
                .net_money,
            None
        );
        assert_eq!(
            store
                .reserve(job("next-day"), || Ok(2 * DAY_MS))
                .unwrap()
                .state,
            JobState::PendingApproval
        );
        drop(store);
        cleanup(&db);
    }

    #[test]
    fn expired_reservations_are_reaped_on_reserve_approve_and_reap_expired() {
        let db = temp_db("budget-reservation-ttl");
        let mut store = BudgetStore::open(&db).unwrap();
        store
            .set_budget(
                DAILY,
                Limits {
                    money: Some(10),
                    minutes: Some(10),
                },
            )
            .unwrap();
        store
            .set_credit("ci", "account", credit(10, NOW + 10_000), &[])
            .unwrap();

        // Reserve with a short 50ms TTL.
        let first = store
            .reserve_with_ttl(job("first"), 50, || Ok(NOW))
            .unwrap();
        assert_eq!(first.state, JobState::Reserved);
        assert_eq!(first.expires_at_ms, Some(NOW + 50));

        // While active, a second job cannot be admitted because budget & credit are held.
        let pending = store.reserve(job("pending"), || Ok(NOW + 10)).unwrap();
        assert_eq!(pending.state, JobState::PendingApproval);

        // Renewing extends the active reservation TTL.
        let renewed = store
            .renew_reservation("first", 100, || Ok(NOW + 20))
            .unwrap();
        assert_eq!(renewed.expires_at_ms, Some(NOW + 120));

        // Once the renewed TTL elapses, `reserve` reaps `first` to Canceled and
        // releases its held money/minutes and credit hold.
        let second = store
            .reserve_with_ttl(job("second"), 50, || Ok(NOW + 120))
            .unwrap();
        assert_eq!(second.state, JobState::Reserved);
        assert_eq!(second.estimate.net_money, Some(0));
        assert_eq!(
            store.status("first").unwrap().unwrap().state,
            JobState::Canceled
        );

        // `approve` also reaps expired reservations inside its write transaction.
        let approved = store
            .approve_with_ttl("pending", Limits::default(), 50, || Ok(NOW + 170))
            .unwrap();
        assert_eq!(approved.state, JobState::Reserved);
        assert_eq!(approved.expires_at_ms, Some(NOW + 220));
        assert_eq!(
            store.status("second").unwrap().unwrap().state,
            JobState::Canceled
        );

        // `reap_expired` explicitly reaps expired reservations and frees usage.
        let reaped = store.reap_expired(|| Ok(NOW + 220)).unwrap();
        assert_eq!(reaped, 1);
        assert_eq!(
            store.status("pending").unwrap().unwrap().state,
            JobState::Canceled
        );
        // Renewing an already-expired reservation fails.
        assert!(
            store
                .renew_reservation("pending", 100, || Ok(NOW + 225))
                .is_err()
        );
        let usage = store.list(1).unwrap();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].reserved, Usage::default());

        drop(store);
        cleanup(&db);
    }

    #[test]
    fn backward_clock_jump_cannot_revive_expired_credits_or_shift_utc_day() {
        let db = temp_db("budget-backward-jump");
        let mut store = BudgetStore::open(&db).unwrap();
        store.set_budget(DAILY, LIMITS).unwrap();
        // Credit expires at start of day 2.
        store
            .set_credit("ci", "account", credit(10, 2 * DAY_MS), &[])
            .unwrap();

        // Advance watermark into day 2 (after credit expiry).
        let day2_job = store.reserve(job("day2"), || Ok(2 * DAY_MS + 100)).unwrap();
        assert_eq!(day2_job.day, 2);
        assert_eq!(day2_job.estimate.net_money, Some(10));
        store.cancel("day2").unwrap();

        // Wall clock jumps backward to day 1 (before credit expiry).
        // Effective time must stay clamped to watermark on day 2, so the job
        // cannot be assigned to day 1 and the expired credit stays expired.
        let after_jump = store
            .reserve(job("after-jump"), || Ok(DAY_MS + 50))
            .unwrap();
        assert_eq!(after_jump.day, 2);
        assert_eq!(after_jump.estimate.net_money, Some(10));

        drop(store);
        cleanup(&db);
    }
}
