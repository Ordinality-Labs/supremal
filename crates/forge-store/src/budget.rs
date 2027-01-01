//! Atomic admission and accounting for CI and agent jobs.

use std::cell::Cell;
use std::path::Path;
use std::time::{Duration, Instant};

use forge_core::action::{ActionClass, ActionKind, ActionState, ActorRole};
use forge_core::budget::{
    Comparison, Cost, Credit, DAY_MS, Estimate, Limits, Reason, Scope, Usage, approval_reasons,
};
use rusqlite::{Connection, OptionalExtension, Row, Transaction, TransactionBehavior, params};

use crate::automation::is_stopped;
use crate::{NewActionLogEntry, SqliteStore, StoreError, insert_action_log};

pub use forge_core::budget::Period;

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

pub struct BudgetStore(SqliteStore);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetApproval<'a> {
    pub action_id: &'a str,
    pub approver: &'a str,
    pub approver_role: ActorRole,
    pub approved_at_ms: i64,
}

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
    pub action_id: Option<String>,
    pub approver: Option<String>,
    pub approver_role: Option<ActorRole>,
    pub approved_at_ms: Option<i64>,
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
        let mut store = SqliteStore::open_waiting(path.as_ref(), BUSY_BUDGET)?;
        store.conn.busy_handler(Some(retry_budget_contention))?;
        Ok(Self(store))
    }

    pub fn from_store(mut store: SqliteStore) -> Result<Self, StoreError> {
        store.conn.busy_handler(Some(retry_budget_contention))?;
        Ok(Self(store))
    }

    pub fn into_store(self) -> SqliteStore {
        self.0
    }

    pub fn store(&self) -> &SqliteStore {
        &self.0
    }

    pub fn store_mut(&mut self) -> &mut SqliteStore {
        &mut self.0
    }

    pub fn set_budget(&mut self, scope: Scope<'_>, limits: Limits) -> Result<i64, StoreError> {
        self.0.set_budget(scope, limits)
    }

    pub fn list(&mut self, day: i64) -> Result<Vec<BudgetUsage>, StoreError> {
        self.0.list_budgets(day)
    }

    /// Replace the balance and identify any active jobs whose debits it already includes.
    pub fn set_credit(
        &mut self,
        provider: &str,
        account: &str,
        credit: Credit,
        billed_jobs: &[&str],
    ) -> Result<(), StoreError> {
        self.0.set_credit(provider, account, credit, billed_jobs)
    }

    pub fn credit(&self, provider: &str, account: &str) -> Result<Option<Credit>, StoreError> {
        self.0.credit(provider, account)
    }

    pub fn status(&self, id: &str) -> Result<Option<Job>, StoreError> {
        self.0.budget_job(id)
    }

    /// Read the clock only after acquiring the write transaction.
    pub fn reserve(
        &mut self,
        job: JobRequest<'_>,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        self.0.reserve_budget_job(job, now)
    }

    /// Approve this job only with a verified `ActionKind::Spend` action and `ActorRole::Human` metadata.
    /// Unknown estimates require explicit ceilings.
    pub fn approve(
        &mut self,
        id: &str,
        ceilings: Limits,
        approval: &BudgetApproval<'_>,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        self.0.approve_budget_job(id, ceilings, approval, now)
    }

    pub fn deny(
        &mut self,
        id: &str,
        actor: &str,
        actor_role: ActorRole,
        now_ms: i64,
    ) -> Result<Job, StoreError> {
        self.0.deny_budget_job(id, actor, actor_role, now_ms)
    }

    pub fn cancel(&mut self, id: &str) -> Result<Job, StoreError> {
        self.0.cancel_budget_job(id)
    }

    pub fn settle(&mut self, id: &str, actual: Cost, net_money: u64) -> Result<Job, StoreError> {
        self.0.settle_budget_job(id, actual, net_money)
    }
}

impl SqliteStore {
    fn budget_write(&mut self) -> Result<Transaction<'_>, StoreError> {
        Ok(self
            .conn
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
        Ok(self.conn.query_row(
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

    pub fn list_budgets(&mut self, day: i64) -> Result<Vec<BudgetUsage>, StoreError> {
        day_for_storage(day)?;
        let tx = self.conn.transaction()?;
        let results = budgets(&tx)?
            .into_iter()
            .map(|budget| budget_usage(&tx, budget, day))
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
        let tx = self.budget_write()?;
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
        read_credit(&self.conn, provider, account)
    }

    pub fn budget_job(&self, id: &str) -> Result<Option<Job>, StoreError> {
        read_job(&self.conn, id)
    }

    /// Read the clock only after acquiring the write transaction.
    pub fn reserve_budget_job(
        &mut self,
        job: JobRequest<'_>,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped);
        }
        for value in [job.id, job.repository, job.provider, job.agent, job.account] {
            validate_name(value)?;
        }
        let (estimate_money, estimate_minutes) = sql_limits(Limits {
            money: job.list_money,
            minutes: job.minutes,
        })?;
        let path = self.path.clone();
        let tx = self.budget_write()?;
        if is_stopped(&tx, &path)? {
            return Err(StoreError::AutomationStopped);
        }
        let now_ms = now()?;
        let day = day_at(now_ms)?;
        if read_job(&tx, job.id)?.is_some() {
            return Err(invalid("job ID already exists; check its status"));
        }
        let credit = read_credit(&tx, job.provider, job.account)?;
        let held = account_holds(&tx, job.provider, job.account)?;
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
                let usage = budget_usage(&tx, budget, day)?;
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
        let (state, reason, money, minutes) = if reasons.is_empty() {
            (JobState::Reserved, None, estimate_money, estimate_minutes)
        } else {
            let reasons: Vec<_> = reasons.into_iter().map(reason_text).collect();
            (
                JobState::PendingApproval,
                Some(reasons.join("; ")),
                None,
                None,
            )
        };
        tx.execute(
            "INSERT INTO spending_jobs (
                id, day, repository, provider, agent, account, state, estimate_money,
                estimate_minutes, estimate_net, credit_expiry, reason, reserved_money, reserved_minutes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![job.id, day, job.repository, job.provider, job.agent, job.account,
                    state.as_str(), estimate_money, estimate_minutes, estimate.net_money.map(sql_amount).transpose()?,
                    credit.map(|credit| credit.expires_at_ms), reason, money, minutes],
        )?;
        finish(tx, job.id)
    }

    /// Approve this job only with a verified `ActionKind::Spend` action and `ActorRole::Human` metadata.
    /// Unknown estimates require explicit ceilings.
    pub fn approve_budget_job(
        &mut self,
        id: &str,
        ceilings: Limits,
        approval: &BudgetApproval<'_>,
        now: impl FnOnce() -> Result<i64, StoreError>,
    ) -> Result<Job, StoreError> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped);
        }
        if approval.approver_role != ActorRole::Human {
            return Err(invalid("budget approval requires ActorRole::Human"));
        }
        validate_name(approval.action_id)?;
        validate_name(approval.approver)?;
        let path = self.path.clone();
        let tx = self.budget_write()?;
        if is_stopped(&tx, &path)? {
            return Err(StoreError::AutomationStopped);
        }
        verify_spend_action(&tx, approval.action_id, false)?;
        let day = day_at(now()?)?;
        let job = require_state(&tx, id, JobState::PendingApproval)?;
        let money = approved_limit(ceilings.money, job.estimate.list_money, "money")?;
        let minutes = approved_limit(ceilings.minutes, job.estimate.minutes, "minutes")?;
        tx.execute(
            "UPDATE spending_jobs
                SET state = 'reserved',
                    day = ?2,
                    reserved_money = ?3,
                    reserved_minutes = ?4,
                    action_id = ?5,
                    approver = ?6,
                    approver_role = ?7,
                    approved_at_ms = ?8
              WHERE id = ?1",
            params![
                id,
                day,
                sql_amount(money)?,
                sql_amount(minutes)?,
                approval.action_id,
                approval.approver,
                approval.approver_role.as_str(),
                approval.approved_at_ms,
            ],
        )?;
        finish(tx, id)
    }

    pub fn deny_budget_job(
        &mut self,
        id: &str,
        actor: &str,
        actor_role: ActorRole,
        now_ms: i64,
    ) -> Result<Job, StoreError> {
        if self.is_automation_stopped()? {
            return Err(StoreError::AutomationStopped);
        }
        validate_name(actor)?;
        let path = self.path.clone();
        let tx = self.budget_write()?;
        if is_stopped(&tx, &path)? {
            return Err(StoreError::AutomationStopped);
        }
        let job = require_state(&tx, id, JobState::PendingApproval)?;
        tx.execute(
            "UPDATE spending_jobs SET state = ?2 WHERE id = ?1",
            params![id, JobState::Denied.as_str()],
        )?;
        let entry = NewActionLogEntry {
            action_id: format!("budget-deny:{}", job.id),
            idempotency_key: format!("budget-deny:{}:{}", job.repository, job.id),
            event_kind: "budget_denied".to_owned(),
            state: ActionState::Refused.as_str().to_owned(),
            initiator: actor.to_owned(),
            agent: (actor_role == ActorRole::Agent).then(|| actor.to_owned()),
            executor: actor.to_owned(),
            account: job.account.clone(),
            grant_id: None,
            detail: format!(
                "budget job {} denied by {} ({})",
                job.id,
                actor,
                actor_role.as_str()
            ),
            created_at_ms: now_ms,
        };
        insert_action_log(&tx, &entry)?;
        finish(tx, id)
    }

    pub fn cancel_budget_job(&mut self, id: &str) -> Result<Job, StoreError> {
        self.close_budget_job(id, JobState::Reserved, JobState::Canceled)
    }

    fn close_budget_job(
        &mut self,
        id: &str,
        from: JobState,
        to: JobState,
    ) -> Result<Job, StoreError> {
        let tx = self.budget_write()?;
        require_state(&tx, id, from)?;
        tx.execute(
            "UPDATE spending_jobs SET state = ?2 WHERE id = ?1",
            params![id, to.as_str()],
        )?;
        finish(tx, id)
    }

    pub fn settle_budget_job(
        &mut self,
        id: &str,
        actual: Cost,
        net_money: u64,
    ) -> Result<Job, StoreError> {
        let money = sql_amount(actual.money)?;
        let minutes = sql_amount(actual.minutes)?;
        if net_money > actual.money {
            return Err(invalid("net money cannot exceed the actual list price"));
        }
        let tx = self.budget_write()?;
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

fn verify_spend_action(
    conn: &Connection,
    action_id: &str,
    require_confirmed: bool,
) -> Result<(), StoreError> {
    let action: Option<(String, String, String)> = conn
        .query_row(
            "SELECT action_class, state, payload FROM actions WHERE id = ?1",
            [action_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    let Some((action_class, action_state, action_payload)) = action else {
        return Err(invalid(
            "budget approval requires an existing action_id in actions",
        ));
    };
    if action_class != ActionClass::A3.as_str() {
        return Err(invalid("budget approval action must be ActionClass::A3"));
    }
    let state_valid = if require_confirmed {
        action_state == ActionState::Confirmed.as_str()
    } else {
        matches!(action_state.as_str(), "sending" | "confirmed")
    };
    if !state_valid {
        return Err(invalid(format!(
            "budget approval action is {action_state}; expected {}",
            if require_confirmed {
                "confirmed"
            } else {
                "sending or confirmed"
            }
        )));
    }
    let kind_is_spend = serde_json::from_str::<serde_json::Value>(&action_payload)
        .ok()
        .and_then(|value| {
            value
                .get("kind")
                .and_then(|kind| kind.as_str())
                .map(|kind| kind == ActionKind::Spend.as_str())
        })
        .unwrap_or(false);
    if !kind_is_spend {
        return Err(invalid("budget approval action must be ActionKind::Spend"));
    }
    Ok(())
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

fn budget_usage(conn: &Connection, budget: Budget, day: i64) -> Result<BudgetUsage, StoreError> {
    let day = match budget.period {
        Period::AllTime => None,
        Period::Daily => Some(day),
        Period::Day(day) => Some(day),
    };
    let mut stmt = conn.prepare(
        "SELECT state = 'reserved', COALESCE(actual_money, reserved_money),
                COALESCE(actual_minutes, reserved_minutes)
         FROM spending_jobs WHERE state IN ('reserved', 'settled')
           AND (?1 IS NULL OR day = ?1)
           AND (?2 IS NULL OR repository = ?2)
           AND (?3 IS NULL OR provider = ?3)
           AND (?4 IS NULL OR agent = ?4)",
    )?;
    let mut rows = stmt.query(params![
        day,
        budget.repository,
        budget.provider,
        budget.agent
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

fn account_holds(conn: &Connection, provider: &str, account: &str) -> Result<Usage, StoreError> {
    let mut stmt = conn.prepare(
        "SELECT reserved_minutes, CASE WHEN credit_billed = 0
             THEN reserved_money ELSE 0 END
         FROM spending_jobs WHERE provider = ?1 AND account = ?2 AND state = 'reserved'",
    )?;
    let mut rows = stmt.query((provider, account))?;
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
                actual_money, actual_minutes, actual_net, action_id, approver, approver_role, approved_at_ms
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
            let approver_role = row
                .get::<_, Option<String>>(19)?
                .map(|role| ActorRole::parse(&role).ok_or(rusqlite::Error::InvalidQuery))
                .transpose()?;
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
                action_id: row.get(17)?,
                approver: row.get(18)?,
                approver_role,
                approved_at_ms: row.get(20)?,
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
    use crate::NewAction;
    use crate::tests::{cleanup, temp_db};

    fn seed_spend_action(store: &mut BudgetStore, action_id: &str, state: &str) {
        store
            .store_mut()
            .record_action(&NewAction {
                id: action_id.to_owned(),
                idempotency_key: format!("spend-key-{action_id}"),
                action_class: ActionClass::A3.as_str().to_owned(),
                state: state.to_owned(),
                actor: "human:alice".to_owned(),
                account: "account".to_owned(),
                grant_id: Some("grant-spend".to_owned()),
                payload: serde_json::json!({"kind": "spend", "class": "A3"}).to_string(),
                outcome: None,
                created_at_ms: NOW,
                updated_at_ms: NOW,
            })
            .unwrap();
    }

    fn human_approval(action_id: &str) -> BudgetApproval<'_> {
        BudgetApproval {
            action_id,
            approver: "human:alice",
            approver_role: ActorRole::Human,
            approved_at_ms: NOW,
        }
    }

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
        seed_spend_action(&mut store, "spend-pending", "sending");
        let approved = store
            .approve(
                "pending",
                Limits::default(),
                &human_approval("spend-pending"),
                now,
            )
            .unwrap();
        assert_eq!(approved.state, JobState::Reserved);
        assert_eq!(approved.estimate, pending.estimate);
        assert_eq!(approved.action_id.as_deref(), Some("spend-pending"));
        assert_eq!(approved.approver.as_deref(), Some("human:alice"));
        assert_eq!(approved.approver_role, Some(ActorRole::Human));
        assert_eq!(approved.approved_at_ms, Some(NOW));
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
        let mut competing_writer = Connection::open(&db).unwrap();
        competing_writer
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
                competing_writer.transaction_with_behavior(TransactionBehavior::Immediate),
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
        let mut competing = Connection::open(&db).unwrap();
        let held = competing
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .unwrap();
        store.0.conn.busy_handler(Some(short_retry)).unwrap();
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
        drop(store);
        let results = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..50)
                .map(|id| {
                    let db = &db;
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        let mut store = BudgetStore::open(db).unwrap();
                        store.reserve(job(&id.to_string()), || Ok(NOW)).unwrap()
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .collect::<Vec<_>>()
        });
        let mut store = BudgetStore::open(&db).unwrap();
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
        seed_spend_action(&mut store, "spend-second", "sending");
        assert_eq!(
            store
                .approve(
                    "second",
                    Limits::default(),
                    &human_approval("spend-second"),
                    || Ok(NOW)
                )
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
        seed_spend_action(&mut store, "spend-unknown", "sending");
        assert!(
            store
                .approve(
                    "unknown",
                    Limits::default(),
                    &human_approval("spend-unknown"),
                    || Ok(NOW)
                )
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
                    &human_approval("spend-unknown"),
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
        assert_eq!(
            store
                .deny("deny", "human:alice", ActorRole::Human, NOW)
                .unwrap()
                .state,
            JobState::Denied
        );
        let deny_log = store.store().list_action_log("budget-deny:deny").unwrap();
        assert_eq!(deny_log.len(), 1);
        assert_eq!(deny_log[0].entry.event_kind, "budget_denied");
        assert_eq!(deny_log[0].entry.initiator, "human:alice");
        assert!(
            store
                .approve("deny", LIMITS, &human_approval("spend-unknown"), || Ok(NOW))
                .is_err()
        );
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
    fn approve_requires_human_role_verified_spend_action_and_active_automation() {
        let db = temp_db("budget-approval-guard");
        let mut store = BudgetStore::open(&db).unwrap();
        let pending = store.reserve(job("pending"), || Ok(NOW)).unwrap();
        assert_eq!(pending.state, JobState::PendingApproval);

        // Missing action_id in actions table is rejected.
        assert!(matches!(
            store.approve("pending", LIMITS, &human_approval("missing-action"), || Ok(
                NOW
            )),
            Err(StoreError::InvalidInput(_))
        ));

        // Agent role is rejected even with a valid spend action.
        seed_spend_action(&mut store, "spend-1", "sending");
        let agent_approval = BudgetApproval {
            action_id: "spend-1",
            approver: "agent:bot",
            approver_role: ActorRole::Agent,
            approved_at_ms: NOW,
        };
        assert!(matches!(
            store.approve("pending", LIMITS, &agent_approval, || Ok(NOW)),
            Err(StoreError::InvalidInput(_))
        ));

        // Non-Spend / A1 action is rejected.
        store
            .store_mut()
            .record_action(&NewAction {
                id: "dispatch-a1".into(),
                idempotency_key: "dispatch-key".into(),
                action_class: ActionClass::A1.as_str().into(),
                state: "sending".into(),
                actor: "agent:bot".into(),
                account: "account".into(),
                grant_id: None,
                payload: serde_json::json!({"kind": "dispatch_job", "class": "A1"}).to_string(),
                outcome: None,
                created_at_ms: NOW,
                updated_at_ms: NOW,
            })
            .unwrap();
        assert!(matches!(
            store.approve("pending", LIMITS, &human_approval("dispatch-a1"), || Ok(
                NOW
            )),
            Err(StoreError::InvalidInput(_))
        ));

        // Stopped automation blocks approve, deny, and reserve without mutating state.
        let _ = SqliteStore::stop_at_path(&db, NOW, "human:alice", "incident").unwrap();
        assert!(matches!(
            store.approve("pending", LIMITS, &human_approval("spend-1"), || Ok(NOW)),
            Err(StoreError::AutomationStopped)
        ));
        assert!(matches!(
            store.deny("pending", "human:alice", ActorRole::Human, NOW),
            Err(StoreError::AutomationStopped)
        ));
        assert!(matches!(
            store.reserve(job("blocked-while-stopped"), || Ok(NOW)),
            Err(StoreError::AutomationStopped)
        ));
        assert_eq!(
            store.status("pending").unwrap().unwrap().state,
            JobState::PendingApproval
        );
        assert!(store.status("blocked-while-stopped").unwrap().is_none());

        drop(store);
        cleanup(&db);
    }
}
