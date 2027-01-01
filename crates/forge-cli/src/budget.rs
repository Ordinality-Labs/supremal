use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::budget::{Cost, Credit, DAY_MS, Limits, Period, Scope, Usage};
use forge_store::{
    StoreError,
    budget::{BudgetStore, Job, JobRequest},
};
use serde_json::{Value, json};

use crate::cli::{BudgetArgs, BudgetCommand, GlobalContext};
use crate::{EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json, redact_secrets};

const USAGE: &str = "Usage: sup budget <command> [--store PATH] [--json]
  set [--day daily|YYYY-MM-DD] [--repository REPO] [--provider PROVIDER] [--agent AGENT]
      [--money USD_MICROS] [--minutes MINUTES]
  list [--day YYYY-MM-DD]
  credit --provider PROVIDER --account ACCOUNT
      [--balance USD_MICROS --expires-at-ms UNIX_MS [--billed-job JOB]...]
  reserve --id JOB --repository REPO --provider PROVIDER --account ACCOUNT --agent AGENT
      [--money USD_MICROS] [--minutes MINUTES] [--quota-minutes MINUTES]
  status|deny|cancel --id JOB
  approve --id JOB [--money USD_MICROS] [--minutes MINUTES]
  settle --id JOB --money USD_MICROS --minutes MINUTES --net-money USD_MICROS";

enum Request<'a> {
    Set(Scope<'a>, Limits),
    List(Option<i64>),
    Credit(&'a str, &'a str, Option<Credit>, Vec<&'a str>),
    Reserve(JobRequest<'a>),
    Status(&'a str),
    Approve(&'a str, Limits),
    Deny(&'a str),
    Cancel(&'a str),
    Settle(&'a str, Cost, u64),
}

pub fn run(args: &BudgetArgs, global: &GlobalContext) -> ExitCode {
    let command = match &args.command {
        BudgetCommand::Set { .. } => "set",
        BudgetCommand::List { .. } => "list",
        BudgetCommand::Credit { .. } => "credit",
        BudgetCommand::Reserve { .. } => "reserve",
        BudgetCommand::Status { .. } => "status",
        BudgetCommand::Approve { .. } => "approve",
        BudgetCommand::Deny { .. } => "deny",
        BudgetCommand::Cancel { .. } => "cancel",
        BudgetCommand::Settle { .. } => "settle",
    };
    let path = global.store_path();
    let (exit, value) = match build_request(&args.command) {
        Some(request) => match execute(request, &path) {
            Ok(value) => (EXIT_OK, value),
            Err(error) => (
                if matches!(error, StoreError::InvalidInput(_)) {
                    EXIT_FAILED
                } else {
                    EXIT_UNREADABLE
                },
                json!({ "error": redact_secrets(&error.to_string()) }),
            ),
        },
        None => (EXIT_USAGE, json!({ "error": USAGE })),
    };
    if global.json {
        let label = if exit == EXIT_USAGE {
            "budget".into()
        } else {
            format!("budget {command}")
        };
        emit_json(&label, exit == EXIT_OK, &value.to_string());
    } else if exit == EXIT_OK {
        println!("{value:#}");
    } else {
        eprintln!("{}", value["error"].as_str().unwrap_or_default());
    }
    ExitCode::from(exit)
}

fn non_empty(value: &str) -> Option<&str> {
    (!value.is_empty()).then_some(value)
}

fn opt_non_empty(value: &Option<String>) -> Option<Option<&str>> {
    match value.as_deref() {
        Some(v) => Some(Some(non_empty(v)?)),
        None => Some(None),
    }
}

fn build_request(cmd: &BudgetCommand) -> Option<Request<'_>> {
    Some(match cmd {
        BudgetCommand::Set {
            day,
            repository,
            provider,
            agent,
            money,
            minutes,
        } => Request::Set(
            Scope {
                period: match day.as_deref() {
                    None => Period::AllTime,
                    Some("daily") => Period::Daily,
                    Some(date) => Period::Day(parse_day(date)?),
                },
                repository: opt_non_empty(repository)?,
                provider: opt_non_empty(provider)?,
                agent: opt_non_empty(agent)?,
            },
            Limits {
                money: *money,
                minutes: *minutes,
            },
        ),
        BudgetCommand::List { day } => Request::List(match day.as_deref() {
            None => None,
            Some(day) => Some(parse_day(day)?),
        }),
        BudgetCommand::Credit {
            provider,
            account,
            balance,
            expires_at_ms,
            billed_job,
        } => {
            let billed_jobs = billed_job
                .iter()
                .map(|j| non_empty(j))
                .collect::<Option<Vec<_>>>()?;
            let credit = match (*balance, *expires_at_ms) {
                (None, None) if billed_jobs.is_empty() => None,
                (Some(balance), Some(expires_at_ms)) => Some(Credit {
                    balance,
                    expires_at_ms,
                }),
                _ => return None,
            };
            Request::Credit(
                non_empty(provider)?,
                non_empty(account)?,
                credit,
                billed_jobs,
            )
        }
        BudgetCommand::Reserve {
            id,
            repository,
            provider,
            account,
            agent,
            money,
            minutes,
            quota_minutes,
        } => Request::Reserve(JobRequest {
            id: non_empty(id)?,
            repository: non_empty(repository)?,
            provider: non_empty(provider)?,
            account: non_empty(account)?,
            agent: non_empty(agent)?,
            list_money: *money,
            minutes: *minutes,
            quota_minutes: *quota_minutes,
        }),
        BudgetCommand::Status { id } => Request::Status(non_empty(id)?),
        BudgetCommand::Approve { id, money, minutes } => Request::Approve(
            non_empty(id)?,
            Limits {
                money: *money,
                minutes: *minutes,
            },
        ),
        BudgetCommand::Deny { id } => Request::Deny(non_empty(id)?),
        BudgetCommand::Cancel { id } => Request::Cancel(non_empty(id)?),
        BudgetCommand::Settle {
            id,
            money,
            minutes,
            net_money,
        } => Request::Settle(
            non_empty(id)?,
            Cost {
                money: *money,
                minutes: *minutes,
            },
            *net_money,
        ),
    })
}

fn parse_day(value: &str) -> Option<i64> {
    let (year, rest) = value.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    if ![year, month, day]
        .into_iter()
        .zip([4, 2, 2])
        .all(|(part, len)| part.len() == len && part.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let year: i64 = year.parse().ok()?;
    let month: usize = month.parse().ok()?;
    let day: i64 = day.parse().ok()?;
    let leap_years_before = |year| {
        let previous = year - 1;
        previous / 4 - previous / 100 + previous / 400
    };
    let february = 28 + leap_years_before(year + 1) - leap_years_before(year);
    let months = [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let index = month.checked_sub(1)?;
    if year < 1970 || !(1..=*months.get(index)?).contains(&day) {
        return None;
    }
    Some(
        (year - 1970) * 365 + leap_years_before(year) - leap_years_before(1970)
            + months[..index].iter().sum::<i64>()
            + day
            - 1,
    )
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for UTC budget days and credit expiry"
)]
fn now_ms() -> Result<i64, StoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| StoreError::InvalidInput("system time is out of range".into()))
}

fn execute(request: Request<'_>, path: &Path) -> Result<Value, StoreError> {
    let mut store = BudgetStore::open(path)?;
    Ok(match request {
        Request::Set(scope, limits) => json!({ "id": store.set_budget(scope, limits)? }),
        Request::List(day) => {
            let day = match day {
                Some(day) => day,
                None => now_ms()? / DAY_MS,
            };
            let budgets: Vec<_> = store.list(day)?.into_iter().map(|record| {
                let budget = record.budget;
                let (period, utc_day) = match budget.period {
                    Period::AllTime => ("all_time", None),
                    Period::Daily => ("daily", Some(day)),
                    Period::Day(day) => ("day", Some(day)),
                };
                json!({
                    "id": budget.id, "period": period, "utc_day_since_epoch": utc_day,
                    "repository": budget.repository.as_deref().map(redact_secrets),
                    "provider": budget.provider.as_deref().map(redact_secrets),
                    "agent": budget.agent.as_deref().map(redact_secrets),
                    "limits": { "usd_micros": budget.limits.money, "minutes": budget.limits.minutes },
                    "spent": usage_json(record.spent), "reserved": usage_json(record.reserved),
                })
            }).collect();
            json!({ "budgets": budgets })
        }
        Request::Credit(provider, account, credit, billed_jobs) => {
            if let Some(credit) = credit {
                store.set_credit(provider, account, credit, &billed_jobs)?;
            }
            let now = now_ms()?;
            json!({ "credit": store.credit(provider, account)?.map(|credit| json!({
                "balance_usd_micros": credit.balance,
                "expires_at_ms": credit.expires_at_ms,
                "expired": credit.expires_at_ms <= now,
            })) })
        }
        Request::Reserve(request) => job_json(store.reserve(request, now_ms)?),
        Request::Status(id) => job_json(
            store
                .status(id)?
                .ok_or_else(|| StoreError::InvalidInput("unknown job ID".into()))?,
        ),
        Request::Approve(id, limits) => job_json(store.approve(id, limits, now_ms)?),
        Request::Deny(id) => job_json(store.deny(id)?),
        Request::Cancel(id) => job_json(store.cancel(id)?),
        Request::Settle(id, cost, net) => job_json(store.settle(id, cost, net)?),
    })
}

fn usage_json(usage: Usage) -> Value {
    json!({ "usd_micros": usage.money.to_string(), "minutes": usage.minutes.to_string() })
}

fn job_json(job: Job) -> Value {
    json!({
        "id": redact_secrets(&job.id),
        "utc_day_since_epoch": job.day,
        "repository": redact_secrets(&job.repository),
        "provider": redact_secrets(&job.provider),
        "agent": redact_secrets(&job.agent),
        "account": redact_secrets(&job.account),
        "state": job.state.as_str(),
        "reason": job.reason,
        "estimate": {
            "list_usd_micros": job.estimate.list_money,
            "net_usd_micros": job.estimate.net_money,
            "minutes": job.estimate.minutes,
            "credit_expires_at_ms": job.credit_expires_at_ms,
        },
        "authorization": job.authorization.map(|cost| json!({ "list_usd_micros": cost.money, "minutes": cost.minutes })),
        "actual": job.actual.map(|cost| json!({
            "list_usd_micros": cost.money, "net_usd_micros": job.actual_net_money, "minutes": cost.minutes
        })),
        "actual_minus_estimate": job.comparison().map(|comparison| json!({
            "list_usd_micros": comparison.list_money,
            "net_usd_micros": comparison.net_money,
            "minutes": comparison.minutes,
        })),
    })
}
