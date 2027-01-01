use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::action::ActionError;
use forge_connect::budget::{SpendApprovalRequest, approve_budget_job_via_pipeline};
use forge_core::action::ActorRole;
use forge_core::budget::{Cost, Credit, DAY_MS, Limits, Period, Scope, Usage};
use forge_store::{
    StoreError,
    budget::{BudgetStore, Job, JobRequest},
};
use serde_json::{Value, json};

use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json,
    redact_secrets,
};

const USAGE: &str = "Usage: sup budget <command> [--store PATH] [--json]
  set [--day daily|YYYY-MM-DD] [--repository REPO] [--provider PROVIDER] [--agent AGENT]
      [--money USD_MICROS] [--minutes MINUTES]
  list [--day YYYY-MM-DD]
  credit --provider PROVIDER --account ACCOUNT
      [--balance USD_MICROS --expires-at-ms UNIX_MS [--billed-job JOB]...]
  reserve --id JOB --repository REPO --provider PROVIDER --account ACCOUNT --agent AGENT
      [--money USD_MICROS] [--minutes MINUTES] [--quota-minutes MINUTES]
  status|cancel --id JOB
  deny --id JOB [--human ACTOR | --actor ACTOR]
  approve --id JOB --human APPROVER --grant GRANT [--money USD_MICROS] [--minutes MINUTES]
  settle --id JOB --money USD_MICROS --minutes MINUTES --net-money USD_MICROS";

enum Request<'a> {
    Set(Scope<'a>, Limits),
    List(Option<i64>),
    Credit(&'a str, &'a str, Option<Credit>, Vec<&'a str>),
    Reserve(JobRequest<'a>),
    Status(&'a str),
    Approve(&'a str, &'a str, &'a str, Limits),
    Deny(&'a str, &'a str, ActorRole),
    Cancel(&'a str),
    Settle(&'a str, Cost, u64),
}

pub fn run(args: &[String]) -> ExitCode {
    if matches!(args, [flag] if flag == "--help") {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let Some((command, flags)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let json = flags.iter().any(|flag| flag == "--json");
    let (exit, value) = match parse(command, flags) {
        Some((request, path)) => match execute(request, path) {
            Ok(value) => (EXIT_OK, value),
            Err(error) => (
                if matches!(
                    error,
                    ActionError::Store(StoreError::InvalidInput(_) | StoreError::AutomationStopped)
                        | ActionError::Invalid(_)
                        | ActionError::Grant(_)
                ) {
                    EXIT_FAILED
                } else {
                    EXIT_UNREADABLE
                },
                json!({ "error": redact_secrets(&error.to_string()) }),
            ),
        },
        None => (EXIT_USAGE, json!({ "error": USAGE })),
    };
    if json {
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

fn parse<'a>(command: &str, flags: &'a [String]) -> Option<(Request<'a>, &'a str)> {
    let mut opts = BTreeMap::new();
    let mut billed_jobs = Vec::new();
    let mut args = flags.iter().map(String::as_str);
    let mut json = false;
    while let Some(flag) = args.next() {
        if flag == "--json" && !json {
            json = true;
            continue;
        }
        let key = flag.strip_prefix("--")?;
        let value = args
            .next()
            .filter(|value| !value.is_empty() && !value.starts_with("--"))?;
        if command == "credit" && key == "billed-job" {
            billed_jobs.push(value);
        } else if opts.insert(key, value).is_some() {
            return None;
        }
    }
    let path = opts.remove("store").unwrap_or(DEFAULT_STORE_PATH);
    let request = match command {
        "set" => Request::Set(
            Scope {
                period: match opts.remove("day") {
                    None => Period::AllTime,
                    Some("daily") => Period::Daily,
                    Some(date) => Period::Day(parse_day(date)?),
                },
                repository: opts.remove("repository"),
                provider: opts.remove("provider"),
                agent: opts.remove("agent"),
            },
            limits(&mut opts)?,
        ),
        "list" => Request::List(match opts.remove("day") {
            None => None,
            Some(day) => Some(parse_day(day)?),
        }),
        "credit" => {
            let provider = opts.remove("provider")?;
            let account = opts.remove("account")?;
            let credit = match (number(&mut opts, "balance")?, opts.remove("expires-at-ms")) {
                (None, None) if billed_jobs.is_empty() => None,
                (Some(balance), Some(expiry)) => Some(Credit {
                    balance,
                    expires_at_ms: expiry.parse().ok()?,
                }),
                _ => return None,
            };
            Request::Credit(provider, account, credit, billed_jobs)
        }
        "reserve" => Request::Reserve(JobRequest {
            id: opts.remove("id")?,
            repository: opts.remove("repository")?,
            provider: opts.remove("provider")?,
            account: opts.remove("account")?,
            agent: opts.remove("agent")?,
            list_money: number(&mut opts, "money")?,
            minutes: number(&mut opts, "minutes")?,
            quota_minutes: number(&mut opts, "quota-minutes")?,
        }),
        "status" => Request::Status(opts.remove("id")?),
        "approve" => Request::Approve(
            opts.remove("id")?,
            opts.remove("human")?,
            opts.remove("grant")?,
            limits(&mut opts)?,
        ),
        "deny" => {
            let id = opts.remove("id")?;
            let (actor, role) = match (opts.remove("human"), opts.remove("actor")) {
                (Some(human), None) => (human, ActorRole::Human),
                (None, Some(agent)) => (agent, ActorRole::Agent),
                (None, None) => ("local operator", ActorRole::Human),
                (Some(_), Some(_)) => return None,
            };
            Request::Deny(id, actor, role)
        }
        "cancel" => Request::Cancel(opts.remove("id")?),
        "settle" => Request::Settle(
            opts.remove("id")?,
            Cost {
                money: number(&mut opts, "money")??,
                minutes: number(&mut opts, "minutes")??,
            },
            number(&mut opts, "net-money")??,
        ),
        _ => return None,
    };
    opts.is_empty().then_some((request, path))
}

fn number(opts: &mut BTreeMap<&str, &str>, flag: &str) -> Option<Option<u64>> {
    match opts.remove(flag) {
        Some(value) => Some(Some(value.parse().ok()?)),
        None => Some(None),
    }
}

fn limits(opts: &mut BTreeMap<&str, &str>) -> Option<Limits> {
    Some(Limits {
        money: number(opts, "money")?,
        minutes: number(opts, "minutes")?,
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

fn execute(request: Request<'_>, path: &str) -> Result<Value, ActionError> {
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
        Request::Approve(id, approver, grant_id, limits) => {
            let outcome = approve_budget_job_via_pipeline(
                store.store_mut(),
                &SpendApprovalRequest {
                    action_id: None,
                    job_id: id.to_owned(),
                    ceilings: limits,
                    approver: approver.to_owned(),
                    approver_role: ActorRole::Human,
                    grant_id: grant_id.to_owned(),
                    now_ms: now_ms()?,
                },
            )?;
            job_json(outcome.job)
        }
        Request::Deny(id, actor, role) => job_json(store.deny(id, actor, role, now_ms()?)?),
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
        "action_id": job.action_id.as_deref().map(redact_secrets),
        "approver": job.approver.as_deref().map(redact_secrets),
        "approver_role": job.approver_role.map(ActorRole::as_str),
        "approved_at_ms": job.approved_at_ms,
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
