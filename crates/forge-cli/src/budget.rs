use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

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
        "approve" => Request::Approve(opts.remove("id")?, limits(&mut opts)?),
        "deny" => Request::Deny(opts.remove("id")?),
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

fn execute(request: Request<'_>, path: &str) -> Result<Value, StoreError> {
    if let Some(client) = crate::client::ServeClient::connect(std::path::Path::new(path)) {
        let payload = match &request {
            Request::Set(scope, limits) => {
                let (period, utc_day) = match scope.period {
                    Period::AllTime => ("all_time", None),
                    Period::Daily => ("daily", None),
                    Period::Day(day) => ("day", Some(day)),
                };
                json!({
                    "command": "set",
                    "period": period,
                    "utc_day_since_epoch": utc_day,
                    "repository": scope.repository,
                    "provider": scope.provider,
                    "agent": scope.agent,
                    "money": limits.money,
                    "minutes": limits.minutes,
                })
            }
            Request::List(day) => json!({
                "command": "list",
                "utc_day_since_epoch": day,
            }),
            Request::Credit(provider, account, credit, billed_jobs) => json!({
                "command": "credit",
                "provider": provider,
                "account": account,
                "credit": credit.map(|c| json!({
                    "balance": c.balance,
                    "expires_at_ms": c.expires_at_ms,
                })),
                "billed_jobs": billed_jobs,
            }),
            Request::Reserve(req) => json!({
                "command": "reserve",
                "id": req.id,
                "repository": req.repository,
                "provider": req.provider,
                "account": req.account,
                "agent": req.agent,
                "money": req.list_money,
                "minutes": req.minutes,
                "quota_minutes": req.quota_minutes,
            }),
            Request::Status(id) => json!({ "command": "status", "id": id }),
            Request::Approve(id, limits) => json!({
                "command": "approve",
                "id": id,
                "money": limits.money,
                "minutes": limits.minutes,
            }),
            Request::Deny(id) => json!({ "command": "deny", "id": id }),
            Request::Cancel(id) => json!({ "command": "cancel", "id": id }),
            Request::Settle(id, cost, net) => json!({
                "command": "settle",
                "id": id,
                "money": cost.money,
                "minutes": cost.minutes,
                "net_money": net,
            }),
        };
        let resp = client
            .post("/api/v1/budget", &payload)
            .map_err(|err| StoreError::Io(std::io::Error::other(err)))?;
        if resp.is_ok() {
            return Ok(resp.data().clone());
        }
        return if resp.status == 400 {
            Err(StoreError::InvalidInput(resp.error_message()))
        } else {
            Err(StoreError::Io(std::io::Error::other(resp.error_message())))
        };
    }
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
