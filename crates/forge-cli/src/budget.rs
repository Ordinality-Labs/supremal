use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_core::budget::{Cost, Credit, DAY_MS, Limits, Period, Scope, Usage};
use forge_store::{
    StoreError,
    budget::{BudgetStore, Job, JobRequest},
};
use serde_json::{Value, json};

use crate::output::{
    OutputMode, emit_error, emit_ok, emit_usage_error, format_usd_micros_value, format_utc_day,
};
use crate::{DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_OK, EXIT_UNREADABLE, redact_secrets};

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
    let mode = OutputMode::from_args(args);
    let Some((command, flags)) = args.split_first() else {
        return emit_usage_error("budget", mode, USAGE);
    };
    let Some((request, path)) = parse(command, flags) else {
        return emit_usage_error("budget", mode, USAGE);
    };
    let label = format!("budget {command}");
    match execute(request, path) {
        Ok(value) => {
            emit_ok(&label, mode, &value, || format_human(command, &value));
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let exit = if matches!(error, StoreError::InvalidInput(_)) {
                EXIT_FAILED
            } else {
                EXIT_UNREADABLE
            };
            emit_error(&label, mode, &error.to_string(), exit)
        }
    }
}

fn format_human(command: &str, value: &Value) {
    match command {
        "set" => println!("Budget {} saved.", value["id"]),
        "list" => {
            let Some(budgets) = value["budgets"].as_array() else {
                println!("No budgets configured.");
                return;
            };
            if budgets.is_empty() {
                println!("No budgets configured.");
                return;
            }
            for budget in budgets {
                let id = &budget["id"];
                let period = match (
                    budget["period"].as_str(),
                    budget["utc_day_since_epoch"].as_i64(),
                ) {
                    (Some("daily"), Some(day)) => format!("daily ({})", format_utc_day(day)),
                    (Some("day"), Some(day)) => format_utc_day(day),
                    (Some(p), _) => p.to_owned(),
                    _ => "unknown".to_owned(),
                };
                let mut scopes = Vec::new();
                if let Some(repo) = budget["repository"].as_str() {
                    scopes.push(format!("repo={repo}"));
                }
                if let Some(provider) = budget["provider"].as_str() {
                    scopes.push(format!("provider={provider}"));
                }
                if let Some(agent) = budget["agent"].as_str() {
                    scopes.push(format!("agent={agent}"));
                }
                let scope_str = if scopes.is_empty() {
                    "global".to_owned()
                } else {
                    scopes.join(" ")
                };
                let lim_money = format_limit_money(&budget["limits"]["usd_micros"]);
                let lim_mins = format_limit_minutes(&budget["limits"]["minutes"]);
                let spent_money = format_usd_micros_value(&budget["spent"]["usd_micros"]);
                let spent_mins = budget["spent"]["minutes"].as_str().unwrap_or("0");
                let res_money = format_usd_micros_value(&budget["reserved"]["usd_micros"]);
                let res_mins = budget["reserved"]["minutes"].as_str().unwrap_or("0");
                println!(
                    "Budget #{id} [{period}] ({scope_str}): limit {lim_money} / {lim_mins}, spent {spent_money} / {spent_mins}m, reserved {res_money} / {res_mins}m"
                );
            }
        }
        "credit" => {
            let Some(credit) = value["credit"].as_object() else {
                println!("No credit configured.");
                return;
            };
            let balance = credit
                .get("balance_usd_micros")
                .map_or_else(|| "-".to_owned(), format_usd_micros_value);
            let expires = credit
                .get("expires_at_ms")
                .and_then(Value::as_i64)
                .map_or_else(|| "-".to_owned(), |ms| format_utc_day(ms / DAY_MS));
            let expired = credit
                .get("expired")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            println!(
                "Credit balance: {balance} (expires: {expires}, expired: {})",
                if expired { "yes" } else { "no" }
            );
        }
        _ => format_job_human(value),
    }
}

fn format_limit_money(value: &Value) -> String {
    if value.is_null() {
        "unlimited".to_owned()
    } else {
        format_usd_micros_value(value)
    }
}

fn format_limit_minutes(value: &Value) -> String {
    value
        .as_u64()
        .map_or_else(|| "unlimited".to_owned(), |m| format!("{m}m"))
}

fn format_job_human(job: &Value) {
    let id = job["id"].as_str().unwrap_or_default();
    let state = job["state"].as_str().unwrap_or("unknown");
    let day = job["utc_day_since_epoch"]
        .as_i64()
        .map_or_else(|| "-".to_owned(), format_utc_day);
    println!("Job {id}: {state} (date: {day})");
    println!(
        "  Scope: repo={} provider={} account={} agent={}",
        job["repository"].as_str().unwrap_or("-"),
        job["provider"].as_str().unwrap_or("-"),
        job["account"].as_str().unwrap_or("-"),
        job["agent"].as_str().unwrap_or("-"),
    );
    if let Some(reason) = job["reason"].as_str() {
        println!("  Reason: {reason}");
    }
    if let Some(est) = job["estimate"].as_object() {
        let list = est
            .get("list_usd_micros")
            .filter(|v| !v.is_null())
            .map_or_else(|| "unknown".to_owned(), format_usd_micros_value);
        let net = est
            .get("net_usd_micros")
            .filter(|v| !v.is_null())
            .map_or_else(|| "unknown".to_owned(), format_usd_micros_value);
        let mins = est
            .get("minutes")
            .and_then(Value::as_u64)
            .map_or_else(|| "unknown".to_owned(), |m| format!("{m}m"));
        println!("  Estimate: list={list} net={net} minutes={mins}");
    }
    if let Some(auth) = job["authorization"].as_object() {
        let list = auth
            .get("list_usd_micros")
            .map_or_else(|| "-".to_owned(), format_usd_micros_value);
        let mins = auth
            .get("minutes")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |m| format!("{m}m"));
        println!("  Authorization: list={list} minutes={mins}");
    }
    if let Some(actual) = job["actual"].as_object() {
        let list = actual
            .get("list_usd_micros")
            .map_or_else(|| "-".to_owned(), format_usd_micros_value);
        let net = actual
            .get("net_usd_micros")
            .filter(|v| !v.is_null())
            .map_or_else(|| "-".to_owned(), format_usd_micros_value);
        let mins = actual
            .get("minutes")
            .and_then(Value::as_u64)
            .map_or_else(|| "-".to_owned(), |m| format!("{m}m"));
        println!("  Actual: list={list} net={net} minutes={mins}");
    }
    if let Some(diff) = job["actual_minus_estimate"].as_object() {
        let list = diff
            .get("list_usd_micros")
            .map_or_else(|| "-".to_owned(), format_usd_micros_value);
        let net = diff
            .get("net_usd_micros")
            .filter(|v| !v.is_null())
            .map_or_else(|| "-".to_owned(), format_usd_micros_value);
        let mins = diff
            .get("minutes")
            .and_then(Value::as_i64)
            .map_or_else(|| "-".to_owned(), |m| format!("{m}m"));
        println!("  Actual minus estimate: list={list} net={net} minutes={mins}");
    }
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

fn open_readonly(path: &Path) -> Result<Option<BudgetStore>, StoreError> {
    if path.try_exists()? {
        BudgetStore::open_readonly(path).map(Some)
    } else {
        Ok(None)
    }
}

fn execute(request: Request<'_>, path: &str) -> Result<Value, StoreError> {
    Ok(match request {
        Request::Set(scope, limits) => {
            json!({ "id": BudgetStore::open(path)?.set_budget(scope, limits)? })
        }
        Request::List(day) => {
            let day = match day {
                Some(day) => day,
                None => now_ms()? / DAY_MS,
            };
            let Some(mut store) = open_readonly(Path::new(path))? else {
                return Ok(json!({ "budgets": [] }));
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
        Request::Credit(provider, account, Some(credit), billed_jobs) => {
            let mut store = BudgetStore::open(path)?;
            store.set_credit(provider, account, credit, &billed_jobs)?;
            let now = now_ms()?;
            json!({ "credit": store.credit(provider, account)?.map(|credit| json!({
                "balance_usd_micros": credit.balance,
                "expires_at_ms": credit.expires_at_ms,
                "expired": credit.expires_at_ms <= now,
            })) })
        }
        Request::Credit(provider, account, None, _) => {
            let Some(store) = open_readonly(Path::new(path))? else {
                return Ok(json!({ "credit": Value::Null }));
            };
            let now = now_ms()?;
            json!({ "credit": store.credit(provider, account)?.map(|credit| json!({
                "balance_usd_micros": credit.balance,
                "expires_at_ms": credit.expires_at_ms,
                "expired": credit.expires_at_ms <= now,
            })) })
        }
        Request::Reserve(request) => job_json(BudgetStore::open(path)?.reserve(request, now_ms)?),
        Request::Status(id) => {
            let Some(store) = open_readonly(Path::new(path))? else {
                return Err(StoreError::InvalidInput("unknown job ID".into()));
            };
            job_json(
                store
                    .status(id)?
                    .ok_or_else(|| StoreError::InvalidInput("unknown job ID".into()))?,
            )
        }
        Request::Approve(id, limits) => {
            job_json(BudgetStore::open(path)?.approve(id, limits, now_ms)?)
        }
        Request::Deny(id) => job_json(BudgetStore::open(path)?.deny(id)?),
        Request::Cancel(id) => job_json(BudgetStore::open(path)?.cancel(id)?),
        Request::Settle(id, cost, net) => job_json(BudgetStore::open(path)?.settle(id, cost, net)?),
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
