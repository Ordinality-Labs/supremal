use std::collections::BTreeMap;
use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use forge_connect::GhCliTransport;
use forge_connect::github_actions::{
    CancelledRunOutcome, DispatchError, DispatchOutcome, EvidenceBindingPolicy, FollowedRunOutcome,
    GITHUB_ACTIONS_REPORTER, GhCliActionsTransport, GitHubActionsDispatcher,
    GitHubActionsTransport, WorkflowDispatchRequest,
};
use forge_core::account::AccountId;
use forge_core::action::{ActionActors, ActionState};
use forge_core::budget::Cost;
use forge_core::ci_evidence::{CiResult, ReporterTrust};
use forge_core::routing::{
    Destination, JobRequirements, Network, RejectedDestination, RunnerDestination, TrustClass,
};
use forge_store::budget::{BudgetStore, Job, JobRequest, JobState};
use forge_store::ci_evidence::CiScope;
use forge_store::dispatch::DispatchedRunRecord;
use forge_store::profile::Profile;
use forge_store::{SqliteStore, StoreError};
use serde_json::{Value, json};

use crate::budget::job_json;
use crate::{
    DEFAULT_STORE_PATH, EXIT_FAILED, EXIT_INCOMPLETE, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE,
    emit_json, redact_secrets,
};

const DEFAULT_WORKFLOW: &str = "check.yml";
const DEFAULT_PROVIDER: &str = "github-actions";
const DEFAULT_AGENT: &str = "sup-dispatch";
const DEFAULT_INITIATOR: &str = "operator";
const DEFAULT_INSTANCE: &str = "github.com";
const DEFAULT_MAX_POLLS: usize = 10;
const DEFAULT_GATE_THRESHOLD: usize = 100;

const USAGE: &str = "Usage: sup dispatch <command> [--store PATH] [--json]
  run --id DISPATCH_ID --profile PROFILE --account ACCOUNT --repository OWNER/REPO
      --ref GIT_REF --revision SHA [--workflow FILE] [--catalog JSON_PATH]
      [--runner LABEL]... [--prefer DEST_ID]...
      [--platform PLATFORM] [--arch ARCH] [--tool TOOL]...
      [--trust untrusted|trusted|protected] [--network offline|limited|internet]
      [--needs-secrets] [--region REGION] [--licence LICENCE]
      [--provider PROVIDER] [--agent AGENT] [--initiator ACTOR] [--grant GRANT_ID]
      [--money USD_MICROS] [--minutes MINUTES] [--quota-minutes MINUTES]
  follow --id DISPATCH_ID --profile PROFILE --account ACCOUNT
      --base-sha SHA --workflow-digest DIGEST
      [--required-check NAME]... [--reporter REPORTER]
      [--reporter-trust trusted|untrusted|unknown] [--max-polls N]
      [--price-per-min USD_MICROS] [--actual-money USD_MICROS] [--net-money USD_MICROS]
  cancel-superseded --profile PROFILE --account ACCOUNT --repository OWNER/REPO
      --ref GIT_REF --revision SHA [--grant GRANT_ID] [--initiator ACTOR] [--agent AGENT]
  list --repository OWNER/REPO [--ref GIT_REF] [--active] [--profile PROFILE]
  gate --repository OWNER/REPO [--instance HOST] [--threshold N] [--profile PROFILE]";

struct RunArgs {
    id: String,
    profile: String,
    account: String,
    repository: String,
    workflow: String,
    target_ref: String,
    revision: String,
    catalog: Option<PathBuf>,
    runners: Vec<String>,
    preferred_order: Vec<String>,
    requirements: JobRequirements,
    provider: String,
    agent: String,
    initiator: String,
    grant_id: Option<String>,
    list_money: Option<u64>,
    minutes: Option<u64>,
    quota_minutes: Option<u64>,
    store: Option<PathBuf>,
}

struct FollowArgs {
    id: String,
    profile: String,
    account: String,
    base_sha: String,
    workflow_digest: String,
    required_checks: Vec<String>,
    reporter: String,
    reporter_trust: ReporterTrust,
    max_polls: usize,
    price_per_min: Option<u64>,
    actual_money: Option<u64>,
    net_money: Option<u64>,
    store: Option<PathBuf>,
}

struct CancelArgs {
    profile: String,
    account: String,
    repository: String,
    target_ref: String,
    revision: String,
    grant_id: Option<String>,
    initiator: String,
    agent: Option<String>,
    store: Option<PathBuf>,
}

struct ListArgs {
    repository: String,
    target_ref: Option<String>,
    active_only: bool,
    profile: Option<String>,
    store: Option<PathBuf>,
}

struct GateArgs {
    repository: String,
    instance: String,
    threshold: usize,
    profile: Option<String>,
    store: Option<PathBuf>,
}

enum Command {
    Run(Box<RunArgs>),
    Follow(Box<FollowArgs>),
    CancelSuperseded(CancelArgs),
    List(ListArgs),
    Gate(GateArgs),
}

#[derive(Debug)]
enum CliError {
    Input(String),
    Store(StoreError),
    Dispatch(DispatchError),
}

impl From<StoreError> for CliError {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

impl From<DispatchError> for CliError {
    fn from(value: DispatchError) -> Self {
        Self::Dispatch(value)
    }
}

pub fn run(args: &[String]) -> ExitCode {
    if matches!(args, [flag] if flag == "--help" || flag == "-h") {
        println!("{USAGE}");
        return ExitCode::from(EXIT_OK);
    }
    let Some((subcommand, flags)) = args.split_first() else {
        eprintln!("{USAGE}");
        return ExitCode::from(EXIT_USAGE);
    };
    let json = flags.iter().any(|flag| flag == "--json");
    let (exit, value) = match parse(subcommand, flags) {
        Some(command) => match execute(command) {
            Ok(value) => (EXIT_OK, value),
            Err(err) => format_error(err),
        },
        None => (EXIT_USAGE, json!({ "error": USAGE })),
    };

    if json {
        let label = if exit == EXIT_USAGE {
            "dispatch".to_owned()
        } else {
            format!("dispatch {subcommand}")
        };
        emit_json(&label, exit == EXIT_OK, &value.to_string());
    } else if exit == EXIT_OK {
        println!("{value:#}");
    } else {
        eprintln!("{}", value["error"].as_str().unwrap_or_default());
    }
    ExitCode::from(exit)
}

fn parse(subcommand: &str, flags: &[String]) -> Option<Command> {
    let mut opts = BTreeMap::<&str, &str>::new();
    let mut runners = Vec::new();
    let mut preferred_order = Vec::new();
    let mut tools = Vec::new();
    let mut required_checks = Vec::new();
    let mut json = false;
    let mut needs_secrets = false;
    let mut active_only = false;

    let mut iter = flags.iter().map(String::as_str);
    while let Some(flag) = iter.next() {
        match flag {
            "--json" if !json => json = true,
            "--needs-secrets" if subcommand == "run" && !needs_secrets => needs_secrets = true,
            "--active" if subcommand == "list" && !active_only => active_only = true,
            _ => {
                let key = flag.strip_prefix("--")?;
                let value = iter
                    .next()
                    .filter(|value| !value.is_empty() && !value.starts_with("--"))?;
                match (subcommand, key) {
                    ("run", "runner") => runners.push(value.to_owned()),
                    ("run", "prefer") => preferred_order.push(value.to_owned()),
                    ("run", "tool") => tools.push(value.to_owned()),
                    ("follow", "required-check") => required_checks.push(value.to_owned()),
                    _ => {
                        if opts.insert(key, value).is_some() {
                            return None;
                        }
                    }
                }
            }
        }
    }

    let store = opts.remove("store").map(PathBuf::from);
    let command = match subcommand {
        "run" => {
            let trust_class = match opts.remove("trust") {
                None => TrustClass::Untrusted,
                Some(raw) => parse_trust_class(raw)?,
            };
            let network = match opts.remove("network") {
                None => Network::Limited,
                Some(raw) => parse_network(raw)?,
            };
            Command::Run(Box::new(RunArgs {
                id: opts.remove("id")?.to_owned(),
                profile: opts.remove("profile")?.to_owned(),
                account: opts.remove("account")?.to_owned(),
                repository: opts.remove("repository")?.to_owned(),
                workflow: opts
                    .remove("workflow")
                    .unwrap_or(DEFAULT_WORKFLOW)
                    .to_owned(),
                target_ref: opts.remove("ref")?.to_owned(),
                revision: opts.remove("revision")?.to_owned(),
                catalog: opts.remove("catalog").map(PathBuf::from),
                runners,
                preferred_order,
                requirements: JobRequirements {
                    platform: opts.remove("platform").unwrap_or("linux").to_owned(),
                    arch: opts.remove("arch").unwrap_or("x64").to_owned(),
                    required_tools: tools,
                    trust_class,
                    network,
                    needs_secrets,
                    region: opts.remove("region").map(str::to_owned),
                    licence: opts.remove("licence").map(str::to_owned),
                },
                provider: opts
                    .remove("provider")
                    .unwrap_or(DEFAULT_PROVIDER)
                    .to_owned(),
                agent: opts.remove("agent").unwrap_or(DEFAULT_AGENT).to_owned(),
                initiator: opts
                    .remove("initiator")
                    .unwrap_or(DEFAULT_INITIATOR)
                    .to_owned(),
                grant_id: opts.remove("grant").map(str::to_owned),
                list_money: parse_opt_u64(&mut opts, "money")?,
                minutes: parse_opt_u64(&mut opts, "minutes")?,
                quota_minutes: parse_opt_u64(&mut opts, "quota-minutes")?,
                store,
            }))
        }
        "follow" => {
            let reporter_trust = match opts.remove("reporter-trust") {
                None => ReporterTrust::Trusted,
                Some("trusted") => ReporterTrust::Trusted,
                Some("untrusted") => ReporterTrust::Untrusted,
                Some("unknown") => ReporterTrust::Unknown,
                Some(_) => return None,
            };
            let max_polls = match opts.remove("max-polls") {
                None => DEFAULT_MAX_POLLS,
                Some(raw) => raw.parse::<usize>().ok().filter(|n| *n > 0)?,
            };
            Command::Follow(Box::new(FollowArgs {
                id: opts.remove("id")?.to_owned(),
                profile: opts.remove("profile")?.to_owned(),
                account: opts.remove("account")?.to_owned(),
                base_sha: opts.remove("base-sha")?.to_owned(),
                workflow_digest: opts.remove("workflow-digest")?.to_owned(),
                required_checks,
                reporter: opts
                    .remove("reporter")
                    .unwrap_or(GITHUB_ACTIONS_REPORTER)
                    .to_owned(),
                reporter_trust,
                max_polls,
                price_per_min: parse_opt_u64(&mut opts, "price-per-min")?,
                actual_money: parse_opt_u64(&mut opts, "actual-money")?,
                net_money: parse_opt_u64(&mut opts, "net-money")?,
                store,
            }))
        }
        "cancel-superseded" => Command::CancelSuperseded(CancelArgs {
            profile: opts.remove("profile")?.to_owned(),
            account: opts.remove("account")?.to_owned(),
            repository: opts.remove("repository")?.to_owned(),
            target_ref: opts.remove("ref")?.to_owned(),
            revision: opts.remove("revision")?.to_owned(),
            grant_id: opts.remove("grant").map(str::to_owned),
            initiator: opts
                .remove("initiator")
                .unwrap_or(DEFAULT_INITIATOR)
                .to_owned(),
            agent: opts.remove("agent").map(str::to_owned),
            store,
        }),
        "list" => Command::List(ListArgs {
            repository: opts.remove("repository")?.to_owned(),
            target_ref: opts.remove("ref").map(str::to_owned),
            active_only,
            profile: opts.remove("profile").map(str::to_owned),
            store,
        }),
        "gate" => {
            let threshold = match opts.remove("threshold") {
                None => DEFAULT_GATE_THRESHOLD,
                Some(raw) => raw.parse::<usize>().ok().filter(|n| *n > 0)?,
            };
            Command::Gate(GateArgs {
                repository: opts.remove("repository")?.to_owned(),
                instance: opts
                    .remove("instance")
                    .unwrap_or(DEFAULT_INSTANCE)
                    .to_owned(),
                threshold,
                profile: opts.remove("profile").map(str::to_owned),
                store,
            })
        }
        _ => return None,
    };

    opts.is_empty().then_some(command)
}

fn parse_opt_u64(opts: &mut BTreeMap<&str, &str>, flag: &str) -> Option<Option<u64>> {
    match opts.remove(flag) {
        Some(value) => Some(Some(value.parse().ok()?)),
        None => Some(None),
    }
}

fn parse_trust_class(raw: &str) -> Option<TrustClass> {
    match raw {
        "untrusted" => Some(TrustClass::Untrusted),
        "trusted" => Some(TrustClass::Trusted),
        "protected" => Some(TrustClass::Protected),
        _ => None,
    }
}

fn parse_network(raw: &str) -> Option<Network> {
    match raw {
        "offline" => Some(Network::Offline),
        "limited" => Some(Network::Limited),
        "internet" => Some(Network::Internet),
        _ => None,
    }
}

fn profile_root() -> PathBuf {
    std::env::var_os("SUP_DATA_DIR").map_or_else(|| PathBuf::from(".supremal"), PathBuf::from)
}

fn build_transport(
    profile_name: &str,
    account_str: &str,
) -> Result<(Profile, AccountId, GhCliActionsTransport), CliError> {
    let profile = Profile::new(&profile_root(), profile_name)?;
    let account = AccountId::parse(account_str).ok_or_else(|| {
        CliError::Input("expected --account in provider:instance:permanent-user-id form".into())
    })?;
    let gh =
        GhCliTransport::new(profile.clone(), account.clone()).map_err(DispatchError::Transport)?;
    Ok((profile, account, GhCliActionsTransport::new(gh)))
}

fn resolve_readonly_store_path(
    profile_name: Option<&str>,
    explicit_store: Option<&Path>,
) -> Result<PathBuf, CliError> {
    if let Some(store) = explicit_store {
        return Ok(store.to_path_buf());
    }
    if let Some(name) = profile_name {
        let profile = Profile::new(&profile_root(), name)?;
        return Ok(profile.database());
    }
    Ok(SqliteStore::configured_path().unwrap_or_else(|| PathBuf::from(DEFAULT_STORE_PATH)))
}

#[expect(
    clippy::disallowed_methods,
    reason = "Wall clock adapter for live CLI dispatch, follow, and budget timestamps"
)]
fn now_ms() -> Result<i64, StoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .ok_or_else(|| StoreError::InvalidInput("system time is out of range".into()))
}

fn execute(command: Command) -> Result<Value, CliError> {
    match command {
        Command::Run(args) => {
            let (profile, _account, transport) = build_transport(&args.profile, &args.account)?;
            let store_path = args.store.clone().unwrap_or_else(|| profile.database());
            execute_run(&args, &store_path, &transport, now_ms)
        }
        Command::Follow(args) => {
            let (profile, _account, transport) = build_transport(&args.profile, &args.account)?;
            let store_path = args.store.clone().unwrap_or_else(|| profile.database());
            execute_follow(&args, &store_path, &transport, now_ms)
        }
        Command::CancelSuperseded(args) => {
            let (profile, _account, transport) = build_transport(&args.profile, &args.account)?;
            let store_path = args.store.clone().unwrap_or_else(|| profile.database());
            execute_cancel_superseded(&args, &store_path, &transport, now_ms)
        }
        Command::List(args) => {
            let store_path =
                resolve_readonly_store_path(args.profile.as_deref(), args.store.as_deref())?;
            execute_list(&args, &store_path)
        }
        Command::Gate(args) => {
            let store_path =
                resolve_readonly_store_path(args.profile.as_deref(), args.store.as_deref())?;
            execute_gate(&args, &store_path)
        }
    }
}

fn execute_run<T: GitHubActionsTransport>(
    args: &RunArgs,
    store_path: &Path,
    transport: &T,
    clock: impl Fn() -> Result<i64, StoreError>,
) -> Result<Value, CliError> {
    let destinations = load_destinations(args)?;
    let now = clock()?;

    let budget_job = {
        let mut budget_store = BudgetStore::open(store_path)?;
        match budget_store.status(&args.id)? {
            None => {
                let job = budget_store.reserve(
                    JobRequest {
                        id: &args.id,
                        repository: &args.repository,
                        provider: &args.provider,
                        agent: &args.agent,
                        account: transport.account(),
                        list_money: args.list_money,
                        minutes: args.minutes,
                        quota_minutes: args.quota_minutes,
                    },
                    &clock,
                )?;
                if job.state == JobState::PendingApproval {
                    return Ok(pending_dispatch_json(&args.id, job));
                }
                job
            }
            Some(existing) => match existing.state {
                JobState::PendingApproval => {
                    return Ok(pending_dispatch_json(&args.id, existing));
                }
                JobState::Denied => {
                    return Err(CliError::Input(format!(
                        "budget job {} was denied and cannot be dispatched",
                        args.id
                    )));
                }
                JobState::Canceled => {
                    return Err(CliError::Input(format!(
                        "budget job {} was canceled and cannot be dispatched",
                        args.id
                    )));
                }
                JobState::Reserved => {
                    if existing.repository != args.repository
                        || existing.account != transport.account()
                    {
                        return Err(CliError::Input(
                            "existing budget reservation belongs to a different repository or account"
                                .into(),
                        ));
                    }
                    existing
                }
                JobState::Settled => {
                    // Allow idempotent replay only if the action is already confirmed.
                    existing
                }
            },
        }
    };

    let mut store = SqliteStore::open(store_path)?;
    if budget_job.state == JobState::Settled {
        let confirmed = store
            .get_action(&args.id)?
            .and_then(|act| ActionState::parse(&act.state))
            == Some(ActionState::Confirmed);
        if !confirmed {
            return Err(CliError::Input(format!(
                "budget job {} is already settled without a confirmed dispatch",
                args.id
            )));
        }
    }

    let request = WorkflowDispatchRequest {
        action_id: args.id.clone(),
        repository: args.repository.clone(),
        workflow: args.workflow.clone(),
        target_ref: args.target_ref.clone(),
        expected_revision: args.revision.clone(),
        requirements: args.requirements.clone(),
        destinations,
        preferred_order: args.preferred_order.clone(),
        actors: ActionActors {
            initiator: args.initiator.clone(),
            agent: Some(args.agent.clone()),
            executor: DEFAULT_AGENT.to_owned(),
            account: transport.account().to_owned(),
        },
        grant_id: args.grant_id.clone(),
        now_ms: now,
        policy_allowed: true,
    };

    let mut dispatcher = GitHubActionsDispatcher::new(&mut store, transport);
    let outcome = dispatcher.dispatch(&request)?;
    Ok(dispatch_outcome_json(outcome, budget_job))
}

fn execute_follow<T: GitHubActionsTransport>(
    args: &FollowArgs,
    store_path: &Path,
    transport: &T,
    clock: impl Fn() -> Result<i64, StoreError>,
) -> Result<Value, CliError> {
    let now = clock()?;
    let policy = EvidenceBindingPolicy {
        workflow_digest: args.workflow_digest.clone(),
        base_sha: args.base_sha.clone(),
        reporter: args.reporter.clone(),
        reporter_trust: args.reporter_trust,
        required_checks: args.required_checks.clone(),
    };

    let outcome = {
        let mut store = SqliteStore::open(store_path)?;
        let mut dispatcher = GitHubActionsDispatcher::new(&mut store, transport);
        dispatcher.follow_and_bind(&args.id, &policy, args.max_polls, now)?
    };

    let settled_budget = {
        let mut budget_store = BudgetStore::open(store_path)?;
        match budget_store.status(&args.id)? {
            Some(job) if job.state == JobState::Reserved => {
                let actual_money = compute_actual_money(args, &job, outcome.minutes_used);
                let net_money = match args.net_money {
                    Some(net) => net,
                    None => {
                        let available_credit = budget_store
                            .credit(&job.provider, &job.account)?
                            .filter(|c| c.expires_at_ms > now)
                            .map_or(0, |c| c.balance);
                        actual_money.saturating_sub(available_credit)
                    }
                };
                let settled = budget_store.settle(
                    &args.id,
                    Cost {
                        money: actual_money,
                        minutes: outcome.minutes_used,
                    },
                    net_money,
                )?;
                Some(settled)
            }
            Some(job) if job.state == JobState::Settled => Some(job),
            _ => None,
        }
    };

    Ok(follow_outcome_json(outcome, settled_budget))
}

fn compute_actual_money(args: &FollowArgs, job: &Job, minutes_used: u64) -> u64 {
    if let Some(money) = args.actual_money {
        return money;
    }
    if let Some(rate) = args.price_per_min {
        return rate.saturating_mul(minutes_used);
    }
    if let (Some(est_money), Some(est_minutes)) = (job.estimate.list_money, job.estimate.minutes)
        && est_minutes > 0
    {
        let proportional = u128::from(est_money).saturating_mul(u128::from(minutes_used))
            / u128::from(est_minutes);
        return u64::try_from(proportional).unwrap_or(u64::MAX);
    }
    0
}

fn execute_cancel_superseded<T: GitHubActionsTransport>(
    args: &CancelArgs,
    store_path: &Path,
    transport: &T,
    clock: impl Fn() -> Result<i64, StoreError>,
) -> Result<Value, CliError> {
    let now = clock()?;
    let actors = ActionActors {
        initiator: args.initiator.clone(),
        agent: args.agent.clone(),
        executor: DEFAULT_AGENT.to_owned(),
        account: transport.account().to_owned(),
    };
    let mut store = SqliteStore::open(store_path)?;
    let mut dispatcher = GitHubActionsDispatcher::new(&mut store, transport);
    let outcomes = dispatcher.cancel_superseded(
        &args.repository,
        &args.target_ref,
        &args.revision,
        &actors,
        args.grant_id.as_deref(),
        now,
    )?;
    Ok(cancel_outcomes_json(args, outcomes))
}

fn execute_list(args: &ListArgs, store_path: &Path) -> Result<Value, CliError> {
    let runs = if store_path.exists() {
        let store = SqliteStore::open_readonly(store_path)?;
        if args.active_only {
            if let Some(ref target_ref) = args.target_ref {
                store.list_active_dispatched_runs(&args.repository, target_ref)?
            } else {
                store
                    .list_dispatched_runs(&args.repository)?
                    .into_iter()
                    .filter(|r| is_active_status(&r.status))
                    .collect()
            }
        } else {
            let mut all = store.list_dispatched_runs(&args.repository)?;
            if let Some(ref target_ref) = args.target_ref {
                all.retain(|r| &r.target_ref == target_ref);
            }
            all
        }
    } else {
        Vec::new()
    };

    let runs_json: Vec<Value> = runs.iter().map(dispatched_run_json).collect();
    Ok(json!({
        "repository": redact_secrets(&args.repository),
        "count": runs_json.len(),
        "runs": runs_json,
    }))
}

fn execute_gate(args: &GateArgs, store_path: &Path) -> Result<Value, CliError> {
    let (runs, ci_results) = if store_path.exists() {
        let store = SqliteStore::open_readonly(store_path)?;
        let runs = store.list_dispatched_runs(&args.repository)?;
        let ci_results = store.list_ci_results(CiScope {
            provider: "github",
            instance: &args.instance,
            repository: &args.repository,
        })?;
        (runs, ci_results)
    } else {
        (Vec::new(), Vec::new())
    };

    let trusted_complete_results: Vec<&CiResult> = ci_results
        .iter()
        .filter(|result| is_complete_trusted_result(result))
        .collect();
    let incomplete_ci_results = ci_results.len() - trusted_complete_results.len();

    let mut completed_runs = 0usize;
    let mut active_runs = 0usize;
    let mut cancelled_runs = 0usize;
    let mut unconfirmed_runs = 0usize;
    let mut lost_runs = 0usize;
    let mut completed_with_evidence = 0usize;
    let mut completed_without_evidence = 0usize;
    let mut runner_verified_runs = 0usize;
    let mut runner_unverified_runs = 0usize;
    let mut verified_jobs = 0usize;
    let mut total_duration_secs = 0u64;
    let mut total_minutes_used = 0u64;

    for run in &runs {
        total_duration_secs = total_duration_secs.saturating_add(run.duration_secs);
        total_minutes_used = total_minutes_used.saturating_add(run.minutes_used);

        match run.status.as_str() {
            "completed" => {
                completed_runs += 1;
                let has_evidence = trusted_complete_results
                    .iter()
                    .any(|res| res.binding.commit.as_deref() == Some(run.head_sha.as_str()));
                let runner_ok = trusted_complete_results.iter().any(|res| {
                    res.binding.commit.as_deref() == Some(run.head_sha.as_str())
                        && res.binding.environment.as_deref() == Some(run.runner_label.as_str())
                });
                if has_evidence {
                    completed_with_evidence += 1;
                } else {
                    completed_without_evidence += 1;
                }
                if runner_ok {
                    runner_verified_runs += 1;
                } else {
                    runner_unverified_runs += 1;
                }
                if run.github_run_id.is_none() || !has_evidence {
                    lost_runs += 1;
                } else if runner_ok {
                    verified_jobs += 1;
                }
            }
            "cancelled" | "superseded" => {
                cancelled_runs += 1;
            }
            "unconfirmed" => {
                unconfirmed_runs += 1;
                lost_runs += 1;
            }
            "failed" => {
                lost_runs += 1;
            }
            _ => {
                active_runs += 1;
                if run.github_run_id.is_none() {
                    lost_runs += 1;
                }
            }
        }
    }

    let remaining_jobs = args.threshold.saturating_sub(verified_jobs);
    let gate_passed = verified_jobs >= args.threshold
        && lost_runs == 0
        && unconfirmed_runs == 0
        && incomplete_ci_results == 0
        && runner_unverified_runs == 0;

    Ok(json!({
        "repository": redact_secrets(&args.repository),
        "instance": redact_secrets(&args.instance),
        "target_jobs": args.threshold,
        "total_runs": runs.len(),
        "completed_runs": completed_runs,
        "active_runs": active_runs,
        "cancelled_runs": cancelled_runs,
        "unconfirmed_runs": unconfirmed_runs,
        "lost_runs": lost_runs,
        "bound_ci_results": ci_results.len(),
        "trusted_bound_ci_results": trusted_complete_results.len(),
        "incomplete_ci_results": incomplete_ci_results,
        "completed_with_evidence": completed_with_evidence,
        "completed_without_evidence": completed_without_evidence,
        "runner_verified_runs": runner_verified_runs,
        "runner_unverified_runs": runner_unverified_runs,
        "verified_jobs": verified_jobs,
        "remaining_jobs": remaining_jobs,
        "total_duration_secs": total_duration_secs,
        "total_minutes_used": total_minutes_used,
        "gate_passed": gate_passed,
    }))
}

fn is_active_status(status: &str) -> bool {
    !matches!(status, "completed" | "cancelled" | "failed" | "superseded")
}

fn is_complete_trusted_result(result: &CiResult) -> bool {
    result.reporter_trust == ReporterTrust::Trusted
        && result.binding.tree.is_some()
        && result.binding.commit.is_some()
        && result.binding.check.is_some()
        && result.binding.workflow_digest.is_some()
        && result.binding.environment.is_some()
        && result.binding.reporter.is_some()
}

fn load_destinations(args: &RunArgs) -> Result<Vec<RunnerDestination>, CliError> {
    if let Some(ref catalog_path) = args.catalog {
        let content = fs::read_to_string(catalog_path).map_err(|err| {
            CliError::Input(format!(
                "could not read runner catalog {}: {err}",
                catalog_path.display()
            ))
        })?;
        let parsed: Value = serde_json::from_str(&content)
            .map_err(|err| CliError::Input(format!("invalid runner catalog JSON: {err}")))?;
        let items = parsed
            .as_array()
            .ok_or_else(|| CliError::Input("runner catalog must be a JSON array".into()))?;
        let mut destinations = Vec::with_capacity(items.len());
        for item in items {
            destinations.push(parse_runner_destination(item)?);
        }
        return Ok(destinations);
    }

    if !args.runners.is_empty() {
        return Ok(args
            .runners
            .iter()
            .map(|label| RunnerDestination {
                destination: Destination {
                    id: label.clone(),
                    platform: args.requirements.platform.clone(),
                    arch: args.requirements.arch.clone(),
                    tools: args.requirements.required_tools.clone(),
                    trust_class: args.requirements.trust_class,
                    network: args.requirements.network,
                    secrets_allowed: args.requirements.needs_secrets,
                    region: args
                        .requirements
                        .region
                        .clone()
                        .unwrap_or_else(|| "github-hosted".into()),
                    licence: args
                        .requirements
                        .licence
                        .clone()
                        .unwrap_or_else(|| "github-actions".into()),
                    capacity: 4,
                    startup_secs: 5,
                    artifact_transfer_secs: 1,
                    speed_factor_bps: NonZeroU32::new(10_000).expect("positive speed"),
                    reliability_bps: 9_900,
                    price_per_min_micro_usd: 0,
                    artifact_transfer_micro_usd: 0,
                },
                runner_label: label.clone(),
            })
            .collect());
    }

    Ok(default_runner_catalog())
}

fn parse_runner_destination(value: &Value) -> Result<RunnerDestination, CliError> {
    let id = value["id"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| CliError::Input("catalog destination is missing string field 'id'".into()))?
        .to_owned();
    let runner_label = value["runner_label"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&id)
        .to_owned();
    let platform = value["platform"].as_str().unwrap_or("linux").to_owned();
    let arch = value["arch"].as_str().unwrap_or("x64").to_owned();
    let tools = value["tools"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let trust_class = match value["trust_class"].as_str() {
        None => TrustClass::Untrusted,
        Some(raw) => parse_trust_class(raw)
            .ok_or_else(|| CliError::Input(format!("invalid trust_class '{raw}' in catalog")))?,
    };
    let network = match value["network"].as_str() {
        None => Network::Limited,
        Some(raw) => parse_network(raw)
            .ok_or_else(|| CliError::Input(format!("invalid network '{raw}' in catalog")))?,
    };
    let secrets_allowed = value["secrets_allowed"].as_bool().unwrap_or(false);
    let region = value["region"]
        .as_str()
        .unwrap_or("github-hosted")
        .to_owned();
    let licence = value["licence"]
        .as_str()
        .unwrap_or("github-actions")
        .to_owned();
    let capacity = usize::try_from(value["capacity"].as_u64().unwrap_or(1))
        .map_err(|_| CliError::Input("catalog capacity out of range".into()))?;
    let startup_secs = value["startup_secs"].as_u64().unwrap_or(5);
    let artifact_transfer_secs = value["artifact_transfer_secs"].as_u64().unwrap_or(1);
    let speed_raw = u32::try_from(value["speed_factor_bps"].as_u64().unwrap_or(10_000))
        .ok()
        .and_then(NonZeroU32::new)
        .ok_or_else(|| CliError::Input("catalog speed_factor_bps must be positive".into()))?;
    let reliability_bps = u16::try_from(value["reliability_bps"].as_u64().unwrap_or(9_900))
        .map_err(|_| CliError::Input("catalog reliability_bps out of range".into()))?;
    let price_per_min_micro_usd = value["price_per_min_micro_usd"].as_u64().unwrap_or(0);
    let artifact_transfer_micro_usd = value["artifact_transfer_micro_usd"].as_u64().unwrap_or(0);

    Ok(RunnerDestination {
        destination: Destination {
            id,
            platform,
            arch,
            tools,
            trust_class,
            network,
            secrets_allowed,
            region,
            licence,
            capacity,
            startup_secs,
            artifact_transfer_secs,
            speed_factor_bps: speed_raw,
            reliability_bps,
            price_per_min_micro_usd,
            artifact_transfer_micro_usd,
        },
        runner_label,
    })
}

fn default_runner_catalog() -> Vec<RunnerDestination> {
    [
        (
            "github-linux-x64",
            "ubuntu-latest",
            "linux",
            "x64",
            20,
            6_000,
        ),
        (
            "github-windows-x64",
            "windows-latest",
            "windows",
            "x64",
            10,
            10_000,
        ),
        (
            "github-macos-arm64",
            "macos-latest",
            "macos",
            "arm64",
            5,
            62_000,
        ),
    ]
    .into_iter()
    .map(
        |(id, label, platform, arch, capacity, price)| RunnerDestination {
            destination: Destination {
                id: id.into(),
                platform: platform.into(),
                arch: arch.into(),
                tools: ["git", "gitleaks", "python"].map(String::from).into(),
                trust_class: TrustClass::Untrusted,
                network: Network::Limited,
                secrets_allowed: false,
                region: "github-hosted".into(),
                licence: "github-actions".into(),
                capacity,
                startup_secs: 5,
                artifact_transfer_secs: 1,
                speed_factor_bps: NonZeroU32::new(10_000).expect("positive speed"),
                reliability_bps: 9_900,
                price_per_min_micro_usd: price,
                artifact_transfer_micro_usd: 0,
            },
            runner_label: label.into(),
        },
    )
    .collect()
}

fn pending_dispatch_json(dispatch_id: &str, job: Job) -> Value {
    json!({
        "dispatched": false,
        "status": "pending_approval",
        "dispatch_id": redact_secrets(dispatch_id),
        "budget": job_json(job),
    })
}

fn dispatch_outcome_json(outcome: DispatchOutcome, budget_job: Job) -> Value {
    json!({
        "dispatched": true,
        "status": redact_secrets(&outcome.record.status),
        "dispatch_id": redact_secrets(&outcome.record.id),
        "action_state": redact_secrets(&outcome.action.state),
        "run_id": outcome.run_id,
        "chosen": {
            "destination_id": redact_secrets(&outcome.chosen.destination_id),
            "runner_label": redact_secrets(&outcome.chosen.runner_label),
            "reliability_bps": outcome.chosen.reliability_bps,
            "price_per_min_micro_usd": outcome.chosen.price_per_min_micro_usd,
        },
        "skipped_unavailable": outcome
            .skipped_unavailable
            .iter()
            .map(|id| redact_secrets(id))
            .collect::<Vec<_>>(),
        "rejected": rejected_json(&outcome.rejected),
        "record": dispatched_run_json(&outcome.record),
        "budget": job_json(budget_job),
    })
}

fn follow_outcome_json(outcome: FollowedRunOutcome, settled_budget: Option<Job>) -> Value {
    json!({
        "dispatch_id": redact_secrets(&outcome.record.id),
        "run_id": outcome.run.id,
        "status": redact_secrets(&outcome.record.status),
        "conclusion": outcome.record.conclusion.as_deref().map(redact_secrets),
        "runner_verified": outcome.runner_verified,
        "required_checks": {
            "unchanged": outcome.required_checks.unchanged,
            "missing": outcome
                .required_checks
                .missing
                .iter()
                .map(|c| redact_secrets(c))
                .collect::<Vec<_>>(),
        },
        "bound_results_count": outcome.bound_results.len(),
        "duration_secs": outcome.duration_secs,
        "minutes_used": outcome.minutes_used,
        "record": dispatched_run_json(&outcome.record),
        "budget": settled_budget.map(job_json),
    })
}

fn cancel_outcomes_json(args: &CancelArgs, outcomes: Vec<CancelledRunOutcome>) -> Value {
    let items: Vec<Value> = outcomes
        .into_iter()
        .map(|item| {
            json!({
                "run_id": item.run_id,
                "action_id": redact_secrets(&item.action.id),
                "action_state": redact_secrets(&item.action.state),
                "duration_secs": item.duration_secs,
                "minutes_used": item.minutes_used,
            })
        })
        .collect();
    json!({
        "repository": redact_secrets(&args.repository),
        "target_ref": redact_secrets(&args.target_ref),
        "current_revision": redact_secrets(&args.revision),
        "cancelled_count": items.len(),
        "cancelled": items,
    })
}

fn dispatched_run_json(record: &DispatchedRunRecord) -> Value {
    json!({
        "id": redact_secrets(&record.id),
        "idempotency_key": redact_secrets(&record.idempotency_key),
        "repository": redact_secrets(&record.repository),
        "workflow": redact_secrets(&record.workflow),
        "target_ref": redact_secrets(&record.target_ref),
        "head_sha": redact_secrets(&record.head_sha),
        "runner_label": redact_secrets(&record.runner_label),
        "destination_id": redact_secrets(&record.destination_id),
        "github_run_id": record.github_run_id,
        "status": redact_secrets(&record.status),
        "conclusion": record.conclusion.as_deref().map(redact_secrets),
        "superseded_by": record.superseded_by.as_deref().map(redact_secrets),
        "duration_secs": record.duration_secs,
        "minutes_used": record.minutes_used,
        "created_at_ms": record.created_at_ms,
        "updated_at_ms": record.updated_at_ms,
    })
}

fn rejected_json(rejected: &[RejectedDestination]) -> Vec<Value> {
    rejected
        .iter()
        .map(|entry| {
            json!({
                "destination_id": redact_secrets(&entry.destination_id),
                "reasons": entry
                    .reasons
                    .iter()
                    .map(|r| redact_secrets(&r.explanation()))
                    .collect::<Vec<_>>(),
            })
        })
        .collect()
}

fn format_error(err: CliError) -> (u8, Value) {
    match err {
        CliError::Input(msg) => (EXIT_FAILED, json!({ "error": redact_secrets(&msg) })),
        CliError::Store(err) => (
            if matches!(err, StoreError::InvalidInput(_)) {
                EXIT_FAILED
            } else {
                EXIT_UNREADABLE
            },
            json!({ "error": redact_secrets(&err.to_string()) }),
        ),
        CliError::Dispatch(err) => match err {
            DispatchError::InvalidInput(msg) => {
                (EXIT_FAILED, json!({ "error": redact_secrets(&msg) }))
            }
            DispatchError::NoEligibleDestination { rejected } => (
                EXIT_FAILED,
                json!({
                    "error": "no eligible destination satisfies hard limits",
                    "rejected": rejected_json(&rejected),
                }),
            ),
            DispatchError::AllEligibleUnavailable {
                attempted,
                rejected,
            } => (
                EXIT_FAILED,
                json!({
                    "error": "all eligible destinations are currently unavailable",
                    "attempted": attempted.iter().map(|s| redact_secrets(s)).collect::<Vec<_>>(),
                    "rejected": rejected_json(&rejected),
                }),
            ),
            DispatchError::Action(err) => (
                EXIT_FAILED,
                json!({ "error": redact_secrets(&err.to_string()) }),
            ),
            DispatchError::Transport(err) => (
                EXIT_FAILED,
                json!({ "error": redact_secrets(&err.to_string()) }),
            ),
            DispatchError::Store(err) => (
                if matches!(err, StoreError::InvalidInput(_)) {
                    EXIT_FAILED
                } else {
                    EXIT_UNREADABLE
                },
                json!({ "error": redact_secrets(&err.to_string()) }),
            ),
            DispatchError::RunNotCompleted { run_id, status } => (
                EXIT_INCOMPLETE,
                json!({
                    "error": format!(
                        "workflow run {run_id} has not completed (status: {})",
                        redact_secrets(&status)
                    ),
                    "run_id": run_id,
                    "status": redact_secrets(&status),
                }),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use forge_connect::TransportError;
    use forge_connect::action::Dispatch;
    use forge_connect::ci_evidence::CommitObject;
    use forge_connect::github_actions::{WorkflowJobSummary, WorkflowRunSummary};
    use forge_core::action::{ActionClass, ActionKind};
    use forge_core::budget::{Credit, DAY_MS, Limits, Period, Scope};
    use forge_store::GrantRecord;

    use super::*;

    const REPO: &str = "Ordinality-Labs/ordinality";
    const REF: &str = "refs/heads/feat";
    const HEAD_SHA: &str = "1111111111111111111111111111111111111111";
    const NEW_SHA: &str = "2222222222222222222222222222222222222222";
    const BASE_SHA: &str = "3333333333333333333333333333333333333333";
    const TREE_SHA: &str = "4444444444444444444444444444444444444444";
    const DIGEST: &str = "sha256:abcdef0123456789";
    const ACCOUNT: &str = "github:github.com:42";
    const NOW: i64 = DAY_MS + 10_000;

    struct FakeTransport {
        head_sha: Mutex<String>,
        dispatched: Mutex<Vec<(String, String, String)>>,
        cancelled: Mutex<Vec<u64>>,
        runs: Mutex<HashMap<u64, WorkflowRunSummary>>,
        jobs: Mutex<HashMap<u64, Vec<WorkflowJobSummary>>>,
        next_run_id: Mutex<u64>,
    }

    impl FakeTransport {
        fn new() -> Self {
            Self {
                head_sha: Mutex::new(HEAD_SHA.to_owned()),
                dispatched: Mutex::new(Vec::new()),
                cancelled: Mutex::new(Vec::new()),
                runs: Mutex::new(HashMap::new()),
                jobs: Mutex::new(HashMap::new()),
                next_run_id: Mutex::new(9001),
            }
        }
    }

    impl GitHubActionsTransport for FakeTransport {
        fn account(&self) -> &str {
            ACCOUNT
        }

        fn instance(&self) -> &str {
            DEFAULT_INSTANCE
        }

        fn read_ref_sha(&self, _repo: &str, _git_ref: &str) -> Result<String, TransportError> {
            Ok(self.head_sha.lock().unwrap().clone())
        }

        fn dispatch_workflow(
            &self,
            _repo: &str,
            workflow: &str,
            git_ref: &str,
            runner_input: &str,
            dispatch: Dispatch<'_>,
        ) -> Result<Option<u64>, TransportError> {
            dispatch.start(|| {
                self.dispatched.lock().unwrap().push((
                    workflow.to_owned(),
                    git_ref.to_owned(),
                    runner_input.to_owned(),
                ));
                let mut next = self.next_run_id.lock().unwrap();
                let id = *next;
                *next += 1;
                self.runs.lock().unwrap().insert(
                    id,
                    WorkflowRunSummary {
                        id,
                        event: "workflow_dispatch".into(),
                        head_sha: self.head_sha.lock().unwrap().clone(),
                        status: "in_progress".into(),
                        conclusion: None,
                        run_attempt: 1,
                        created_at_ms: NOW + 10,
                        started_at_ms: Some(NOW + 1_000),
                        updated_at_ms: Some(NOW + 61_000),
                    },
                );
                Ok(Some(id))
            })
        }

        fn list_workflow_runs(
            &self,
            _repo: &str,
            _workflow: &str,
            head_sha: &str,
        ) -> Result<Vec<WorkflowRunSummary>, TransportError> {
            Ok(self
                .runs
                .lock()
                .unwrap()
                .values()
                .filter(|r| r.head_sha == head_sha)
                .cloned()
                .collect())
        }

        fn get_workflow_run(
            &self,
            _repo: &str,
            run_id: u64,
        ) -> Result<WorkflowRunSummary, TransportError> {
            self.runs
                .lock()
                .unwrap()
                .get(&run_id)
                .cloned()
                .ok_or_else(|| TransportError::Failed("unknown run".into()))
        }

        fn list_run_jobs(
            &self,
            _repo: &str,
            run_id: u64,
        ) -> Result<Vec<WorkflowJobSummary>, TransportError> {
            Ok(self
                .jobs
                .lock()
                .unwrap()
                .get(&run_id)
                .cloned()
                .unwrap_or_default())
        }

        fn get_commit_object(
            &self,
            _repo: &str,
            sha: &str,
        ) -> Result<CommitObject, TransportError> {
            Ok(CommitObject {
                oid: sha.to_owned(),
                tree: Some(TREE_SHA.to_owned()),
                parents: vec![BASE_SHA.to_owned()],
            })
        }

        fn cancel_workflow_run(
            &self,
            _repo: &str,
            run_id: u64,
            dispatch: Dispatch<'_>,
        ) -> Result<(), TransportError> {
            dispatch.start(|| {
                self.cancelled.lock().unwrap().push(run_id);
                if let Some(run) = self.runs.lock().unwrap().get_mut(&run_id) {
                    run.status = "completed".into();
                    run.conclusion = Some("cancelled".into());
                    run.updated_at_ms = Some(NOW + 126_000);
                }
                Ok(())
            })
        }
    }

    fn temp_db(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("sup-dispatch-unit-{}-{label}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join("supremal.db")
    }

    fn seed_grant(path: &Path, id: &str, kinds: Vec<ActionKind>) {
        let mut store = SqliteStore::open(path).unwrap();
        let kinds_csv = kinds
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join(",");
        store
            .save_grant(&GrantRecord {
                id: id.into(),
                actor: DEFAULT_AGENT.into(),
                repository: REPO.into(),
                max_class: ActionClass::A1.as_str().into(),
                kinds: kinds_csv,
                expires_at_ms: NOW + 1_000_000,
                rate_limit_count: 100,
                rate_limit_window_ms: 60_000,
                issued_by: "human".into(),
                created_at_ms: NOW,
            })
            .unwrap();
    }

    fn sample_run_args(id: &str, money: Option<u64>, minutes: Option<u64>) -> RunArgs {
        RunArgs {
            id: id.into(),
            profile: "work".into(),
            account: ACCOUNT.into(),
            repository: REPO.into(),
            workflow: DEFAULT_WORKFLOW.into(),
            target_ref: REF.into(),
            revision: HEAD_SHA.into(),
            catalog: None,
            runners: vec!["ord-local".into()],
            preferred_order: vec![],
            requirements: JobRequirements {
                platform: "linux".into(),
                arch: "x64".into(),
                required_tools: vec![],
                trust_class: TrustClass::Untrusted,
                network: Network::Limited,
                needs_secrets: false,
                region: None,
                licence: None,
            },
            provider: DEFAULT_PROVIDER.into(),
            agent: DEFAULT_AGENT.into(),
            initiator: DEFAULT_INITIATOR.into(),
            grant_id: Some("grant-1".into()),
            list_money: money,
            minutes,
            quota_minutes: Some(1_000),
            store: None,
        }
    }

    #[test]
    fn over_budget_pauses_without_dispatch_then_approve_dispatches_and_follow_settles() {
        let db = temp_db("full-lifecycle");
        seed_grant(
            &db,
            "grant-1",
            vec![ActionKind::DispatchJob, ActionKind::CancelJob],
        );

        {
            let mut budget = BudgetStore::open(&db).unwrap();
            budget
                .set_budget(
                    Scope {
                        period: Period::Daily,
                        repository: Some(REPO),
                        provider: None,
                        agent: None,
                    },
                    Limits {
                        money: Some(50),
                        minutes: Some(20),
                    },
                )
                .unwrap();
            budget
                .set_credit(
                    DEFAULT_PROVIDER,
                    ACCOUNT,
                    Credit {
                        balance: 0,
                        expires_at_ms: NOW + 1_000_000,
                    },
                    &[],
                )
                .unwrap();
        }

        let transport = FakeTransport::new();
        let over_args = sample_run_args("disp-over", Some(80), Some(5));
        let paused = execute_run(&over_args, &db, &transport, || Ok(NOW)).unwrap();
        assert_eq!(paused["dispatched"], false);
        assert_eq!(paused["status"], "pending_approval");
        assert!(transport.dispatched.lock().unwrap().is_empty());

        // Approve the pending job and retry dispatch cleanly.
        {
            let mut budget = BudgetStore::open(&db).unwrap();
            let pending = budget
                .list_jobs_by_state(JobState::PendingApproval)
                .unwrap();
            assert_eq!(pending.len(), 1);
            assert_eq!(pending[0].id, "disp-over");
            budget
                .approve("disp-over", Limits::default(), || Ok(NOW))
                .unwrap();
        }

        let dispatched = execute_run(&over_args, &db, &transport, || Ok(NOW + 1)).unwrap();
        assert_eq!(dispatched["dispatched"], true);
        assert_eq!(dispatched["run_id"], 9001);
        assert_eq!(transport.dispatched.lock().unwrap().len(), 1);
        assert_eq!(
            transport.dispatched.lock().unwrap()[0],
            (DEFAULT_WORKFLOW.into(), REF.into(), "ord-local".into())
        );

        // Idempotent replay does not dispatch a second time.
        let replayed = execute_run(&over_args, &db, &transport, || Ok(NOW + 2)).unwrap();
        assert_eq!(replayed["run_id"], 9001);
        assert_eq!(transport.dispatched.lock().unwrap().len(), 1);

        // Complete the run on the fake host and follow it.
        {
            let mut runs = transport.runs.lock().unwrap();
            let run = runs.get_mut(&9001).unwrap();
            run.status = "completed".into();
            run.conclusion = Some("success".into());
        }
        transport.jobs.lock().unwrap().insert(
            9001,
            vec![WorkflowJobSummary {
                id: 101,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("success".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["self-hosted".into(), "ord-local".into()],
                started_at_ms: Some(NOW + 1_000),
                completed_at_ms: Some(NOW + 121_000),
            }],
        );

        let follow_args = FollowArgs {
            id: "disp-over".into(),
            profile: "work".into(),
            account: ACCOUNT.into(),
            base_sha: BASE_SHA.into(),
            workflow_digest: DIGEST.into(),
            required_checks: vec!["check (linux)".into()],
            reporter: GITHUB_ACTIONS_REPORTER.into(),
            reporter_trust: ReporterTrust::Trusted,
            max_polls: 3,
            price_per_min: Some(15),
            actual_money: None,
            net_money: None,
            store: None,
        };
        let followed = execute_follow(&follow_args, &db, &transport, || Ok(NOW + 130_000)).unwrap();
        assert_eq!(followed["runner_verified"], true);
        assert_eq!(followed["required_checks"]["unchanged"], true);
        assert_eq!(followed["bound_results_count"], 1);
        assert_eq!(followed["duration_secs"], 120);
        assert_eq!(followed["minutes_used"], 2);
        assert_eq!(followed["budget"]["state"], "settled");
        assert_eq!(followed["budget"]["actual"]["list_usd_micros"], 30);
        assert_eq!(followed["budget"]["actual"]["minutes"], 2);

        let gate = execute_gate(
            &GateArgs {
                repository: REPO.into(),
                instance: DEFAULT_INSTANCE.into(),
                threshold: 100,
                profile: None,
                store: None,
            },
            &db,
        )
        .unwrap();
        assert_eq!(gate["completed_runs"], 1);
        assert_eq!(gate["lost_runs"], 0);
        assert_eq!(gate["bound_ci_results"], 1);
        assert_eq!(gate["runner_verified_runs"], 1);
        assert_eq!(gate["verified_jobs"], 1);
        assert_eq!(gate["remaining_jobs"], 99);
        assert_eq!(gate["gate_passed"], false);

        let _ = fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn cancel_superseded_cancels_obsolete_active_runs_and_records_minutes() {
        let db = temp_db("cancel-superseded");
        seed_grant(
            &db,
            "grant-1",
            vec![ActionKind::DispatchJob, ActionKind::CancelJob],
        );
        {
            let mut budget = BudgetStore::open(&db).unwrap();
            budget
                .set_budget(
                    Scope {
                        period: Period::Daily,
                        repository: Some(REPO),
                        provider: None,
                        agent: None,
                    },
                    Limits {
                        money: Some(500),
                        minutes: Some(100),
                    },
                )
                .unwrap();
            budget
                .set_credit(
                    DEFAULT_PROVIDER,
                    ACCOUNT,
                    Credit {
                        balance: 0,
                        expires_at_ms: NOW + 1_000_000,
                    },
                    &[],
                )
                .unwrap();
        }

        let transport = FakeTransport::new();
        let run_args = sample_run_args("disp-old", Some(20), Some(5));
        let dispatched = execute_run(&run_args, &db, &transport, || Ok(NOW)).unwrap();
        assert_eq!(dispatched["run_id"], 9001);

        // Advance ref to NEW_SHA and give run 9001 a 125-second job (3 billable minutes).
        *transport.head_sha.lock().unwrap() = NEW_SHA.to_owned();
        transport.jobs.lock().unwrap().insert(
            9001,
            vec![WorkflowJobSummary {
                id: 201,
                name: "check (linux)".into(),
                status: "completed".into(),
                conclusion: Some("cancelled".into()),
                runner_name: Some("ord-local-01".into()),
                labels: vec!["ord-local".into()],
                started_at_ms: Some(NOW + 1_000),
                completed_at_ms: Some(NOW + 126_000),
            }],
        );

        let cancel_args = CancelArgs {
            profile: "work".into(),
            account: ACCOUNT.into(),
            repository: REPO.into(),
            target_ref: REF.into(),
            revision: NEW_SHA.into(),
            grant_id: Some("grant-1".into()),
            initiator: DEFAULT_INITIATOR.into(),
            agent: Some(DEFAULT_AGENT.into()),
            store: None,
        };
        let cancelled =
            execute_cancel_superseded(&cancel_args, &db, &transport, || Ok(NOW + 130_000)).unwrap();
        assert_eq!(cancelled["cancelled_count"], 1);
        assert_eq!(cancelled["cancelled"][0]["run_id"], 9001);
        assert_eq!(cancelled["cancelled"][0]["duration_secs"], 125);
        assert_eq!(cancelled["cancelled"][0]["minutes_used"], 3);
        assert_eq!(*transport.cancelled.lock().unwrap(), vec![9001]);

        let store = SqliteStore::open_readonly(&db).unwrap();
        let rec = store.get_dispatched_run("disp-old").unwrap().unwrap();
        assert_eq!(rec.status, "cancelled");
        assert_eq!(rec.superseded_by.as_deref(), Some(NEW_SHA));
        assert_eq!(rec.duration_secs, 125);
        assert_eq!(rec.minutes_used, 3);

        let _ = fs::remove_dir_all(db.parent().unwrap());
    }

    #[test]
    fn follow_in_progress_run_returns_incomplete_without_settling_budget() {
        let db = temp_db("follow-in-progress");
        seed_grant(&db, "grant-1", vec![ActionKind::DispatchJob]);
        {
            let mut budget = BudgetStore::open(&db).unwrap();
            budget
                .set_budget(
                    Scope {
                        period: Period::Daily,
                        repository: Some(REPO),
                        provider: None,
                        agent: None,
                    },
                    Limits {
                        money: Some(500),
                        minutes: Some(100),
                    },
                )
                .unwrap();
            budget
                .set_credit(
                    DEFAULT_PROVIDER,
                    ACCOUNT,
                    Credit {
                        balance: 0,
                        expires_at_ms: NOW + 1_000_000,
                    },
                    &[],
                )
                .unwrap();
        }

        let transport = FakeTransport::new();
        let run_args = sample_run_args("disp-running", Some(20), Some(5));
        execute_run(&run_args, &db, &transport, || Ok(NOW)).unwrap();

        let follow_args = FollowArgs {
            id: "disp-running".into(),
            profile: "work".into(),
            account: ACCOUNT.into(),
            base_sha: BASE_SHA.into(),
            workflow_digest: DIGEST.into(),
            required_checks: vec!["check (linux)".into()],
            reporter: GITHUB_ACTIONS_REPORTER.into(),
            reporter_trust: ReporterTrust::Trusted,
            max_polls: 2,
            price_per_min: Some(10),
            actual_money: None,
            net_money: None,
            store: None,
        };
        let err = execute_follow(&follow_args, &db, &transport, || Ok(NOW + 5_000)).unwrap_err();
        let (code, payload) = format_error(err);
        assert_eq!(code, EXIT_INCOMPLETE);
        assert_eq!(payload["run_id"], 9001);
        assert_eq!(payload["status"], "in_progress");

        // Budget must still be Reserved, not Settled.
        let budget = BudgetStore::open(&db).unwrap();
        assert_eq!(
            budget.status("disp-running").unwrap().unwrap().state,
            JobState::Reserved
        );

        let _ = fs::remove_dir_all(db.parent().unwrap());
    }
}
