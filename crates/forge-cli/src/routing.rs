use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::num::NonZeroU32;
use std::path::Path;
use std::process::ExitCode;

use flate2::read::MultiGzDecoder;
use forge_core::budget::{Credit, Limits, Period};
use forge_core::routing::{
    BudgetCap, CreditPool, Destination, JobRequirements, Network, RecordedJob,
    RoutingRecommendation, ScenarioTotals, SimulationPolicy, SimulationReport, TrustClass,
    simulate_routing,
};
use serde_json::{Map, Value, json};

use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

const DEFAULT_EVENTS: &str = "fixtures/ordinality-2026-12-28/events.jsonl.gz";
const LINUX: &str = "github-linux-x64";
const WINDOWS: &str = "github-windows-x64";
const MACOS: &str = "github-macos-arm64";
const DEFAULT_TOOLS: [&str; 4] = ["cargo", "git", "gitleaks", "python"];

struct CheckSpec {
    name: &'static str,
    platform: &'static str,
    arch: &'static str,
    tools: &'static [&'static str],
    baseline_destination: &'static str,
}

const REQUIRED_CHECKS: [CheckSpec; 5] = [
    CheckSpec {
        name: "check (linux)",
        platform: "linux",
        arch: "x64",
        tools: &["cargo", "git"],
        baseline_destination: LINUX,
    },
    CheckSpec {
        name: "check (windows)",
        platform: "windows",
        arch: "x64",
        tools: &["cargo", "git"],
        baseline_destination: WINDOWS,
    },
    CheckSpec {
        name: "check (macos apple silicon)",
        platform: "macos",
        arch: "arm64",
        tools: &["cargo", "git"],
        baseline_destination: MACOS,
    },
    CheckSpec {
        name: "Gitleaks secret scan",
        platform: "linux",
        arch: "x64",
        tools: &["git", "gitleaks"],
        baseline_destination: LINUX,
    },
    CheckSpec {
        name: "Privacy & hygiene guard",
        platform: "linux",
        arch: "x64",
        tools: &["git", "python"],
        baseline_destination: LINUX,
    },
];

const LIMITS: &str = "PR runner placement and policy are inferred from check names; commit time substitutes for an unrecorded submission. All 5 required checks are modeled as jobs. Missing PR starts use matching successful batch-check median run time (or elapsed time if unavailable). Default prices are GitHub list rates, not invoices; capacity, startup, transfer, reliability and speed are assumptions. Landing changes model required-check readiness, not merge-queue, review or trunk delays.";

fn usage() -> ExitCode {
    eprintln!("Usage: sup route-sim [--events <path>] [--catalog <path>] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(args: &[String]) -> ExitCode {
    let mut events = None;
    let mut catalog_path = None;
    let mut json = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" if !json => json = true,
            "--events" if events.is_none() => {
                let Some(path) = args.next().filter(|p| !p.is_empty() && !p.starts_with('-'))
                else {
                    return usage();
                };
                events = Some(path.as_str());
            }
            "--catalog" if catalog_path.is_none() => {
                let Some(path) = args.next().filter(|p| !p.is_empty() && !p.starts_with('-'))
                else {
                    return usage();
                };
                catalog_path = Some(path.as_str());
            }
            _ => return usage(),
        }
    }
    let (destinations, policy) = match catalog_path {
        Some(path) => match load_catalog(Path::new(path)) {
            Ok(loaded) => loaded,
            Err(error) => {
                let message = match error.kind() {
                    io::ErrorKind::InvalidData => "invalid runner catalog",
                    _ => "could not read runner catalog",
                };
                if json {
                    emit_json("route-sim", false, &json!({"error": message}).to_string());
                } else {
                    eprintln!("sup route-sim: {message}");
                }
                return ExitCode::from(EXIT_UNREADABLE);
            }
        },
        None => (default_catalog(), SimulationPolicy::default()),
    };
    let path = Path::new(events.unwrap_or(DEFAULT_EVENTS));
    match load(path) {
        Ok(replay) => {
            let report = simulate_routing(&replay.jobs, &destinations, &policy);
            if json {
                emit_json(
                    "route-sim",
                    true,
                    &report_json(&replay, &report).to_string(),
                );
            } else {
                print_report(&replay, &report, !policy.credits.is_empty());
            }
            ExitCode::from(EXIT_OK)
        }
        Err(error) => {
            let message = match error.kind() {
                io::ErrorKind::InvalidData => "invalid recorded events",
                _ => "could not read recorded events",
            };
            if json {
                emit_json("route-sim", false, &json!({"error": message}).to_string());
            } else {
                eprintln!("sup route-sim: {message}");
            }
            ExitCode::from(EXIT_UNREADABLE)
        }
    }
}

fn default_catalog() -> Vec<Destination> {
    // https://docs.github.com/en/billing/reference/actions-runner-pricing
    [
        (LINUX, "linux", "x64", 20, 5, 1, 10_000, 6_000),
        (
            "github-linux-x64-4core",
            "linux",
            "x64",
            5,
            8,
            2,
            15_000,
            12_000,
        ),
        (WINDOWS, "windows", "x64", 10, 10, 2, 10_000, 10_000),
        (MACOS, "macos", "arm64", 5, 10, 2, 10_000, 62_000),
    ]
    .into_iter()
    .map(
        |(id, platform, arch, capacity, startup, transfer, speed, price)| Destination {
            id: id.into(),
            platform: platform.into(),
            arch: arch.into(),
            tools: DEFAULT_TOOLS.map(String::from).into(),
            trust_class: TrustClass::Untrusted,
            network: Network::Limited,
            secrets_allowed: false,
            region: "github-hosted".into(),
            licence: "github-actions".into(),
            capacity,
            startup_secs: startup,
            artifact_transfer_secs: transfer,
            speed_factor_bps: NonZeroU32::new(speed).expect("positive catalog speed"),
            reliability_bps: 9_900,
            price_per_min_micro_usd: Some(price),
            artifact_transfer_micro_usd: 0,
            provider: Some("github".into()),
            account: Some("default".into()),
        },
    )
    .collect()
}

fn invalid_catalog() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid runner catalog")
}

fn required_nonempty_str<'a>(obj: &'a Map<String, Value>, key: &str) -> io::Result<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid_catalog)
}

fn optional_str(obj: &Map<String, Value>, key: &str) -> io::Result<Option<String>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(invalid_catalog()),
    }
}

fn optional_u64(obj: &Map<String, Value>, key: &str) -> io::Result<Option<u64>> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(invalid_catalog),
    }
}

fn optional_bool(obj: &Map<String, Value>, key: &str, default: bool) -> io::Result<bool> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(v) => v.as_bool().ok_or_else(invalid_catalog),
    }
}

fn parse_trust_class(value: Option<&Value>) -> io::Result<TrustClass> {
    match value {
        None | Some(Value::Null) => Ok(TrustClass::Untrusted),
        Some(Value::String(s)) => match s.as_str() {
            "untrusted" => Ok(TrustClass::Untrusted),
            "trusted" => Ok(TrustClass::Trusted),
            "protected" => Ok(TrustClass::Protected),
            _ => Err(invalid_catalog()),
        },
        Some(_) => Err(invalid_catalog()),
    }
}

fn parse_network(value: Option<&Value>) -> io::Result<Network> {
    match value {
        None | Some(Value::Null) => Ok(Network::Limited),
        Some(Value::String(s)) => match s.as_str() {
            "offline" => Ok(Network::Offline),
            "limited" => Ok(Network::Limited),
            "internet" => Ok(Network::Internet),
            _ => Err(invalid_catalog()),
        },
        Some(_) => Err(invalid_catalog()),
    }
}

fn parse_period(value: Option<&Value>) -> io::Result<Period> {
    match value {
        None | Some(Value::Null) => Ok(Period::AllTime),
        Some(Value::String(s)) => match s.as_str() {
            "all_time" => Ok(Period::AllTime),
            "daily" => Ok(Period::Daily),
            _ => Err(invalid_catalog()),
        },
        Some(Value::Number(n)) => n.as_i64().map(Period::Day).ok_or_else(invalid_catalog),
        Some(_) => Err(invalid_catalog()),
    }
}

fn parse_destination(value: &Value) -> io::Result<Destination> {
    let obj = value.as_object().ok_or_else(invalid_catalog)?;
    let id = required_nonempty_str(obj, "id")?.to_owned();
    let platform = required_nonempty_str(obj, "platform")?.to_owned();
    let arch = required_nonempty_str(obj, "arch")?.to_owned();
    let capacity = obj
        .get("capacity")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or_else(invalid_catalog)?;
    let tools = match obj.get("tools") {
        None | Some(Value::Null) => DEFAULT_TOOLS.map(String::from).into(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .ok_or_else(invalid_catalog)
            })
            .collect::<io::Result<Vec<_>>>()?,
        Some(_) => return Err(invalid_catalog()),
    };
    let speed_raw = optional_u64(obj, "speed_factor_bps")?.unwrap_or(10_000);
    let speed_u32 = u32::try_from(speed_raw).map_err(|_| invalid_catalog())?;
    let speed_factor_bps = NonZeroU32::new(speed_u32).ok_or_else(invalid_catalog)?;
    let rel_raw = optional_u64(obj, "reliability_bps")?.unwrap_or(9_900);
    let reliability_bps = u16::try_from(rel_raw)
        .ok()
        .filter(|bps| *bps <= 10_000)
        .ok_or_else(invalid_catalog)?;

    Ok(Destination {
        id,
        platform,
        arch,
        tools,
        trust_class: parse_trust_class(obj.get("trust_class"))?,
        network: parse_network(obj.get("network"))?,
        secrets_allowed: optional_bool(obj, "secrets_allowed", false)?,
        region: optional_str(obj, "region")?.unwrap_or_else(|| "github-hosted".into()),
        licence: optional_str(obj, "licence")?.unwrap_or_else(|| "github-actions".into()),
        capacity,
        startup_secs: optional_u64(obj, "startup_secs")?.unwrap_or(0),
        artifact_transfer_secs: optional_u64(obj, "artifact_transfer_secs")?.unwrap_or(0),
        speed_factor_bps,
        reliability_bps,
        price_per_min_micro_usd: optional_u64(obj, "price_per_min_micro_usd")?,
        artifact_transfer_micro_usd: optional_u64(obj, "artifact_transfer_micro_usd")?.unwrap_or(0),
        provider: optional_str(obj, "provider")?,
        account: optional_str(obj, "account")?,
    })
}

fn load_catalog(path: &Path) -> io::Result<(Vec<Destination>, SimulationPolicy)> {
    let file = File::open(path)?;
    let root: Value =
        serde_json::from_reader(BufReader::new(file)).map_err(|_| invalid_catalog())?;
    let obj = root.as_object().ok_or_else(invalid_catalog)?;

    let destinations = match obj.get("destinations") {
        None => default_catalog(),
        Some(Value::Array(items)) => {
            let mut dests = Vec::with_capacity(items.len());
            let mut ids = BTreeSet::new();
            for item in items {
                let dest = parse_destination(item)?;
                if !ids.insert(dest.id.clone()) {
                    return Err(invalid_catalog());
                }
                dests.push(dest);
            }
            dests
        }
        Some(_) => return Err(invalid_catalog()),
    };

    let credits = match obj.get("credits") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut pools = Vec::with_capacity(items.len());
            for item in items {
                let entry = item.as_object().ok_or_else(invalid_catalog)?;
                let provider = required_nonempty_str(entry, "provider")?.to_owned();
                let account = required_nonempty_str(entry, "account")?.to_owned();
                let balance = optional_u64(entry, "balance_micro_usd")?
                    .or(optional_u64(entry, "balance")?)
                    .ok_or_else(invalid_catalog)?;
                let expires_at_ms = entry
                    .get("expires_at_ms")
                    .and_then(Value::as_i64)
                    .ok_or_else(invalid_catalog)?;
                pools.push(CreditPool {
                    provider,
                    account,
                    credit: Credit {
                        balance,
                        expires_at_ms,
                    },
                });
            }
            pools
        }
        Some(_) => return Err(invalid_catalog()),
    };

    let budgets = match obj.get("budgets") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => {
            let mut caps = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let entry = item.as_object().ok_or_else(invalid_catalog)?;
                let id = match entry.get("id") {
                    None | Some(Value::Null) => {
                        i64::try_from(idx + 1).map_err(|_| invalid_catalog())?
                    }
                    Some(v) => v.as_i64().ok_or_else(invalid_catalog)?,
                };
                let period = parse_period(entry.get("period"))?;
                let provider = optional_str(entry, "provider")?;
                let account = optional_str(entry, "account")?;
                let money =
                    optional_u64(entry, "money_micro_usd")?.or(optional_u64(entry, "money")?);
                let minutes = optional_u64(entry, "minutes")?;
                caps.push(BudgetCap {
                    id,
                    period,
                    provider,
                    account,
                    limits: Limits { money, minutes },
                });
            }
            caps
        }
        Some(_) => return Err(invalid_catalog()),
    };

    Ok((destinations, SimulationPolicy { credits, budgets }))
}

type Revision = (u64, u64);

struct Check {
    revision: Revision,
    sequence: u64,
    name: usize,
    successful: bool,
    cancelled: bool,
    started: Option<u64>,
    submitted: Option<u64>,
    completed: u64,
}

impl Check {
    fn timing(&self, commit: u64) -> Option<(u64, u64, Option<u64>)> {
        let submitted = self.submitted.unwrap_or(commit);
        let elapsed = self.completed.checked_sub(submitted)?;
        let run = match self.started {
            Some(started) if (submitted..=self.completed).contains(&started) => {
                Some(self.completed - started)
            }
            Some(_) => return None,
            None => None,
        };
        (!self.cancelled).then_some((submitted, elapsed, run))
    }
}

#[derive(Default)]
struct Replay {
    jobs: Vec<RecordedJob>,
    excluded_checks: usize,
    estimated_jobs: usize,
}

fn load(path: &Path) -> io::Result<Replay> {
    let file = File::open(path)?;
    if path.extension().is_some_and(|ext| ext == "gz") {
        read_events(BufReader::new(MultiGzDecoder::new(file)))
    } else {
        read_events(BufReader::new(file))
    }
}

fn invalid_event() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid routing replay event")
}

fn read_events(reader: impl BufRead) -> io::Result<Replay> {
    let mut revisions = BTreeMap::new();
    let mut heads = BTreeMap::<u64, u64>::new();
    let mut landed = BTreeMap::new();
    let mut checks = Vec::new();
    let mut batch_samples: [Vec<u64>; REQUIRED_CHECKS.len()] = core::array::from_fn(|_| Vec::new());
    let mut replay = Replay::default();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(&line).map_err(|_| invalid_event())?;
        let number = |field| event[field].as_u64().ok_or_else(invalid_event);
        let revision = || Ok::<_, io::Error>((number("number")?, number("index")?));
        let kind = event["kind"]
            .as_str()
            .filter(|kind| !kind.is_empty())
            .ok_or_else(invalid_event)?;
        match kind {
            "revision" => {
                let key @ (pr, index) = revision()?;
                revisions.insert(key, number("committed_at")?);
                heads
                    .entry(pr)
                    .and_modify(|head| *head = (*head).max(index))
                    .or_insert(index);
            }
            "pr_landed" => {
                landed.insert(number("number")?, number("timestamp_ms")? / 1_000);
            }
            "pr_check" => {
                let name = event["name"].as_str().ok_or_else(invalid_event)?;
                if let Some(name) = REQUIRED_CHECKS.iter().position(|check| check.name == name) {
                    let outcome = event["conclusion"].as_str().ok_or_else(invalid_event)?;
                    checks.push(Check {
                        revision: revision()?,
                        sequence: number("sequence")?,
                        name,
                        successful: outcome == "SUCCESS",
                        cancelled: matches!(outcome, "CANCELLED" | "SKIPPED" | "NEUTRAL"),
                        started: event["started_at"].as_u64(),
                        submitted: event["submitted_at"].as_u64(),
                        completed: number("completed_at")?,
                    });
                } else {
                    replay.excluded_checks += 1;
                }
            }
            "batch_check" if event["conclusion"] == "SUCCESS" => {
                if let Some(i) = REQUIRED_CHECKS
                    .iter()
                    .position(|spec| event["name"] == spec.name)
                    && let (Some(started), Some(completed)) =
                        (event["started_at"].as_u64(), event["completed_at"].as_u64())
                    && completed >= started
                {
                    batch_samples[i].push(completed - started);
                }
            }
            _ => {}
        }
    }
    let medians = batch_samples.map(|mut samples| {
        samples.sort_unstable();
        samples.get(samples.len() / 2).copied()
    });
    checks.sort_by_key(|check| (check.completed, check.sequence));
    let mut required = BTreeMap::new();
    for check in &checks {
        let (pr, index) = check.revision;
        if heads.get(&pr) == Some(&index) && landed.get(&pr).is_some_and(|t| check.completed <= *t)
        {
            required
                .entry(check.revision)
                .or_insert([None; REQUIRED_CHECKS.len()])[check.name] = Some(check);
        }
    }
    for check in &checks {
        let spec = &REQUIRED_CHECKS[check.name];
        let Some(&commit) = revisions.get(&check.revision) else {
            replay.excluded_checks += 1;
            continue;
        };
        let Some((submitted, elapsed, measured_run)) = check.timing(commit) else {
            replay.excluded_checks += 1;
            continue;
        };
        let run = measured_run.unwrap_or_else(|| {
            replay.estimated_jobs += 1;
            medians[check.name].map_or(elapsed, |median| median.min(elapsed))
        });
        let (pr, revision) = check.revision;
        let mut landing_group_id = None;
        let mut landing_blocked_until_secs = None;
        let mut on_critical_path = false;
        let mut slack = None;
        if let Some(gates) = required.get(&check.revision)
            && gates
                .iter()
                .all(|gate| gate.is_some_and(|gate| gate.successful))
            && gates[check.name].is_some_and(|gate| gate.sequence == check.sequence)
        {
            let other = gates
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != check.name)
                .filter_map(|(_, gate)| gate.map(|gate| gate.completed))
                .max()
                .unwrap_or(0);
            on_critical_path = check.completed > other;
            slack = Some(check.completed.abs_diff(other));
            landing_group_id = Some(format!("#{pr}/{revision}"));
            landing_blocked_until_secs = gates
                .iter()
                .filter_map(|gate| {
                    gate.filter(|gate| gate.timing(commit).is_none())
                        .map(|gate| gate.completed)
                })
                .max();
        }
        replay.jobs.push(RecordedJob {
            id: format!("#{pr}/{revision}/{}", check.sequence),
            check_name: spec.name.into(),
            submitted_at_secs: submitted,
            actual_wait_secs: elapsed - run,
            actual_run_secs: run,
            actual_destination_id: spec.baseline_destination.into(),
            landing_group_id,
            landing_blocked_until_secs,
            on_critical_path,
            landing_slack_secs: slack,
            requirements: JobRequirements {
                platform: spec.platform.into(),
                arch: spec.arch.into(),
                required_tools: spec.tools.iter().map(|t| (*t).into()).collect(),
                trust_class: TrustClass::Untrusted,
                network: Network::Limited,
                needs_secrets: false,
                region: None,
                licence: Some("github-actions".into()),
            },
        });
    }
    Ok(replay)
}

fn recommendation(report: &SimulationReport) -> (&'static str, &'static str) {
    match report.recommendation {
        RoutingRecommendation::Continue { rationale } => ("Continue", rationale),
        RoutingRecommendation::Stop { rationale } => ("Stop", rationale),
    }
}

fn totals_json(totals: &ScenarioTotals) -> Value {
    json!({
        "jobs": totals.jobs,
        "wait_secs": totals.wait_secs,
        "run_secs": totals.run_secs,
        "cost_micro_usd": totals.cost_micro_usd,
        "net_cost_micro_usd": totals.net_cost_micro_usd,
        "credits_used_micro_usd": totals.credits_used_micro_usd,
        "unpriced_jobs": totals.unpriced_jobs,
        "approval_required_jobs": totals.approval_required_jobs,
        "approval_reasons": totals
            .approval_reasons
            .iter()
            .map(|reason| reason.explanation())
            .collect::<Vec<_>>(),
        "landing_delta_secs": totals.landing_delta_secs,
    })
}

fn report_json(replay: &Replay, report: &SimulationReport) -> Value {
    let (recommendation, rationale) = recommendation(report);
    let decisions: Vec<_> = report.decisions.iter().map(|decision| json!({
        "job_id": decision.job_id,
        "check_name": decision.check_name,
        "actual_destination_id": decision.actual_destination_id,
        "chosen_destination_id": decision.chosen_destination_id,
        "explanation": decision.explanation,
        "ranked_candidates": decision.ranked_candidates.iter().map(|candidate| json!({
            "destination_id": candidate.destination_id,
            "predicted_wait_secs": candidate.predicted_wait_secs,
            "predicted_startup_secs": candidate.predicted_startup_secs,
            "predicted_run_secs": candidate.predicted_run_secs,
            "predicted_artifact_secs": candidate.predicted_artifact_secs,
            "predicted_total_secs": candidate.predicted_total_secs,
            "predicted_landing_delta_secs": candidate.predicted_landing_delta_secs,
            "reliability_bps": candidate.reliability_bps,
            "predicted_cost_micro_usd": candidate.predicted_cost_micro_usd,
            "predicted_net_cost_micro_usd": candidate.predicted_net_cost_micro_usd,
            "credit_applied_micro_usd": candidate.credit_applied_micro_usd,
        })).collect::<Vec<_>>(),
        "approval_required": decision.approval_required.iter().map(|blocked| json!({
            "destination_id": blocked.destination_id,
            "reasons": blocked.reasons.iter().map(|reason| reason.explanation()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "rejected_destinations": decision.rejected_destinations.iter().map(|rejected| json!({
            "destination_id": rejected.destination_id,
            "reasons": rejected.reasons.iter().map(|reason| reason.explanation()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })).collect();
    json!({
        "recorded_placement": totals_json(&report.actual),
        "estimated_timing_jobs": replay.estimated_jobs,
        "excluded_checks": replay.excluded_checks,
        "current_placement_replay": totals_json(&report.current_placement),
        "routed_replay": totals_json(&report.routed),
        "landing_time_saved_secs": report.landing_time_saved_secs,
        "net_cost_saved_micro_usd": report.net_cost_saved_micro_usd,
        "recommendation": {"decision": recommendation, "rationale": rationale},
        "limits": LIMITS,
        "decisions": decisions,
    })
}

fn print_report(replay: &Replay, report: &SimulationReport, has_credits: bool) {
    println!(
        "Routing simulation (no dispatch): {} jobs; {} PR checks excluded.",
        replay.jobs.len(),
        replay.excluded_checks
    );
    if has_credits {
        println!(
            "Timing split estimated for {} jobs. Costs show list-price and net-price estimates after credits.",
            replay.estimated_jobs
        );
    } else {
        println!(
            "Timing split estimated for {} jobs. Costs are list-price estimates without credits.",
            replay.estimated_jobs
        );
    }
    println!(
        "{:24} {:>12} {:>12} {:>16} {:>16} {:>16}",
        "Scenario", "Wait (s)", "Run (s)", "List (micro-USD)", "Net (micro-USD)", "Landing Δ (s)"
    );
    for (label, totals) in [
        ("Recorded placement", &report.actual),
        ("Current placement replay", &report.current_placement),
        ("Routed replay", &report.routed),
    ] {
        println!(
            "{label:24} {:>12} {:>12} {:>16} {:>16} {:>16}",
            totals.wait_secs,
            totals.run_secs,
            totals.cost_micro_usd,
            totals.net_cost_micro_usd,
            totals.landing_delta_secs
        );
    }
    println!(
        "Modeled landing seconds saved vs current replay: {}.",
        report.landing_time_saved_secs
    );
    println!(
        "Modeled net cost saved vs current replay: {} micro-USD (credits applied: {} micro-USD).",
        report.net_cost_saved_micro_usd, report.routed.credits_used_micro_usd
    );
    if report.routed.approval_required_jobs > 0 {
        let reasons: Vec<_> = report
            .routed
            .approval_reasons
            .iter()
            .map(|r| r.explanation())
            .collect();
        println!(
            "Jobs pending approval: {} ({}).",
            report.routed.approval_required_jobs,
            reasons.join("; ")
        );
    }
    for decision in report.decisions.iter().take(2) {
        println!(
            "- {} ({}): {}",
            decision.job_id, decision.check_name, decision.explanation
        );
        for blocked in &decision.approval_required {
            let reasons: Vec<_> = blocked
                .reasons
                .iter()
                .map(|reason| reason.explanation())
                .collect();
            println!(
                "  Approval required for {}: {}.",
                blocked.destination_id,
                reasons.join("; ")
            );
        }
        for dest in &decision.rejected_destinations {
            let reasons: Vec<_> = dest
                .reasons
                .iter()
                .map(|reason| reason.explanation())
                .collect();
            println!(
                "  Rejected {}: {}.",
                dest.destination_id,
                reasons.join("; ")
            );
        }
    }
    println!("{LIMITS}");
    let (recommendation, rationale) = recommendation(report);
    println!("Recommendation: {recommendation}. {rationale}");
}
