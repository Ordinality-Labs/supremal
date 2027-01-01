use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::num::NonZeroU32;
use std::path::Path;
use std::process::ExitCode;

use flate2::read::MultiGzDecoder;
use forge_connect::parse_rfc3339_ms;
use forge_core::routing::{
    Destination, JobRequirements, Network, RecordedJob, RoutingRecommendation, ScenarioTotals,
    SimulationReport, TrustClass, simulate_routing,
};
use forge_store::SqliteStore;
use forge_store::dispatch::DispatchedRunComparison;
use serde_json::{Value, json};

use crate::{DEFAULT_STORE_PATH, EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE, emit_json};

const DEFAULT_EVENTS: &str = "fixtures/ordinality-2026-12-28/events.jsonl.gz";
const LINUX: &str = "github-linux-x64";
const DIRECT_CHECKS: [&str; 2] = ["Gitleaks secret scan", "Privacy & hygiene guard"];
const REQUIRED_CHECKS: [&str; 5] = [
    "check (linux)",
    "check (windows)",
    "check (macos apple silicon)",
    DIRECT_CHECKS[0],
    DIRECT_CHECKS[1],
];
const PLATFORM_GATES: usize = REQUIRED_CHECKS.len() - DIRECT_CHECKS.len();
const LIMITS: &str = "PR runner placement and policy are inferred from check names when runner_labels are absent; commit time substitutes for an unrecorded submission. Platform gates are used as readiness constraints, not priced as runner jobs. Missing PR starts use matching successful batch-check median run time (or elapsed time if unavailable). Prices are GitHub list rates, not invoices; capacity, startup, transfer, reliability and speed are assumptions. Landing changes model required-check readiness, not merge-queue, review or trunk delays.";

fn usage() -> ExitCode {
    eprintln!(
        "Usage: sup route-sim [--events <path>] [--json]\n       sup route-sim --actual [--db <path>] [--repo <owner/repo>] [--json]"
    );
    ExitCode::from(EXIT_USAGE)
}

fn report_usage() -> ExitCode {
    eprintln!("Usage: sup report routing [--db <path>] [--repo <owner/repo>] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|arg| arg == "--actual") {
        return run_actual_args(args, "route-sim", true);
    }
    let mut events = None;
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
            _ => return usage(),
        }
    }
    let path = Path::new(events.unwrap_or(DEFAULT_EVENTS));
    match load(path) {
        Ok(replay) => {
            let report = simulate_routing(&replay.jobs, &catalog());
            if json {
                emit_json(
                    "route-sim",
                    true,
                    &report_json(&replay, &report).to_string(),
                );
            } else {
                print_report(&replay, &report);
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

pub fn run_report(args: &[String]) -> ExitCode {
    run_actual_args(args, "report routing", false)
}

fn run_actual_args(args: &[String], command: &str, allow_actual_flag: bool) -> ExitCode {
    let mut db_path: Option<&str> = None;
    let mut repo: Option<&str> = None;
    let mut json = false;
    let mut seen_actual = false;
    let mut iter = args.iter();
    let fail_usage = || {
        if allow_actual_flag {
            usage()
        } else {
            report_usage()
        }
    };
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--actual" if allow_actual_flag && !seen_actual => seen_actual = true,
            "--json" if !json => json = true,
            "--db" if db_path.is_none() => {
                let Some(path) = iter.next().filter(|p| !p.is_empty() && !p.starts_with('-'))
                else {
                    return fail_usage();
                };
                db_path = Some(path.as_str());
            }
            "--repo" if repo.is_none() => {
                let Some(r) = iter.next().filter(|p| !p.is_empty() && !p.starts_with('-')) else {
                    return fail_usage();
                };
                repo = Some(r.as_str());
            }
            _ => return fail_usage(),
        }
    }

    let path = Path::new(db_path.unwrap_or(DEFAULT_STORE_PATH));
    let store = match SqliteStore::open_readonly(path) {
        Ok(store) => store,
        Err(error) => {
            let message = format!("could not open store: {error}");
            if json {
                emit_json(command, false, &json!({"error": message}).to_string());
            } else {
                eprintln!("sup {command}: {message}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };

    let comparisons = match store.list_dispatched_run_comparisons(repo) {
        Ok(rows) => rows,
        Err(error) => {
            let message = format!("could not query dispatched runs: {error}");
            if json {
                emit_json(command, false, &json!({"error": message}).to_string());
            } else {
                eprintln!("sup {command}: {message}");
            }
            return ExitCode::from(EXIT_UNREADABLE);
        }
    };

    if json {
        emit_json(
            command,
            true,
            &actual_comparison_json(&comparisons).to_string(),
        );
    } else {
        print_actual_comparison(&comparisons);
    }
    ExitCode::from(EXIT_OK)
}

fn signed_delta(actual: Option<u64>, predicted: Option<u64>) -> Option<i64> {
    let (a, p) = (actual?, predicted?);
    let a = i64::try_from(a).ok()?;
    let p = i64::try_from(p).ok()?;
    a.checked_sub(p)
}

fn actual_comparison_json(rows: &[DispatchedRunComparison]) -> Value {
    let mut runs_with_predictions = 0usize;
    let mut runs_with_spending_job = 0usize;
    let mut predicted_wait_secs = 0u64;
    let mut actual_wait_secs = 0u64;
    let mut predicted_run_secs = 0u64;
    let mut actual_run_secs = 0u64;
    let mut predicted_cost_micro_usd = 0u64;
    let mut actual_cost_micro_usd = 0u64;
    let mut spending_estimate_money_micro_usd = 0u64;
    let mut spending_actual_money_micro_usd = 0u64;
    let mut spending_actual_net_micro_usd = 0u64;

    let items: Vec<Value> = rows
        .iter()
        .map(|row| {
            let run = &row.run;
            if run.predicted_wait_secs.is_some()
                || run.predicted_run_secs.is_some()
                || run.predicted_cost_micro_usd.is_some()
            {
                runs_with_predictions += 1;
            }
            predicted_wait_secs =
                predicted_wait_secs.saturating_add(run.predicted_wait_secs.unwrap_or(0));
            actual_wait_secs = actual_wait_secs.saturating_add(run.actual_wait_secs.unwrap_or(0));
            predicted_run_secs =
                predicted_run_secs.saturating_add(run.predicted_run_secs.unwrap_or(0));
            actual_run_secs = actual_run_secs.saturating_add(run.duration_secs);
            predicted_cost_micro_usd =
                predicted_cost_micro_usd.saturating_add(run.predicted_cost_micro_usd.unwrap_or(0));
            actual_cost_micro_usd =
                actual_cost_micro_usd.saturating_add(run.actual_cost_micro_usd.unwrap_or(0));

            let spending_job = if row.spending_job_state.is_some() {
                runs_with_spending_job += 1;
                spending_estimate_money_micro_usd = spending_estimate_money_micro_usd
                    .saturating_add(row.spending_estimate_money_micro_usd.unwrap_or(0));
                spending_actual_money_micro_usd = spending_actual_money_micro_usd
                    .saturating_add(row.spending_actual_money_micro_usd.unwrap_or(0));
                spending_actual_net_micro_usd = spending_actual_net_micro_usd
                    .saturating_add(row.spending_actual_net_micro_usd.unwrap_or(0));
                json!({
                    "state": row.spending_job_state,
                    "estimate_money_micro_usd": row.spending_estimate_money_micro_usd,
                    "estimate_minutes": row.spending_estimate_minutes,
                    "actual_money_micro_usd": row.spending_actual_money_micro_usd,
                    "actual_minutes": row.spending_actual_minutes,
                    "actual_net_micro_usd": row.spending_actual_net_micro_usd,
                })
            } else {
                Value::Null
            };

            json!({
                "id": run.id,
                "repository": run.repository,
                "workflow": run.workflow,
                "destination_id": run.destination_id,
                "runner_label": run.runner_label,
                "github_run_id": run.github_run_id,
                "status": run.status,
                "conclusion": run.conclusion,
                "spending_job_id": run.spending_job_id,
                "price_per_min_micro_usd": run.price_per_min_micro_usd,
                "minutes_used": run.minutes_used,
                "predicted_wait_secs": run.predicted_wait_secs,
                "actual_wait_secs": run.actual_wait_secs,
                "wait_delta_secs": signed_delta(run.actual_wait_secs, run.predicted_wait_secs),
                "predicted_run_secs": run.predicted_run_secs,
                "actual_run_secs": run.duration_secs,
                "run_delta_secs": signed_delta(Some(run.duration_secs), run.predicted_run_secs),
                "predicted_cost_micro_usd": run.predicted_cost_micro_usd,
                "actual_cost_micro_usd": run.actual_cost_micro_usd,
                "cost_delta_micro_usd": signed_delta(run.actual_cost_micro_usd, run.predicted_cost_micro_usd),
                "spending_job": spending_job,
            })
        })
        .collect();

    json!({
        "totals": {
            "runs": rows.len(),
            "runs_with_predictions": runs_with_predictions,
            "runs_with_spending_job": runs_with_spending_job,
            "predicted_wait_secs": predicted_wait_secs,
            "actual_wait_secs": actual_wait_secs,
            "predicted_run_secs": predicted_run_secs,
            "actual_run_secs": actual_run_secs,
            "predicted_cost_micro_usd": predicted_cost_micro_usd,
            "actual_cost_micro_usd": actual_cost_micro_usd,
            "spending_estimate_money_micro_usd": spending_estimate_money_micro_usd,
            "spending_actual_money_micro_usd": spending_actual_money_micro_usd,
            "spending_actual_net_micro_usd": spending_actual_net_micro_usd,
        },
        "runs": items,
    })
}

fn fmt_opt(value: Option<u64>) -> String {
    value.map_or_else(|| "-".to_owned(), |v| v.to_string())
}

fn print_actual_comparison(rows: &[DispatchedRunComparison]) {
    println!(
        "Dispatched run comparison (predicted vs actual): {} runs.",
        rows.len()
    );
    if rows.is_empty() {
        return;
    }
    println!(
        "{:20} {:18} {:>9} {:>9} {:>9} {:>9} {:>12} {:>12}",
        "Run ID", "Destination", "PredWait", "ActWait", "PredRun", "ActRun", "PredCost", "ActCost"
    );
    let mut pred_wait = 0u64;
    let mut act_wait = 0u64;
    let mut pred_run = 0u64;
    let mut act_run = 0u64;
    let mut pred_cost = 0u64;
    let mut act_cost = 0u64;
    for row in rows {
        let run = &row.run;
        pred_wait = pred_wait.saturating_add(run.predicted_wait_secs.unwrap_or(0));
        act_wait = act_wait.saturating_add(run.actual_wait_secs.unwrap_or(0));
        pred_run = pred_run.saturating_add(run.predicted_run_secs.unwrap_or(0));
        act_run = act_run.saturating_add(run.duration_secs);
        pred_cost = pred_cost.saturating_add(run.predicted_cost_micro_usd.unwrap_or(0));
        act_cost = act_cost.saturating_add(run.actual_cost_micro_usd.unwrap_or(0));
        println!(
            "{:20} {:18} {:>9} {:>9} {:>9} {:>9} {:>12} {:>12}",
            run.id,
            run.destination_id,
            fmt_opt(run.predicted_wait_secs),
            fmt_opt(run.actual_wait_secs),
            fmt_opt(run.predicted_run_secs),
            run.duration_secs,
            fmt_opt(run.predicted_cost_micro_usd),
            fmt_opt(run.actual_cost_micro_usd),
        );
    }
    println!(
        "Totals: wait {}s -> {}s, run {}s -> {}s, cost {} -> {} micro-USD.",
        pred_wait, act_wait, pred_run, act_run, pred_cost, act_cost
    );
}

fn catalog() -> [Destination; 4] {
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
        (
            "github-windows-x64",
            "windows",
            "x64",
            10,
            10,
            2,
            10_000,
            10_000,
        ),
        (
            "github-macos-arm64",
            "macos",
            "arm64",
            5,
            10,
            2,
            10_000,
            62_000,
        ),
    ]
    .map(
        |(id, platform, arch, capacity, startup, transfer, speed, price)| Destination {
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
            startup_secs: startup,
            artifact_transfer_secs: transfer,
            speed_factor_bps: NonZeroU32::new(speed).expect("positive catalog speed"),
            reliability_bps: 9_900,
            price_per_min_micro_usd: price,
            artifact_transfer_micro_usd: 0,
        },
    )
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
    runner_labels: Vec<String>,
}

fn parse_timestamp_secs(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        value
            .as_str()
            .and_then(parse_rfc3339_ms)
            .and_then(|ms| u64::try_from(ms / 1_000).ok())
    })
}

fn destination_from_labels(labels: &[String], destinations: &[Destination]) -> Option<String> {
    for label in labels {
        let trimmed = label.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(dest) = destinations
            .iter()
            .find(|dest| dest.id.eq_ignore_ascii_case(trimmed))
        {
            return Some(dest.id.clone());
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("4-core") || lower.contains("4core") {
            return Some("github-linux-x64-4core".into());
        }
        if lower.starts_with("ubuntu") || lower == "linux" {
            return Some(LINUX.into());
        }
        if lower.starts_with("windows") {
            return Some("github-windows-x64".into());
        }
        if lower.starts_with("macos") {
            return Some("github-macos-arm64".into());
        }
    }
    labels
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(str::to_owned)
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
    recorded_submission_jobs: usize,
    recorded_runner_label_jobs: usize,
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
    let mut batch_samples = [Vec::new(), Vec::new()];
    let mut replay = Replay::default();
    let destinations = catalog();
    for line in reader.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Value = serde_json::from_str(&line).map_err(|_| invalid_event())?;
        let number = |field| event[field].as_u64().ok_or_else(invalid_event);
        let timestamp = |field| parse_timestamp_secs(&event[field]).ok_or_else(invalid_event);
        let revision = || Ok::<_, io::Error>((number("number")?, number("index")?));
        let kind = event["kind"]
            .as_str()
            .filter(|kind| !kind.is_empty())
            .ok_or_else(invalid_event)?;
        match kind {
            "revision" => {
                let key @ (pr, index) = revision()?;
                revisions.insert(key, timestamp("committed_at")?);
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
                if let Some(name) = REQUIRED_CHECKS.iter().position(|check| *check == name) {
                    let outcome = event["conclusion"].as_str().ok_or_else(invalid_event)?;
                    let runner_labels = event["runner_labels"]
                        .as_array()
                        .map(|items| {
                            items
                                .iter()
                                .filter_map(|v| v.as_str().map(str::to_owned))
                                .collect()
                        })
                        .unwrap_or_default();
                    checks.push(Check {
                        revision: revision()?,
                        sequence: number("sequence")?,
                        name,
                        successful: outcome == "SUCCESS",
                        cancelled: matches!(outcome, "CANCELLED" | "SKIPPED" | "NEUTRAL"),
                        started: parse_timestamp_secs(&event["started_at"]),
                        submitted: parse_timestamp_secs(&event["submitted_at"]),
                        completed: timestamp("completed_at")?,
                        runner_labels,
                    });
                } else {
                    replay.excluded_checks += 1;
                }
            }
            "batch_check" if event["conclusion"] == "SUCCESS" => {
                if let Some(i) = DIRECT_CHECKS.iter().position(|name| event["name"] == *name)
                    && let (Some(started), Some(completed)) = (
                        parse_timestamp_secs(&event["started_at"]),
                        parse_timestamp_secs(&event["completed_at"]),
                    )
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
        let Some(direct) = check.name.checked_sub(PLATFORM_GATES) else {
            replay.excluded_checks += 1;
            continue;
        };
        let Some(&commit) = revisions.get(&check.revision) else {
            replay.excluded_checks += 1;
            continue;
        };
        let Some((submitted, elapsed, measured_run)) = check.timing(commit) else {
            replay.excluded_checks += 1;
            continue;
        };
        if check.submitted.is_some() {
            replay.recorded_submission_jobs += 1;
        }
        let actual_destination_id =
            match destination_from_labels(&check.runner_labels, &destinations) {
                Some(dest_id) => {
                    replay.recorded_runner_label_jobs += 1;
                    dest_id
                }
                None => LINUX.into(),
            };
        let run = measured_run.unwrap_or_else(|| {
            replay.estimated_jobs += 1;
            medians[direct].map_or(elapsed, |median| median.min(elapsed))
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
                .enumerate()
                .filter_map(|(i, gate)| {
                    gate.filter(|gate| i < PLATFORM_GATES || gate.timing(commit).is_none())
                        .map(|gate| gate.completed)
                })
                .max();
        }
        replay.jobs.push(RecordedJob {
            id: format!("#{pr}/{revision}/{}", check.sequence),
            check_name: DIRECT_CHECKS[direct].into(),
            submitted_at_secs: submitted,
            actual_wait_secs: elapsed - run,
            actual_run_secs: run,
            actual_destination_id,
            landing_group_id,
            landing_blocked_until_secs,
            on_critical_path,
            landing_slack_secs: slack,
            requirements: JobRequirements {
                platform: "linux".into(),
                arch: "x64".into(),
                required_tools: ["git".into(), ["gitleaks", "python"][direct].into()].into(),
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
        "unpriced_jobs": totals.unpriced_jobs,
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
        })).collect::<Vec<_>>(),
        "rejected_destinations": decision.rejected_destinations.iter().map(|rejected| json!({
            "destination_id": rejected.destination_id,
            "reasons": rejected.reasons.iter().map(|reason| reason.explanation()).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
    })).collect();
    json!({
        "recorded_placement": totals_json(&report.actual),
        "estimated_timing_jobs": replay.estimated_jobs,
        "recorded_submission_jobs": replay.recorded_submission_jobs,
        "recorded_runner_label_jobs": replay.recorded_runner_label_jobs,
        "excluded_checks": replay.excluded_checks,
        "current_placement_replay": totals_json(&report.current_placement),
        "routed_replay": totals_json(&report.routed),
        "landing_time_saved_secs": report.landing_time_saved_secs,
        "recommendation": {"decision": recommendation, "rationale": rationale},
        "limits": LIMITS,
        "decisions": decisions,
    })
}

fn print_report(replay: &Replay, report: &SimulationReport) {
    println!(
        "Routing simulation (no dispatch): {} jobs; {} PR checks excluded.",
        replay.jobs.len(),
        replay.excluded_checks
    );
    println!(
        "Timing split estimated for {} jobs. Costs are list-price estimates without credits.",
        replay.estimated_jobs
    );
    println!(
        "{:24} {:>12} {:>12} {:>16} {:>16}",
        "Scenario", "Wait (s)", "Run (s)", "Cost (micro-USD)", "Landing Δ (s)"
    );
    for (label, totals) in [
        ("Recorded placement", &report.actual),
        ("Current placement replay", &report.current_placement),
        ("Routed replay", &report.routed),
    ] {
        println!(
            "{label:24} {:>12} {:>12} {:>16} {:>16}",
            totals.wait_secs, totals.run_secs, totals.cost_micro_usd, totals.landing_delta_secs
        );
    }
    println!(
        "Modeled landing seconds saved vs current replay: {}.",
        report.landing_time_saved_secs
    );
    for decision in report.decisions.iter().take(2) {
        println!(
            "- {} ({}): {}",
            decision.job_id, decision.check_name, decision.explanation
        );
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
