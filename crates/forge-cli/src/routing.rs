use std::io;
use std::path::Path;
use std::process::ExitCode;

use forge_core::routing::SimulationReport;
use forge_server::routing::{
    DEFAULT_EVENTS, LIMITS, Replay, recommendation, report_json, simulate_replay,
};
use forge_server::views;
use serde_json::json;

use crate::{EXIT_OK, EXIT_UNREADABLE, EXIT_USAGE};

fn usage() -> ExitCode {
    eprintln!("Usage: sup route-sim [--events <path>] [--json]");
    ExitCode::from(EXIT_USAGE)
}

pub fn run(args: &[String]) -> ExitCode {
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
    match simulate_replay(path) {
        Ok((replay, report)) => {
            if json {
                println!(
                    "{}",
                    views::envelope("route-sim", true, report_json(&replay, &report))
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
                println!(
                    "{}",
                    views::envelope("route-sim", false, json!({"error": message}))
                );
            } else {
                eprintln!("sup route-sim: {message}");
            }
            ExitCode::from(EXIT_UNREADABLE)
        }
    }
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
