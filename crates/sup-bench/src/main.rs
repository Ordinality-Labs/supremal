//! Native Supremal performance benchmark harness and CI regression gate (Design §19, R19.3).
//!
//! Runs deterministic SQLite and Git workloads offline (zero network calls, zero telemetry),
//! separates cold startup from warm steady-state iterations, evaluates every metric through
//! `forge_server::service::check_perf_regression`, and enforces Design §19 ceilings.

mod fixture;
mod history;
mod metrics;

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use forge_git::{CacheKey, RehearsalCache, RehearsalLimits, TrialMergeResult};
use forge_server::service::{IDLE_MEMORY_BUDGET_BYTES, RegressionVerdict};
use forge_server::views;
use forge_store::SqliteStore;
use serde_json::{Value, json};
use tempfile::TempDir;

use crate::fixture::{
    measure_store_growth_per_1000, seed_git_rehearsal_repo, seed_open_changes_store,
};
use crate::history::{BenchHistory, MetricEvaluation, evaluate_metric};
use crate::metrics::{LatencySummary, host_environment_json, read_memory_snapshot, us_to_ms};

const REPORT_SCHEMA: &str = "ordinality.sup_bench.report.v1";

/// Design §19 p95 budget: `next --json` for 200 changes <= 200 ms.
const NEXT_JSON_BUDGET_US: u64 = 200_000;
/// Design §19 p95 budget: rehearse one new head against 200 others <= 2 seconds.
const REHEARSE_ONE_VS_200_BUDGET_US: u64 = 2_000_000;
/// Design §19 p95 budget: full rehearsal of 200 heads <= 45 seconds (`--full` mode).
const REHEARSE_FULL_200_BUDGET_US: u64 = 45_000_000;
/// Design §19 peak memory budget (without Git): 1 GB.
const PEAK_MEMORY_BUDGET_BYTES: u64 = 1024 * 1024 * 1024;
/// Design §19 store growth budget: 100 MB per 1,000 landed changes.
const STORE_GROWTH_BUDGET_BYTES: u64 = 100 * 1024 * 1024;

struct CliOptions {
    history_path: Option<PathBuf>,
    update_history: bool,
    output_path: Option<PathBuf>,
    iterations: usize,
    rehearsal_iterations: usize,
    open_changes: usize,
    landed_changes: usize,
    full: bool,
    fail_on_regression: bool,
}

impl Default for CliOptions {
    fn default() -> Self {
        Self {
            history_path: None,
            update_history: false,
            output_path: None,
            iterations: 20,
            rehearsal_iterations: 3,
            open_changes: 200,
            landed_changes: 1_000,
            full: false,
            fail_on_regression: true,
        }
    }
}

fn print_usage() {
    eprintln!(
        "Usage: sup-bench [OPTIONS]\n\
         \n\
         Options:\n\
           --history <PATH>               Rolling baseline history JSON file\n\
           --update-history               Append current measurements to --history file\n\
           --output <PATH>                Write JSON report to PATH (in addition to stdout)\n\
           --iterations <N>               Warm iterations for next --json (default: 20)\n\
           --rehearsal-iterations <N>     Warm iterations for rehearsal (default: 3)\n\
           --changes <N>                  Number of seeded open changes (default: 200)\n\
           --landed <N>                   Number of landed changes for store growth (default: 1000)\n\
           --full                         Run full-scale 12,000-commit & full 200-head rehearsal\n\
           --no-fail                      Exit 0 even if budgets or regression checks fail\n\
           -h, --help                     Show this help message"
    );
}

fn parse_args(args: &[String]) -> Result<Option<CliOptions>, String> {
    let mut opts = CliOptions::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--update-history" => opts.update_history = true,
            "--full" => opts.full = true,
            "--no-fail" => opts.fail_on_regression = false,
            flag @ ("--history"
            | "--output"
            | "--iterations"
            | "--rehearsal-iterations"
            | "--changes"
            | "--landed") => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for {flag}"))?;
                match flag {
                    "--history" => opts.history_path = Some(PathBuf::from(val)),
                    "--output" => opts.output_path = Some(PathBuf::from(val)),
                    "--iterations" => {
                        opts.iterations = parse_positive_usize(flag, val)?;
                    }
                    "--rehearsal-iterations" => {
                        opts.rehearsal_iterations = parse_positive_usize(flag, val)?;
                    }
                    "--changes" => {
                        opts.open_changes = parse_positive_usize(flag, val)?;
                    }
                    "--landed" => {
                        opts.landed_changes = parse_positive_usize(flag, val)?;
                    }
                    _ => unreachable!(),
                }
                i += 1;
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
        i += 1;
    }
    if opts.update_history && opts.history_path.is_none() {
        return Err("--update-history requires --history <PATH>".to_owned());
    }
    Ok(Some(opts))
}

fn parse_positive_usize(flag: &str, raw: &str) -> Result<usize, String> {
    let parsed = raw
        .parse::<usize>()
        .map_err(|_| format!("invalid integer for {flag}: `{raw}`"))?;
    if parsed == 0 {
        return Err(format!("{flag} must be >= 1"));
    }
    Ok(parsed)
}

/// Cache that treats all merges between the existing 200 heads as already cached,
/// so `forge_git::rehearse` executes only the 1 trunk merge + N pair merges for the
/// single new candidate head.
struct ExistingHeadsWarmCache {
    candidate_head: String,
}

impl RehearsalCache for ExistingHeadsWarmCache {
    fn get(
        &self,
        key: CacheKey<'_>,
    ) -> Result<Option<TrialMergeResult>, Box<dyn std::error::Error>> {
        if key.left_commit == self.candidate_head || key.right_commit == self.candidate_head {
            Ok(None)
        } else {
            Ok(Some(TrialMergeResult {
                clean: true,
                tree_oid: None,
                conflict_paths: Vec::new(),
            }))
        }
    }

    fn put(
        &mut self,
        _key: CacheKey<'_>,
        _result: &TrialMergeResult,
    ) -> Result<(), Box<dyn std::error::Error>> {
        Ok(())
    }
}

fn bench_next_json(
    db_path: &std::path::Path,
    expected_changes: usize,
    warm_iterations: usize,
) -> Result<LatencySummary, String> {
    // Cold run: open read-only SQLite store, query all changes, evaluate next_step, serialize JSON.
    let cold_start = Instant::now();
    let store = SqliteStore::open_readonly(db_path).map_err(|e| format!("open readonly: {e}"))?;
    let cold_val =
        views::next_from_store(&store, None).map_err(|e| format!("cold next_from_store: {e}"))?;
    let cold_json = serde_json::to_string(&cold_val).map_err(|e| format!("serialize cold: {e}"))?;
    let cold_us = duration_to_us(cold_start.elapsed());

    if cold_val["data"]["total"].as_u64() != Some(expected_changes as u64) || cold_json.is_empty() {
        return Err(format!(
            "next_from_store returned unexpected total {:?} (expected {expected_changes})",
            cold_val["data"]["total"]
        ));
    }

    // Warm steady-state iterations on the open store.
    let mut warm_samples = Vec::with_capacity(warm_iterations);
    for _ in 0..warm_iterations {
        let start = Instant::now();
        let val = views::next_from_store(&store, None)
            .map_err(|e| format!("warm next_from_store: {e}"))?;
        let serialized = serde_json::to_string(&val).map_err(|e| format!("serialize warm: {e}"))?;
        let elapsed_us = duration_to_us(start.elapsed());
        if serialized.is_empty() {
            return Err("serialized next --json payload was empty".to_owned());
        }
        warm_samples.push(elapsed_us);
    }

    Ok(LatencySummary::from_samples(cold_us, warm_samples))
}

fn bench_rehearse_one_vs_many(
    repo: &fixture::SeededGitRepo,
    warm_iterations: usize,
) -> Result<(LatencySummary, usize), String> {
    let mut all_heads = repo.existing_heads.clone();
    all_heads.push(repo.candidate_head.clone());
    let limits = RehearsalLimits {
        max_heads: all_heads.len(),
        max_duration: Duration::from_secs(60),
    };

    let run_once = || -> Result<(u64, usize), String> {
        let mut cache = ExistingHeadsWarmCache {
            candidate_head: repo.candidate_head.clone(),
        };
        let start = Instant::now();
        let report = forge_git::rehearse(
            &repo.repo_dir,
            &repo.trunk_oid,
            &all_heads,
            limits,
            Some(&mut cache),
            false,
        )
        .map_err(|e| format!("rehearse_one_vs_200 failed: {e}"))?;
        let elapsed_us = duration_to_us(start.elapsed());
        if !report.coverage.complete() {
            return Err("rehearse_one_vs_200 did not achieve complete coverage".to_owned());
        }
        let conflicts = report
            .pairs
            .iter()
            .filter(|pair| !pair.result.clean)
            .count();
        Ok((elapsed_us, conflicts))
    };

    let (cold_us, conflicts) = run_once()?;
    let mut warm_samples = Vec::with_capacity(warm_iterations);
    for _ in 0..warm_iterations {
        let (us, _) = run_once()?;
        warm_samples.push(us);
    }

    Ok((
        LatencySummary::from_samples(cold_us, warm_samples),
        conflicts,
    ))
}

fn bench_rehearse_full(repo: &fixture::SeededGitRepo) -> Result<LatencySummary, String> {
    let limits = RehearsalLimits {
        max_heads: repo.existing_heads.len(),
        max_duration: Duration::from_secs(120),
    };
    let start = Instant::now();
    let report = forge_git::rehearse(
        &repo.repo_dir,
        &repo.trunk_oid,
        &repo.existing_heads,
        limits,
        None,
        false,
    )
    .map_err(|e| format!("full rehearsal failed: {e}"))?;
    let elapsed_us = duration_to_us(start.elapsed());
    if !report.coverage.complete() {
        return Err("full 200-head rehearsal did not complete within limit".to_owned());
    }
    Ok(LatencySummary::from_samples(elapsed_us, vec![elapsed_us]))
}

fn duration_to_us(d: Duration) -> u64 {
    u64::try_from(d.as_micros()).unwrap_or(u64::MAX).max(1)
}

fn run(opts: &CliOptions) -> Result<(Value, bool), String> {
    let idle_memory = read_memory_snapshot();

    let mut history = match &opts.history_path {
        Some(path) if path.exists() => BenchHistory::load(path)?,
        _ => BenchHistory::default(),
    };

    let workdir = TempDir::new().map_err(|e| format!("create temp dir: {e}"))?;
    let db_path = workdir.path().join("supremal.db");
    let seeded_store = seed_open_changes_store(&db_path, opts.open_changes)?;
    let next_latency = bench_next_json(&seeded_store.db_path, opts.open_changes, opts.iterations)?;

    let store_growth = measure_store_growth_per_1000(workdir.path(), opts.landed_changes)?;

    // Measure peak RSS before spawning external Git processes (Design §19: "without Git").
    let peak_memory = read_memory_snapshot();

    let base_commits = if opts.full { 12_000 } else { 50 };
    let git_dir = workdir.path().join("repo.git");
    let seeded_git = seed_git_rehearsal_repo(&git_dir, opts.open_changes, base_commits)?;
    let (rehearse_one_latency, candidate_conflicts) =
        bench_rehearse_one_vs_many(&seeded_git, opts.rehearsal_iterations)?;
    let rehearse_full_latency = if opts.full {
        Some(bench_rehearse_full(&seeded_git)?)
    } else {
        None
    };

    let mut evaluations: Vec<MetricEvaluation> = Vec::new();
    evaluations.push(evaluate_metric(
        "next_json_200_changes",
        next_latency.warm_p95_us,
        NEXT_JSON_BUDGET_US,
        history.metrics.get("next_json_200_changes"),
    ));
    evaluations.push(evaluate_metric(
        "rehearse_one_vs_200",
        rehearse_one_latency.warm_p95_us,
        REHEARSE_ONE_VS_200_BUDGET_US,
        history.metrics.get("rehearse_one_vs_200"),
    ));
    if let Some(full_lat) = &rehearse_full_latency {
        evaluations.push(evaluate_metric(
            "rehearse_full_200_heads",
            full_lat.warm_p95_us,
            REHEARSE_FULL_200_BUDGET_US,
            history.metrics.get("rehearse_full_200_heads"),
        ));
    }

    let idle_rss_ok = idle_memory
        .rss_bytes
        .is_none_or(|bytes| bytes <= IDLE_MEMORY_BUDGET_BYTES);
    let peak_rss_ok = peak_memory
        .peak_rss_bytes
        .is_none_or(|bytes| bytes <= PEAK_MEMORY_BUDGET_BYTES);
    let store_growth_ok = store_growth.bytes_per_1000_landed <= STORE_GROWTH_BUDGET_BYTES;

    let all_latency_ok = evaluations.iter().all(MetricEvaluation::passed);
    let all_ok = all_latency_ok && idle_rss_ok && peak_rss_ok && store_growth_ok;

    if opts.update_history
        && let Some(path) = &opts.history_path
    {
        history.record_run("next_json_200_changes", next_latency.warm_p95_us);
        history.record_run("rehearse_one_vs_200", rehearse_one_latency.warm_p95_us);
        if let Some(full_lat) = &rehearse_full_latency {
            history.record_run("rehearse_full_200_heads", full_lat.warm_p95_us);
        }
        history.save(path)?;
    }

    let mut benchmarks_json = json!({
        "next_json_200_changes": next_latency.to_json(),
        "rehearse_one_vs_200": {
            "latency": rehearse_one_latency.to_json(),
            "detected_pair_conflicts": candidate_conflicts,
        },
        "store_growth_per_1000_landed": {
            "landed_changes": store_growth.landed_changes,
            "initial_bytes": store_growth.initial_bytes,
            "final_bytes": store_growth.final_bytes,
            "growth_bytes": store_growth.growth_bytes,
            "bytes_per_1000_landed": store_growth.bytes_per_1000_landed,
            "budget_bytes": STORE_GROWTH_BUDGET_BYTES,
            "budget_ok": store_growth_ok,
        },
    });
    if let Some(full_lat) = &rehearse_full_latency {
        benchmarks_json["rehearse_full_200_heads"] = full_lat.to_json();
    }

    let report = json!({
        "schema": REPORT_SCHEMA,
        "ok": all_ok,
        "workload": {
            "open_changes": seeded_store.open_changes,
            "landed_changes": opts.landed_changes,
            "git_base_commits": seeded_git.base_commits,
            "full_mode": opts.full,
            "seeded_store_bytes": seeded_store.store_bytes,
            "next_warm_iterations": opts.iterations,
            "rehearsal_warm_iterations": opts.rehearsal_iterations,
        },
        "environment": host_environment_json(),
        "memory": {
            "idle": idle_memory.to_json(),
            "peak_without_git": peak_memory.to_json(),
            "idle_budget_bytes": IDLE_MEMORY_BUDGET_BYTES,
            "peak_budget_bytes": PEAK_MEMORY_BUDGET_BYTES,
            "idle_budget_ok": idle_rss_ok,
            "peak_budget_ok": peak_rss_ok,
        },
        "benchmarks": benchmarks_json,
        "evaluations": evaluations.iter().map(MetricEvaluation::to_json).collect::<Vec<_>>(),
    });

    print_stderr_summary(
        &evaluations,
        idle_memory.rss_bytes,
        peak_memory.peak_rss_bytes,
        store_growth.bytes_per_1000_landed,
        idle_rss_ok,
        peak_rss_ok,
        store_growth_ok,
    );

    Ok((report, all_ok))
}

fn print_stderr_summary(
    evaluations: &[MetricEvaluation],
    idle_rss: Option<u64>,
    peak_rss: Option<u64>,
    store_growth_per_1000: u64,
    idle_rss_ok: bool,
    peak_rss_ok: bool,
    store_growth_ok: bool,
) {
    eprintln!("=== sup-bench summary (Design §19 / R19.3) ===");
    for eval in evaluations {
        let status = if eval.passed() { "PASS" } else { "FAIL" };
        let baseline_desc = eval
            .baseline_us
            .map_or_else(|| "none".to_owned(), |b| format!("{:.3}ms", us_to_ms(b)));
        let window_desc: Vec<String> = eval
            .evaluated_window_us
            .iter()
            .map(|&us| format!("{:.3}ms", us_to_ms(us)))
            .collect();
        eprintln!(
            "[{status}] {}: p95={:.3}ms (budget={:.1}ms, baseline={baseline_desc}, recent=[{}], verdict={:?})",
            eval.name,
            us_to_ms(eval.current_us),
            us_to_ms(eval.budget_us),
            window_desc.join(", "),
            eval.verdict,
        );
        if !eval.budget_ok {
            eprintln!(
                "  -> ERROR: {} exceeded Design §19 ceiling ({:.3}ms > {:.1}ms)",
                eval.name,
                us_to_ms(eval.current_us),
                us_to_ms(eval.budget_us),
            );
        }
        if let RegressionVerdict::Failed { consecutive_slow } = eval.verdict {
            eprintln!(
                "  -> ERROR: {} failed R19.3 regression gate ({consecutive_slow} consecutive runs > 120% of baseline {baseline_desc}; recent: [{}])",
                eval.name,
                window_desc.join(", "),
            );
        }
    }
    eprintln!(
        "[{}] memory_idle_rss: {} (budget={} bytes)",
        if idle_rss_ok { "PASS" } else { "FAIL" },
        idle_rss.map_or_else(|| "unavailable".to_owned(), |b| format!("{b} bytes")),
        IDLE_MEMORY_BUDGET_BYTES,
    );
    eprintln!(
        "[{}] memory_peak_rss: {} (budget={} bytes)",
        if peak_rss_ok { "PASS" } else { "FAIL" },
        peak_rss.map_or_else(|| "unavailable".to_owned(), |b| format!("{b} bytes")),
        PEAK_MEMORY_BUDGET_BYTES,
    );
    eprintln!(
        "[{}] store_growth_per_1000_landed: {} bytes (budget={} bytes)",
        if store_growth_ok { "PASS" } else { "FAIL" },
        store_growth_per_1000,
        STORE_GROWTH_BUDGET_BYTES,
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(Some(opts)) => opts,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            print_usage();
            return ExitCode::from(64);
        }
    };

    let (report, all_ok) = match run(&opts) {
        Ok(result) => result,
        Err(err) => {
            eprintln!("sup-bench error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let pretty = serde_json::to_string_pretty(&report).expect("serialize benchmark report");
    if let Some(output_path) = &opts.output_path {
        if let Some(parent) = output_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(err) = fs::create_dir_all(parent)
        {
            eprintln!("Error creating output directory: {err}");
            return ExitCode::FAILURE;
        }
        if let Err(err) = fs::write(output_path, format!("{pretty}\n")) {
            eprintln!("Error writing {}: {err}", output_path.display());
            return ExitCode::FAILURE;
        }
    }
    println!("{pretty}");

    if all_ok || !opts.fail_on_regression {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn end_to_end_benchmark_emits_valid_json_and_detects_regression() {
        let dir = TempDir::new().unwrap();
        let history_path = dir.path().join("history.json");

        // Run once with a small workload to verify report structure and history creation.
        let opts = CliOptions {
            history_path: Some(history_path.clone()),
            update_history: true,
            output_path: None,
            iterations: 3,
            rehearsal_iterations: 1,
            open_changes: 25,
            landed_changes: 50,
            full: false,
            fail_on_regression: true,
        };
        let (report, all_ok) = run(&opts).expect("run sup-bench");
        assert!(all_ok, "expected clean benchmark run to pass: {report}");
        assert_eq!(report["schema"], REPORT_SCHEMA);
        assert_eq!(report["workload"]["open_changes"], 25);
        assert_eq!(report["environment"]["telemetry"], false);
        assert_eq!(report["environment"]["network_calls"], 0);
        assert!(report["benchmarks"]["next_json_200_changes"]["cold_ms"].is_f64());
        assert!(report["benchmarks"]["next_json_200_changes"]["warm_p95_ms"].is_f64());
        assert!(report["benchmarks"]["rehearse_one_vs_200"]["latency"]["warm_p95_ms"].is_f64());
        assert!(
            report["benchmarks"]["store_growth_per_1000_landed"]["bytes_per_1000_landed"].is_u64()
        );
        assert!(history_path.exists());

        // Inject a synthetic history with a tiny baseline (1 us) and two prior slow runs so the
        // 3rd consecutive slow run triggers RegressionVerdict::Failed.
        let mut regressed = BenchHistory::default();
        regressed.metrics.insert(
            "next_json_200_changes".to_owned(),
            history::MetricHistory {
                baseline_us: 1,
                recent_runs_us: vec![10, 10],
            },
        );
        regressed.save(&history_path).unwrap();

        let opts_fail = CliOptions {
            history_path: Some(history_path),
            update_history: false,
            output_path: None,
            iterations: 2,
            rehearsal_iterations: 1,
            open_changes: 25,
            landed_changes: 50,
            full: false,
            fail_on_regression: true,
        };
        let (fail_report, fail_ok) = run(&opts_fail).expect("run regressed sup-bench");
        assert!(!fail_ok, "expected 3 consecutive slow runs to fail");
        assert_eq!(fail_report["ok"], false);
        let evals = fail_report["evaluations"].as_array().unwrap();
        let next_eval = evals
            .iter()
            .find(|e| e["metric"] == "next_json_200_changes")
            .unwrap();
        assert_eq!(next_eval["regression_verdict"], "failed");
        assert_eq!(next_eval["consecutive_slow"], 3);
    }
}
