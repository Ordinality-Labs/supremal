//! Versioned rolling benchmark history and Design §19 / R19.3 regression evaluation.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use forge_server::service::{MAX_CONSECUTIVE_SLOW_RUNS, RegressionVerdict, check_perf_regression};
use serde_json::{Map, Value, json};

pub const HISTORY_SCHEMA: &str = "ordinality.sup_bench.history.v1";
pub const DEFAULT_MAX_WINDOW: usize = 20;

/// Stored baseline and rolling recent measurements (in microseconds) for one metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricHistory {
    pub baseline_us: u64,
    pub recent_runs_us: Vec<u64>,
}

/// Rolling history of `main` benchmark measurements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchHistory {
    pub schema: String,
    pub max_window: usize,
    pub metrics: BTreeMap<String, MetricHistory>,
}

impl Default for BenchHistory {
    fn default() -> Self {
        Self {
            schema: HISTORY_SCHEMA.to_owned(),
            max_window: DEFAULT_MAX_WINDOW,
            metrics: BTreeMap::new(),
        }
    }
}

impl BenchHistory {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read history {}: {e}", path.display()))?;
        Self::from_json_str(&raw)
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let value: Value =
            serde_json::from_str(raw).map_err(|e| format!("parse history JSON: {e}"))?;
        let schema = value
            .get("schema")
            .and_then(Value::as_str)
            .ok_or_else(|| "history JSON missing string field `schema`".to_owned())?;
        if schema != HISTORY_SCHEMA {
            return Err(format!(
                "unsupported history schema `{schema}` (expected `{HISTORY_SCHEMA}`)"
            ));
        }
        let max_window = value
            .get("max_window")
            .and_then(Value::as_u64)
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&v| v >= MAX_CONSECUTIVE_SLOW_RUNS)
            .unwrap_or(DEFAULT_MAX_WINDOW);

        let mut metrics = BTreeMap::new();
        if let Some(obj) = value.get("metrics").and_then(Value::as_object) {
            for (name, entry) in obj {
                let baseline_us = entry
                    .get("baseline_us")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| format!("history metric `{name}` missing `baseline_us`"))?;
                let recent_runs_us = entry
                    .get("recent_runs_us")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_u64).collect())
                    .unwrap_or_default();
                metrics.insert(
                    name.clone(),
                    MetricHistory {
                        baseline_us,
                        recent_runs_us,
                    },
                );
            }
        }

        Ok(Self {
            schema: schema.to_owned(),
            max_window,
            metrics,
        })
    }

    pub fn to_json(&self) -> Value {
        let mut metrics_obj = Map::new();
        for (name, metric) in &self.metrics {
            metrics_obj.insert(
                name.clone(),
                json!({
                    "baseline_us": metric.baseline_us,
                    "recent_runs_us": metric.recent_runs_us,
                }),
            );
        }
        json!({
            "schema": self.schema,
            "max_window": self.max_window,
            "metrics": metrics_obj,
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create history parent dir {}: {e}", parent.display()))?;
        }
        let body = serde_json::to_string_pretty(&self.to_json())
            .map_err(|e| format!("serialize history JSON: {e}"))?;
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, format!("{body}\n"))
            .map_err(|e| format!("write temp history {}: {e}", tmp.display()))?;
        fs::rename(&tmp, path)
            .map_err(|e| format!("rename temp history to {}: {e}", path.display()))
    }

    /// Record a new measurement for `name`, initializing `baseline_us` if unset and
    /// capping `recent_runs_us` to `self.max_window`.
    pub fn record_run(&mut self, name: &str, value_us: u64) {
        let entry = self
            .metrics
            .entry(name.to_owned())
            .or_insert_with(|| MetricHistory {
                baseline_us: value_us,
                recent_runs_us: Vec::new(),
            });
        if entry.baseline_us == 0 {
            entry.baseline_us = value_us;
        }
        entry.recent_runs_us.push(value_us);
        if entry.recent_runs_us.len() > self.max_window {
            let drain_count = entry.recent_runs_us.len() - self.max_window;
            entry.recent_runs_us.drain(0..drain_count);
        }
    }
}

/// Result of evaluating a single latency metric against its Design §19 budget and
/// rolling history through `forge_server::service::check_perf_regression`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricEvaluation {
    pub name: String,
    pub current_us: u64,
    pub budget_us: u64,
    pub budget_ok: bool,
    pub baseline_us: Option<u64>,
    pub evaluated_window_us: Vec<u64>,
    pub verdict: RegressionVerdict,
}

impl MetricEvaluation {
    pub fn passed(&self) -> bool {
        self.budget_ok && self.verdict == RegressionVerdict::Ok
    }

    pub fn to_json(&self) -> Value {
        let verdict_str = match self.verdict {
            RegressionVerdict::Ok => "ok",
            RegressionVerdict::Failed { .. } => "failed",
        };
        let consecutive_slow = match self.verdict {
            RegressionVerdict::Ok => 0,
            RegressionVerdict::Failed { consecutive_slow } => consecutive_slow,
        };
        json!({
            "metric": self.name,
            "current_us": self.current_us,
            "current_ms": (self.current_us as f64) / 1000.0,
            "budget_us": self.budget_us,
            "budget_ms": (self.budget_us as f64) / 1000.0,
            "budget_ok": self.budget_ok,
            "baseline_us": self.baseline_us,
            "baseline_ms": self.baseline_us.map(|b| (b as f64) / 1000.0),
            "evaluated_window_us": self.evaluated_window_us,
            "regression_verdict": verdict_str,
            "consecutive_slow": consecutive_slow,
            "passed": self.passed(),
        })
    }
}

/// Evaluate `current_us` against its Design §19 `budget_us` and the rolling `history`
/// using `forge_server::service::check_perf_regression`.
pub fn evaluate_metric(
    name: &str,
    current_us: u64,
    budget_us: u64,
    history: Option<&MetricHistory>,
) -> MetricEvaluation {
    let budget_ok = current_us <= budget_us;
    let (baseline_us, evaluated_window_us, verdict) = match history {
        Some(hist) if hist.baseline_us > 0 => {
            let prior_needed = MAX_CONSECUTIVE_SLOW_RUNS.saturating_sub(1);
            let skip = hist.recent_runs_us.len().saturating_sub(prior_needed);
            let mut window: Vec<u64> = hist.recent_runs_us[skip..].to_vec();
            window.push(current_us);
            let verdict = check_perf_regression(hist.baseline_us, &window);
            (Some(hist.baseline_us), window, verdict)
        }
        _ => (None, vec![current_us], RegressionVerdict::Ok),
    };

    MetricEvaluation {
        name: name.to_owned(),
        current_us,
        budget_us,
        budget_ok,
        baseline_us,
        evaluated_window_us,
        verdict,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_consecutive_slow_runs_fail_regression_gate() {
        let hist = MetricHistory {
            baseline_us: 10_000,
            recent_runs_us: vec![12_500, 13_000],
        };
        // 12_100 is > 120% of 10_000, making 3 consecutive slow runs.
        let fail_eval = evaluate_metric("next_json_200_changes", 12_100, 200_000, Some(&hist));
        assert!(fail_eval.budget_ok);
        assert_eq!(
            fail_eval.verdict,
            RegressionVerdict::Failed {
                consecutive_slow: 3
            }
        );
        assert!(!fail_eval.passed());

        // 12_000 is exactly 120% (not strictly > 120%), so it resets the streak.
        let pass_eval = evaluate_metric("next_json_200_changes", 12_000, 200_000, Some(&hist));
        assert_eq!(pass_eval.verdict, RegressionVerdict::Ok);
        assert!(pass_eval.passed());
    }

    #[test]
    fn two_slow_runs_do_not_fail_regression_gate() {
        let hist = MetricHistory {
            baseline_us: 10_000,
            recent_runs_us: vec![9_800, 13_000],
        };
        let eval = evaluate_metric("next_json_200_changes", 13_500, 200_000, Some(&hist));
        assert_eq!(eval.verdict, RegressionVerdict::Ok);
        assert!(eval.passed());
    }

    #[test]
    fn hard_budget_breach_fails_even_without_history() {
        let eval = evaluate_metric("next_json_200_changes", 250_000, 200_000, None);
        assert!(!eval.budget_ok);
        assert_eq!(eval.verdict, RegressionVerdict::Ok);
        assert!(!eval.passed());
    }

    #[test]
    fn history_roundtrip_and_window_cap() {
        let mut hist = BenchHistory {
            max_window: 4,
            ..BenchHistory::default()
        };
        for v in [100, 110, 120, 130, 140] {
            hist.record_run("metric_a", v);
        }
        let parsed = BenchHistory::from_json_str(&hist.to_json().to_string()).unwrap();
        let entry = &parsed.metrics["metric_a"];
        assert_eq!(entry.baseline_us, 100);
        assert_eq!(entry.recent_runs_us, vec![110, 120, 130, 140]);
    }
}
