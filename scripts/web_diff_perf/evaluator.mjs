export const HISTORY_SCHEMA = "ordinality.web-diff-perf-history.v1";
export const REPORT_SCHEMA = "ordinality.web-diff-perf-report.v1";

/**
 * R19.1 performance budgets from docs/design.md:L454-L455:
 * - Web app to first useful view: <= 1,000 ms (p95)
 * - Open a 10,000-line diff: <= 1,000 ms (p95), then smooth scrolling
 * - Split/unified mode toggle: <= 1,000 ms (p95)
 * - Smooth scrolling in headless Chromium on CI runners: <= 100 ms (p95)
 */
export const DEFAULT_BUDGETS = {
  navigation_to_paint_p95_ms: 1000,
  mode_toggle_p95_ms: 1000,
  scroll_frame_p95_ms: 100,
};

export const R19_3_DEFAULTS = {
  regressionThresholdRatio: 0.2,
  consecutiveRunsRequired: 3,
  maxBaselineRuns: 3,
  maxRecentRuns: 3,
};

export const TRACKED_METRICS = [
  "navigation_to_paint_p95_ms",
  "mode_toggle_p95_ms",
  "scroll_frame_p95_ms",
];

export function roundMs(value) {
  if (!Number.isFinite(value)) return null;
  return Math.round(value * 100) / 100;
}

export function percentile(values, p) {
  if (!Array.isArray(values) || values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[index];
}

export function median(values) {
  if (!Array.isArray(values) || values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

export function summarizeSamples(values) {
  if (!Array.isArray(values) || values.length === 0) {
    return { count: 0, p50_ms: 0, p95_ms: 0, max_ms: 0 };
  }
  return {
    count: values.length,
    p50_ms: roundMs(percentile(values, 50)),
    p95_ms: roundMs(percentile(values, 95)),
    max_ms: roundMs(Math.max(...values)),
  };
}

/**
 * Evaluates measured fixture summaries against R19.1 budgets.
 */
export function evaluateR191(fixtures, budgets = DEFAULT_BUDGETS) {
  const checks = [];
  for (const [fixtureName, fixtureData] of Object.entries(fixtures)) {
    const metrics = fixtureData.summary;
    for (const metricName of TRACKED_METRICS) {
      const limit = budgets[metricName];
      const measured = metrics[metricName];
      const passed = Number.isFinite(measured) && measured <= limit;
      checks.push({
        fixture: fixtureName,
        metric: metricName,
        measured_ms: roundMs(measured),
        budget_ms: limit,
        passed,
      });
    }
  }
  return {
    passed: checks.every(check => check.passed),
    budgets: { ...budgets },
    checks,
  };
}

export function emptyHistory() {
  return {
    schema: HISTORY_SCHEMA,
    baseline_runs: [],
    recent_runs: [],
  };
}

export function normalizeHistory(raw) {
  if (!raw || typeof raw !== "object") return emptyHistory();
  return {
    schema: HISTORY_SCHEMA,
    baseline_runs: Array.isArray(raw.baseline_runs) ? raw.baseline_runs.slice(-R19_3_DEFAULTS.maxBaselineRuns) : [],
    recent_runs: Array.isArray(raw.recent_runs) ? raw.recent_runs.slice(-R19_3_DEFAULTS.maxRecentRuns) : [],
  };
}

function extractTrackedMetrics(fixtures) {
  const extracted = {};
  for (const [fixtureName, fixtureData] of Object.entries(fixtures)) {
    extracted[fixtureName] = {};
    for (const metricName of TRACKED_METRICS) {
      extracted[fixtureName][metricName] = roundMs(fixtureData.summary[metricName]);
    }
  }
  return extracted;
}

/**
 * Evaluates R19.3: fail when three consecutive runs exceed the rolling baseline median
 * by more than 20% for any tracked metric.
 */
export function evaluateR193(currentFixtures, rawHistory, meta = {}, options = {}) {
  const {
    regressionThresholdRatio = R19_3_DEFAULTS.regressionThresholdRatio,
    consecutiveRunsRequired = R19_3_DEFAULTS.consecutiveRunsRequired,
    maxBaselineRuns = R19_3_DEFAULTS.maxBaselineRuns,
    maxRecentRuns = R19_3_DEFAULTS.maxRecentRuns,
    r191Passed = true,
  } = options;

  const history = normalizeHistory(rawHistory);
  const currentMetrics = extractTrackedMetrics(currentFixtures);
  const baselineRuns = history.baseline_runs;
  const previousRecentRuns = history.recent_runs;

  const runMeta = {
    commit_sha: meta.commit_sha ?? "local",
    run_id: meta.run_id ?? "local",
    timestamp: meta.timestamp ?? new Date().toISOString(),
  };

  if (baselineRuns.length === 0) {
    const currentRecord = {
      ...runMeta,
      metrics: currentMetrics,
      regressed_metrics: [],
      any_regressed: false,
    };
    const nextHistory = {
      schema: HISTORY_SCHEMA,
      baseline_runs: r191Passed ? [currentRecord] : [],
      recent_runs: [currentRecord],
    };
    return {
      passed: true,
      status: "warming_up",
      threshold_ratio: regressionThresholdRatio,
      consecutive_runs_required: consecutiveRunsRequired,
      baseline_count: 0,
      metric_evaluations: [],
      failing_metrics: [],
      last_three_comparisons: [],
      next_history: nextHistory,
    };
  }

  const metricEvaluations = [];
  const regressedKeys = [];

  for (const [fixtureName, fixtureMetrics] of Object.entries(currentMetrics)) {
    for (const metricName of TRACKED_METRICS) {
      const baselineValues = baselineRuns
        .map(run => run?.metrics?.[fixtureName]?.[metricName])
        .filter(value => Number.isFinite(value) && value > 0);

      if (baselineValues.length === 0) continue;

      const rollingMedian = roundMs(median(baselineValues));
      const measured = fixtureMetrics[metricName];
      const deltaRatio = (measured - rollingMedian) / rollingMedian;
      const limit = roundMs(rollingMedian * (1 + regressionThresholdRatio));
      const key = `${fixtureName}.${metricName}`;
      // Strictly "more than 20% slower" per R19.3 (docs/requirements.md:L278).
      const regressed = measured > rollingMedian * (1 + regressionThresholdRatio);

      if (regressed) regressedKeys.push(key);

      let priorConsecutive = 0;
      for (let i = previousRecentRuns.length - 1; i >= 0; i--) {
        const priorRegressed = Array.isArray(previousRecentRuns[i]?.regressed_metrics)
          && previousRecentRuns[i].regressed_metrics.includes(key);
        if (priorRegressed) priorConsecutive++;
        else break;
      }

      const consecutiveRegressions = regressed ? priorConsecutive + 1 : 0;
      const failed = consecutiveRegressions >= consecutiveRunsRequired;

      metricEvaluations.push({
        key,
        fixture: fixtureName,
        metric: metricName,
        measured_ms: measured,
        rolling_median_ms: rollingMedian,
        allowed_max_ms: limit,
        delta_pct: roundMs(deltaRatio * 100),
        regressed,
        consecutive_regressions: consecutiveRegressions,
        failed,
      });
    }
  }

  const failingMetrics = metricEvaluations.filter(entry => entry.failed);
  const anyRegressed = regressedKeys.length > 0;
  const passed = failingMetrics.length === 0;

  const currentRecord = {
    ...runMeta,
    metrics: currentMetrics,
    regressed_metrics: regressedKeys,
    any_regressed: anyRegressed,
  };

  const nextRecentRuns = [...previousRecentRuns, currentRecord].slice(-maxRecentRuns);
  // Only healthy (non-regressed and R19.1-passing) runs advance the rolling baseline
  // so consecutive slow runs cannot shift the rolling median upward and mask R19.3.
  const nextBaselineRuns = (r191Passed && !anyRegressed)
    ? [...baselineRuns, currentRecord].slice(-maxBaselineRuns)
    : [...baselineRuns];

  const lastThreeComparisons = nextRecentRuns.map(run => {
    const compared = {};
    for (const [fixtureName, fixtureMetrics] of Object.entries(run.metrics ?? {})) {
      compared[fixtureName] = {};
      for (const metricName of TRACKED_METRICS) {
        const baselineValues = baselineRuns
          .map(baseRun => baseRun?.metrics?.[fixtureName]?.[metricName])
          .filter(value => Number.isFinite(value) && value > 0);
        const rollingMedian = baselineValues.length ? roundMs(median(baselineValues)) : null;
        const measured = fixtureMetrics[metricName];
        const deltaPct = rollingMedian ? roundMs(((measured - rollingMedian) / rollingMedian) * 100) : null;
        compared[fixtureName][metricName] = {
          measured_ms: measured,
          rolling_median_ms: rollingMedian,
          delta_pct: deltaPct,
          regressed: Array.isArray(run.regressed_metrics)
            && run.regressed_metrics.includes(`${fixtureName}.${metricName}`),
        };
      }
    }
    return {
      commit_sha: run.commit_sha,
      run_id: run.run_id,
      timestamp: run.timestamp,
      any_regressed: Boolean(run.any_regressed),
      metrics: compared,
    };
  });

  return {
    passed,
    status: passed ? (anyRegressed ? "warning" : "ok") : "failed",
    threshold_ratio: regressionThresholdRatio,
    consecutive_runs_required: consecutiveRunsRequired,
    baseline_count: baselineRuns.length,
    metric_evaluations: metricEvaluations,
    failing_metrics: failingMetrics,
    last_three_comparisons: lastThreeComparisons,
    next_history: {
      schema: HISTORY_SCHEMA,
      baseline_runs: nextBaselineRuns,
      recent_runs: nextRecentRuns,
    },
  };
}

export function formatMarkdownSummary(report) {
  const lines = [
    "## Web Diff Performance (`web-diff-perf`)",
    "",
    `- Overall status: **${report.passed ? "PASS" : "FAIL"}**`,
    `- R19.1 budgets: **${report.r19_1.passed ? "PASS" : "FAIL"}**`,
    `- R19.3 regression gate: **${report.r19_3.status.toUpperCase()}** (baselines: ${report.r19_3.baseline_count})`,
    `- R18.6 loopback-only requests: **${report.r18_6.passed ? "PASS" : "FAIL"}** (${report.r18_6.non_loopback_requests.length} external requests)`,
    "",
    "| Fixture | Nav-to-paint p95 | Split/Unified toggle p95 | 60-step scroll p95 | Long tasks (>50 ms) | Max long task |",
    "| -- | --: | --: | --: | --: | --: |",
  ];

  for (const [fixtureName, data] of Object.entries(report.fixtures)) {
    const s = data.summary;
    lines.push(
      `| \`${fixtureName}\` | ${s.navigation_to_paint_p95_ms} ms | ${s.mode_toggle_p95_ms} ms | ${s.scroll_frame_p95_ms} ms | ${s.long_task_count_total} (${s.long_task_count_p95} p95/run) | ${s.long_task_max_ms} ms |`
    );
  }

  if (report.r19_3.metric_evaluations.length > 0) {
    lines.push(
      "",
      "### R19.3 Rolling Baseline Comparison",
      "",
      "| Metric | Measured | Rolling median | Delta | Consecutive >20% | Status |",
      "| -- | --: | --: | --: | --: | -- |"
    );
    for (const entry of report.r19_3.metric_evaluations) {
      const sign = entry.delta_pct > 0 ? "+" : "";
      const status = entry.failed ? "FAIL" : entry.regressed ? "WARN" : "OK";
      lines.push(
        `| \`${entry.key}\` | ${entry.measured_ms} ms | ${entry.rolling_median_ms} ms | ${sign}${entry.delta_pct}% | ${entry.consecutive_regressions}/${report.r19_3.consecutive_runs_required} | ${status} |`
      );
    }
  }

  lines.push("");
  return lines.join("\n");
}
