import test from "node:test";
import assert from "node:assert/strict";

import { build500FilesSnapshot, build10000LinesSnapshot } from "./fixtures.mjs";
import {
  DEFAULT_BUDGETS,
  HISTORY_SCHEMA,
  emptyHistory,
  evaluateR191,
  evaluateR193,
  formatMarkdownSummary,
  median,
  percentile,
} from "./evaluator.mjs";

function makeFixtures(nav500, toggle500, scroll500, nav10k = nav500, toggle10k = toggle500, scroll10k = scroll500) {
  return {
    "500-files": {
      summary: {
        navigation_to_paint_p95_ms: nav500,
        mode_toggle_p95_ms: toggle500,
        scroll_frame_p95_ms: scroll500,
        long_task_count_total: 2,
        long_task_count_p95: 1,
        long_task_max_ms: 60,
      },
    },
    "10000-lines": {
      summary: {
        navigation_to_paint_p95_ms: nav10k,
        mode_toggle_p95_ms: toggle10k,
        scroll_frame_p95_ms: scroll10k,
        long_task_count_total: 1,
        long_task_count_p95: 1,
        long_task_max_ms: 55,
      },
    },
  };
}

test("deterministic fixtures produce valid 500-file and 10,000-line snapshots", () => {
  const first500 = build500FilesSnapshot();
  const second500 = build500FilesSnapshot();
  assert.deepEqual(first500, second500);
  assert.equal(first500.diff.files.length, 500);
  assert.equal(typeof first500.diff.base_rev, "string");
  assert.equal(typeof first500.diff.head_rev, "string");

  const first10k = build10000LinesSnapshot();
  const second10k = build10000LinesSnapshot();
  assert.deepEqual(first10k, second10k);
  assert.equal(first10k.diff.files.length, 1);
  const totalLines = first10k.diff.files[0].hunks.reduce((sum, hunk) => sum + hunk.lines.length, 0);
  assert.equal(totalLines, 10_000);
});

test("percentile and median compute expected values", () => {
  assert.equal(percentile([10, 20, 30, 40, 50], 50), 30);
  assert.equal(percentile([10, 20, 30, 40, 50], 95), 50);
  assert.equal(median([100, 300, 200]), 200);
  assert.equal(median([100, 200, 300, 400]), 250);
});

test("R19.1 passes within budgets and fails when any metric exceeds budget", () => {
  const passing = evaluateR191(makeFixtures(400, 120, 25), DEFAULT_BUDGETS);
  assert.equal(passing.passed, true);

  const slowNav = evaluateR191(makeFixtures(1001, 120, 25), DEFAULT_BUDGETS);
  assert.equal(slowNav.passed, false);
  assert.equal(slowNav.checks.filter(check => !check.passed).length, 2);

  const slowScroll = evaluateR191(makeFixtures(400, 120, 25, 400, 120, 101), DEFAULT_BUDGETS);
  assert.equal(slowScroll.passed, false);
  assert.deepEqual(
    slowScroll.checks.filter(check => !check.passed).map(check => `${check.fixture}.${check.metric}`),
    ["10000-lines.scroll_frame_p95_ms"]
  );
});

test("R19.3 warms up on empty history and persists first healthy baseline", () => {
  const result = evaluateR193(makeFixtures(200, 50, 20), emptyHistory(), { commit_sha: "aaa", run_id: "1" });
  assert.equal(result.passed, true);
  assert.equal(result.status, "warming_up");
  assert.equal(result.next_history.schema, HISTORY_SCHEMA);
  assert.equal(result.next_history.baseline_runs.length, 1);
  assert.equal(result.next_history.recent_runs.length, 1);
});

test("R19.3 passes for 1 or 2 consecutive >20% regressions and fails on the 3rd consecutive regression", () => {
  let history = emptyHistory();
  for (let i = 1; i <= 3; i++) {
    const res = evaluateR193(makeFixtures(200, 50, 20), history, { commit_sha: `base-${i}`, run_id: `${i}` });
    assert.equal(res.passed, true);
    history = res.next_history;
  }
  assert.equal(history.baseline_runs.length, 3);

  // Run 1: +25% slower on 500-files nav (250 vs 200) -> passes with warning
  const reg1 = evaluateR193(makeFixtures(250, 50, 20, 200, 50, 20), history, { commit_sha: "reg-1", run_id: "4" });
  assert.equal(reg1.passed, true);
  assert.equal(reg1.status, "warning");
  assert.equal(reg1.failing_metrics.length, 0);
  assert.equal(reg1.next_history.baseline_runs.length, 3);
  history = reg1.next_history;

  // Run 2: +25% slower again -> still passes (2 < 3)
  const reg2 = evaluateR193(makeFixtures(250, 50, 20, 200, 50, 20), history, { commit_sha: "reg-2", run_id: "5" });
  assert.equal(reg2.passed, true);
  assert.equal(reg2.status, "warning");
  assert.equal(reg2.failing_metrics.length, 0);
  history = reg2.next_history;

  // Run 3: +25% slower a 3rd time in a row -> FAILS R19.3
  const reg3 = evaluateR193(makeFixtures(250, 50, 20, 200, 50, 20), history, { commit_sha: "reg-3", run_id: "6" });
  assert.equal(reg3.passed, false);
  assert.equal(reg3.status, "failed");
  assert.deepEqual(reg3.failing_metrics.map(m => m.key), ["500-files.navigation_to_paint_p95_ms"]);
  assert.equal(reg3.failing_metrics[0].consecutive_regressions, 3);
  assert.equal(reg3.last_three_comparisons.length, 3);
});

test("R19.3 resets consecutive streak when a healthy run occurs and treats exactly +20% as non-regressed", () => {
  let history = emptyHistory();
  history = evaluateR193(makeFixtures(100, 50, 20), history, { commit_sha: "b1", run_id: "1" }).next_history;

  // Exactly +20.0% (120 vs 100) is NOT "more than 20% slower"
  const exactBoundary = evaluateR193(makeFixtures(120, 50, 20), history, { commit_sha: "b2", run_id: "2" });
  assert.equal(exactBoundary.passed, true);
  assert.equal(exactBoundary.status, "ok");

  // 2 consecutive regressions followed by 1 recovery resets the streak
  const r1 = evaluateR193(makeFixtures(125, 50, 20), history, { commit_sha: "r1", run_id: "3" });
  const r2 = evaluateR193(makeFixtures(125, 50, 20), r1.next_history, { commit_sha: "r2", run_id: "4" });
  const recovery = evaluateR193(makeFixtures(102, 50, 20), r2.next_history, { commit_sha: "ok", run_id: "5" });
  assert.equal(recovery.passed, true);
  assert.equal(recovery.status, "ok");

  // A subsequent regression starts fresh at streak 1
  const r3 = evaluateR193(makeFixtures(125, 50, 20), recovery.next_history, { commit_sha: "r3", run_id: "6" });
  assert.equal(r3.passed, true);
  assert.equal(r3.status, "warning");
  const navEval = r3.metric_evaluations.find(m => m.key === "500-files.navigation_to_paint_p95_ms");
  assert.equal(navEval.consecutive_regressions, 1);
});

test("formatMarkdownSummary renders key benchmark tables", () => {
  const fixtures = makeFixtures(320, 45, 18);
  const r19_1 = evaluateR191(fixtures);
  const r19_3 = evaluateR193(fixtures, emptyHistory());
  const md = formatMarkdownSummary({
    passed: true,
    r18_6: { passed: true, non_loopback_requests: [] },
    r19_1,
    r19_3,
    fixtures,
  });
  assert.match(md, /Web Diff Performance/);
  assert.match(md, /`500-files`/);
  assert.match(md, /`10000-lines`/);
});
