#!/usr/bin/env node
import { createRequire } from "node:module";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { FIXTURE_BUILDERS } from "./fixtures.mjs";
import {
  DEFAULT_BUDGETS,
  REPORT_SCHEMA,
  evaluateR191,
  evaluateR193,
  formatMarkdownSummary,
  percentile,
  roundMs,
  summarizeSamples,
} from "./evaluator.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "..", "..");
const require = createRequire(import.meta.url);

function parseArgs(argv) {
  const args = {
    supBin: resolve(REPO_ROOT, "target", "debug", "sup"),
    output: resolve(tmpdir(), "web-diff-perf-report.json"),
    history: null,
    writeHistory: null,
    summary: null,
    iterations: 5,
    scrollSteps: 60,
    screenshotDir: null,
  };

  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${flag}`);
      return argv[++i];
    };
    if (flag === "--sup-bin") args.supBin = resolve(next());
    else if (flag === "--output") args.output = resolve(next());
    else if (flag === "--history") args.history = resolve(next());
    else if (flag === "--write-history") args.writeHistory = resolve(next());
    else if (flag === "--summary") args.summary = resolve(next());
    else if (flag === "--iterations") args.iterations = Number.parseInt(next(), 10);
    else if (flag === "--scroll-steps") args.scrollSteps = Number.parseInt(next(), 10);
    else if (flag === "--screenshot-dir") args.screenshotDir = resolve(next());
    else throw new Error(`Unknown argument: ${flag}`);
  }

  if (!Number.isInteger(args.iterations) || args.iterations < 1) {
    throw new Error("--iterations must be a positive integer");
  }
  if (!Number.isInteger(args.scrollSteps) || args.scrollSteps < 1) {
    throw new Error("--scroll-steps must be a positive integer");
  }
  return args;
}

function loadPlaywright() {
  const candidates = [
    process.env.PLAYWRIGHT_PACKAGE,
    join(homedir(), ".cache", "web-diff-perf-playwright", "node_modules", "playwright-core"),
    join(homedir(), ".cache", "web-diff-perf-playwright", "node_modules", "playwright"),
    "playwright-core",
    "playwright",
    "/opt/pyenv/versions/3.12.16/lib/python3.12/site-packages/playwright/driver/package",
  ].filter(Boolean);

  const errors = [];
  for (const candidate of candidates) {
    try {
      const mod = require(candidate);
      if (mod?.chromium) return mod;
    } catch (error) {
      errors.push(`${candidate}: ${error.message}`);
    }
  }
  throw new Error(
    `Could not load playwright-core/playwright. Install it in an isolated cache (e.g. ~/.cache/web-diff-perf-playwright) or set PLAYWRIGHT_PACKAGE.\nTried:\n${errors.join("\n")}`
  );
}

function isLoopbackUrl(rawUrl) {
  if (rawUrl.startsWith("about:") || rawUrl.startsWith("data:") || rawUrl.startsWith("blob:")) {
    return true;
  }
  try {
    const parsed = new URL(rawUrl);
    return parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost" || parsed.hostname === "[::1]";
  } catch {
    return false;
  }
}

async function startSupUi(supBin, snapshotPath, storePath) {
  const child = spawn(supBin, ["ui", "--input", snapshotPath, "--port", "0", "--store", storePath], {
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env },
  });

  let stdout = "";
  let stderr = "";
  const url = await new Promise((resolvePromise, rejectPromise) => {
    const timer = setTimeout(() => {
      rejectPromise(new Error(`Timed out waiting for sup ui to start. stderr: ${stderr}`));
    }, 15_000);

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", chunk => { stderr += chunk; });
    child.stdout.on("data", chunk => {
      stdout += chunk;
      const match = stdout.match(/Supremal is listening at (http:\/\/127\.0\.0\.1:\d+\/\?token=[^\s]+)/);
      if (match) {
        clearTimeout(timer);
        resolvePromise(match[1]);
      }
    });
    child.on("error", err => {
      clearTimeout(timer);
      rejectPromise(err);
    });
    child.on("exit", code => {
      clearTimeout(timer);
      rejectPromise(new Error(`sup ui exited early with code ${code}. stderr: ${stderr}`));
    });
  });

  const parsed = new URL(url);
  return {
    child,
    authUrl: url,
    origin: parsed.origin,
    async stop() {
      if (child.exitCode !== null || child.killed) return;
      child.kill("SIGTERM");
      await new Promise(done => {
        const force = setTimeout(() => {
          if (child.exitCode === null) child.kill("SIGKILL");
          done();
        }, 3_000);
        child.once("exit", () => {
          clearTimeout(force);
          done();
        });
      });
    },
  };
}

async function runIteration(browser, server, scrollSteps, nonLoopbackRequests, screenshotPath) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    // Authenticate the context once via the loopback session token without logging it.
    const authPage = await context.newPage();
    authPage.on("request", request => {
      if (!isLoopbackUrl(request.url())) nonLoopbackRequests.push(request.url());
    });
    await authPage.goto(server.authUrl, { waitUntil: "domcontentloaded" });
    await authPage.close();

    const page = await context.newPage();
    page.on("request", request => {
      if (!isLoopbackUrl(request.url())) nonLoopbackRequests.push(request.url());
    });

    await page.addInitScript(() => {
      window.__perfLongTasks = [];
      if (typeof PerformanceObserver !== "undefined") {
        try {
          const observer = new PerformanceObserver(list => {
            for (const entry of list.getEntries()) {
              if (entry.duration > 50) {
                window.__perfLongTasks.push({
                  startTime: entry.startTime,
                  duration: entry.duration,
                });
              }
            }
          });
          observer.observe({ type: "longtask", buffered: true });
        } catch {
          // Ignore if longtask entry type is unsupported.
        }
      }
    });

    await page.goto(`${server.origin}/#/reviews`, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#reviews-panel:not([hidden]) .diff-scroll .diff-row", { timeout: 10_000 });

    const navToPaintMs = await page.evaluate(() => new Promise(resolvePaint => {
      requestAnimationFrame(() => requestAnimationFrame(() => resolvePaint(performance.now())));
    }));

    if (screenshotPath) {
      await page.screenshot({ path: screenshotPath, fullPage: false });
    }

    // Measure split and unified toggle round-trip.
    const splitToggleMs = await page.evaluate(() => new Promise(resolveToggle => {
      const buttons = Array.from(document.querySelectorAll("#reviews-panel .review-controls button"));
      const splitButton = buttons.find(btn => btn.textContent?.trim() === "Split");
      const start = performance.now();
      splitButton.click();
      requestAnimationFrame(() => requestAnimationFrame(() => resolveToggle(performance.now() - start)));
    }));
    await page.waitForSelector("#reviews-panel .diff-split .diff-row", { timeout: 5_000 });

    const unifiedToggleMs = await page.evaluate(() => new Promise(resolveToggle => {
      const buttons = Array.from(document.querySelectorAll("#reviews-panel .review-controls button"));
      const unifiedButton = buttons.find(btn => btn.textContent?.trim() === "Unified");
      const start = performance.now();
      unifiedButton.click();
      requestAnimationFrame(() => requestAnimationFrame(() => resolveToggle(performance.now() - start)));
    }));

    // Measure 60-step scroll frame times across .diff-scroll.
    const scrollFramesMs = await page.evaluate(steps => new Promise(resolveScroll => {
      const scroller = document.querySelector("#reviews-panel .diff-scroll");
      const maxScroll = Math.max(0, scroller.scrollHeight - scroller.clientHeight);
      const deltas = [];
      let step = 0;
      let previousTime = performance.now();

      function tick(now) {
        if (step > 0) deltas.push(now - previousTime);
        previousTime = now;
        if (step >= steps) {
          resolveScroll(deltas);
          return;
        }
        step++;
        scroller.scrollTop = Math.round((maxScroll * step) / steps);
        requestAnimationFrame(tick);
      }

      requestAnimationFrame(tick);
    }), scrollSteps);

    const longTasks = await page.evaluate(() => window.__perfLongTasks ?? []);
    const longTaskDurations = longTasks.map(task => task.duration);

    return {
      navigation_to_paint_ms: roundMs(navToPaintMs),
      split_toggle_ms: roundMs(splitToggleMs),
      unified_toggle_ms: roundMs(unifiedToggleMs),
      mode_toggle_max_ms: roundMs(Math.max(splitToggleMs, unifiedToggleMs)),
      scroll_frames: summarizeSamples(scrollFramesMs),
      long_tasks: {
        count: longTaskDurations.length,
        max_ms: longTaskDurations.length ? roundMs(Math.max(...longTaskDurations)) : 0,
        total_ms: roundMs(longTaskDurations.reduce((acc, value) => acc + value, 0)),
      },
    };
  } finally {
    await context.close();
  }
}

async function benchmarkFixture(browser, supBin, fixtureName, builder, workDir, options, nonLoopbackRequests) {
  const snapshotPath = join(workDir, `${fixtureName}.json`);
  const storePath = join(workDir, `${fixtureName}.sqlite`);
  writeFileSync(snapshotPath, JSON.stringify(builder()), "utf8");

  const server = await startSupUi(supBin, snapshotPath, storePath);
  const runs = [];
  try {
    for (let i = 0; i < options.iterations; i++) {
      const screenshotPath = options.screenshotDir && i === 0
        ? join(options.screenshotDir, `web-diff-perf-${fixtureName}.png`)
        : null;
      const result = await runIteration(browser, server, options.scrollSteps, nonLoopbackRequests, screenshotPath);
      runs.push({ iteration: i + 1, ...result });
    }
  } finally {
    await server.stop();
  }

  const navSamples = runs.map(run => run.navigation_to_paint_ms);
  const toggleSamples = runs.flatMap(run => [run.split_toggle_ms, run.unified_toggle_ms]);
  const scrollP95Samples = runs.map(run => run.scroll_frames.p95_ms);
  const longTaskCounts = runs.map(run => run.long_tasks.count);
  const longTaskMax = Math.max(0, ...runs.map(run => run.long_tasks.max_ms));
  const longTaskTotal = runs.reduce((acc, run) => acc + run.long_tasks.count, 0);

  return {
    fixture: fixtureName,
    iterations: runs.length,
    runs,
    summary: {
      navigation_to_paint_p50_ms: roundMs(percentile(navSamples, 50)),
      navigation_to_paint_p95_ms: roundMs(percentile(navSamples, 95)),
      navigation_to_paint_max_ms: roundMs(Math.max(...navSamples)),
      mode_toggle_p50_ms: roundMs(percentile(toggleSamples, 50)),
      mode_toggle_p95_ms: roundMs(percentile(toggleSamples, 95)),
      mode_toggle_max_ms: roundMs(Math.max(...toggleSamples)),
      scroll_frame_p50_ms: roundMs(percentile(runs.map(run => run.scroll_frames.p50_ms), 50)),
      scroll_frame_p95_ms: roundMs(percentile(scrollP95Samples, 95)),
      scroll_frame_max_ms: roundMs(Math.max(...runs.map(run => run.scroll_frames.max_ms))),
      long_task_count_total: longTaskTotal,
      long_task_count_p95: roundMs(percentile(longTaskCounts, 95)),
      long_task_max_ms: roundMs(longTaskMax),
    },
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!existsSync(args.supBin)) {
    throw new Error(`sup binary not found at ${args.supBin}. Build it first with: cargo build --locked -p forge-cli --bin sup`);
  }
  if (args.screenshotDir) mkdirSync(args.screenshotDir, { recursive: true });

  const playwright = loadPlaywright();
  const workDir = mkdtempSync(join(tmpdir(), "sup-web-diff-perf-"));
  const nonLoopbackRequests = [];
  const fixtures = {};

  let browser;
  try {
    browser = await playwright.chromium.launch({
      headless: true,
      args: [
        "--no-sandbox",
        "--disable-background-networking",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
      ],
    });

    for (const [fixtureName, builder] of Object.entries(FIXTURE_BUILDERS)) {
      fixtures[fixtureName] = await benchmarkFixture(
        browser,
        args.supBin,
        fixtureName,
        builder,
        workDir,
        args,
        nonLoopbackRequests
      );
    }
  } finally {
    if (browser) await browser.close();
    rmSync(workDir, { recursive: true, force: true });
  }

  let existingHistory = null;
  if (args.history && existsSync(args.history)) {
    existingHistory = JSON.parse(readFileSync(args.history, "utf8"));
  }

  const r19_1 = evaluateR191(fixtures, DEFAULT_BUDGETS);
  const r19_3 = evaluateR193(
    fixtures,
    existingHistory,
    {
      commit_sha: process.env.GITHUB_SHA ?? "local",
      run_id: process.env.GITHUB_RUN_ID ?? "local",
      timestamp: new Date().toISOString(),
    },
    { r191Passed: r19_1.passed }
  );
  const r18_6 = {
    passed: nonLoopbackRequests.length === 0,
    non_loopback_requests: [...new Set(nonLoopbackRequests)],
  };

  const report = {
    schema: REPORT_SCHEMA,
    generated_at: new Date().toISOString(),
    commit_sha: process.env.GITHUB_SHA ?? "local",
    run_id: process.env.GITHUB_RUN_ID ?? "local",
    passed: r19_1.passed && r19_3.passed && r18_6.passed,
    r18_6,
    r19_1,
    r19_3: {
      passed: r19_3.passed,
      status: r19_3.status,
      threshold_ratio: r19_3.threshold_ratio,
      consecutive_runs_required: r19_3.consecutive_runs_required,
      baseline_count: r19_3.baseline_count,
      metric_evaluations: r19_3.metric_evaluations,
      failing_metrics: r19_3.failing_metrics,
      last_three_comparisons: r19_3.last_three_comparisons,
    },
    fixtures,
  };

  mkdirSync(dirname(args.output), { recursive: true });
  writeFileSync(args.output, `${JSON.stringify(report, null, 2)}\n`, "utf8");

  if (args.writeHistory) {
    mkdirSync(dirname(args.writeHistory), { recursive: true });
    writeFileSync(args.writeHistory, `${JSON.stringify(r19_3.next_history, null, 2)}\n`, "utf8");
  }

  const markdown = formatMarkdownSummary(report);
  if (args.summary) {
    mkdirSync(dirname(args.summary), { recursive: true });
    writeFileSync(args.summary, markdown, { encoding: "utf8", flag: "a" });
  }
  process.stdout.write(markdown);

  if (!report.passed) {
    if (!r18_6.passed) {
      console.error(`R18.6 violation: browser contacted non-loopback URLs: ${r18_6.non_loopback_requests.join(", ")}`);
    }
    if (!r19_1.passed) {
      const failedChecks = r19_1.checks.filter(check => !check.passed);
      console.error(`R19.1 budget failures: ${JSON.stringify(failedChecks)}`);
    }
    if (!r19_3.passed) {
      console.error(`R19.3 regression failures: ${JSON.stringify(r19_3.failing_metrics)}`);
    }
    process.exitCode = 1;
  }
}

main().catch(error => {
  console.error(error?.stack ?? String(error));
  process.exitCode = 1;
});
