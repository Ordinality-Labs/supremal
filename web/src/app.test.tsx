import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import test, { type TestContext } from "node:test";
import { options, render, type VNode } from "preact";
import { renderToString } from "preact-render-to-string";

options.requestAnimationFrame = cb => {
  setImmediate(cb);
};
import fixtureJson from "../../fixtures/ui-view.json";
import { App } from "./App";
import { BdiText } from "./bidi";
import { messages, t } from "./messages";
import { StatusBanner } from "./status";
import {
  findButton,
  findElements,
  MockDocument,
  MockElement,
  type MockEventOptions,
  withClass,
} from "./test-dom";
import { FormattedAge } from "./time";
import type {
  HostedRepository,
  LandingViewData,
  ReviewDiffData,
  ReviewDiffFile,
  ReviewDiffLine,
  TrunkViewData,
} from "./types";
import { LandingView } from "./views/LandingView";
import {
  RepositoriesList,
  repositoryRequest,
} from "./views/RepositoriesView";
import { ReviewsView } from "./views/ReviewsView";
import { SimpleDiffView } from "./views/SimpleDiffView";
import { TrunkView } from "./views/TrunkView";

const webDir = resolve(process.cwd());
const readWeb = (relPath: string) => readFileSync(resolve(webDir, relPath), "utf8");
const indexHtml = readWeb("index.html");
const appCss = readWeb("app.css");
const tokensCss = readWeb("tokens.css");

const landing = fixtureJson.landing as unknown as LandingViewData;
const trunk = fixtureJson.trunk as unknown as TrunkViewData;
const now = 1798648200000;

function renderHtml(vnode: VNode): string {
  return renderToString(vnode);
}

function escapeAttr(value: string): string {
  const escapes: Record<string, string> = {
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  };
  return value.replace(/[&<>"']/g, ch => escapes[ch] ?? ch);
}

const flush = () => new Promise<void>(resolveFlush => setImmediate(resolveFlush));

function installRaf(tCtx: TestContext) {
  const prevRaf = Object.getOwnPropertyDescriptor(globalThis, "requestAnimationFrame");
  const prevCancel = Object.getOwnPropertyDescriptor(globalThis, "cancelAnimationFrame");
  Object.defineProperty(globalThis, "requestAnimationFrame", {
    value: (cb: FrameRequestCallback) => setImmediate(() => cb(performance.now())),
    configurable: true,
  });
  Object.defineProperty(globalThis, "cancelAnimationFrame", {
    value: (id: ReturnType<typeof setImmediate>) => clearImmediate(id),
    configurable: true,
  });
  tCtx.after(() => {
    if (prevRaf) Object.defineProperty(globalThis, "requestAnimationFrame", prevRaf);
    else delete (globalThis as Record<string, unknown>).requestAnimationFrame;
    if (prevCancel) Object.defineProperty(globalThis, "cancelAnimationFrame", prevCancel);
    else delete (globalThis as Record<string, unknown>).cancelAnimationFrame;
  });
}

function mountComponent(
  tCtx: TestContext,
  vnode: VNode,
): { doc: MockDocument; container: MockElement } {
  installRaf(tCtx);
  const doc = new MockDocument();
  const container = doc.createElement("main");
  doc.body.appendChild(container);
  const previousDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", {
    value: doc,
    configurable: true,
  });
  tCtx.after(() => {
    render(null, container as unknown as Element);
    if (previousDocument) {
      Object.defineProperty(globalThis, "document", previousDocument);
    } else {
      delete (globalThis as Record<string, unknown>).document;
    }
  });
  render(vnode, container as unknown as Element);
  return { doc, container };
}

test("Repositories shows visibility, lifecycle controls, empty state, and safe descriptions", () => {
  const repo: HostedRepository = {
    id: "a1",
    owner: "Local",
    name: "repo",
    state: "active",
    visibility: "private",
    description: "<img onerror='x'>",
    size_bytes: 42,
  };
  assert.equal(renderHtml(<RepositoriesList data={undefined} />), "");
  assert.match(renderHtml(<RepositoriesList data={{ items: [] }} />), /No repositories/);
  const renderRepo = (item: HostedRepository, actor = "local") =>
    renderHtml(<RepositoriesList data={{ actor, items: [item] }} />);
  const html = renderRepo(repo);
  assert.match(html, /Private · Active · 42 bytes/);
  assert.match(html, /&lt;img/);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /<label for="rename-name-a1">New name/);
  for (const action of ["rename", "archive", "delete"]) {
    assert.match(html, new RegExp(`data-repo-action="${action}"`));
  }
  assert.doesNotMatch(renderRepo({ ...repo, visibility: "public" }, "other"), /data-repo-action/);
  assert.match(renderRepo({ ...repo, state: "archived" }), /data-repo-action="unarchive"/);
  const deleted = renderRepo({ ...repo, state: "deleted", purge_after_ms: now });
  assert.match(deleted, /Recoverable until.*data-repo-action="restore"/s);
  assert.doesNotMatch(deleted, /data-repo-action="delete"/);
});

test("Repository controls issue the corresponding local API requests", () => {
  const repo = { owner: "local", name: "one", id: "a1" };
  const call = (
    action: Parameters<typeof repositoryRequest>[0],
    values: Array<[string, string]> = [],
  ) => repositoryRequest(action, new Map(values), repo);
  assert.deepEqual(
    call("create", [
      ["name", "one"],
      ["description", "notes"],
    ]),
    ["/api/repos", "POST", { name: "one", description: "notes", visibility: "private" }],
  );
  const pub = call("create", [["public", "on"]]);
  assert.ok(pub && pub[1] === "POST" && pub[2]?.visibility === "public");
  assert.deepEqual(call("show", [["address", "local/old"]]), ["/api/repos/local/old", "GET"]);
  assert.equal(call("show", [["address", "bad"]]), null);
  assert.deepEqual(call("rename", [["new_name", "two"]]), [
    "/api/repos/local/one/rename?expected_id=a1",
    "POST",
    { new_name: "two" },
  ]);
  for (const action of ["archive", "unarchive"] as const) {
    assert.deepEqual(call(action), [
      `/api/repos/local/one/${action}?expected_id=a1`,
      "POST",
      undefined,
    ]);
  }
  assert.deepEqual(call("delete"), ["/api/repos/local/one?expected_id=a1", "DELETE"]);
  assert.deepEqual(call("restore", [["new_name", "two"]]), [
    "/api/repos/id/a1/restore",
    "POST",
    { new_name: "two" },
  ]);
});

test("Landing answers all three questions on the first screen", () => {
  const html = renderHtml(<LandingView data={landing} now={now} />);
  assert.match(html, /Trunk state.*×<\/span> Broken/s);
  assert.match(html, /main.*6d3be48.*0 passed · 1 failed · 0 not evaluated.*Updated/s);
  assert.match(
    html,
    /Open incident.*INC-42.*Integration tests.*PR #218.*batch-77.*Batch ran check<\/dt><dd>No.*Affected changes<\/dt><dd>12/s,
  );
  assert.match(
    html,
    /Decide · Needs a decision.*Approve the integration test repair.*Repair · Needs a fix.*Wait · Blocked or in progress.*Landing is paused while trunk is broken.*Unknown · Not enough evidence/s,
  );
  assert.match(
    html,
    /Account: <bdi dir="auto">工程 &amp; QA<\/bdi>.*Repository: <bdi dir="auto">例\/forge<\/bdi>/s,
  );
  assert.equal((html.match(/class="count">\(1\)/g) ?? []).length, 4);
  assert.match(html, /30m ago/);
});

test("Trunk shows verdict glyphs with words, accessible history, breakages, and exposure", () => {
  const html = renderHtml(<TrunkView data={trunk} now={now} />);
  assert.match(html, /Check verdicts.*Integration tests.*×<\/span> Fail/s);
  assert.match(
    html,
    /aria-label="Recent commit history".*Commit <bdi dir="auto">6d3be48<\/bdi>: Fail.*Commit <bdi dir="auto">2871ffd<\/bdi>: Pass.*Commit <bdi dir="auto">ec4b281<\/bdi>: Not evaluated/s,
  );
  assert.match(
    html,
    /class="history-visible" aria-hidden="true"><code><bdi dir="auto">6d3be48<\/bdi><\/code> × Fail<\/span>/,
  );
  assert.match(
    html,
    /class="history-visible" aria-hidden="true"><code><bdi dir="auto">2871ffd<\/bdi><\/code> ✓ Pass<\/span>/,
  );
  assert.match(
    html,
    /Past breakages.*INC-31.*PR #201.*batch-68.*Batch ran check<\/dt><dd>Yes.*PR #206.*Resolved/s,
  );
  assert.match(
    html,
    /Exposure report.*Skipped path patterns.*docs\/\*\*.*Documentation-only landing batches/s,
  );
  for (const field of ["Account", "Repository", "Reason", "Age"]) {
    assert.equal(html.split(`<dt>${field}</dt>`).length - 1, 3);
  }
});

test("states distinguish no data, available partial data, and offline retry with or without data", () => {
  const empty: LandingViewData = { data_status: "empty" };
  assert.match(renderHtml(<StatusBanner data={empty} />), /○<\/span> No observations yet/);
  assert.equal(renderHtml(<LandingView data={empty} />), "");
  assert.equal(renderHtml(<TrunkView data={empty} />), "");
  assert.match(renderHtml(<StatusBanner data={undefined} loading />), /…<\/span> Loading/);
  assert.equal(renderHtml(<StatusBanner data={landing} />), "");
  const partial: LandingViewData = {
    ...landing,
    data_status: "partial",
    missing_sources: ["Queue <stale>", "Checks"],
  };
  assert.match(
    renderHtml(<StatusBanner data={partial} />),
    /!<\/span> Partial data.*Missing or stale: <bdi dir="auto">Queue &lt;stale(?:&gt;|>)<\/bdi>, <bdi dir="auto">Checks<\/bdi>/,
  );
  assert.match(renderHtml(<LandingView data={partial} />), /INC-42/);
  const offline: TrunkViewData = { ...trunk, data_status: "offline" };
  assert.match(
    renderHtml(<StatusBanner data={offline} />),
    /×<\/span> Offline.*last-known observations.*Retry/,
  );
  assert.match(renderHtml(<TrunkView data={offline} />), /Recent commit history/);
  assert.match(
    renderHtml(<StatusBanner data={landing} offline />),
    /last-known observations/,
  );
  assert.match(
    renderHtml(<StatusBanner data={undefined} offline />),
    /No observations are available offline.*Retry/,
  );
  assert.match(
    renderHtml(<StatusBanner data={empty} offline />),
    /No observations are available offline/,
  );
});

test("known-but-unpopulated sections do not imply a healthy trunk or an open incident", () => {
  assert.match(
    renderHtml(
      <LandingView data={{ ...landing, trunk: null, open_incident: null, groups: [] }} />,
    ),
    /Unknown.*No trunk verdict available.*No open incident.*No changes in this group/s,
  );
  assert.match(
    renderHtml(
      <TrunkView data={{ ...trunk, checks: [], breakages: [], exposure: [] }} />,
    ),
    /No check verdicts recorded.*No past breakages recorded.*No landing batches are known/s,
  );
});

test("untrusted text is escaped in both text and attributes; dates show local time and UTC", () => {
  const untrusted = `<img src=x onerror="x"> ' & 🎉`;
  const row = {
    change: untrusted,
    account: untrusted,
    repository: untrusted,
    reason: untrusted,
    age: 0,
  };
  const html = renderHtml(
    <LandingView
      data={{ ...landing, groups: [{ bucket: "decide", changes: [row] }] }}
      now={90000}
    />,
  );
  assert.doesNotMatch(html, /<img/);
  assert.equal((html.match(/&lt;img src=x onerror=/g) ?? []).length, 4);

  const check = {
    ...trunk.checks![0]!,
    name: untrusted,
    history: [{ commit: untrusted, verdict: "pass", age: 0 }],
  };
  const trunkHtml = renderHtml(<TrunkView data={{ ...trunk, checks: [check] }} />);
  assert.doesNotMatch(trunkHtml, /<img/);
  assert.match(trunkHtml, /title="&lt;img src=x onerror=&quot;x&quot;(?:&gt;|>).*: Pass"/);

  const localFormatter = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  });
  const local = localFormatter.format(0);
  const tzPart = localFormatter.formatToParts(0).find(part => part.type === "timeZoneName")?.value;
  assert.ok(tzPart);
  const age = renderHtml(<FormattedAge timestamp={0} now={90000} />);
  assert.ok(age.includes(`1m ago · ${escapeAttr(local)}`));
  assert.ok(age.includes(escapeAttr(tzPart)));
  assert.match(age, /datetime="1970-01-01T00:00:00.000Z"/);
  assert.match(age, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.equal(renderHtml(<FormattedAge timestamp={null} />), "Time unknown");
  assert.equal(renderHtml(<FormattedAge timestamp={Number.MAX_VALUE} />), "Time unknown");
});

test("formatAge renders future clock skew explicitly and omits invalid ISO datetime years", () => {
  const base = Date.UTC(2027, 0, 1, 12, 0, 0);
  assert.match(renderHtml(<FormattedAge timestamp={base + 500} now={base} />), />In 1s · /);
  assert.match(renderHtml(<FormattedAge timestamp={base + 45_000} now={base} />), />In 45s · /);
  assert.match(
    renderHtml(<FormattedAge timestamp={base + 5 * 60_000} now={base} />),
    />In 5m · /,
  );
  assert.match(
    renderHtml(<FormattedAge timestamp={base + 3 * 3600_000} now={base} />),
    />In 3h · /,
  );
  assert.match(
    renderHtml(<FormattedAge timestamp={base + 2 * 86400_000} now={base} />),
    />In 2d · /,
  );
  assert.doesNotMatch(
    renderHtml(<FormattedAge timestamp={base + 45_000} now={base} />),
    /Just now/,
  );

  const year1 = Date.parse("0001-01-01T00:00:00.000Z");
  const year9999 = Date.parse("9999-12-31T23:59:59.999Z");
  const year0 = Date.parse("0000-01-01T00:00:00.000Z");
  const yearNeg = Date.parse("-000001-01-01T00:00:00.000Z");
  const year10000 = Date.parse("+010000-01-01T00:00:00.000Z");

  assert.match(
    renderHtml(<FormattedAge timestamp={year1} now={base} />),
    /<time datetime="0001-01-01T00:00:00.000Z" title="0001-01-01T00:00:00.000Z \(UTC\)">/,
  );
  assert.match(
    renderHtml(<FormattedAge timestamp={year9999} now={base} />),
    /<time datetime="9999-12-31T23:59:59.999Z" title="9999-12-31T23:59:59.999Z \(UTC\)">/,
  );
  for (const outOfRange of [year0, yearNeg, year10000]) {
    const html = renderHtml(<FormattedAge timestamp={outOfRange} now={base} showUtc />);
    assert.doesNotMatch(html, /\bdatetime=/);
    assert.match(html, /^<time title="[^"]+ \(UTC\)">/);
    assert.match(html, /class="utc"/);
  }
});

test("200 changes render in under 1 second p95", tCtx => {
  const groups = (landing.groups ?? []).map(group => ({
    ...group,
    changes: Array.from({ length: 50 }, () => group.changes[0]!),
  }));
  const large: LandingViewData = { ...landing, groups };
  const timings = Array.from({ length: 20 }, () => {
    const start = performance.now();
    const html = renderHtml(<LandingView data={large} now={now} />);
    const elapsed = performance.now() - start;
    assert.equal((html.match(/class="change"/g) ?? []).length, 200);
    return elapsed;
  }).sort((a, b) => a - b);
  const p95 = timings[18]!;
  tCtx.diagnostic(`200-change Preact render p95: ${p95.toFixed(1)} ms`);
  assert.ok(p95 < 1000);
});

test("bidi controls are visible, escaped and described in RTL and mixed-script text", () => {
  const controls = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";
  const badge = renderHtml(<BdiText value={`עברית العربية 工程 <em>${controls}`} />);
  assert.match(badge, /^<bdi dir="auto">עברית العربية 工程 &lt;em(?:&gt;|>)/);
  assert.equal((badge.match(/class="bidi-mark"/g) ?? []).length, 12);
  for (const [point, name] of [
    ["202E", "RLO"],
    ["2066", "LRI"],
    ["200F", "RLM"],
  ]) {
    assert.ok(
      badge.includes(`aria-label="Bidirectional control character U+${point} (${name})"`),
    );
  }
  const row = {
    ...landing.groups![0]!.changes[0]!,
    change: "اسم\u202E",
    account: "שם\u200F",
    reason: "سبب\u2066",
  };
  const landingHtml = renderHtml(
    <LandingView data={{ ...landing, groups: [{ bucket: "decide", changes: [row] }] }} />,
  );
  assert.match(
    landingHtml,
    /<bdi dir="auto">اسم.*U\+202E.*<bdi dir="auto">שם.*U\+200F.*<bdi dir="auto">سبب.*U\+2066/s,
  );
  const check = {
    ...trunk.checks![0]!,
    name: "בדיקה\u202E",
    history: [{ commit: "0123456789ab\u2066", verdict: "pass", age: 0 }],
  };
  const exposure = [{ ...trunk.exposure![0]!, skipped_paths: ["مسار\u200F"] }];
  const trunkHtml = renderHtml(
    <TrunkView data={{ ...trunk, checks: [check], exposure }} now={now} showUtc />,
  );
  assert.match(
    trunkHtml,
    /בדיקה.*U\+202E.*history-visible.*0123456789ab.*U\+2066.*history-time.*class="utc".*مسار.*U\+200F/s,
  );
  for (const html of [badge, landingHtml, trunkHtml]) {
    assert.doesNotMatch(html, /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/);
  }
});

test("diffs name the file and hunk, summarize changes and label each line once", () => {
  const diff = renderHtml(
    <SimpleDiffView
      diff={{
        path: "ملف/<x>\u202E",
        hunks: [
          {
            header: "@@ -2,2 +5,2 @@",
            lines: [
              { kind: "remove", oldLine: 2, text: "removed" },
              { kind: "add", newLine: 5, text: "<script>\u2066خط" },
              { kind: "context", oldLine: 3, newLine: 6, text: "עברית" },
            ],
          },
        ],
      }}
    />,
  );
  assert.match(
    diff,
    /^<section class="card diff" role="region" aria-label="Diff for ملف\/&lt;x(?:&gt;|>)\[Bidirectional control character U\+202E \(RLO\)\]"/,
  );
  assert.match(diff, /<h2>Diff for <code><bdi dir="auto">ملف\/&lt;x(?:&gt;|>).*U\+202E/s);
  assert.match(diff, /Additions: 1 · Deletions: 1.*<h3><code><bdi dir="auto">@@ -2,2 \+5,2 @@/s);
  assert.match(
    diff,
    /class="sr-only">Removed line 2: <\/span><span aria-hidden="true">2<\/span>/,
  );
  assert.match(
    diff,
    /class="sr-only">Added line 5: <\/span><span aria-hidden="true"><\/span><span aria-hidden="true">5<\/span>/,
  );
  assert.match(diff, /class="sr-only">Context line 6: .*<bdi dir="auto">עברית<\/bdi>/);
  assert.match(diff, /<code><bdi dir="auto">&lt;script(?:&gt;|>).*U\+2066.*خط/);
  assert.doesNotMatch(diff, /<script>|[\u202E\u2066]/);
  assert.match(
    renderHtml(<SimpleDiffView diff={{ path: "empty" }} />),
    /Additions: 0 · Deletions: 0.*No diff lines/s,
  );
  assert.match(
    renderHtml(<SimpleDiffView diff={{ path: "empty", hunks: [{ header: "@@", lines: [] }] }} />),
    /@@.*No diff lines/s,
  );
});

test("UTC remains available when hidden and is shown without double-reading when toggled", () => {
  const local = renderHtml(<FormattedAge timestamp={0} now={0} showUtc={false} />);
  assert.match(local, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.match(local, /class="sr-only"> local time; 1970-01-01T00:00:00.000Z \(UTC\)/);
  assert.doesNotMatch(local, /class="utc"/);
  assert.match(
    renderHtml(<FormattedAge timestamp={0} now={0} showUtc />),
    /class="utc" aria-hidden="true"> · 1970-01-01T00:00:00.000Z \(UTC\)/,
  );
  assert.equal(renderHtml(<FormattedAge timestamp={null} now={0} showUtc />), "Time unknown");
});

test("recent commit history always displays local time and adds UTC only when enabled", () => {
  const check = {
    ...trunk.checks![0]!,
    history: [{ commit: "abc", verdict: "pass", age: 0 }],
  };
  const snapshot: TrunkViewData = { ...trunk, checks: [check] };
  const local = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(0);
  for (const showUtc of [false, true]) {
    const html = renderHtml(<TrunkView data={snapshot} now={0} showUtc={showUtc} />);
    const history = html.match(/<li class="history-mark[^]*?<\/li>/)?.[0] ?? "";
    const visibleAge =
      history.match(/class="history-time" aria-hidden="true">([^]*?)<\/time>/)?.[1] ?? "";
    assert.ok(visibleAge.includes(`Just now · ${escapeAttr(local)}`));
    assert.equal(visibleAge.includes('class="utc"'), showUtc);
    assert.match(
      history,
      /Commit <bdi dir="auto">abc<\/bdi>: Pass\. .*class="sr-only"> local time; 1970-01-01T00:00:00.000Z \(UTC\)/s,
    );
  }
});

test("message catalog is typed ES module without global coupling and covers all source files", () => {
  assert.equal(
    t("checkTotals", { passed: 0, failed: 2, notEvaluated: 3 }),
    "0 passed · 2 failed · 3 not evaluated",
  );
  assert.equal(t("jumpTo", { section: "{count}" }), "Go to {count}");
  assert.equal("SUPREMAL_MESSAGES" in globalThis, false);

  const srcDir = resolve(webDir, "src");
  const collectFiles = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) return collectFiles(full);
      if (
        /\.(ts|tsx)$/.test(entry.name) &&
        !entry.name.endsWith(".test.tsx") &&
        entry.name !== "test-dom.ts"
      ) {
        return [full];
      }
      return [];
    });
  for (const file of collectFiles(srcDir)) {
    const source = readFileSync(file, "utf8");
    assert.doesNotMatch(source, /SUPREMAL_MESSAGES/, file);
    assert.doesNotMatch(source, /innerHTML|dangerouslySetInnerHTML/, file);
    for (const [, key] of source.matchAll(/\bt\("([^"]+)"/g)) {
      assert.ok(key && key in messages, `${file}: unknown message key ${key}`);
    }
  }
  assert.match(indexHtml, /<script src="\/app\.js" defer><\/script>/);
  assert.doesNotMatch(indexHtml, /\/messages\.js/);
});

test("both token themes meet AA for all used foregrounds and component boundaries", () => {
  function luminance(hex: string): number {
    const digits =
      hex.length === 3 ? Array.from(hex, digit => digit.repeat(2)).join("") : hex;
    const pairs = digits.match(/../g) ?? [];
    const [r = 0, g = 0, b = 0] = pairs.map(pair => {
      const srgb = parseInt(pair, 16) / 255;
      return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  const themes = Array.from(tokensCss.matchAll(/:root\s*\{([^}]+)\}/g), ([, body]) =>
    Object.fromEntries(
      Array.from((body ?? "").matchAll(/--([\w-]+): #([\da-f]+);/g), ([, key, hex]) => [
        key!,
        luminance(hex!),
      ]),
    ),
  );
  assert.equal(themes.length, 2);
  for (const [index, colors] of themes.entries()) {
    const ratio = (a: string, b: string) =>
      (Math.max(colors[a]!, colors[b]!) + 0.05) /
      (Math.min(colors[a]!, colors[b]!) + 0.05);
    for (const background of ["page", "surface", "inset"]) {
      for (const foreground of [
        "text",
        "muted",
        "accent",
        "positive",
        "negative",
        "caution",
        "neutral",
      ]) {
        assert.ok(
          ratio(foreground, background) >= 4.5,
          `theme ${index}: ${foreground} / ${background} = ${ratio(foreground, background)}`,
        );
      }
      assert.ok(
        ratio("border", background) >= 3,
        `theme ${index}: border / ${background} = ${ratio("border", background)}`,
      );
    }
  }
});

test("view landmarks, section headings, live regions and accessibility styles are present", () => {
  const appHtml = renderHtml(<App />);
  assert.match(
    appHtml,
    /<a class="skip" href="#landing-panel">Skip to view<\/a>.*<header.*role="tablist" aria-label="Forge views".*<main/s,
  );
  for (const view of ["landing", "trunk", "reviews", "repositories"]) {
    assert.match(appHtml, new RegExp(`role="tab" id="${view}-tab" aria-controls="${view}-panel"`));
    assert.match(
      appHtml,
      new RegExp(`id="${view}-panel" role="tabpanel" aria-labelledby="${view}-tab" tabindex="0"`),
    );
  }
  assert.match(
    appHtml,
    /id="live-announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true"/,
  );
  assert.match(
    appHtml,
    /id="command-palette" role="dialog" aria-modal="true" aria-labelledby="command-title"/,
  );
  assert.match(
    appHtml,
    /<label for="command-search">Search commands<\/label>.*role="combobox" aria-expanded="true" aria-controls="command-options".*id="command-matches" role="status".*id="command-options" role="listbox"/s,
  );
  assert.match(appHtml, /class="repo-result" role="status" aria-live="polite"/);

  for (const html of [
    renderHtml(<LandingView data={landing} />),
    renderHtml(<TrunkView data={trunk} />),
  ]) {
    let level = 1;
    for (const [, heading] of html.matchAll(/<h([1-6])\b/g)) {
      assert.ok(Number(heading) <= level + 1);
      level = Number(heading);
    }
    for (const [section] of html.matchAll(/<section[^>]*>/g)) {
      const id = section.match(/aria-labelledby="([^"]+)"/)?.[1];
      assert.ok(id && html.match(new RegExp(`<h[23] id="${id}"`, "g"))?.length === 1, section);
    }
  }
  assert.match(appCss, /:focus-visible\s*\{\s*outline:/);
  assert.match(
    appCss,
    /prefers-reduced-motion: reduce.*animation: none.*transition: none.*scroll-behavior: auto/s,
  );
  assert.match(appCss, /prefers-contrast: more.*outline-width: 4px/s);
  assert.match(
    appCss,
    /forced-colors: active.*outline-color: Highlight.*CanvasText.*ButtonBorder/s,
  );
});

interface AppFixtureViews {
  landing?: LandingViewData;
  trunk?: TrunkViewData;
  reviews?: ReviewDiffData | null;
  repositories?: { data: { actor: string; items: HostedRepository[] } };
}

interface MockStorage {
  getItem: (key: string) => string | null;
  setItem: (key: string, value: string) => void;
}

function appFixture(
  tCtx: TestContext,
  views: AppFixtureViews = { landing, trunk },
  { localStorage }: { localStorage?: MockStorage } = {},
) {
  installRaf(tCtx);
  const doc = new MockDocument();
  const root = doc.createElement("div");
  root.id = "app";
  doc.body.appendChild(root);

  const windowNode = new MockElement("window", doc);
  const location = { hash: "#/landing" };
  const history = {
    pushState: (_s: unknown, _t: string, hash: string) => {
      location.hash = hash;
    },
    replaceState: (_s: unknown, _t: string, hash: string) => {
      location.hash = hash;
    },
  };
  const calls: string[] = [];
  let fail = false;

  const mockFetch = async (url: string) => {
    calls.push(url);
    const key = (
      url.startsWith("/api/repos?") ? "repositories" : url.split("/").at(-1)
    ) as keyof AppFixtureViews;
    const payload = views[key] ?? null;
    return {
      ok: !fail,
      json: async () => structuredClone(payload),
    };
  };

  const globals: Record<string, unknown> = {
    document: doc,
    window: windowNode,
    location,
    history,
    navigator: { onLine: true },
    fetch: mockFetch,
    localStorage,
  };
  const previousDescriptors = Object.entries(globals).map(
    ([key, value]) => {
      const previous = Object.getOwnPropertyDescriptor(globalThis, key);
      Object.defineProperty(globalThis, key, { value, configurable: true });
      return [key, previous] as const;
    },
  );

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    render(null, root as unknown as Element);
    for (const [key, previous] of previousDescriptors) {
      if (previous) Object.defineProperty(globalThis, key, previous);
      else delete (globalThis as Record<string, unknown>)[key];
    }
  };
  tCtx.after(cleanup);

  render(<App />, root as unknown as Element);
  const landingTab = doc.getElementById("landing-tab");
  landingTab?.focus();

  return {
    doc,
    cleanup,
    get: (id: string) => doc.getElementById(id)!,
    skip: () => doc.querySelector(".skip")!,
    calls,
    location,
    makeEditable: () => {
      const input = doc.createElement("input");
      doc.body.appendChild(input);
      return input;
    },
    rejectNext: () => {
      fail = true;
    },
    settle: async () => {
      for (let i = 0; i < 4; i++) await flush();
    },
    key: (target: MockElement, key: string, options: MockEventOptions = {}) =>
      target.dispatch("keydown", { key, ...options }),
  };
}

test("loading and refreshing announce empty, partial, and offline observations", async tCtx => {
  const views: AppFixtureViews = { landing: { data_status: "empty" }, trunk };
  const { get, key, settle } = appFixture(tCtx, views);
  await settle();
  assert.match(
    get("live-announcer").textContent,
    /Landing observations loaded\. No observations yet\. There is no local data/,
  );
  views.landing = {
    ...landing,
    data_status: "partial",
    missing_sources: ["Queue <stale>\u202E", "Checks"],
  };
  key(get("landing-tab"), "r");
  await settle();
  assert.equal(
    get("live-announcer").textContent,
    "Landing observations refreshed. Partial data. Missing or stale: Queue <stale>[Bidirectional control character U+202E (RLO)], Checks.",
  );
  views.landing = { ...landing, data_status: "offline" };
  key(get("landing-tab"), "r");
  await settle();
  assert.match(
    get("live-announcer").textContent,
    /Could not refresh Landing observations\. Offline\. Showing last-known observations/,
  );
});

test("keyboard palette filters commands, tracks selection, traps focus and runs the selected action", async tCtx => {
  const { get, doc, key, settle } = appFixture(tCtx);
  await settle();
  const trigger = get("commands-button");
  const search = get("command-search");
  const list = get("command-options");
  const matches = get("command-matches");
  const dialog = get("command-palette");
  trigger.focus();
  key(trigger, "k", { ctrlKey: true });
  await settle();
  assert.equal(dialog.open, true);
  assert.equal(doc.activeElement, search);
  assert.equal(matches.textContent, "9 matching commands");
  assert.equal(list.children[0]!.getAttribute("role"), "option");
  assert.equal(search.getAttribute("aria-activedescendant"), list.children[0]!.id);
  key(search, "ArrowDown");
  await settle();
  for (const keyName of ["Home", "End"]) {
    for (const modifier of ["shiftKey", "ctrlKey", "metaKey", "altKey"] as const) {
      assert.equal(key(search, keyName, { [modifier]: true }).defaultPrevented, false);
      assert.equal(search.getAttribute("aria-activedescendant"), list.children[1]!.id);
    }
  }
  key(search, "End");
  await settle();
  assert.equal(list.children.at(-1)!.getAttribute("aria-selected"), "true");
  key(search, "ArrowDown");
  await settle();
  assert.equal(list.children[0]!.getAttribute("aria-selected"), "true");
  key(search, "ArrowUp");
  await settle();
  assert.equal(list.children.at(-1)!.getAttribute("aria-selected"), "true");
  key(search, "Home");
  await settle();
  assert.equal(search.getAttribute("aria-activedescendant"), list.children[0]!.id);
  assert.equal(list.children[0]!.scrolled, true);
  key(search, "Tab", { shiftKey: true });
  assert.equal(doc.activeElement, get("command-close"));
  key(get("command-close"), "Tab");
  assert.equal(doc.activeElement, search);
  search.value = "unmatched";
  search.dispatch("input");
  await settle();
  assert.equal(matches.textContent, "No matching commands");
  assert.equal(search.getAttribute("aria-activedescendant"), null);
  key(search, "Enter");
  await settle();
  assert.equal(dialog.open, true);
  key(search, "Escape");
  await settle();
  assert.equal(doc.activeElement, trigger);
  assert.equal(dialog.open, false);
  trigger.dispatch("click");
  await settle();
  search.value = "STATE trunk";
  search.dispatch("input");
  await settle();
  assert.equal(matches.textContent, "1 matching command");
  assert.equal(list.children[0]!.textContent, "Go to Trunk state");
  key(search, "Enter");
  await settle();
  assert.equal(dialog.open, false);
  assert.equal(doc.activeElement, get("trunkState-heading"));
  assert.equal(get("landing-panel").hidden, false);
});

test("view shortcuts, refresh, UTC, and skip work without stealing editing keys", async tCtx => {
  const { get, doc, skip, calls, location, makeEditable, rejectNext, settle, key } =
    appFixture(tCtx);
  await settle();
  assert.equal(get("live-announcer").textContent, "Landing observations loaded.");
  const editor = makeEditable();
  for (const keyName of ["2", "r", "u"]) {
    assert.equal(key(editor, keyName).defaultPrevented, false);
  }
  const landingTab = get("landing-tab");
  assert.equal(key(landingTab, "2", { altKey: true }).defaultPrevented, false);
  assert.equal(key(landingTab, "r", { ctrlKey: true }).defaultPrevented, false);
  key(landingTab, "2");
  await settle();
  assert.equal(doc.activeElement, get("trunk-tab"));
  assert.equal(location.hash, "#/trunk");
  assert.equal(skip().href, "#trunk-panel");
  skip().dispatch("click");
  assert.equal(doc.activeElement, get("trunk-panel"));
  key(doc.activeElement!, "u");
  await settle();
  assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
  assert.equal(get("live-announcer").textContent, "UTC time shown.");
  assert.ok(withClass(get("trunk-panel"), "utc").length > 0);
  key(doc.activeElement!, "r");
  await settle();
  assert.equal(get("live-announcer").textContent, "Trunk observations refreshed.");
  rejectNext();
  key(doc.activeElement!, "r");
  await settle();
  assert.match(
    get("live-announcer").textContent,
    /Could not refresh Trunk observations\. Offline\. Showing last-known observations/,
  );
  assert.match(
    get("trunk-panel").querySelector(".view-status")!.textContent,
    /Offline.*Retry/,
  );
  assert.deepEqual(calls, [
    "/api/v1/views/landing",
    "/api/v1/views/trunk",
    "/api/v1/views/trunk",
    "/api/v1/views/trunk",
  ]);
  key(doc.activeElement!, "k", { metaKey: true });
  await settle();
  const search = get("command-search");
  assert.equal(doc.activeElement, search);
  assert.ok(
    get("command-options").children.some(
      option => option.textContent === "Go to Exposure report",
    ),
  );
  assert.ok(
    !get("command-options").children.some(
      option => option.textContent === "Go to Trunk state",
    ),
  );
  key(search, "Tab");
  assert.equal(doc.activeElement, get("character-shortcuts"));
  const shortcutsCheckbox = get("character-shortcuts");
  shortcutsCheckbox.checked = false;
  shortcutsCheckbox.dispatch("change");
  await settle();
  key(doc.activeElement!, "Escape");
  await settle();
  assert.equal(key(get("trunk-panel"), "1").defaultPrevented, false);
  assert.equal(get("trunk-panel").hidden, false);
  key(get("trunk-tab"), "Home");
  await settle();
  assert.equal(get("landing-panel").hidden, false);
});

const movedLines: ReviewDiffLine[] = [
  { kind: "moved_from", old_line: 3, text: "before", group_id: 7 },
  { kind: "moved_to", new_line: 5, text: "after", group_id: 7 },
];

const comparison = (
  files: ReviewDiffFile[],
  extra: Partial<ReviewDiffData> = {},
): ReviewDiffData => ({
  base_rev: "main",
  head_rev: "review",
  files,
  ...extra,
});

const textFile = (
  path: string,
  lines: ReviewDiffLine[],
  extra: Partial<ReviewDiffFile> = {},
): ReviewDiffFile => ({
  path,
  file_kind: "text",
  hunks: [{ header: "@@ -3 +5 @@", lines }],
  ...extra,
});

test("UTC toggle persists across reloads, handles storage errors, and emits view-aware Reviews announcements", async tCtx => {
  const store = new Map<string, string>();
  const localStorage: MockStorage = {
    getItem: key => (store.has(key) ? (store.get(key) ?? null) : null),
    setItem: (key, value) => {
      store.set(key, String(value));
    },
  };

  {
    const { get, key, settle, cleanup } = appFixture(tCtx, { landing, trunk }, { localStorage });
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "false");
    assert.equal(withClass(get("landing-panel"), "utc").length, 0);
    key(get("landing-tab"), "u");
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.equal(get("live-announcer").textContent, "UTC time shown.");
    assert.equal(store.get("supremal.showUtc"), "true");
    assert.ok(withClass(get("landing-panel"), "utc").length > 0);
    cleanup();
  }

  {
    const { get, key, settle, cleanup } = appFixture(tCtx, { landing, trunk }, { localStorage });
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.ok(withClass(get("landing-panel"), "utc").length > 0);

    key(get("landing-tab"), "3");
    await settle();
    key(get("reviews-tab"), "u");
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "false");
    assert.equal(store.get("supremal.showUtc"), "false");
    assert.equal(
      get("live-announcer").textContent,
      "UTC time disabled for views with timestamps.",
    );

    key(get("reviews-tab"), "u");
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.equal(store.get("supremal.showUtc"), "true");
    assert.equal(
      get("live-announcer").textContent,
      "UTC time enabled for views with timestamps.",
    );
    cleanup();
  }

  {
    const brokenStorage: MockStorage = {
      getItem() {
        throw new Error("blocked");
      },
      setItem() {
        throw new Error("blocked");
      },
    };
    const { get, key, settle, cleanup } = appFixture(
      tCtx,
      { landing, trunk },
      { localStorage: brokenStorage },
    );
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "false");
    key(get("landing-tab"), "u");
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.equal(get("live-announcer").textContent, "UTC time shown.");
    cleanup();
  }
});

test("Reviews is reachable with a keyboard shortcut and announces a missing diff", async tCtx => {
  const { get, key, settle, calls, skip, doc } = appFixture(tCtx);
  await settle();
  key(get("landing-tab"), "3");
  await settle();
  assert.equal(doc.activeElement, get("reviews-tab"));
  assert.equal(skip().href, "#reviews-panel");
  assert.equal(calls.at(-1), "/api/v1/views/reviews");
  assert.equal(
    get("live-announcer").textContent,
    "Reviews observations loaded. No review diff available.",
  );
});

test("refresh preserves the Reviews workspace when the comparison has not changed", async tCtx => {
  const views: AppFixtureViews = {
    landing,
    trunk,
    reviews: comparison([
      textFile("first.rs", movedLines),
      textFile("derived.rs", movedLines, { collapsed_by_default: true }),
    ]),
  };
  const { get, key, settle, calls, rejectNext } = appFixture(tCtx, views);
  const tab = get("reviews-tab");
  const panel = get("reviews-panel");
  key(get("landing-tab"), "3");
  await settle();
  const select = findElements(panel, el => el.localName === "select")[0]!;
  select.value = "1";
  select.dispatch("change");
  await settle();
  findButton(panel, "Split")!.dispatch("click");
  await settle();
  findButton(panel, "Expand")!.dispatch("click");
  await settle();
  const scroller = withClass(panel, "diff-scroll")[0]!;
  scroller.scrollTop = 28;
  key(tab, "r");
  await settle();
  assert.equal(calls.at(-1), "/api/v1/views/reviews");
  assert.equal(get("live-announcer").textContent, "Reviews observations refreshed.");
  assert.equal(findElements(panel, el => el.localName === "select")[0], select);
  assert.equal(select.value, "1");
  assert.equal(findButton(panel, "Split")!.getAttribute("aria-pressed"), "true");
  assert.equal(findButton(panel, "Collapse")!.getAttribute("aria-expanded"), "true");
  assert.equal(withClass(panel, "diff-scroll")[0], scroller);
  assert.equal(scroller.scrollTop, 28);
  views.reviews = comparison([textFile("changed.rs", movedLines)]);
  key(tab, "r");
  await settle();
  assert.equal(withClass(panel, "review-path")[0]!.textContent, "changed.rs");
  rejectNext();
  key(tab, "r");
  await settle();
  assert.match(get("live-announcer").textContent, /Could not refresh Reviews observations/);
  assert.equal(withClass(panel, "review-path")[0]!.textContent, "changed.rs");
});

function selectFile(root: MockElement, index: number) {
  const select = root.querySelector("select")!;
  select.value = String(index);
  select.dispatch("change");
}

test("Reviews switches between unified and split rows, shows moves and renames, and expands derived files", async tCtx => {
  const { doc, container } = mountComponent(
    tCtx,
    <ReviewsView
      diff={comparison([
        textFile("new.rs", movedLines, { old_path: "old.rs", similarity: 93 }),
        textFile("caps.json", movedLines, {
          collapsed_by_default: true,
          derived_rule: "add_differences",
        }),
      ])}
    />,
  );
  assert.match(container.textContent, /main \.\. review/);
  assert.match(container.textContent, /old.rs → new.rs \(93%\)/);
  assert.equal(withClass(container, "diff-lines").length, 2);
  assert.match(withClass(container, "diff-moved_from")[0]!.textContent, /Moved from #7/);
  assert.match(withClass(container, "diff-moved_to")[0]!.textContent, /Moved to #7/);
  findButton(container, "Split")!.dispatch("click");
  await flush();
  assert.equal(findButton(container, "Split")!.getAttribute("aria-pressed"), "true");
  assert.equal(withClass(container, "diff-lines").length, 1);
  assert.equal(withClass(container, "diff-lines")[0]!.children.length, 2);
  findButton(container, "Unified")!.dispatch("click");
  await flush();
  assert.equal(withClass(container, "diff-lines").length, 2);
  selectFile(container, 1);
  await flush();
  assert.match(container.textContent, /Derived · add_differences/);
  assert.equal(withClass(container, "diff-lines").length, 0);
  const toggle = findButton(container, "Expand")!;
  assert.equal(toggle.getAttribute("aria-expanded"), "false");
  toggle.dispatch("click");
  await flush();
  assert.equal(findButton(container, "Collapse")!.getAttribute("aria-expanded"), "true");
  assert.equal(doc.activeElement, findButton(container, "Collapse"));
  assert.equal(withClass(container, "diff-lines").length, 2);
  findButton(container, "Collapse")!.dispatch("click");
  await flush();
  assert.equal(withClass(container, "diff-lines").length, 0);
});

test("Reviews handles empty comparisons and renders only current anchors inline", async tCtx => {
  const { container } = mountComponent(tCtx, <ReviewsView diff={null} />);
  assert.match(container.textContent, /No review diff available/);
  render(
    <ReviewsView
      diff={comparison([], { compared_against_rev: "old", trunk_changes_removed: true })}
    />,
    container as unknown as Element,
  );
  assert.match(container.textContent, /Changes since last review · trunk changes removed/);
  assert.match(container.textContent, /Nothing changed since last review/);
  render(
    <ReviewsView
      diff={comparison([textFile("a.rs", movedLines)], {
        comments: [
          {
            author: "Inline reviewer",
            body: "check new line",
            placement: { kind: "current", path: "a.rs", line: 5, side: "new" },
          },
          {
            author: "Old reviewer",
            body: "old comment",
            placement: {
              kind: "outdated",
              original_revision: "old-oid",
              original_path: "old.rs",
              original_line: 6,
              reason: "ambiguous",
            },
          },
        ],
      })}
    />,
    container as unknown as Element,
  );
  assert.match(withClass(container, "diff-lines")[1]!.textContent, /after/);
  const comments = withClass(container, "review-comment");
  assert.equal(comments[0]!.textContent, "new line 5 · Inline reviewer: check new line");
  assert.equal(comments[1]!.textContent, "Old reviewer: old comment");
  assert.match(container.textContent, /Outdatedold-oid · old.rs:6 · ambiguous/);
  findButton(container, "Split")!.dispatch("click");
  await flush();
  assert.equal(withClass(container, "review-comment")[0]!.textContent, comments[0]!.textContent);
});

test("Reviews renders allowed raster data and plain fallbacks without accepting remote or SVG sources", async tCtx => {
  const png = {
    mime: "image/png",
    data_base64:
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    byte_size: 68,
  };
  const { container } = mountComponent(
    tCtx,
    <ReviewsView
      diff={comparison([
        { path: "pixel.png", file_kind: "image", image_new: png },
        { path: "plain.bin", file_kind: "binary", byte_size: 19 },
        { path: "large.png", file_kind: "image", image_new: { ...png, truncated: true } },
        { path: "bad.svg", file_kind: "image", image_new: { ...png, mime: "image/svg+xml" } },
        {
          path: "remote.png",
          file_kind: "image",
          image_new: { ...png, data_base64: "https://evil.example/x.png" },
        },
      ])}
    />,
  );
  assert.equal(container.querySelector("img")!.src, `data:image/png;base64,${png.data_base64}`);
  selectFile(container, 1);
  await flush();
  assert.match(container.textContent, /Binary file \(19 bytes\) — preview unavailable/);
  for (const index of [2, 3, 4]) {
    selectFile(container, index);
    await flush();
    assert.equal(container.querySelector("img"), null);
    assert.match(container.textContent, /Binary file \(68 bytes\) — preview unavailable/);
  }
});

test("Reviews never parses hostile SVG, HTML, or Markdown as markup", tCtx => {
  const malicious = [
    "<script>alert(1)</script>",
    '<svg onload="alert(1)">',
    '<img src="https://evil.example/x.png" onerror="alert(1)">',
    "[click](javascript:alert(1)) ![](https://evil.example/y.png)",
  ];
  const { container } = mountComponent(
    tCtx,
    <ReviewsView
      diff={comparison(
        [
          {
            ...textFile(
              malicious[1]!,
              malicious.map((text, i) => ({ kind: "added", text, new_line: i + 1 })),
            ),
            old_path: malicious[0]!,
            similarity: 91,
          },
        ],
        {
          comments: [
            {
              author: malicious[0]!,
              body: malicious[3]!,
              placement: { kind: "current", path: malicious[1]!, line: 1, side: "new" },
            },
            {
              author: malicious[1]!,
              body: malicious[2]!,
              placement: {
                kind: "outdated",
                original_path: malicious[3]!,
                reason: malicious[0]!,
              },
            },
          ],
        },
      )}
    />,
  );
  for (const text of malicious) assert.ok(container.textContent.includes(text));
  assert.equal(
    findElements(container, el => ["script", "svg", "img", "a"].includes(el.localName)).length,
    0,
  );
  assert.equal(
    findElements(container, el =>
      [...el.attributes].some(
        ([name, value]) =>
          /^on(load|error)$/.test(name) ||
          (/^(src|href)$/.test(name) && /^(https?:|javascript:)/.test(value)),
      ),
    ).length,
    0,
  );
});

test("Reviews labels real diff sections and lines, and isolates bidi controls in diff content", tCtx => {
  const { container } = mountComponent(
    tCtx,
    <ReviewsView
      diff={comparison([
        textFile(
          "ملف\u202E",
          [
            { kind: "removed", old_line: 3, text: "עברית\u200F" },
            { kind: "added", new_line: 5, text: "العربية\u2066" },
          ],
          { additions: 1, deletions: 1 },
        ),
      ])}
    />,
  );
  assert.equal(container.querySelector("section")!.getAttribute("aria-labelledby"), "reviewFile-heading");
  assert.equal(container.querySelector("h2")!.id, "reviewFile-heading");
  assert.equal(container.querySelector("h3")!.textContent, "@@ -3 +5 @@");
  assert.match(container.textContent, /Additions: 1 · Deletions: 1/);
  assert.deepEqual(
    withClass(container, "diff-number").map(el => el.getAttribute("aria-hidden")),
    ["true", "true"],
  );
  assert.match(withClass(container, "diff-removed")[0]!.textContent, /^Removed line 3:/);
  assert.match(withClass(container, "diff-added")[0]!.textContent, /^Added line 5:/);
  assert.match(
    container.querySelector("option")!.textContent,
    /ملف\[Bidirectional control character U\+202E \(RLO\)\]/,
  );
  assert.equal(container.querySelector("code")!.querySelector("bdi")!.getAttribute("dir"), "auto");
  assert.deepEqual(
    withClass(container, "bidi-mark").map(el => el.getAttribute("aria-label")),
    [
      "Bidirectional control character U+202E (RLO)",
      "Bidirectional control character U+200F (RLM)",
      "Bidirectional control character U+2066 (LRI)",
    ],
  );
  assert.doesNotMatch(container.textContent, /[\u202E\u200F\u2066]/);
});

test("Reviews announces both sides of unified context and the corresponding split line numbers", async tCtx => {
  const { container } = mountComponent(
    tCtx,
    <ReviewsView
      diff={comparison([
        textFile("context.rs", [
          { kind: "context", old_line: 3, new_line: 5, text: "retained" },
          { kind: "context", new_line: 6, text: "only new number" },
        ]),
      ])}
    />,
  );
  const labels = () => withClass(container, "sr-only").map(el => el.textContent);
  assert.deepEqual(labels(), ["Context, old line 3, new line 5: ", "Context line 6: "]);
  assert.ok(
    withClass(container, "diff-number").every(el => el.getAttribute("aria-hidden") === "true"),
  );
  findButton(container, "Split")!.dispatch("click");
  await flush();
  assert.deepEqual(labels().slice(0, 2), ["Context line 3: ", "Context line 5: "]);
});

test("500 files and 10,000 lines mount bounded windows in under one second p95", async tCtx => {
  const lines: ReviewDiffLine[] = Array.from({ length: 10_000 }, (_, i) => ({
    kind: "added",
    new_line: i + 1,
    text: `line ${i + 1}`,
  }));
  const cases: Array<readonly [string, ReviewDiffData]> = [
    [
      "500 files",
      comparison(Array.from({ length: 500 }, (_, i) => textFile(`file-${i}`, lines.slice(0, 30)))),
    ],
    ["10,000 lines", comparison([textFile("large", lines)])],
  ];

  const doc = new MockDocument();
  const previousDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  Object.defineProperty(globalThis, "document", { value: doc, configurable: true });
  tCtx.after(() => {
    if (previousDocument) Object.defineProperty(globalThis, "document", previousDocument);
    else delete (globalThis as Record<string, unknown>).document;
  });

  for (const [name, diff] of cases) {
    const timings: number[] = [];
    for (let iter = 0; iter < 20; iter++) {
      const container = doc.createElement("main");
      doc.body.appendChild(container);
      const start = performance.now();
      render(<ReviewsView diff={diff} />, container as unknown as Element);
      const elapsed = performance.now() - start;
      assert.ok(withClass(container, "diff-row").length <= 120);
      assert.ok(findElements(container).length < 1500);
      if ((diff.files?.length ?? 0) > 1) {
        selectFile(container, 499);
        await flush();
        assert.match(withClass(container, "review-path")[0]!.textContent, /file-499/);
      } else {
        const scroller = withClass(container, "diff-scroll")[0]!;
        scroller.scrollTop = 9950 * 28;
        scroller.dispatch("scroll");
        await flush();
        assert.match(scroller.textContent, /line 10000/);
        assert.ok(withClass(container, "diff-row").length <= 120);
        assert.doesNotMatch(scroller.textContent, /@@ -3/);
      }
      render(null, container as unknown as Element);
      doc.body.removeChild(container);
      timings.push(elapsed);
    }
    timings.sort((a, b) => a - b);
    const p95 = timings[18]!;
    tCtx.diagnostic(`${name} Preact DOM projection p95: ${p95.toFixed(1)} ms`);
    assert.ok(p95 < 1000);
  }
});
