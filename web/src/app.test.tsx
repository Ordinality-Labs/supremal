import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { join, resolve } from "node:path";
import test from "node:test";
import { Window } from "happy-dom";
import { options, render } from "preact";
import { renderToString } from "preact-render-to-string";
import { App } from "./App";
import { BidiText, plainText } from "./components/BidiText";
import { ViewStatusBanner } from "./components/Notice";
import { Timestamp } from "./components/Timestamp";
import { messages, t } from "./messages";
import type { DiffFile, DiffLine, LandingData, ReviewDiffData, TrunkData } from "./types";
import { LandingView } from "./views/LandingView";
import { RepositoriesView, repositoryRequest } from "./views/RepositoriesView";
import { ReviewsView } from "./views/ReviewsView";
import { TrunkView } from "./views/TrunkView";

const webDir = process.cwd();
const fixturePath = resolve(webDir, "../fixtures/ui-view.json");
const fixture = JSON.parse(readFileSync(fixturePath, "utf8")) as { landing: LandingData; trunk: TrunkData };
const { landing, trunk } = fixture;
const css = readFileSync(resolve(webDir, "src/app.css"), "utf8");
const tokens = readFileSync(resolve(webDir, "../docs/prototypes/tokens.css"), "utf8");
const now = 1798648200000;

function collectSourceFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) results.push(...collectSourceFiles(full));
    else if ((entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) && !entry.name.endsWith(".test.tsx")) {
      results.push(full);
    }
  }
  return results;
}

function flush(): Promise<void> {
  return new Promise((resolveDone) => setTimeout(resolveDone, 10));
}

function setupDom(
  tCtx: test.TestContext,
  initialHash = "#/landing",
  optionsArg: { onLine?: boolean; localStorage?: { getItem(key: string): string | null; setItem(key: string, value: string): void } } = {},
) {
  const win = new Window({ url: `http://127.0.0.1/${initialHash}` });
  const container = win.document.createElement("div");
  container.id = "app";
  win.document.body.appendChild(container);

  const globals: Record<string, unknown> = {
    window: win,
    document: win.document,
    location: win.location,
    history: win.history,
    navigator: { onLine: optionsArg.onLine ?? true },
    localStorage: optionsArg.localStorage,
    HTMLElement: win.HTMLElement,
    Node: win.Node,
    Event: win.Event,
    KeyboardEvent: win.KeyboardEvent,
    MouseEvent: win.MouseEvent,
    CustomEvent: win.CustomEvent,
    FormData: win.FormData,
    requestAnimationFrame: (cb: (time: number) => void) => setTimeout(() => cb(performance.now()), 0),
    cancelAnimationFrame: (id: ReturnType<typeof setTimeout>) => clearTimeout(id),
  };

  const saved = new Map<string, PropertyDescriptor | undefined>();
  for (const [key, value] of Object.entries(globals)) {
    saved.set(key, Object.getOwnPropertyDescriptor(globalThis, key));
    Object.defineProperty(globalThis, key, { value, configurable: true, writable: true });
  }

  const prevRaf = options.requestAnimationFrame;
  options.requestAnimationFrame = (cb) => setTimeout(cb, 0);

  tCtx.after(() => {
    render(null, container);
    options.requestAnimationFrame = prevRaf;
    void win.happyDOM.close();
    for (const [key, desc] of saved.entries()) {
      if (desc) Object.defineProperty(globalThis, key, desc);
      else delete (globalThis as Record<string, unknown>)[key];
    }
  });

  return { win, document: win.document, container };
}

test("Repositories shows visibility, lifecycle controls, empty state, and safe descriptions", () => {
  const repo = {
    id: "a1",
    owner: "Local",
    name: "repo",
    state: "active",
    visibility: "private",
    description: "<img onerror='x'>",
    size_bytes: 42,
  };
  const noop = async () => {};
  assert.doesNotMatch(renderToString(<RepositoriesView data={undefined} onRefresh={noop} />), /repo-list/);
  assert.match(renderToString(<RepositoriesView data={{ actor: "local", items: [] }} onRefresh={noop} />), /No repositories/);
  const renderOne = (item: typeof repo & { purge_after_ms?: number }, actor = "local") =>
    renderToString(<RepositoriesView data={{ actor, items: [item] }} onRefresh={noop} />);

  const html = renderOne(repo);
  assert.match(html, /Private · Active · 42 bytes/);
  assert.match(html, /&lt;img/);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /<label for="rename-name-a1">New name/);
  for (const action of ["rename", "archive", "delete"]) {
    assert.match(html, new RegExp(`data-repo-action="${action}"`));
  }
  assert.doesNotMatch(renderOne({ ...repo, visibility: "public" }, "other"), /data-repo-action="rename"/);
  assert.match(renderOne({ ...repo, state: "archived" }), /data-repo-action="unarchive"/);
  const deleted = renderOne({ ...repo, state: "deleted", purge_after_ms: now });
  assert.match(deleted, /Recoverable until.*data-repo-action="restore"/s);
  assert.doesNotMatch(deleted, /data-repo-action="delete"/);
});

test("Repository controls issue the corresponding local API requests", () => {
  const repo = { owner: "local", name: "one", id: "a1" };
  const call = (action: string, values: [string, string][] = []) => repositoryRequest(action, new Map(values), repo);
  assert.deepEqual(call("create", [["name", "one"], ["description", "notes"]]), [
    "/api/repos",
    "POST",
    { name: "one", description: "notes", visibility: "private" },
  ]);
  const publicCreate = call("create", [["public", "on"]]);
  assert.equal((publicCreate?.[2] as { visibility: string }).visibility, "public");
  assert.deepEqual(call("show", [["address", "local/old"]]), ["/api/repos/local/old", "GET"]);
  assert.equal(call("show", [["address", "bad"]]), null);
  assert.deepEqual(call("rename", [["new_name", "two"]]), [
    "/api/repos/local/one/rename?expected_id=a1",
    "POST",
    { new_name: "two" },
  ]);
  for (const action of ["archive", "unarchive"]) {
    assert.deepEqual(call(action), [`/api/repos/local/one/${action}?expected_id=a1`, "POST", undefined]);
  }
  assert.deepEqual(call("delete"), ["/api/repos/local/one?expected_id=a1", "DELETE"]);
  assert.deepEqual(call("restore", [["new_name", "two"]]), ["/api/repos/id/a1/restore", "POST", { new_name: "two" }]);
});

test("Landing answers all three questions on the first screen", () => {
  const html = renderToString(<LandingView data={landing} now={now} />);
  assert.match(html, /Trunk state.*×<\/span> Broken/s);
  assert.match(html, /main.*6d3be48.*0 passed · 1 failed · 0 not evaluated.*Updated/s);
  assert.match(html, /Open incident.*INC-42.*Integration tests.*PR #218.*batch-77.*Batch ran check<\/dt><dd>No.*Affected changes<\/dt><dd>12/s);
  assert.match(html, /Decide · Needs a decision.*Approve the integration test repair.*Repair · Needs a fix.*Wait · Blocked or in progress.*Landing is paused while trunk is broken.*Unknown · Not enough evidence/s);
  assert.match(html, /Account: <\/span><bdi dir="auto">工程 &amp; QA<\/bdi>.*Repository: <\/span><bdi dir="auto">例\/forge<\/bdi>/s);
  assert.equal((html.match(/class="count">\(1\)/g) ?? []).length, 4);
  assert.match(html, /30m ago/);
});

test("Trunk shows verdict glyphs with words, accessible history, StatusBadge for breakages, and exposure", () => {
  const html = renderToString(<TrunkView data={trunk} now={now} />);
  assert.match(html, /Check verdicts.*Integration tests.*×<\/span> Fail/s);
  assert.match(html, /aria-label="Recent commit history".*Commit <\/span><bdi dir="auto">6d3be48<\/bdi>.*Fail.*Commit <\/span><bdi dir="auto">2871ffd<\/bdi>.*Pass.*Commit <\/span><bdi dir="auto">ec4b281<\/bdi>.*Not evaluated/s);
  assert.match(html, /class="history-visible" aria-hidden="true"><code><bdi dir="auto">6d3be48<\/bdi><\/code> × Fail<\/span>/);
  assert.match(html, /class="history-visible" aria-hidden="true"><code><bdi dir="auto">2871ffd<\/bdi><\/code> ✓ Pass<\/span>/);
  // Breakages entry.status renders through StatusBadge with both words and glyph/tone
  assert.match(html, /Past breakages.*INC-31.*PR #201.*batch-68.*Batch ran check<\/dt><dd>Yes.*PR #206.*<span class="status state-positive"><span aria-hidden="true">✓<\/span> <bdi dir="auto">Resolved<\/bdi><\/span>/s);
  assert.match(html, /Exposure report.*Skipped path patterns.*docs\/\*\*.*Documentation-only landing batches/s);
  for (const field of ["Account", "Repository", "Reason", "Age"]) {
    assert.equal(html.split(`<dt>${field}</dt>`).length - 1, 3);
  }
});

test("states distinguish no data, available partial data, and offline retry with or without data", () => {
  const empty: LandingData = { data_status: "empty", trunk: null, open_incident: null, groups: [] };
  const emptyTrunk: TrunkData = { data_status: "empty", checks: [], breakages: [], exposure: [] };
  assert.match(renderToString(<ViewStatusBanner data={empty} />), /○<\/span> No observations yet/);
  assert.equal(renderToString(<LandingView data={empty} />), "");
  assert.equal(renderToString(<TrunkView data={emptyTrunk} />), "");
  assert.match(renderToString(<ViewStatusBanner data={undefined} loading />), /…<\/span> Loading/);
  assert.equal(renderToString(<ViewStatusBanner data={landing} />), "");

  const partial: LandingData = { ...landing, data_status: "partial", missing_sources: ["Queue <stale>", "Checks"] };
  assert.match(
    renderToString(<ViewStatusBanner data={partial} />),
    /!<\/span> Partial data.*Missing or stale: .*<bdi dir="auto">Queue &lt;stale(?:&gt;|>)<\/bdi>.*, <bdi dir="auto">Checks<\/bdi>/,
  );
  assert.match(renderToString(<LandingView data={partial} />), /INC-42/);

  const offline: TrunkData = { ...trunk, data_status: "offline" };
  assert.match(renderToString(<ViewStatusBanner data={offline} onRetry={() => {}} />), /×<\/span> Offline.*last-known observations.*Retry/);
  assert.match(renderToString(<TrunkView data={offline} />), /Recent commit history/);
  assert.match(renderToString(<ViewStatusBanner data={landing} offline onRetry={() => {}} />), /last-known observations/);
  assert.match(renderToString(<ViewStatusBanner data={undefined} offline onRetry={() => {}} />), /No observations are available offline.*Retry/);
  assert.match(renderToString(<ViewStatusBanner data={empty} offline onRetry={() => {}} />), /No observations are available offline/);
});

test("known-but-unpopulated sections do not imply a healthy trunk or an open incident", () => {
  assert.match(
    renderToString(<LandingView data={{ ...landing, trunk: null, open_incident: null, groups: [] }} />),
    /Unknown.*No trunk verdict available.*No open incident.*No changes in this group/s,
  );
  assert.match(
    renderToString(<TrunkView data={{ ...trunk, checks: [], breakages: [], exposure: [] }} />),
    /No check verdicts recorded.*No past breakages recorded.*No landing batches are known/s,
  );
});

test("untrusted text is escaped in both text and attributes; dates show local time and UTC", () => {
  const untrusted = `<img src=x onerror="x"> ' & 🎉`;
  const row = { change: untrusted, account: untrusted, repository: untrusted, reason: untrusted, age: 0 };
  const html = renderToString(<LandingView data={{ ...landing, groups: [{ bucket: "decide", changes: [row] }] }} now={90000} />);
  assert.doesNotMatch(html, /<img/);
  assert.equal((html.match(/&lt;img src=x onerror=(?:&quot;|")x(?:&quot;|")(?:&gt;|>)/g) ?? []).length, 4);

  const check = { ...trunk.checks[0], name: untrusted, history: [{ commit: untrusted, verdict: "pass" as const, age: 0 }] };
  const trunkHtml = renderToString(<TrunkView data={{ ...trunk, checks: [check] }} />);
  assert.match(trunkHtml, /title="&lt;img src=x onerror=&quot;x&quot;(?:&gt;|>) (?:&#39;|') &amp; 🎉: Pass"/);
  assert.doesNotMatch(trunkHtml, /<img src=x/);

  const localFormatter = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  });
  const local = localFormatter.format(0);
  const tzPart = localFormatter.formatToParts(0).find((part) => part.type === "timeZoneName")?.value;
  assert.ok(tzPart);
  const age = renderToString(<Timestamp timestamp={0} now={90000} />);
  assert.ok(age.includes(`1m ago · ${local}`));
  assert.ok(age.includes(tzPart));
  assert.match(age, /datetime="1970-01-01T00:00:00.000Z"/);
  assert.match(age, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.equal(renderToString(<Timestamp timestamp={null} />), "Time unknown");
  assert.equal(renderToString(<Timestamp timestamp={Number.MAX_VALUE} />), "Time unknown");
});

test("Timestamp renders future clock skew explicitly and omits invalid ISO datetime years", () => {
  const base = Date.UTC(2027, 0, 1, 12, 0, 0);
  assert.match(renderToString(<Timestamp timestamp={base + 500} now={base} />), />In 1s · /);
  assert.match(renderToString(<Timestamp timestamp={base + 45_000} now={base} />), />In 45s · /);
  assert.match(renderToString(<Timestamp timestamp={base + 5 * 60_000} now={base} />), />In 5m · /);
  assert.match(renderToString(<Timestamp timestamp={base + 3 * 3600_000} now={base} />), />In 3h · /);
  assert.match(renderToString(<Timestamp timestamp={base + 2 * 86400_000} now={base} />), />In 2d · /);
  assert.doesNotMatch(renderToString(<Timestamp timestamp={base + 45_000} now={base} />), /Just now/);

  const year1 = Date.parse("0001-01-01T00:00:00.000Z");
  const year9999 = Date.parse("9999-12-31T23:59:59.999Z");
  const year0 = Date.parse("0000-01-01T00:00:00.000Z");
  const yearNeg = Date.parse("-000001-01-01T00:00:00.000Z");
  const year10000 = Date.parse("+010000-01-01T00:00:00.000Z");

  assert.match(
    renderToString(<Timestamp timestamp={year1} now={base} />),
    /<time datetime="0001-01-01T00:00:00.000Z" title="0001-01-01T00:00:00.000Z \(UTC\)">/,
  );
  assert.match(
    renderToString(<Timestamp timestamp={year9999} now={base} />),
    /<time datetime="9999-12-31T23:59:59.999Z" title="9999-12-31T23:59:59.999Z \(UTC\)">/,
  );
  for (const outOfRange of [year0, yearNeg, year10000]) {
    const html = renderToString(<Timestamp timestamp={outOfRange} now={base} showUtc />);
    assert.doesNotMatch(html, /\bdatetime=/);
    assert.match(html, /^<time title="[^"]+ \(UTC\)">/);
    assert.match(html, /class="utc"/);
  }
});

test("200 changes render in under 1 second p95", (tCtx) => {
  const groups = landing.groups.map((group) => ({ ...group, changes: Array(50).fill(group.changes[0]) }));
  const large: LandingData = { ...landing, groups };
  const timings = Array.from({ length: 20 }, () => {
    const start = performance.now();
    const html = renderToString(<LandingView data={large} now={now} />);
    const elapsed = performance.now() - start;
    assert.equal((html.match(/class="change"/g) ?? []).length, 200);
    return elapsed;
  }).sort((a, b) => a - b);
  const p95 = timings[18];
  tCtx.diagnostic(`200-change Preact render p95: ${p95.toFixed(1)} ms`);
  assert.ok(p95 < 1000);
});

test("bidi controls are visible, escaped and described in RTL and mixed-script text", () => {
  const controls = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";
  const badge = renderToString(<BidiText value={`עברית العربية 工程 <em>${controls}`} />);
  assert.match(badge, /^<bdi dir="auto">עברית العربية 工程 &lt;em(?:&gt;|>)/);
  assert.equal((badge.match(/class="bidi-mark"/g) ?? []).length, 12);
  assert.doesNotMatch(badge, /aria-label=/);
  for (const [point, name] of [["202E", "RLO"], ["2066", "LRI"], ["200F", "RLM"]]) {
    const description = `Bidirectional control character U+${point} (${name})`;
    assert.ok(badge.includes(`title="${description}"`));
    assert.ok(badge.includes(`<span aria-hidden="true">U+${point}</span><span class="sr-only">${description}</span>`));
  }
  const row = { ...landing.groups[0].changes[0], change: "اسم\u202E", account: "שם\u200F", reason: "سبب\u2066" };
  const landingHtml = renderToString(<LandingView data={{ ...landing, groups: [{ bucket: "decide", changes: [row] }] }} />);
  assert.match(landingHtml, /<bdi dir="auto">اسم.*U\+202E.*<bdi dir="auto">שם.*U\+200F.*<bdi dir="auto">سبب.*U\+2066/s);

  const check = { ...trunk.checks[0], name: "בדיקה\u202E", history: [{ commit: "0123456789ab\u2066", verdict: "pass" as const, age: 0 }] };
  const exposure = [{ ...trunk.exposure[0], skipped_paths: ["مسار\u200F"] }];
  const trunkHtml = renderToString(<TrunkView data={{ ...trunk, checks: [check], exposure }} now={now} showUtc />);
  assert.match(trunkHtml, /בדיקה.*U\+202E.*history-visible.*0123456789ab.*U\+2066.*history-time.*class="utc".*مسار.*U\+200F/s);
  for (const html of [badge, landingHtml, trunkHtml]) {
    assert.doesNotMatch(html, /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/);
  }
});

test("invisible Unicode controls are badged accurately while preserving normal whitespace", () => {
  const cases: readonly [string, string, string][] = [
    ["\u200B", "U+200B", "ZWSP"],
    ["\u200C", "U+200C", "ZWNJ"],
    ["\u200D", "U+200D", "ZWJ"],
    ["\u2060", "U+2060", "WJ"],
    ["\uFEFF", "U+FEFF", "BOM"],
    ["\u00AD", "U+00AD", "SHY"],
    ["\u2028", "U+2028", "LS"],
    ["\u2029", "U+2029", "PS"],
    ["\u0000", "U+0000", "NUL"],
    ["\u0007", "U+0007", "C0"],
    ["\u000B", "U+000B", "VT"],
    ["\u000C", "U+000C", "FF"],
    ["\u001B", "U+001B", "ESC"],
    ["\u007F", "U+007F", "DEL"],
    ["\u0085", "U+0085", "C1"],
    ["\u{E0000}", "U+E0000", "TAG"],
    ["\u{E0001}", "U+E0001", "TAG"],
    ["\u{E0061}", "U+E0061", "TAG"],
    ["\u{E007F}", "U+E007F", "TAG"],
  ];
  const sample = cases.map(([ch]) => ch).join("");
  const html = renderToString(<BidiText value={`ok\tline1\nline2\r${sample}`} />);
  assert.doesNotMatch(html, /aria-label=/);
  assert.equal((html.match(/class="bidi-mark"/g) ?? []).length, cases.length);
  assert.ok(html.startsWith('<bdi dir="auto">ok\tline1\nline2\r<span class="bidi-mark"'));
  assert.equal(plainText("a\tb\nc\rd"), "a\tb\nc\rd");
  assert.equal(renderToString(<BidiText value={"a\tb\nc\rd"} />), '<bdi dir="auto">a\tb\nc\rd</bdi>');
  for (const [ch, point, name] of cases) {
    const description = `Invisible control character ${point} (${name})`;
    assert.equal(plainText(`x${ch}y`), `x[${description}]y`);
    assert.ok(html.includes(`title="${description}"`));
    assert.ok(html.includes(`<span aria-hidden="true">${point}</span><span class="sr-only">${description}</span>`));
  }
  const hiddenCommit = { ...trunk.checks[0], history: [{ commit: "0123456789ab\u{E0001}", verdict: "pass" as const, age: 0 }] };
  const trunkHtml = renderToString(<TrunkView data={{ ...trunk, checks: [hiddenCommit] }} now={now} />);
  assert.match(trunkHtml, /history-visible.*0123456789ab.*U\+E0001/s);
  assert.doesNotMatch(trunkHtml, /\u{E0001}/u);
});

test("UTC remains available when hidden and is shown without double-reading when toggled", () => {
  const local = renderToString(<Timestamp timestamp={0} now={0} showUtc={false} />);
  assert.match(local, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.match(local, /class="sr-only"> local time; 1970-01-01T00:00:00.000Z \(UTC\)/);
  assert.doesNotMatch(local, /class="utc"/);
  assert.match(renderToString(<Timestamp timestamp={0} now={0} showUtc />), /class="utc" aria-hidden="true"> · 1970-01-01T00:00:00.000Z \(UTC\)/);
  assert.equal(renderToString(<Timestamp timestamp={null} now={0} showUtc />), "Time unknown");
});

test("recent commit history always displays local time and adds UTC only when enabled", () => {
  const check = { ...trunk.checks[0], history: [{ commit: "abc", verdict: "pass" as const, age: 0 }] };
  const snapshot: TrunkData = { ...trunk, checks: [check] };
  const local = new Intl.DateTimeFormat(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZoneName: "short",
  }).format(0);
  for (const showUtc of [false, true]) {
    const html = renderToString(<TrunkView data={snapshot} now={0} showUtc={showUtc} />);
    const history = html.match(/<li class="history-mark[^]*?<\/li>/)?.[0] ?? "";
    const visibleAge = history.match(/class="history-time" aria-hidden="true">([^]*?)<\/time>/)?.[1] ?? "";
    assert.ok(visibleAge.includes(`Just now · ${local}`));
    assert.equal(visibleAge.includes('class="utc"'), showUtc);
    assert.match(history, /Commit <\/span><bdi dir="auto">abc<\/bdi>.*Pass.*class="sr-only"> local time; 1970-01-01T00:00:00.000Z \(UTC\)/s);
  }
});

test("source code has zero innerHTML assignments, dead renderDiff/diff-line removed, and message catalog is complete", () => {
  const sourceFiles = collectSourceFiles(resolve(webDir, "src"));
  assert.ok(sourceFiles.length >= 10);
  for (const file of sourceFiles) {
    const text = readFileSync(file, "utf8");
    assert.doesNotMatch(text, /\.innerHTML\b|dangerouslySetInnerHTML/, `${file} must not use innerHTML`);
    assert.doesNotMatch(text, /\brenderDiff\b/, `${file} must not contain dead renderDiff`);
    for (const [, key] of text.matchAll(/\bt\("([^"]+)"/g)) {
      assert.ok(key in messages, `missing message key ${key} in ${file}`);
    }
  }
  assert.equal(t("checkTotals", { passed: 0, failed: 2, notEvaluated: 3 }), "0 passed · 2 failed · 3 not evaluated");
  assert.equal(t("jumpTo", { section: "{count}" }), "Go to {count}");
  assert.doesNotMatch(css, /\.diff-line\b/, "unused .diff-line CSS must be removed");
  assert.match(css, /\.btn\b/, "unified .btn class must exist");
});

test("both token themes meet AA for all used foregrounds and component boundaries", () => {
  function luminance(hex: string) {
    const digits = hex.length === 3 ? Array.from(hex, (digit) => digit.repeat(2)).join("") : hex;
    const [r, g, b] = (digits.match(/../g) ?? []).map((pair) => {
      const srgb = parseInt(pair, 16) / 255;
      return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  const themes = Array.from(tokens.matchAll(/:root\s*\{([^}]+)\}/g), ([, body]) =>
    Object.fromEntries(Array.from(body.matchAll(/--([\w-]+): #([\da-f]+);/g), ([, key, hex]) => [key, luminance(hex)])),
  );
  assert.equal(themes.length, 2);
  for (const [index, colors] of themes.entries()) {
    const ratio = (a: string, b: string) => (Math.max(colors[a], colors[b]) + 0.05) / (Math.min(colors[a], colors[b]) + 0.05);
    for (const background of ["page", "surface", "inset"]) {
      for (const foreground of ["text", "muted", "accent", "positive", "negative", "caution", "neutral"]) {
        assert.ok(ratio(foreground, background) >= 4.5, `theme ${index}: ${foreground} / ${background} = ${ratio(foreground, background)}`);
      }
      assert.ok(ratio("border", background) >= 3, `theme ${index}: border / ${background} = ${ratio("border", background)}`);
    }
  }
});

test("view landmarks, section headings, live regions and accessibility styles are present", () => {
  const shell = renderToString(<App />);
  assert.match(shell, /<a class="skip" href="#landing-panel">Skip to view<\/a>.*<header.*role="tablist" aria-label="Forge views".*<main/s);
  for (const view of ["landing", "trunk", "reviews", "repositories"]) {
    assert.match(shell, new RegExp(`role="tab" id="${view}-tab" aria-controls="${view}-panel"`));
    assert.match(shell, new RegExp(`id="${view}-panel" role="tabpanel" aria-labelledby="${view}-tab" tabindex="0"`));
  }
  assert.match(shell, /id="live-announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true"/);
  assert.match(shell, /id="command-palette" role="dialog" aria-modal="true" aria-labelledby="command-title"/);
  assert.match(shell, /<label for="command-search">Search commands<\/label>.*role="combobox" aria-expanded="true" aria-controls="command-options".*id="command-matches" role="status".*id="command-options" role="listbox"/s);

  for (const html of [renderToString(<LandingView data={landing} />), renderToString(<TrunkView data={trunk} />)]) {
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
  assert.match(css, /:focus-visible\s*\{\s*outline:/);
  assert.match(css, /prefers-reduced-motion: reduce.*animation: none.*transition: none.*scroll-behavior: auto/s);
  assert.match(css, /prefers-contrast: more.*outline-width: 4px/s);
  assert.match(css, /forced-colors: active.*outline-color: Highlight.*CanvasText.*ButtonBorder/s);
});

function fireEvent(win: Window, target: { dispatchEvent: (event: never) => boolean }, type: string) {
  (target.dispatchEvent as (event: unknown) => boolean)(new win.Event(type, { bubbles: true }));
}

function mountApp(
  tCtx: test.TestContext,
  views: Record<string, unknown> = { landing, trunk },
  domOptions: { onLine?: boolean; localStorage?: { getItem(key: string): string | null; setItem(key: string, value: string): void } } = {},
) {
  const { win, document, container } = setupDom(tCtx, "#/landing", domOptions);
  const calls: string[] = [];
  let fail = false;
  let throwError = false;

  const mockFetch = async (url: string | URL) => {
    const href = String(url);
    calls.push(href);
    if (throwError) throw new Error("connection refused");
    const key = href.startsWith("/api/repos?") ? "repositories" : (href.split("/").at(-1) ?? "");
    return {
      ok: !fail,
      json: async () => structuredClone(views[key] ?? null),
    };
  };

  const prevFetch = Object.getOwnPropertyDescriptor(globalThis, "fetch");
  Object.defineProperty(globalThis, "fetch", { value: mockFetch, configurable: true, writable: true });
  tCtx.after(() => {
    if (prevFetch) Object.defineProperty(globalThis, "fetch", prevFetch);
    else delete (globalThis as Record<string, unknown>).fetch;
  });

  render(<App />, container);

  function key(
    target: { dispatchEvent: (event: never) => boolean },
    keyName: string,
    options: { ctrlKey?: boolean; metaKey?: boolean; altKey?: boolean; shiftKey?: boolean; repeat?: boolean } = {},
  ) {
    const event = new win.KeyboardEvent("keydown", { key: keyName, bubbles: true, cancelable: true, ...options });
    (target.dispatchEvent as (event: unknown) => boolean)(event);
    return event;
  }

  return {
    win,
    document,
    container,
    calls,
    get: (id: string) => document.getElementById(id) as HTMLElement | null,
    rejectNext: () => {
      fail = true;
    },
    throwNext: () => {
      throwError = true;
    },
    recover: () => {
      fail = false;
      throwError = false;
    },
    allowNext: () => {
      fail = false;
      throwError = false;
    },
    key,
  };
}

test("loading and refreshing announce empty, partial, and offline observations", async (tCtx) => {
  const views: Record<string, unknown> = {
    landing: { data_status: "empty", trunk: null, open_incident: null, groups: [] },
    trunk,
  };
  const { get, key } = mountApp(tCtx, views);
  await flush();
  const live = get("live-announcer")!;
  assert.match(live.textContent ?? "", /Landing observations loaded\. No observations yet\. There is no local data/);

  views.landing = { ...landing, data_status: "partial", missing_sources: ["Queue <stale>\u202E", "Checks"] };
  key(get("landing-tab")!, "r");
  await flush();
  assert.equal(
    live.textContent,
    "Landing observations refreshed. Partial data. Missing or stale: Queue <stale>[Bidirectional control character U+202E (RLO)], Checks.",
  );

  views.landing = { ...landing, data_status: "offline" };
  key(get("landing-tab")!, "r");
  await flush();
  assert.match(live.textContent ?? "", /Could not refresh Landing observations\. Offline\. Showing last-known observations/);
});

test("offline host with reachable local API loads cleanly and only shows Offline on local failures", async (tCtx) => {
  const views: Record<string, unknown> = { landing, trunk };
  const { win, get, key, rejectNext, throwNext, recover } = mountApp(tCtx, views, { onLine: false });
  await flush();
  const live = get("live-announcer")!;
  const status = get("landing-panel")!.querySelector(".view-status")!;
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations loaded.");

  fireEvent(win, win, "offline");
  await flush();
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations loaded.");

  key(get("landing-tab")!, "r");
  await flush();
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations refreshed.");

  rejectNext();
  key(get("landing-tab")!, "r");
  await flush();
  assert.match(status.textContent ?? "", /Offline.*Retry/);
  assert.match(live.textContent ?? "", /Could not refresh Landing observations\. Offline\. Showing last-known observations/);

  recover();
  fireEvent(win, win, "online");
  await flush();
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations loaded.");

  throwNext();
  key(get("landing-tab")!, "r");
  await flush();
  assert.match(status.textContent ?? "", /Offline.*Retry/);
  assert.match(live.textContent ?? "", /Could not refresh Landing observations\. Offline\. Showing last-known observations/);

  recover();
  views.landing = { ...landing, data_status: "offline" };
  key(get("landing-tab")!, "r");
  await flush();
  assert.match(status.textContent ?? "", /Offline.*Retry/);
  assert.match(live.textContent ?? "", /Could not refresh Landing observations\. Offline\. Showing last-known observations/);
});

test("keyboard palette filters commands, tracks selection, traps focus and runs the selected action", async (tCtx) => {
  const { win, document, get, key } = mountApp(tCtx);
  await flush();

  const trigger = get("commands-button")!;
  const search = get("command-search") as unknown as HTMLInputElement;
  const list = get("command-options")!;
  const matches = get("command-matches")!;
  const dialog = get("command-palette") as unknown as HTMLDialogElement;

  trigger.focus();
  key(trigger, "k", { ctrlKey: true });
  await flush();
  assert.equal(dialog.open, true);
  assert.equal(document.activeElement, search);
  assert.equal(matches.textContent, "9 matching commands");
  assert.equal(list.children[0].getAttribute("role"), "option");
  assert.equal(search.getAttribute("aria-activedescendant"), list.children[0].id);

  key(search, "ArrowDown");
  await flush();
  for (const keyName of ["Home", "End"]) {
    for (const modifier of ["shiftKey", "ctrlKey", "metaKey", "altKey"] as const) {
      const ev = key(search, keyName, { [modifier]: true });
      assert.equal(ev.defaultPrevented, false);
      assert.equal(search.getAttribute("aria-activedescendant"), list.children[1].id);
    }
  }
  key(search, "End");
  await flush();
  assert.equal(list.children[list.children.length - 1].getAttribute("aria-selected"), "true");
  key(search, "ArrowDown");
  await flush();
  assert.equal(list.children[0].getAttribute("aria-selected"), "true");
  key(search, "ArrowUp");
  await flush();
  assert.equal(list.children[list.children.length - 1].getAttribute("aria-selected"), "true");
  key(search, "Home");
  await flush();
  assert.equal(search.getAttribute("aria-activedescendant"), list.children[0].id);

  key(search, "Tab", { shiftKey: true });
  assert.equal(document.activeElement, get("command-close"));
  key(get("command-close")!, "Tab");
  assert.equal(document.activeElement, search);

  search.value = "unmatched";
  fireEvent(win, search, "input");
  await flush();
  assert.equal(matches.textContent, "No matching commands");
  assert.equal(search.getAttribute("aria-activedescendant"), null);
  key(search, "Enter");
  await flush();
  assert.equal(dialog.open, true);

  key(search, "Escape");
  await flush();
  assert.equal(document.activeElement, trigger);
  assert.equal(dialog.open, false);

  trigger.click();
  await flush();
  search.value = "STATE trunk";
  fireEvent(win, search, "input");
  await flush();
  assert.equal(matches.textContent, "1 matching command");
  assert.equal(list.children[0].textContent, "Go to Trunk state");
  key(search, "Enter");
  await flush();
  assert.equal(dialog.open, false);
  assert.equal(document.activeElement, get("trunkState-heading"));
  assert.equal(get("landing-panel")!.hidden, false);
});

test("view shortcuts, refresh, UTC, and skip work without stealing editing keys", async (tCtx) => {
  const { win, document, get, calls, rejectNext, key } = mountApp(tCtx);
  await flush();
  const live = get("live-announcer")!;
  assert.equal(live.textContent, "Landing observations loaded.");

  const editor = document.createElement("input");
  document.body.appendChild(editor);
  for (const keyName of ["2", "r", "u"]) {
    assert.equal(key(editor, keyName).defaultPrevented, false);
  }
  const landingTab = get("landing-tab")!;
  assert.equal(key(landingTab, "2", { altKey: true }).defaultPrevented, false);
  assert.equal(key(landingTab, "r", { ctrlKey: true }).defaultPrevented, false);

  key(landingTab, "2");
  await flush();
  assert.equal(document.activeElement, get("trunk-tab"));
  assert.equal(win.location.hash, "#/trunk");
  const skip = document.querySelector(".skip") as unknown as HTMLAnchorElement;
  assert.equal(skip.getAttribute("href"), "#trunk-panel");
  skip.click();
  assert.equal(document.activeElement, get("trunk-panel"));

  key(document.activeElement!, "u");
  await flush();
  assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "true");
  assert.equal(live.textContent, "UTC time shown.");
  assert.ok(get("trunk-panel")!.querySelector(".utc"));

  key(document.activeElement!, "r");
  await flush();
  assert.equal(live.textContent, "Trunk observations refreshed.");

  rejectNext();
  key(document.activeElement!, "r");
  await flush();
  assert.match(live.textContent ?? "", /Could not refresh Trunk observations\. Offline\. Showing last-known observations/);
  assert.match(get("trunk-panel")!.querySelector(".view-status")!.textContent ?? "", /Offline.*Retry/);
  assert.deepEqual(calls, ["/api/v1/views/landing", ...Array(3).fill("/api/v1/views/trunk")]);

  key(document.activeElement!, "k", { metaKey: true });
  await flush();
  const search = get("command-search")!;
  assert.equal(document.activeElement, search);
  const optionLabels = Array.from(get("command-options")!.children).map((el) => el.textContent);
  assert.ok(optionLabels.includes("Go to Exposure report"));
  assert.ok(!optionLabels.includes("Go to Trunk state"));

  key(search, "Tab");
  const shortcuts = get("character-shortcuts") as unknown as HTMLInputElement;
  assert.equal(document.activeElement, shortcuts);
  shortcuts.checked = false;
  fireEvent(win, shortcuts, "change");
  await flush();
  key(shortcuts, "Escape");
  await flush();
  assert.equal(key(get("trunk-panel")!, "1").defaultPrevented, false);
  assert.equal(get("trunk-panel")!.hidden, false);

  key(get("trunk-tab")!, "Home");
  await flush();
  assert.equal(get("landing-panel")!.hidden, false);
});

const movedLines: DiffLine[] = [
  { kind: "moved_from", old_line: 3, text: "before", group_id: 7 },
  { kind: "moved_to", new_line: 5, text: "after", group_id: 7 },
];

const comparison = (files: DiffFile[], extra: Partial<ReviewDiffData> = {}): ReviewDiffData => ({
  base_rev: "main",
  head_rev: "review",
  files,
  ...extra,
});

const textFile = (path: string, lines: DiffLine[], extra: Partial<DiffFile> = {}): DiffFile => ({
  path,
  file_kind: "text",
  hunks: [{ header: "@@ -3 +5 @@", lines }],
  ...extra,
});

test("Reviews is reachable with a keyboard shortcut and announces a missing diff", async (tCtx) => {
  const { document, get, key, calls } = mountApp(tCtx);
  await flush();
  key(get("landing-tab")!, "3");
  await flush();
  assert.equal(document.activeElement, get("reviews-tab"));
  assert.equal(document.querySelector(".skip")!.getAttribute("href"), "#reviews-panel");
  assert.equal(calls.at(-1), "/api/v1/views/reviews");
  assert.equal(get("live-announcer")!.textContent, "Reviews observations loaded. No review diff available.");
});

test("UTC toggle persists across reloads, handles storage errors, and emits view-aware Reviews announcements", async (tCtx) => {
  const store = new Map<string, string>();
  const localStorage = {
    getItem: (key: string) => (store.has(key) ? (store.get(key) ?? null) : null),
    setItem: (key: string, value: string) => {
      store.set(key, String(value));
    },
  };

  await tCtx.test("persists UTC toggle to localStorage", async (sub) => {
    const { get, key } = mountApp(sub, { landing, trunk }, { localStorage });
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "false");
    assert.equal(get("landing-panel")!.querySelector(".utc"), null);
    key(get("landing-tab")!, "u");
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "true");
    assert.equal(get("live-announcer")!.textContent, "UTC time shown.");
    assert.equal(store.get("supremal.showUtc"), "true");
    assert.ok(get("landing-panel")!.querySelector(".utc"));
  });

  await tCtx.test("restores UTC toggle on reload and emits view-aware Reviews announcements", async (sub) => {
    const { get, key } = mountApp(sub, { landing, trunk }, { localStorage });
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "true");
    assert.ok(get("landing-panel")!.querySelector(".utc"));

    key(get("landing-tab")!, "3");
    await flush();
    key(get("reviews-tab")!, "u");
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "false");
    assert.equal(store.get("supremal.showUtc"), "false");
    assert.equal(get("live-announcer")!.textContent, "UTC time disabled for views with timestamps.");

    key(get("reviews-tab")!, "u");
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "true");
    assert.equal(store.get("supremal.showUtc"), "true");
    assert.equal(get("live-announcer")!.textContent, "UTC time enabled for views with timestamps.");
  });

  await tCtx.test("tolerates storage errors when reading or writing UTC preference", async (sub) => {
    const brokenStorage = {
      getItem(): string | null {
        throw new Error("blocked");
      },
      setItem(): void {
        throw new Error("blocked");
      },
    };
    const { get, key } = mountApp(sub, { landing, trunk }, { localStorage: brokenStorage });
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "false");
    key(get("landing-tab")!, "u");
    await flush();
    assert.equal(get("utc-toggle")!.getAttribute("aria-pressed"), "true");
    assert.equal(get("live-announcer")!.textContent, "UTC time shown.");
  });
});

test("refresh preserves the Reviews workspace when the comparison has not changed", async (tCtx) => {
  const views: Record<string, unknown> = {
    landing,
    trunk,
    reviews: comparison([
      textFile("first.rs", movedLines),
      textFile("derived.rs", movedLines, { collapsed_by_default: true }),
    ]),
  };
  const { win, get, key, calls, rejectNext } = mountApp(tCtx, views);
  await flush();

  key(get("landing-tab")!, "3");
  await flush();
  const panel = get("reviews-panel")!;
  const select = panel.querySelector("select") as unknown as HTMLSelectElement;
  select.value = "1";
  fireEvent(win, select, "change");
  await flush();

  const findBtn = (label: string) =>
    Array.from(panel.querySelectorAll("button")).find((el) => el.textContent === label) as unknown as HTMLButtonElement;

  findBtn("Split").click();
  await flush();
  findBtn("Expand").click();
  await flush();

  const scroller = panel.querySelector(".diff-scroll") as unknown as HTMLDivElement;
  scroller.scrollTop = 28;

  key(get("reviews-tab")!, "r");
  await flush();
  assert.equal(calls.at(-1), "/api/v1/views/reviews");
  assert.equal(get("live-announcer")!.textContent, "Reviews observations refreshed.");
  assert.equal(panel.querySelector("select"), select);
  assert.equal(select.value, "1");
  assert.equal(findBtn("Split").getAttribute("aria-pressed"), "true");
  assert.equal(findBtn("Collapse").getAttribute("aria-expanded"), "true");
  assert.equal(panel.querySelector(".diff-scroll"), scroller);
  assert.equal(scroller.scrollTop, 28);

  views.reviews = comparison([textFile("changed.rs", movedLines)]);
  key(get("reviews-tab")!, "r");
  await flush();
  assert.equal(panel.querySelector(".review-path")!.textContent, "changed.rs");

  rejectNext();
  key(get("reviews-tab")!, "r");
  await flush();
  assert.match(get("live-announcer")!.textContent ?? "", /Could not refresh Reviews observations/);
  assert.equal(panel.querySelector(".review-path")!.textContent, "changed.rs");
});

test("Reviews switches between unified and split rows, shows moves and renames, and expands derived files", async (tCtx) => {
  const { win, document, container } = setupDom(tCtx);
  render(
    <ReviewsView
      diff={comparison([
        textFile("new.rs", movedLines, { old_path: "old.rs", similarity: 93 }),
        textFile("caps.json", movedLines, { collapsed_by_default: true, derived_rule: "add_differences" }),
      ])}
    />,
    container,
  );
  const findBtn = (label: string) =>
    Array.from(container.querySelectorAll("button")).find((el) => el.textContent === label) as unknown as HTMLButtonElement;

  assert.match(container.textContent ?? "", /main \.\. review/);
  assert.match(container.textContent ?? "", /old\.rs → new\.rs \(93%\)/);
  assert.equal(container.querySelectorAll(".diff-lines").length, 2);
  assert.match(container.querySelector(".diff-moved_from")!.textContent ?? "", /Moved from #7/);
  assert.match(container.querySelector(".diff-moved_to")!.textContent ?? "", /Moved to #7/);

  findBtn("Split").click();
  await flush();
  assert.equal(findBtn("Split").getAttribute("aria-pressed"), "true");
  assert.equal(container.querySelectorAll(".diff-lines").length, 1);
  assert.equal(container.querySelector(".diff-lines")!.children.length, 2);

  findBtn("Unified").click();
  await flush();
  assert.equal(container.querySelectorAll(".diff-lines").length, 2);

  const select = container.querySelector("select") as unknown as HTMLSelectElement;
  select.value = "1";
  fireEvent(win, select, "change");
  await flush();

  assert.match(container.textContent ?? "", /Derived · add_differences/);
  assert.equal(container.querySelectorAll(".diff-lines").length, 0);
  const toggle = findBtn("Expand");
  assert.equal(toggle.getAttribute("aria-expanded"), "false");
  toggle.click();
  await flush();
  assert.equal(findBtn("Collapse").getAttribute("aria-expanded"), "true");
  assert.equal(document.activeElement, findBtn("Collapse"));
  assert.equal(container.querySelectorAll(".diff-lines").length, 2);

  findBtn("Collapse").click();
  await flush();
  assert.equal(container.querySelectorAll(".diff-lines").length, 0);
});

test("Reviews handles empty comparisons and renders only current anchors inline", async (tCtx) => {
  const { container } = setupDom(tCtx);
  render(<ReviewsView diff={null} />, container);
  assert.match(container.textContent ?? "", /No review diff available/);

  render(<ReviewsView diff={comparison([], { compared_against_rev: "old", trunk_changes_removed: true })} />, container);
  assert.match(container.textContent ?? "", /Changes since last review · trunk changes removed/);
  assert.match(container.textContent ?? "", /Nothing changed since last review/);

  render(
    <ReviewsView
      diff={comparison([textFile("a.rs", movedLines)], {
        comments: [
          { author: "Inline reviewer", body: "check new line", placement: { kind: "current", path: "a.rs", line: 5, side: "new" } },
          {
            author: "Old reviewer",
            body: "old comment",
            placement: { kind: "outdated", original_revision: "old-oid", original_path: "old.rs", original_line: 6, reason: "ambiguous" },
          },
        ],
      })}
    />,
    container,
  );
  assert.match(container.querySelectorAll(".diff-lines")[1].textContent ?? "", /after/);
  const comments = Array.from(container.querySelectorAll(".review-comment"));
  assert.equal(comments[0].textContent, "new line 5 · Inline reviewer: check new line");
  assert.equal(comments[1].textContent, "Old reviewer: old comment");
  assert.match(container.textContent ?? "", /Outdatedold-oid · old\.rs:6 · ambiguous/);

  const splitBtn = Array.from(container.querySelectorAll("button")).find((el) => el.textContent === "Split") as unknown as HTMLButtonElement;
  splitBtn.click();
  await flush();
  assert.equal(container.querySelectorAll(".review-comment")[0].textContent, comments[0].textContent);
});

test("Reviews renders allowed raster data and plain fallbacks without accepting remote or SVG sources", async (tCtx) => {
  const { win, container } = setupDom(tCtx);
  const png = {
    mime: "image/png",
    data_base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
    byte_size: 68,
  };
  render(
    <ReviewsView
      diff={comparison([
        { path: "pixel.png", file_kind: "image", image_new: png },
        { path: "plain.bin", file_kind: "binary", byte_size: 19 },
        { path: "large.png", file_kind: "image", image_new: { ...png, truncated: true } },
        { path: "bad.svg", file_kind: "image", image_new: { ...png, mime: "image/svg+xml" } },
        { path: "remote.png", file_kind: "image", image_new: { ...png, data_base64: "https://evil.example/x.png" } },
      ])}
    />,
    container,
  );
  assert.equal(container.querySelector("img")!.getAttribute("src"), `data:image/png;base64,${png.data_base64}`);

  const select = container.querySelector("select") as unknown as HTMLSelectElement;
  const pick = async (idx: number) => {
    select.value = String(idx);
    fireEvent(win, select, "change");
    await flush();
  };

  await pick(1);
  assert.match(container.textContent ?? "", /Binary file \(19 bytes\) — preview unavailable/);
  for (const index of [2, 3, 4]) {
    await pick(index);
    assert.equal(container.querySelector("img"), null);
    assert.match(container.textContent ?? "", /Binary file \(68 bytes\) — preview unavailable/);
  }
});

test("Reviews never parses hostile SVG, HTML, or Markdown as markup", (tCtx) => {
  const { container } = setupDom(tCtx);
  const malicious = [
    "<script>alert(1)</script>",
    '<svg onload="alert(1)">',
    '<img src="https://evil.example/x.png" onerror="alert(1)">',
    "[click](javascript:alert(1)) ![](https://evil.example/y.png)",
  ];
  render(
    <ReviewsView
      diff={comparison(
        [
          {
            ...textFile(
              malicious[1],
              malicious.map((text, i) => ({ kind: "added", text, new_line: i + 1 })),
            ),
            old_path: malicious[0],
            similarity: 91,
          },
        ],
        {
          comments: [
            { author: malicious[0], body: malicious[3], placement: { kind: "current", path: malicious[1], line: 1, side: "new" } },
            { author: malicious[1], body: malicious[2], placement: { kind: "outdated", original_path: malicious[3], reason: malicious[0] } },
          ],
        },
      )}
    />,
    container,
  );
  for (const text of malicious) {
    assert.ok((container.textContent ?? "").includes(text));
  }
  assert.equal(container.querySelectorAll("script, svg, img, a").length, 0);
  for (const el of Array.from(container.querySelectorAll("*"))) {
    for (const attr of Array.from(el.attributes)) {
      assert.ok(!/^on(load|error)$/.test(attr.name));
      assert.ok(!(/^(src|href)$/.test(attr.name) && /^(https?:|javascript:)/.test(attr.value ?? "")));
    }
  }
});

test("Reviews labels real diff sections and lines, and isolates bidi controls in diff content", (tCtx) => {
  const { container } = setupDom(tCtx);
  render(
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
    container,
  );
  assert.equal(container.querySelector("section")!.getAttribute("aria-labelledby"), "reviewFile-heading");
  assert.equal(container.querySelector("h2")!.id, "reviewFile-heading");
  assert.equal(container.querySelector("h3")!.textContent, "@@ -3 +5 @@");
  assert.match(container.textContent ?? "", /Additions: 1 · Deletions: 1/);
  assert.deepEqual(
    Array.from(container.querySelectorAll(".diff-number")).map((el) => el.getAttribute("aria-hidden")),
    ["true", "true"],
  );
  assert.match(container.querySelector(".diff-removed")!.textContent ?? "", /^Removed line 3:/);
  assert.match(container.querySelector(".diff-added")!.textContent ?? "", /^Added line 5:/);
  assert.match(container.querySelector("option")!.textContent ?? "", /ملف\[Bidirectional control character U\+202E \(RLO\)\]/);
  assert.equal(container.querySelector("code bdi")!.getAttribute("dir"), "auto");
  const marks = Array.from(container.querySelectorAll(".bidi-mark"));
  const expected = [
    "Bidirectional control character U+202E (RLO)",
    "Bidirectional control character U+200F (RLM)",
    "Bidirectional control character U+2066 (LRI)",
  ];
  assert.ok(marks.every((el) => !el.hasAttribute("aria-label")));
  assert.deepEqual(
    marks.map((el) => el.getAttribute("title")),
    expected,
  );
  assert.deepEqual(
    marks.map((el) => el.querySelector(".sr-only")?.textContent),
    expected,
  );
  assert.doesNotMatch(container.textContent ?? "", /[\u202E\u200F\u2066]/);
});

test("Reviews badges zero-width, C0/C1, separator, and astral-plane tag controls without aria-label while preserving whitespace", (tCtx) => {
  const { container } = setupDom(tCtx);
  render(
    <ReviewsView
      diff={comparison([
        textFile("file\u200B.rs", [
          { kind: "added", new_line: 1, text: "\tindented\u0000\u0085\u2028\u{E0001}\n" },
          { kind: "context", old_line: 1, new_line: 2, text: "plain\ttext\r\n" },
        ]),
      ])}
    />,
    container,
  );
  assert.equal(container.querySelector("option")!.textContent, "file[Invisible control character U+200B (ZWSP)].rs");
  const marks = Array.from(container.querySelectorAll(".bidi-mark"));
  const expected: readonly [string, string][] = [
    ["U+200B", "Invisible control character U+200B (ZWSP)"],
    ["U+0000", "Invisible control character U+0000 (NUL)"],
    ["U+0085", "Invisible control character U+0085 (C1)"],
    ["U+2028", "Invisible control character U+2028 (LS)"],
    ["U+E0001", "Invisible control character U+E0001 (TAG)"],
  ];
  assert.ok(marks.every((el) => !el.hasAttribute("aria-label")));
  assert.deepEqual(
    marks.map((el) => el.getAttribute("title")),
    expected.map(([, desc]) => desc),
  );
  assert.deepEqual(
    marks.map((el) => el.querySelector(".sr-only")?.textContent),
    expected.map(([, desc]) => desc),
  );
  assert.deepEqual(
    marks.map((el) => el.children[0]?.textContent),
    expected.map(([point]) => point),
  );
  const codes = Array.from(container.querySelectorAll("code"));
  assert.ok((codes[0].textContent ?? "").includes("\tindented"));
  assert.equal(codes[1].textContent, "plain\ttext\r\n");
  assert.doesNotMatch(container.textContent ?? "", /[\u200B\u0000\u0085\u2028\u{E0001}]/u);
});

test("Reviews announces both sides of unified context and the corresponding split line numbers", async (tCtx) => {
  const { container } = setupDom(tCtx);
  render(
    <ReviewsView
      diff={comparison([
        textFile("context.rs", [
          { kind: "context", old_line: 3, new_line: 5, text: "retained" },
          { kind: "context", new_line: 6, text: "only new number" },
        ]),
      ])}
    />,
    container,
  );
  const labels = () => Array.from(container.querySelectorAll(".sr-only")).map((el) => el.textContent);
  assert.deepEqual(labels(), ["Context, old line 3, new line 5: ", "Context line 6: "]);
  assert.ok(Array.from(container.querySelectorAll(".diff-number")).every((el) => el.getAttribute("aria-hidden") === "true"));

  const splitBtn = Array.from(container.querySelectorAll("button")).find((el) => el.textContent === "Split") as unknown as HTMLButtonElement;
  splitBtn.click();
  await flush();
  assert.deepEqual(labels().slice(0, 2), ["Context line 3: ", "Context line 5: "]);
});

test("500 files and 10,000 lines mount bounded windows in under one second p95", async (tCtx) => {
  const lines: DiffLine[] = Array.from({ length: 10_000 }, (_, i) => ({
    kind: "added",
    new_line: i + 1,
    text: `line ${i + 1}`,
  }));
  const cases: readonly [string, ReviewDiffData][] = [
    ["500 files", comparison(Array.from({ length: 500 }, (_, i) => textFile(`file-${i}`, lines.slice(0, 30))))],
    ["10,000 lines", comparison([textFile("large", lines)])],
  ];
  const { win, container } = setupDom(tCtx);

  for (const [name, diff] of cases) {
    const timings: number[] = [];
    for (let run = 0; run < 20; run++) {
      render(null, container);
      const start = performance.now();
      render(<ReviewsView diff={diff} />, container);
      const elapsed = performance.now() - start;
      assert.ok(container.querySelectorAll(".diff-row").length <= 120);
      assert.ok(container.querySelectorAll("*").length < 1000);
      if ((diff.files?.length ?? 0) > 1) {
        const select = container.querySelector("select") as unknown as HTMLSelectElement;
        select.value = "499";
        fireEvent(win, select, "change");
        await flush();
        assert.match(container.querySelector(".review-path")!.textContent ?? "", /file-499/);
      } else {
        const scroller = container.querySelector(".diff-scroll") as unknown as HTMLDivElement;
        scroller.scrollTop = 9950 * 28;
        fireEvent(win, scroller, "scroll");
        await flush();
        assert.match(scroller.textContent ?? "", /line 10000/);
        assert.ok(container.querySelectorAll(".diff-row").length <= 120);
        assert.doesNotMatch(scroller.textContent ?? "", /@@ -3/);
      }
      timings.push(elapsed);
    }
    timings.sort((a, b) => a - b);
    const p95 = timings[18];
    tCtx.diagnostic(`${name} Preact DOM projection p95: ${p95.toFixed(1)} ms`);
    assert.ok(p95 < 1000);
  }
});
