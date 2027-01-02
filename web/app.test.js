"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { performance } = require("node:perf_hooks");
const test = require("node:test");
const vm = require("node:vm");
const { landing, trunk } = require("../fixtures/ui-view.json");
const messages = require("./messages.js");
const { classifyHttpError, escapeHtml, formatAge, plainText, readResponse, renderStatus, renderLanding, renderTrunk, renderDiff, renderReviews, renderRepositories, repositoryRequest, safeText, start, t } = require("./app.js");

const read = path => readFileSync(require.resolve(path), "utf8");
const index = read("./index.html");
const css = read("./app.css");

const now = 1798648200000;

test("Repositories shows visibility, lifecycle controls, empty state, and safe descriptions", () => {
  const repo = { id: "a1", owner: "Local", name: "repo", state: "active", visibility: "private", description: "<img onerror='x'>", size_bytes: 42 };
  assert.equal(renderRepositories(undefined), "");
  assert.match(renderRepositories({ items: [] }), /No repositories/);
  const render = (item, actor = "local") => renderRepositories({ actor, items: [item] });
  const html = render(repo);
  assert.match(html, /Private · Active · 42 bytes/);
  assert.match(html, /&lt;img/);
  assert.doesNotMatch(html, /<img/);
  assert.match(html, /<label for="rename-name-a1">New name/);
  for (const action of ["rename", "archive", "delete"]) assert.match(html, new RegExp(`data-repo-action="${action}"`));
  assert.doesNotMatch(render({ ...repo, visibility: "public" }, "other"), /data-repo-action/);
  assert.match(render({ ...repo, state: "archived" }), /data-repo-action="unarchive"/);
  const deleted = render({ ...repo, state: "deleted", purge_after_ms: now });
  assert.match(deleted, /Recoverable until.*data-repo-action="restore"/s);
  assert.doesNotMatch(deleted, /data-repo-action="delete"/);
  assert.match(index, /id="repositories-tab" aria-controls="repositories-panel"/);
  assert.match(index, /id="repositories-panel" role="tabpanel" aria-labelledby="repositories-tab"/);
  assert.match(index, /class="repo-result" role="status" aria-live="polite"/);
});

test("Repository controls issue the corresponding local API requests", () => {
  const repo = { owner: "local", name: "one", id: "a1" };
  const call = (action, values = []) => repositoryRequest(action, new Map(values), repo);
  assert.deepEqual(call("create", [["name", "one"], ["description", "notes"]]), ["/api/repos", "POST", { name: "one", description: "notes", visibility: "private" }]);
  assert.equal(call("create", [["public", "on"]])[2].visibility, "public");
  assert.deepEqual(call("show", [["address", "local/old"]]), ["/api/repos/local/old", "GET"]);
  assert.equal(call("show", [["address", "bad"]]), null);
  assert.deepEqual(call("rename", [["new_name", "two"]]), ["/api/repos/local/one/rename?expected_id=a1", "POST", { new_name: "two" }]);
  for (const action of ["archive", "unarchive"]) assert.deepEqual(call(action), [`/api/repos/local/one/${action}?expected_id=a1`, "POST", undefined]);
  assert.deepEqual(call("delete"), ["/api/repos/local/one?expected_id=a1", "DELETE"]);
  assert.deepEqual(call("restore", [["new_name", "two"]]), ["/api/repos/id/a1/restore", "POST", { new_name: "two" }]);
});

test("Landing answers all three questions on the first screen", () => {
  const html = renderLanding(landing, now);
  assert.match(html, /Trunk state.*×<\/span> Broken/s);
  assert.match(html, /main.*6d3be48.*0 passed · 1 failed · 0 not evaluated.*Updated/s);
  assert.match(html, /Open incident.*INC-42.*Integration tests.*PR #218.*batch-77.*Batch ran check<\/dt><dd>No.*Affected changes<\/dt><dd>12/s);
  assert.match(html, /Decide · Needs a decision.*Approve the integration test repair.*Repair · Needs a fix.*Wait · Blocked or in progress.*Landing is paused while trunk is broken.*Unknown · Not enough evidence/s);
  assert.match(html, /Account: <bdi dir="auto">工程 &amp; QA<\/bdi>.*Repository: <bdi dir="auto">例\/forge<\/bdi>/s);
  assert.equal((html.match(/class="count">\(1\)/g) ?? []).length, 4);
  assert.match(html, /30m ago/);
});

test("Trunk shows verdict glyphs with words, accessible history, breakages, and exposure", () => {
  const html = renderTrunk(trunk, now);
  assert.match(html, /Check verdicts.*Integration tests.*×<\/span> Fail/s);
  assert.match(html, /aria-label="Recent commit history".*Commit <bdi dir="auto">6d3be48<\/bdi>: Fail.*Commit <bdi dir="auto">2871ffd<\/bdi>: Pass.*Commit <bdi dir="auto">ec4b281<\/bdi>: Not evaluated/s);
  assert.match(html, /class="history-visible" aria-hidden="true"><code><bdi dir="auto">6d3be48<\/bdi><\/code> × Fail<\/span>/);
  assert.match(html, /class="history-visible" aria-hidden="true"><code><bdi dir="auto">2871ffd<\/bdi><\/code> ✓ Pass<\/span>/);
  assert.match(html, /Past breakages.*INC-31.*PR #201.*batch-68.*Batch ran check<\/dt><dd>Yes.*PR #206.*Resolved/s);
  assert.match(html, /Exposure report.*Skipped path patterns.*docs\/\*\*.*Documentation-only landing batches/s);
  for (const field of ["Account", "Repository", "Reason", "Age"]) {
    assert.equal(html.split(`<dt>${field}</dt>`).length - 1, 3);
  }
});

test("states distinguish no data, available partial data, and offline retry with or without data", () => {
  const empty = { data_status: "empty" };
  assert.match(renderStatus(empty), /○<\/span> No observations yet/);
  assert.equal(renderLanding(empty), "");
  assert.equal(renderTrunk(empty), "");
  assert.match(renderStatus(undefined, { loading: true }), /…<\/span> Loading/);
  assert.equal(renderStatus(landing), "");
  const partial = { ...landing, data_status: "partial", missing_sources: ["Queue <stale>", "Checks"] };
  assert.match(renderStatus(partial), /!<\/span> Partial data.*Missing or stale: <bdi dir="auto">Queue &lt;stale&gt;<\/bdi>, <bdi dir="auto">Checks<\/bdi>/);
  assert.match(renderLanding(partial), /INC-42/);
  const offline = { ...trunk, data_status: "offline" };
  assert.match(renderStatus(offline), /×<\/span> Offline.*last-known observations.*Retry/);
  assert.match(renderTrunk(offline), /Recent commit history/);
  assert.match(renderStatus(landing, { offline: true }), /last-known observations/);
  assert.match(renderStatus(undefined, { offline: true }), /No observations are available offline.*Retry/);
  assert.match(renderStatus(empty, { offline: true }), /No observations are available offline/);
});

test("known-but-unpopulated sections do not imply a healthy trunk or an open incident", () => {
  assert.match(renderLanding({ ...landing, trunk: null, open_incident: null, groups: [] }),
    /Unknown.*No trunk verdict available.*No open incident.*No changes in this group/s);
  assert.match(renderTrunk({ ...trunk, checks: [], breakages: [], exposure: [] }),
    /No check verdicts recorded.*No past breakages recorded.*No landing batches are known/s);
});

test("untrusted text is escaped in both text and attributes; dates show local time and UTC", () => {
  const untrusted = `<img src=x onerror="x"> ' & 🎉`;
  const safe = "&lt;img src=x onerror=&quot;x&quot;&gt; &#39; &amp; 🎉";
  assert.equal(escapeHtml(untrusted), safe);
  const row = { change: untrusted, account: untrusted, repository: untrusted, reason: untrusted, age: 0 };
  const html = renderLanding({ ...landing, groups: [{ bucket: "decide", changes: [row] }] }, 90000);
  assert.doesNotMatch(html, /<img/);
  assert.equal(html.split(safe).length - 1, 4);
  const check = { ...trunk.checks[0], name: untrusted, history: [{ commit: untrusted, verdict: "pass", age: 0 }] };
  const trunkHtml = renderTrunk({ ...trunk, checks: [check] });
  assert.ok(trunkHtml.includes(`title="${safe}: Pass"`));
  assert.doesNotMatch(trunkHtml, /<img/);
  const localFormatter = new Intl.DateTimeFormat(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "numeric", minute: "2-digit", timeZoneName: "short",
  });
  const local = localFormatter.format(0);
  const tzPart = localFormatter.formatToParts(0).find(part => part.type === "timeZoneName")?.value;
  assert.ok(tzPart);
  const age = formatAge(0, 90000);
  assert.ok(age.includes(`1m ago · ${escapeHtml(local)}`));
  assert.ok(age.includes(escapeHtml(tzPart)));
  assert.match(age, /datetime="1970-01-01T00:00:00.000Z"/);
  assert.match(age, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.equal(formatAge(null), "Time unknown");
  assert.equal(formatAge(Number.MAX_VALUE), "Time unknown");
});

test("formatAge renders future clock skew explicitly and omits invalid ISO datetime years", () => {
  const base = Date.UTC(2027, 0, 1, 12, 0, 0);
  assert.match(formatAge(base + 500, base), />In 1s · /);
  assert.match(formatAge(base + 45_000, base), />In 45s · /);
  assert.match(formatAge(base + 5 * 60_000, base), />In 5m · /);
  assert.match(formatAge(base + 3 * 3600_000, base), />In 3h · /);
  assert.match(formatAge(base + 2 * 86400_000, base), />In 2d · /);
  assert.doesNotMatch(formatAge(base + 45_000, base), /Just now/);

  const year1 = Date.parse("0001-01-01T00:00:00.000Z");
  const year9999 = Date.parse("9999-12-31T23:59:59.999Z");
  const year0 = Date.parse("0000-01-01T00:00:00.000Z");
  const yearNeg = Date.parse("-000001-01-01T00:00:00.000Z");
  const year10000 = Date.parse("+010000-01-01T00:00:00.000Z");

  assert.match(formatAge(year1, base), /<time datetime="0001-01-01T00:00:00.000Z" title="0001-01-01T00:00:00.000Z \(UTC\)">/);
  assert.match(formatAge(year9999, base), /<time datetime="9999-12-31T23:59:59.999Z" title="9999-12-31T23:59:59.999Z \(UTC\)">/);
  for (const outOfRange of [year0, yearNeg, year10000]) {
    const html = formatAge(outOfRange, base, { showUtc: true });
    assert.doesNotMatch(html, /\bdatetime=/);
    assert.match(html, /^<time title="[^"]+ \(UTC\)">/);
    assert.match(html, /class="utc"/);
  }
});

test("200 changes render in under 1 second p95", t => {
  const groups = landing.groups.map(group => ({ ...group, changes: Array(50).fill(group.changes[0]) }));
  const large = { ...landing, groups };
  const timings = Array.from({ length: 20 }, () => {
    const start = performance.now();
    const html = renderLanding(large, now);
    const elapsed = performance.now() - start;
    assert.equal(html.match(/class="change"/g).length, 200);
    return elapsed;
  }).sort((a, b) => a - b);
  const p95 = timings[18];
  t.diagnostic(`200-change markup p95: ${p95.toFixed(1)} ms`);
  assert.ok(p95 < 1000);
});

test("bidi controls are visible, escaped and described in RTL and mixed-script text", () => {
  const controls = "\u061C\u200E\u200F\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069";
  const badge = safeText(`עברית العربية 工程 <em>${controls}`);
  assert.match(badge, /^<bdi dir="auto">עברית العربية 工程 &lt;em&gt;/);
  assert.equal((badge.match(/class="bidi-mark"/g) ?? []).length, 12);
  assert.doesNotMatch(badge, /aria-label=/);
  for (const [point, name] of [["202E", "RLO"], ["2066", "LRI"], ["200F", "RLM"]]) {
    const description = `Bidirectional control character U+${point} (${name})`;
    assert.ok(badge.includes(`title="${description}"`));
    assert.ok(badge.includes(`<span aria-hidden="true">U+${point}</span><span class="sr-only">${description}</span>`));
  }
  const row = { ...landing.groups[0].changes[0], change: "اسم\u202E", account: "שם\u200F", reason: "سبب\u2066" };
  const landingHtml = renderLanding({ ...landing, groups: [{ bucket: "decide", changes: [row] }] });
  assert.match(landingHtml, /<bdi dir="auto">اسم.*U\+202E.*<bdi dir="auto">שם.*U\+200F.*<bdi dir="auto">سبب.*U\+2066/s);
  const check = { ...trunk.checks[0], name: "בדיקה\u202E", history: [{ commit: "0123456789ab\u2066", verdict: "pass", age: 0 }] };
  const exposure = [{ ...trunk.exposure[0], skipped_paths: ["مسار\u200F"] }];
  const trunkHtml = renderTrunk({ ...trunk, checks: [check], exposure }, now, { showUtc: true });
  assert.match(trunkHtml, /בדיקה.*U\+202E.*history-visible.*0123456789ab.*U\+2066.*history-time.*class="utc".*مسار.*U\+200F/s);
  for (const html of [badge, landingHtml, trunkHtml]) assert.doesNotMatch(html, /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/);
});

test("invisible Unicode controls are badged accurately while preserving normal whitespace", () => {
  const cases = [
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
  const html = safeText(`ok\tline1\nline2\r${sample}`);
  assert.doesNotMatch(html, /aria-label=/);
  assert.equal((html.match(/class="bidi-mark"/g) ?? []).length, cases.length);
  assert.ok(html.startsWith('<bdi dir="auto">ok\tline1\nline2\r<span class="bidi-mark"'));
  assert.equal(plainText("a\tb\nc\rd"), "a\tb\nc\rd");
  assert.equal(safeText("a\tb\nc\rd"), '<bdi dir="auto">a\tb\nc\rd</bdi>');
  for (const [ch, point, name] of cases) {
    const description = `Invisible control character ${point} (${name})`;
    assert.equal(plainText(`x${ch}y`), `x[${description}]y`);
    assert.ok(html.includes(`title="${description}"`));
    assert.ok(html.includes(`<span aria-hidden="true">${point}</span><span class="sr-only">${description}</span>`));
  }
  const hiddenCommit = { ...trunk.checks[0], history: [{ commit: "0123456789ab\u{E0001}", verdict: "pass", age: 0 }] };
  const trunkHtml = renderTrunk({ ...trunk, checks: [hiddenCommit] }, now);
  assert.match(trunkHtml, /history-visible.*0123456789ab.*U\+E0001/s);
  assert.doesNotMatch(trunkHtml, /\u{E0001}/u);
});

test("diffs name the file and hunk, summarize changes and label each line once", () => {
  const diff = renderDiff({ path: "ملف/<x>\u202E", hunks: [{
    header: "@@ -2,2 +5,2 @@",
    lines: [
      { kind: "remove", oldLine: 2, text: "removed" },
      { kind: "add", newLine: 5, text: "<script>\u2066خط" },
      { kind: "context", oldLine: 3, newLine: 6, text: "עברית" },
    ],
  }] });
  assert.match(diff, /^<section class="card diff" role="region" aria-label="Diff for ملف\/&lt;x&gt;\[Bidirectional control character U\+202E \(RLO\)\]"/);
  assert.match(diff, /<h2>Diff for <code><bdi dir="auto">ملف\/&lt;x&gt;.*U\+202E/s);
  assert.match(diff, /Additions: 1 · Deletions: 1.*<h3><code><bdi dir="auto">@@ -2,2 \+5,2 @@/s);
  assert.match(diff, /class="sr-only">Removed line 2: <\/span><span aria-hidden="true">2<\/span>/);
  assert.match(diff, /class="sr-only">Added line 5: <\/span><span aria-hidden="true"><\/span><span aria-hidden="true">5<\/span>/);
  assert.match(diff, /class="sr-only">Context line 6: .*<bdi dir="auto">עברית<\/bdi>/);
  assert.match(diff, /<code><bdi dir="auto">&lt;script&gt;.*U\+2066.*خط/);
  assert.doesNotMatch(diff, /<script>|[\u202E\u2066]/);
  assert.match(renderDiff({ path: "empty" }), /Additions: 0 · Deletions: 0.*No diff lines/s);
  assert.match(renderDiff({ path: "empty", hunks: [{ header: "@@", lines: [] }] }), /@@.*No diff lines/s);
});

test("UTC remains available when hidden and is shown without double-reading when toggled", () => {
  const local = formatAge(0, 0, { showUtc: false });
  assert.match(local, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.match(local, /class="sr-only"> local time; 1970-01-01T00:00:00.000Z \(UTC\)/);
  assert.doesNotMatch(local, /class="utc"/);
  assert.match(formatAge(0, 0, { showUtc: true }), /class="utc" aria-hidden="true"> · 1970-01-01T00:00:00.000Z \(UTC\)/);
  assert.equal(formatAge(null, 0, { showUtc: true }), "Time unknown");
});

test("recent commit history always displays local time and adds UTC only when enabled", () => {
  const check = { ...trunk.checks[0], history: [{ commit: "abc", verdict: "pass", age: 0 }] };
  const snapshot = { ...trunk, checks: [check] };
  const local = new Intl.DateTimeFormat(undefined, {
    year: "numeric", month: "short", day: "numeric",
    hour: "numeric", minute: "2-digit", timeZoneName: "short",
  }).format(0);
  for (const showUtc of [false, true]) {
    const html = renderTrunk(snapshot, 0, { showUtc });
    const history = html.match(/<li class="history-mark[^]*?<\/li>/)[0];
    const visibleAge = history.match(/class="history-time" aria-hidden="true">([^]*?)<\/time>/)[1];
    assert.ok(visibleAge.includes(`Just now · ${escapeHtml(local)}`));
    assert.equal(visibleAge.includes('class="utc"'), showUtc);
    assert.match(history, /Commit <bdi dir="auto">abc<\/bdi>: Pass\. .*class="sr-only"> local time; 1970-01-01T00:00:00.000Z \(UTC\)/s);
  }
});

test("message catalog works in Node and browser and covers the renderers", () => {
  const browser = {};
  vm.runInNewContext(read("./messages.js"), browser);
  assert.deepEqual({ ...browser.SUPREMAL_MESSAGES }, messages);
  assert.equal(t("checkTotals", { passed: 0, failed: 2, notEvaluated: 3 }), "0 passed · 2 failed · 3 not evaluated");
  assert.equal(t("jumpTo", { section: "{count}" }), "Go to {count}");
  for (const [, key] of read("./app.js").matchAll(/\bt\("([^"]+)"/g)) assert.ok(messages[key], key);
  for (const [, key] of index.matchAll(/data-(?:message|label)="([^"]+)"/g)) assert.ok(messages[key], key);
  assert.match(index, /<script src="\/messages.js" defer><\/script>\s*<script src="\/app.js" defer>/);
});

test("both token themes meet AA for all used foregrounds and component boundaries", () => {
  const tokens = read("../docs/prototypes/tokens.css");
  function luminance(hex) {
    const digits = hex.length === 3 ? Array.from(hex, digit => digit.repeat(2)).join("") : hex;
    const [r, g, b] = digits.match(/../g).map(pair => {
      const srgb = parseInt(pair, 16) / 255;
      return srgb <= 0.04045 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }
  const themes = Array.from(tokens.matchAll(/:root\s*\{([^}]+)\}/g), ([, body]) =>
    Object.fromEntries(Array.from(body.matchAll(/--([\w-]+): #([\da-f]+);/g), ([, key, hex]) => [key, luminance(hex)])));
  assert.equal(themes.length, 2);
  for (const [index, colors] of themes.entries()) {
    const ratio = (a, b) => (Math.max(colors[a], colors[b]) + .05) / (Math.min(colors[a], colors[b]) + .05);
    for (const background of ["page", "surface", "inset"]) {
      for (const foreground of ["text", "muted", "accent", "positive", "negative", "caution", "neutral"]) {
        assert.ok(ratio(foreground, background) >= 4.5, `theme ${index}: ${foreground} / ${background} = ${ratio(foreground, background)}`);
      }
      assert.ok(ratio("border", background) >= 3, `theme ${index}: border / ${background} = ${ratio("border", background)}`);
    }
  }
});

test("view landmarks, section headings, live regions and accessibility styles are present", () => {
  assert.match(index, /<a class="skip" href="#landing-panel" data-message="skip">.*<header.*role="tablist" data-label="forgeViews".*<main/s);
  for (const view of ["landing", "trunk", "reviews"]) {
    assert.match(index, new RegExp(`role="tab" id="${view}-tab" aria-controls="${view}-panel"`));
    assert.match(index, new RegExp(`id="${view}-panel" role="tabpanel" aria-labelledby="${view}-tab" tabindex="0"[^>]*>\\s*<h1 data-message="${view}">`));
  }
  assert.match(index, /id="live-announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true"/);
  assert.match(index, /id="command-palette" role="dialog" aria-modal="true" aria-labelledby="command-title"/);
  assert.match(index, /<label for="command-search" data-message="searchCommands">.*role="combobox" aria-expanded="true" aria-controls="command-options".*id="command-matches" role="status".*id="command-options" role="listbox"/s);
  for (const html of [renderLanding(landing), renderTrunk(trunk)]) {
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

function keyboardFixture(t, views = { landing, trunk }, { onLine = true, localStorage } = {}) {
  const elements = new Map();
  const calls = [];
  const queuedResponses = [];
  let fail = false;
  let throwError = false;
  class Element {
    constructor(id = "", parent, editable = false) {
      this.id = id;
      this.parent = parent;
      this.editable = editable;
      this.isConnected = true;
      this.children = [];
      this.attributes = new Map();
      this.listeners = new Map();
      this.textContent = "";
      this.value = "";
      this.checked = true;
      this.innerHTML = "";
      if (id) elements.set(id, this);
    }
    querySelector(selector) { return this.children.find(child => child.selector === selector) ?? null; }
    contains(target) { return target === this || (!!target?.parent && this.contains(target.parent)); }
    closest(selector) {
      if (selector === "[hidden]") return this.hidden ? this : this.parent?.closest(selector);
      return this.editable ? this : null;
    }
    addEventListener(type, callback) { this.listeners.set(type, callback); }
    dispatch(type, options = {}) {
      const event = {
        target: this, defaultPrevented: false, ctrlKey: false, metaKey: false,
        preventDefault() { this.defaultPrevented = true; }, ...options,
      };
      this.listeners.get(type)?.(event);
      this.parent?.bubble(type, event);
      return event;
    }
    bubble(type, event) { this.listeners.get(type)?.(event); this.parent?.bubble(type, event); }
    setAttribute(name, value) { this.attributes.set(name, value); }
    getAttribute(name) { return this.attributes.get(name) ?? null; }
    removeAttribute(name) { this.attributes.delete(name); }
    focus() { document.activeElement = this; }
    showModal() { this.open = true; }
    close() { this.open = false; }
    replaceChildren(...children) { this.children = children; }
    scrollIntoView() { this.scrolled = true; }
  }
  const document = new Element();
  const window = new Element();
  window.confirm = () => true;
  const location = { hash: "#/landing" };
  const history = {
    pushState: (_, __, hash) => { location.hash = hash; },
    replaceState: (_, __, hash) => { location.hash = hash; },
  };
  const tabs = ["landing", "trunk", "reviews", "repositories"].map(view => {
    const tab = new Element(`${view}-tab`, document);
    const panel = new Element(`${view}-panel`, document);
    const status = new Element("", panel);
    const content = new Element("", panel);
    status.selector = ".view-status";
    content.selector = ".content";
    panel.children.push(status, content);
    if (view === "repositories") {
      const repoResult = new Element("", panel);
      repoResult.selector = ".repo-result";
      panel.children.push(repoResult);
    }
    if (view === "reviews") {
      content.ownerDocument = dom;
      content.append = (...children) => content.children.push(...children);
    }
    Object.defineProperty(status, "innerHTML", {
      get: () => status.html ?? "",
      set(html) {
        status.html = html;
        status.children = html.includes('class="retry"') ? [Object.assign(new Element("", status), { selector: ".retry" })] : [];
      },
    });
    Object.defineProperty(content, "innerHTML", {
      get: () => content.html ?? "",
      set(html) {
        content.html = html;
        for (const heading of content.children) {
          heading.isConnected = false;
          elements.delete(heading.id);
        }
        const headings = Array.from(html.matchAll(/<h2 id="([^"]+)"/g), ([, id]) => new Element(id, content));
        const times = Array.from(html.matchAll(/<time\b/g), () => {
          const time = new Element("", content);
          time.selector = "time";
          return time;
        });
        content.children = [...headings, ...times];
      },
    });
    tab.setAttribute("aria-controls", panel.id);
    tab.dataset = { view };
    return tab;
  });
  const skip = new Element("", document);
  const dialog = new Element("command-palette", document);
  for (const id of ["command-search", "command-options", "command-matches", "command-close", "character-shortcuts"]) {
    new Element(id, dialog, id === "command-search");
  }
  for (const id of ["live-announcer", "utc-toggle", "commands-button"]) new Element(id, document);
  document.querySelector = () => skip;
  document.querySelectorAll = selector => selector === '[role="tab"]' ? tabs : [];
  document.getElementById = id => elements.get(id) ?? null;
  document.createElement = () => new Element();
  function mockHeaders(contentType) {
    return {
      get: name => name.toLowerCase() === "content-type" ? (contentType ?? null) : null,
    };
  }
  class MockFormData extends Map {
    constructor(form) {
      super(form?.fields ?? []);
    }
  }
  const fetch = async (url, options) => {
    calls.push(url);
    if (queuedResponses.length) {
      const next = queuedResponses.shift();
      if (next.throwError) throw new Error(next.throwError);
      const status = next.status ?? 200;
      const ok = status >= 200 && status < 300;
      const contentType = next.contentType ?? (typeof next.body === "string" ? "text/plain; charset=utf-8" : "application/json");
      return {
        ok,
        status,
        headers: mockHeaders(contentType),
        json: async () => {
          if (next.forbidJson) assert.fail("Unexpected response.json() call");
          if (typeof next.body === "string") return JSON.parse(next.body);
          return structuredClone(next.body);
        },
        text: async () => (typeof next.body === "string" ? next.body : JSON.stringify(next.body ?? "")),
      };
    }
    if (throwError) throw new Error("connection refused");
    const key = url.startsWith("/api/repos?") ? "repositories" : Object.hasOwn(views, url) ? url : url.split("/").at(-1);
    const body = structuredClone(views[key] ?? null);
    const isJsonError = fail && Boolean(body && typeof body === "object" && body.error);
    return {
      ok: !fail,
      status: fail ? (isJsonError ? 404 : 0) : 200,
      headers: mockHeaders(fail && !isJsonError ? "" : "application/json"),
      json: async () => body,
      text: async () => JSON.stringify(body),
    };
  };
  for (const [key, value] of Object.entries({ document, window, location, history, navigator: { onLine }, fetch, localStorage, FormData: MockFormData })) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { value, configurable: true });
    t.after(() => previous ? Object.defineProperty(globalThis, key, previous) : delete globalThis[key]);
  }
  tabs[0].focus();
  start();
  return {
    get: document.getElementById, document, window, skip, calls, location,
    makeEditable: () => new Element("", document, true),
    queueResponse: spec => queuedResponses.push(spec),
    submitRepoForm: (action, fields = [], dataset = {}) => {
      const panel = document.getElementById("repositories-panel");
      const form = new Element("", panel);
      form.dataset = { repoAction: action, ...dataset };
      form.fields = fields;
      form.reset = () => { form.wasReset = true; };
      form.dispatch("submit");
      return form;
    },
    rejectNext: () => { fail = true; },
    throwNext: () => { throwError = true; },
    recover: () => { fail = false; throwError = false; },
    settle: () => new Promise(resolve => setImmediate(resolve)),
    key: (target, key, options) => target.dispatch("keydown", { key, ...options }),
  };
}

test("loading and refreshing announce empty, partial, and offline observations", async t => {
  const views = { landing: { data_status: "empty" }, trunk };
  const { get, key, settle } = keyboardFixture(t, views);
  const live = get("live-announcer");
  await settle();
  assert.match(live.textContent, /Landing observations loaded\. No observations yet\. There is no local data/);
  views.landing = { ...landing, data_status: "partial", missing_sources: ["Queue <stale>\u202E", "Checks"] };
  key(get("landing-tab"), "r");
  await settle();
  assert.equal(live.textContent, "Landing observations refreshed. Partial data. Missing or stale: Queue <stale>[Bidirectional control character U+202E (RLO)], Checks.");
  views.landing = { ...landing, data_status: "offline" };
  key(get("landing-tab"), "r");
  await settle();
  assert.match(live.textContent, /Could not refresh Landing observations\. Offline\. Showing last-known observations/);
});

test("offline host with reachable local API loads cleanly and only shows Offline on local failures", async t => {
  const views = { landing, trunk };
  const { get, window, key, rejectNext, throwNext, recover, settle } = keyboardFixture(t, views, { onLine: false });
  const live = get("live-announcer");
  const status = get("landing-panel").querySelector(".view-status");
  await settle();
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations loaded.");

  window.dispatch("offline");
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations loaded.");

  key(get("landing-tab"), "r");
  await settle();
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations refreshed.");

  rejectNext();
  key(get("landing-tab"), "r");
  await settle();
  assert.match(status.innerHTML, /Offline.*Retry/);
  assert.match(live.textContent, /Could not refresh Landing observations\. Offline\. Showing last-known observations/);

  recover();
  window.dispatch("online");
  await settle();
  assert.equal(status.innerHTML, "");
  assert.equal(live.textContent, "Landing observations loaded.");

  throwNext();
  key(get("landing-tab"), "r");
  await settle();
  assert.match(status.innerHTML, /Offline.*Retry/);
  assert.match(live.textContent, /Could not refresh Landing observations\. Offline\. Showing last-known observations/);

  recover();
  views.landing = { ...landing, data_status: "offline" };
  key(get("landing-tab"), "r");
  await settle();
  assert.match(status.innerHTML, /Offline.*Retry/);
  assert.match(live.textContent, /Could not refresh Landing observations\. Offline\. Showing last-known observations/);
});

test("keyboard palette filters commands, tracks selection, traps focus and runs the selected action", async t => {
  const { get, document, key, settle } = keyboardFixture(t);
  await settle();
  const trigger = get("commands-button");
  const search = get("command-search");
  const list = get("command-options");
  const matches = get("command-matches");
  const dialog = get("command-palette");
  trigger.focus();
  key(trigger, "k", { ctrlKey: true });
  assert.equal(dialog.open, true);
  assert.equal(document.activeElement, search);
  assert.equal(matches.textContent, "9 matching commands");
  assert.equal(list.children[0].getAttribute("role"), "option");
  assert.equal(search.getAttribute("aria-activedescendant"), list.children[0].id);
  key(search, "ArrowDown");
  for (const keyName of ["Home", "End"]) {
    for (const modifier of ["shiftKey", "ctrlKey", "metaKey", "altKey"]) {
      assert.equal(key(search, keyName, { [modifier]: true }).defaultPrevented, false);
      assert.equal(search.getAttribute("aria-activedescendant"), list.children[1].id);
    }
  }
  key(search, "End");
  assert.equal(list.children.at(-1).getAttribute("aria-selected"), "true");
  key(search, "ArrowDown");
  assert.equal(list.children[0].getAttribute("aria-selected"), "true");
  key(search, "ArrowUp");
  assert.equal(list.children.at(-1).getAttribute("aria-selected"), "true");
  key(search, "Home");
  assert.equal(search.getAttribute("aria-activedescendant"), list.children[0].id);
  assert.equal(list.children[0].scrolled, true);
  key(search, "Tab", { shiftKey: true });
  assert.equal(document.activeElement, get("command-close"));
  key(get("command-close"), "Tab");
  assert.equal(document.activeElement, search);
  search.value = "unmatched";
  search.dispatch("input");
  assert.equal(matches.textContent, "No matching commands");
  assert.equal(search.getAttribute("aria-activedescendant"), null);
  key(search, "Enter");
  assert.equal(dialog.open, true);
  key(search, "Escape");
  assert.equal(document.activeElement, trigger);
  assert.equal(dialog.open, false);
  trigger.dispatch("click");
  search.value = "STATE trunk";
  search.dispatch("input");
  assert.equal(matches.textContent, "1 matching command");
  assert.equal(list.children[0].textContent, "Go to Trunk state");
  key(search, "Enter");
  assert.equal(dialog.open, false);
  assert.equal(document.activeElement, get("trunkState-heading"));
  assert.equal(get("landing-panel").hidden, false);
});

test("view shortcuts, refresh, UTC, and skip work without stealing editing keys", async t => {
  const { get, document, skip, calls, location, makeEditable, rejectNext, settle, key } = keyboardFixture(t);
  const live = get("live-announcer");
  await settle();
  assert.equal(live.textContent, "Landing observations loaded.");
  const editor = makeEditable();
  for (const keyName of ["2", "r", "u"]) assert.equal(key(editor, keyName).defaultPrevented, false);
  const landingTab = get("landing-tab");
  assert.equal(key(landingTab, "2", { altKey: true }).defaultPrevented, false);
  assert.equal(key(landingTab, "r", { ctrlKey: true }).defaultPrevented, false);
  key(landingTab, "2");
  assert.equal(live.textContent, "Trunk view");
  assert.equal(document.activeElement, get("trunk-tab"));
  assert.equal(location.hash, "#/trunk");
  assert.equal(skip.href, "#trunk-panel");
  skip.dispatch("click");
  assert.equal(document.activeElement, get("trunk-panel"));
  await settle();
  key(document.activeElement, "u");
  assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
  assert.equal(live.textContent, "UTC time shown.");
  assert.match(get("trunk-panel").querySelector(".content").innerHTML, /class="utc"/);
  key(document.activeElement, "r");
  await settle();
  assert.equal(live.textContent, "Trunk observations refreshed.");
  rejectNext();
  key(document.activeElement, "r");
  await settle();
  assert.match(live.textContent, /Could not refresh Trunk observations\. Offline\. Showing last-known observations/);
  assert.match(get("trunk-panel").querySelector(".view-status").innerHTML, /Offline.*Retry/);
  assert.deepEqual(calls, ["/api/v1/views/landing", ...Array(3).fill("/api/v1/views/trunk")]);
  key(document.activeElement, "k", { metaKey: true });
  const search = get("command-search");
  assert.equal(document.activeElement, search);
  assert.ok(get("command-options").children.some(option => option.textContent === "Go to Exposure report"));
  assert.ok(!get("command-options").children.some(option => option.textContent === "Go to Trunk state"));
  key(search, "Tab");
  assert.equal(document.activeElement, get("character-shortcuts"));
  get("character-shortcuts").checked = false;
  key(document.activeElement, "Escape");
  assert.equal(key(get("trunk-panel"), "1").defaultPrevented, false);
  assert.equal(get("trunk-panel").hidden, false);
  key(get("trunk-tab"), "Home");
  assert.equal(get("landing-panel").hidden, false);
});

test("Reviews is reachable with a keyboard shortcut and announces a missing diff", async t => {
  const { get, key, settle, calls, skip, document } = keyboardFixture(t);
  await settle();
  key(get("landing-tab"), "3");
  assert.equal(document.activeElement, get("reviews-tab"));
  assert.equal(skip.href, "#reviews-panel");
  assert.equal(get("live-announcer").textContent, "Reviews view");
  await settle();
  assert.equal(calls.at(-1), "/api/v1/views/reviews");
  assert.equal(get("live-announcer").textContent, "Reviews observations loaded. No review diff available.");
});

test("UTC toggle persists across reloads, handles storage errors, and emits view-aware Reviews announcements", async t => {
  const store = new Map();
  const localStorage = {
    getItem: key => (store.has(key) ? store.get(key) : null),
    setItem: (key, value) => store.set(key, String(value)),
  };

  {
    const { get, key, settle } = keyboardFixture(t, { landing, trunk }, { localStorage });
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "false");
    assert.doesNotMatch(get("landing-panel").querySelector(".content").innerHTML, /class="utc"/);
    key(get("landing-tab"), "u");
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.equal(get("live-announcer").textContent, "UTC time shown.");
    assert.equal(store.get("supremal.showUtc"), "true");
    assert.match(get("landing-panel").querySelector(".content").innerHTML, /class="utc"/);
  }

  {
    const { get, key, settle } = keyboardFixture(t, { landing, trunk }, { localStorage });
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.match(get("landing-panel").querySelector(".content").innerHTML, /class="utc"/);

    key(get("landing-tab"), "3");
    await settle();
    key(get("reviews-tab"), "u");
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "false");
    assert.equal(store.get("supremal.showUtc"), "false");
    assert.equal(get("live-announcer").textContent, "UTC time disabled for views with timestamps.");

    key(get("reviews-tab"), "u");
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.equal(store.get("supremal.showUtc"), "true");
    assert.equal(get("live-announcer").textContent, "UTC time enabled for views with timestamps.");
  }

  {
    const brokenStorage = {
      getItem() { throw new Error("blocked"); },
      setItem() { throw new Error("blocked"); },
    };
    const { get, key, settle } = keyboardFixture(t, { landing, trunk }, { localStorage: brokenStorage });
    await settle();
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "false");
    key(get("landing-tab"), "u");
    assert.equal(get("utc-toggle").getAttribute("aria-pressed"), "true");
    assert.equal(get("live-announcer").textContent, "UTC time shown.");
  }
});

test("Repositories routes recovery deadlines through formatAge and escapes bidi in action aria-labels", () => {
  const base = Date.UTC(2027, 0, 1, 12, 0, 0);
  const future = base + 3 * 86400_000;
  const repo = {
    id: "r1", owner: "local", name: "demo\u202E", state: "deleted",
    visibility: "private", description: "", size_bytes: 12, purge_after_ms: future,
  };

  const localHtml = renderRepositories({ actor: "local", items: [repo] }, base, { showUtc: false });
  assert.match(localHtml, /Recoverable until <time datetime="2027-01-04T12:00:00\.000Z" title="2027-01-04T12:00:00\.000Z \(UTC\)">In 3d · /);
  assert.match(localHtml, /class="sr-only"> local time; 2027-01-04T12:00:00\.000Z \(UTC\)<\/span><\/time>/);
  assert.doesNotMatch(localHtml, /class="utc"/);
  const ariaLabel = localHtml.match(/aria-label="([^"]+)"/)[1];
  assert.equal(ariaLabel, "Restore local/demo[Bidirectional control character U+202E (RLO)]");
  assert.doesNotMatch(ariaLabel, /\u202E/);

  const utcHtml = renderRepositories({ actor: "local", items: [repo] }, base, { showUtc: true });
  assert.match(utcHtml, /class="utc" aria-hidden="true"> · 2027-01-04T12:00:00\.000Z \(UTC\)<\/span><\/time>/);

  const outOfRange = renderRepositories({ actor: "local", items: [{ ...repo, purge_after_ms: 9e15 }] }, base, { showUtc: true });
  assert.match(outOfRange, /<p>Recoverable until Time unknown<\/p>/);
  assert.doesNotMatch(outOfRange, /<time\b/);

  for (const missing of [null, undefined]) {
    const noDeadline = renderRepositories({ actor: "local", items: [{ ...repo, purge_after_ms: missing }] }, base, { showUtc: true });
    assert.doesNotMatch(noDeadline, /Recoverable until/);
  }
});

test("UTC toggle is view-aware on Repositories depending on rendered recovery deadlines", async t => {
  const future = Date.now() + 5 * 86400_000;
  const activeRepo = { id: "a1", owner: "local", name: "active", state: "active", visibility: "private", description: "", size_bytes: 10 };
  const badDeadlineRepo = { ...activeRepo, id: "a2", name: "bad", state: "deleted", purge_after_ms: 9e15 };
  const deletedRepo = { ...activeRepo, id: "a3", name: "gone", state: "deleted", purge_after_ms: future };

  const views = {
    landing,
    trunk,
    repositories: { data: { actor: "local", items: [activeRepo] } },
  };
  const { get, key, settle } = keyboardFixture(t, views);
  const live = get("live-announcer");
  const panel = get("repositories-panel");
  await settle();

  key(get("landing-tab"), "4");
  await settle();
  assert.doesNotMatch(panel.querySelector(".content").innerHTML, /<time\b/);
  key(get("repositories-tab"), "u");
  assert.equal(live.textContent, "UTC time enabled for views with timestamps.");
  key(get("repositories-tab"), "u");
  assert.equal(live.textContent, "UTC time disabled for views with timestamps.");

  views.repositories = { data: { actor: "local", items: [badDeadlineRepo] } };
  key(get("repositories-tab"), "r");
  await settle();
  assert.match(panel.querySelector(".content").innerHTML, /Recoverable until Time unknown/);
  assert.doesNotMatch(panel.querySelector(".content").innerHTML, /<time\b/);
  key(get("repositories-tab"), "u");
  assert.equal(live.textContent, "UTC time enabled for views with timestamps.");
  key(get("repositories-tab"), "u");
  assert.equal(live.textContent, "UTC time disabled for views with timestamps.");

  views.repositories = { data: { actor: "local", items: [deletedRepo] } };
  key(get("repositories-tab"), "r");
  await settle();
  assert.match(panel.querySelector(".content").innerHTML, /<time\b/);
  assert.doesNotMatch(panel.querySelector(".content").innerHTML, /class="utc"/);
  key(get("repositories-tab"), "u");
  assert.equal(live.textContent, "UTC time shown.");
  assert.match(panel.querySelector(".content").innerHTML, /class="utc"/);
  key(get("repositories-tab"), "u");
  assert.equal(live.textContent, "UTC time hidden.");
  assert.doesNotMatch(panel.querySelector(".content").innerHTML, /class="utc"/);
});

test("Repositories lookup isolates bidi controls in .repo-result and plainText-escapes error and update messages", async t => {
  const foundRepo = {
    id: "r1", owner: "local", name: "target", state: "active", visibility: "public",
    description: "Notes <img src=x>\u202E", size_bytes: 7,
  };
  const emptyDescRepo = { ...foundRepo, name: "clean", description: "" };
  const views = {
    landing,
    trunk,
    repositories: { data: { actor: "local", items: [] } },
    "/api/repos/local/old": { data: { repo: foundRepo, redirected_from: "local/old\u200F" } },
    "/api/repos/local/clean": { data: { repo: emptyDescRepo } },
    "/api/repos/local/missing": { error: { message: "Not found: local/bad\u202E" } },
    "/api/repos": { data: { ...foundRepo, name: "created\u2066" } },
  };
  const { get, key, rejectNext, recover, settle } = keyboardFixture(t, views);
  const panel = get("repositories-panel");
  const result = panel.querySelector(".repo-result");
  await settle();
  key(get("landing-tab"), "4");
  await settle();

  const submit = (action, fields) => {
    const form = { dataset: { repoAction: action }, fields, reset() {} };
    panel.dispatch("submit", { target: form });
  };

  submit("show", [["address", "local/old"]]);
  await settle();
  assert.match(result.innerHTML, /^Found <bdi dir="auto">local\/target<\/bdi> \(Public, Active\)\. <bdi dir="auto">Notes &lt;img src=x&gt;<span class="bidi-mark"[^>]*><span aria-hidden="true">U\+202E<\/span>/);
  assert.match(result.innerHTML, /Redirected from <bdi dir="auto">local\/old<span class="bidi-mark"[^>]*><span aria-hidden="true">U\+200F<\/span>/);
  assert.doesNotMatch(result.innerHTML, /<img|[\u202E\u200F]/);

  submit("show", [["address", "local/clean"]]);
  await settle();
  assert.equal(result.innerHTML, 'Found <bdi dir="auto">local/clean</bdi> (Public, Active).');

  rejectNext();
  submit("show", [["address", "local/missing"]]);
  await settle();
  assert.equal(result.textContent, "Not found: local/bad[Bidirectional control character U+202E (RLO)]");
  assert.doesNotMatch(result.textContent, /\u202E/);

  recover();
  submit("create", [["name", "created"], ["description", ""]]);
  await settle();
  assert.equal(result.textContent, "Repository updated: local/created[Bidirectional control character U+2066 (LRI)].");
  assert.doesNotMatch(result.textContent, /\u2066/);
});

test("refresh preserves the Reviews workspace when the comparison has not changed", async t => {
  const views = { landing, trunk, reviews: comparison([
    textFile("first.rs", movedLines),
    textFile("derived.rs", movedLines, { collapsed_by_default: true }),
  ]) };
  const { get, key, settle, calls, rejectNext } = keyboardFixture(t, views);
  const tab = get("reviews-tab");
  const content = get("reviews-panel").querySelector(".content");
  const root = { get children() { return content.children; }, className: "" };
  key(get("landing-tab"), "3");
  await settle();
  const select = nodes(root, el => el.tagName === "select")[0];
  select.value = "1";
  select.onchange();
  button(root, "Split").onclick();
  button(root, "Expand").onclick();
  const scroller = withClass(root, "diff-scroll")[0];
  scroller.scrollTop = 28;
  key(tab, "r");
  await settle();
  assert.equal(calls.at(-1), "/api/v1/views/reviews");
  assert.equal(get("live-announcer").textContent, "Reviews observations refreshed.");
  assert.equal(nodes(root, el => el.tagName === "select")[0], select);
  assert.equal(select.value, "1");
  assert.equal(button(root, "Split").attributes.get("aria-pressed"), "true");
  assert.equal(button(root, "Collapse").attributes.get("aria-expanded"), "true");
  assert.equal(withClass(root, "diff-scroll")[0], scroller);
  assert.equal(scroller.scrollTop, 28);
  views.reviews = comparison([textFile("changed.rs", movedLines)]);
  key(tab, "r");
  await settle();
  assert.equal(withClass(root, "review-path")[0].textContent, "changed.rs");
  rejectNext();
  key(tab, "r");
  await settle();
  assert.match(get("live-announcer").textContent, /Could not refresh Reviews observations/);
  assert.equal(withClass(root, "review-path")[0].textContent, "changed.rs");
});

test("readResponse inspects content-type, parses JSON or plain text safely, and bounds long error bodies", async () => {
  const headers = contentType => ({ get: name => name.toLowerCase() === "content-type" ? contentType : null });
  const plain401 = await readResponse({
    ok: false,
    status: 401,
    headers: headers("text/plain; charset=utf-8"),
    json: async () => assert.fail("must not parse plain text as JSON"),
    text: async () => "  Open the Supremal URL printed at startup.  ",
  });
  assert.deepEqual(plain401, {
    ok: false, status: 401, json: undefined, hasJson: false,
    detail: "Open the Supremal URL printed at startup.",
  });

  const json409 = await readResponse({
    ok: false,
    status: 409,
    headers: headers("application/json; charset=utf-8"),
    json: async () => ({ error: { message: "Repository already exists." } }),
    text: async () => assert.fail("must not call text() for JSON"),
  });
  assert.deepEqual(json409, {
    ok: false, status: 409, json: { error: { message: "Repository already exists." } }, hasJson: true,
    detail: "Repository already exists.",
  });

  const html502 = await readResponse({
    ok: false,
    status: 502,
    headers: headers("text/html; charset=utf-8"),
    json: async () => assert.fail("must not parse HTML as JSON"),
    text: async () => "<html><body>Bad Gateway</body></html>",
  });
  assert.equal(html502.detail, null);

  const longBody = "🎉".repeat(300);
  const truncated = await readResponse({
    ok: false,
    status: 503,
    headers: headers("text/plain"),
    text: async () => longBody,
  });
  assert.equal(Array.from(truncated.detail).length, 240);
  assert.ok(truncated.detail.endsWith("…"));
  assert.ok(truncated.detail.startsWith("🎉".repeat(10)));

  const okNull = await readResponse({
    ok: true,
    status: 200,
    headers: headers("application/json"),
    json: async () => null,
  });
  assert.deepEqual(okNull, { ok: true, status: 200, json: null, hasJson: true, detail: null });
});

test("renderStatus classifies 401, 403, 404, other 4xx, and 5xx errors with escaping and retryability", () => {
  const unauth = renderStatus(landing, { error: classifyHttpError(401, "Open the Supremal URL printed at startup.") });
  assert.match(unauth, /class="notice state-negative".*×<\/span> Session expired.*Open the Supremal URL printed at startup\./s);
  assert.doesNotMatch(unauth, /class="retry"/);

  const forbidden = renderStatus(landing, { error: classifyHttpError(403, "Request origin not allowed.") });
  assert.match(forbidden, /×<\/span> Access denied.*Request origin not allowed\./s);
  assert.doesNotMatch(forbidden, /class="retry"/);

  const notFound = renderStatus(undefined, { error: classifyHttpError(404, "") });
  assert.match(notFound, /class="notice state-caution".*!<\/span> Unavailable.*This view is not enabled on the local server\./s);
  assert.doesNotMatch(notFound, /class="retry"/);

  const badRequest = renderStatus(undefined, { error: classifyHttpError(400, "<script>x</script>\u202E") });
  assert.match(badRequest, /×<\/span> Request failed.*&lt;script&gt;x&lt;\/script&gt;.*U\+202E/s);
  assert.doesNotMatch(badRequest, /<script>|class="retry"|\u202E/);

  const serverErrCached = renderStatus(landing, { error: classifyHttpError(503, null) });
  assert.match(serverErrCached, /×<\/span> Server error.*Showing last-known observations.*class="retry"/s);

  const serverErrEmpty = renderStatus(undefined, { error: classifyHttpError(500, null) });
  assert.match(serverErrEmpty, /×<\/span> Server error.*Retry when the server is ready.*class="retry"/s);
});

test("view loads classify 401, 403, 404, 422, 503, and network errors with live announcements and focus restoration", async t => {
  const views = { landing, trunk };
  const { get, document, key, queueResponse, throwNext, recover, settle } = keyboardFixture(t, views);
  const live = get("live-announcer");
  const landingStatus = get("landing-panel").querySelector(".view-status");
  const landingContent = get("landing-panel").querySelector(".content");
  await settle();
  assert.equal(landingStatus.innerHTML, "");
  assert.match(landingContent.innerHTML, /INC-42/);

  // 401 Unauthorized after server restart: Session expired, no Retry button, cached view preserved.
  queueResponse({
    status: 401,
    contentType: "text/plain; charset=utf-8",
    body: "Open the Supremal URL printed at startup.",
    forbidJson: true,
  });
  key(get("landing-tab"), "r");
  await settle();
  assert.match(landingStatus.innerHTML, /Session expired.*Open the Supremal URL printed at startup\./s);
  assert.doesNotMatch(landingStatus.innerHTML, /class="retry"/);
  assert.match(landingContent.innerHTML, /INC-42/);
  assert.equal(
    live.textContent,
    "Could not refresh Landing observations. Session expired. Open the Supremal URL printed at startup.",
  );

  // 403 Forbidden on Trunk: Access denied, no Retry button.
  queueResponse({
    status: 403,
    contentType: "text/plain; charset=utf-8",
    body: "Request origin not allowed.",
    forbidJson: true,
  });
  key(get("landing-tab"), "2");
  await settle();
  const trunkStatus = get("trunk-panel").querySelector(".view-status");
  assert.match(trunkStatus.innerHTML, /Access denied.*Request origin not allowed\./s);
  assert.doesNotMatch(trunkStatus.innerHTML, /class="retry"/);
  assert.equal(
    live.textContent,
    "Could not load Trunk observations. Access denied. Request origin not allowed.",
  );

  // 404 Not Found on Repositories when started without a database: Unavailable, no Retry button.
  queueResponse({
    status: 404,
    contentType: "text/plain; charset=utf-8",
    body: "Not found.",
    forbidJson: true,
  });
  key(get("trunk-tab"), "4");
  await settle();
  const repoStatus = get("repositories-panel").querySelector(".view-status");
  assert.match(repoStatus.innerHTML, /Unavailable.*Not found\./s);
  assert.doesNotMatch(repoStatus.innerHTML, /Offline|class="retry"/);
  assert.equal(
    live.textContent,
    "Could not load Repositories observations. Unavailable. Not found.",
  );

  // 422 JSON error with hostile markup & bidi control on Landing: escaped in HTML and plainText in live region.
  key(get("repositories-tab"), "1");
  await settle();
  queueResponse({
    status: 422,
    contentType: "application/json",
    body: { error: { message: "Bad query <b>x</b>\u202E" } },
  });
  key(get("landing-tab"), "r");
  await settle();
  assert.match(landingStatus.innerHTML, /Request failed.*Bad query &lt;b&gt;x&lt;\/b&gt;.*U\+202E/s);
  assert.doesNotMatch(landingStatus.innerHTML, /<b>|class="retry"|\u202E/);
  assert.equal(
    live.textContent,
    "Could not refresh Landing observations. Request failed. Bad query <b>x</b>[Bidirectional control character U+202E (RLO)]",
  );

  // 503 Service Unavailable renders Server error with working Retry button and focus restoration.
  queueResponse({
    status: 503,
    contentType: "text/plain; charset=utf-8",
    body: "Database busy.",
    forbidJson: true,
  });
  key(get("landing-tab"), "r");
  await settle();
  assert.match(landingStatus.innerHTML, /Server error.*Database busy\..*class="retry"/s);
  assert.equal(
    live.textContent,
    "Could not refresh Landing observations. Server error. Database busy.",
  );
  const retryButton = landingStatus.querySelector(".retry");
  assert.ok(retryButton);
  retryButton.focus();
  // Clicking Retry when server returns 401 drops the Retry button and restores focus to the panel.
  queueResponse({
    status: 401,
    contentType: "text/plain; charset=utf-8",
    body: "Open the Supremal URL printed at startup.",
    forbidJson: true,
  });
  retryButton.onclick();
  await settle();
  assert.equal(document.activeElement, get("landing-panel"));
  assert.equal(landingStatus.querySelector(".retry"), null);

  // Network error renders Offline with working Retry button that recovers on retry.
  throwNext();
  key(get("landing-tab"), "r");
  await settle();
  assert.match(landingStatus.innerHTML, /Offline.*Showing last-known observations.*class="retry"/s);
  const offlineRetry = landingStatus.querySelector(".retry");
  assert.ok(offlineRetry);
  recover();
  offlineRetry.onclick();
  await settle();
  assert.equal(landingStatus.innerHTML, "");
  assert.equal(live.textContent, "Landing observations refreshed.");
});

test("repository forms handle plain-text 401/403/404, JSON errors, network failures, and post-mutation refresh failures", async t => {
  const repoPayload = { id: "r1", owner: "local", name: "demo", state: "active", visibility: "private", description: "", size_bytes: 0 };
  const views = {
    landing,
    trunk,
    repositories: { data: { actor: "local", items: [repoPayload] } },
  };
  const { get, key, queueResponse, submitRepoForm, settle } = keyboardFixture(t, views);
  await settle();
  key(get("landing-tab"), "4");
  await settle();
  const result = get("repositories-panel").querySelector(".repo-result");

  // Plain-text 401, 403, 404 must not call response.json() and must show server text.
  for (const [status, text] of [
    [401, "Open the Supremal URL printed at startup."],
    [403, "Request origin not allowed."],
    [404, "Not found."],
  ]) {
    queueResponse({ status, contentType: "text/plain; charset=utf-8", body: text, forbidJson: true });
    submitRepoForm("create", [["name", "demo"], ["description", ""]]);
    await settle();
    assert.equal(result.textContent, text);
  }

  // Plain-text error with bidi control is sanitized in .repo-result.
  queueResponse({ status: 403, contentType: "text/plain; charset=utf-8", body: "Denied\u202E", forbidJson: true });
  submitRepoForm("create", [["name", "demo"], ["description", ""]]);
  await settle();
  assert.equal(result.textContent, "Denied[Bidirectional control character U+202E (RLO)]");

  // JSON error displays error.message.
  queueResponse({ status: 409, contentType: "application/json", body: { error: { message: "Repository already exists." } } });
  submitRepoForm("create", [["name", "demo"], ["description", ""]]);
  await settle();
  assert.equal(result.textContent, "Repository already exists.");

  // Network error displays repoError fallback.
  queueResponse({ throwError: "connection refused" });
  submitRepoForm("create", [["name", "demo"], ["description", ""]]);
  await settle();
  assert.equal(result.textContent, "Repository request failed.");

  // Successful mutation with successful follow-up list refresh reports clean update.
  queueResponse({ status: 201, contentType: "application/json", body: { data: repoPayload } });
  const okForm = submitRepoForm("create", [["name", "demo"], ["description", ""]]);
  await settle();
  assert.equal(okForm.wasReset, true);
  assert.equal(result.textContent, "Repository updated: local/demo.");

  // Successful mutation whose follow-up load(repoIndex, true) fails warns about refresh failure.
  queueResponse({ status: 201, contentType: "application/json", body: { data: repoPayload } });
  queueResponse({ status: 503, contentType: "text/plain; charset=utf-8", body: "Store unavailable.", forbidJson: true });
  submitRepoForm("create", [["name", "demo"], ["description", ""]]);
  await settle();
  assert.equal(result.textContent, "Updated local/demo, but refreshing the repository list failed.");
  assert.match(get("repositories-panel").querySelector(".view-status").innerHTML, /Server error.*Store unavailable\./s);
});

class Element {
  constructor(tag) {
    this.tagName = tag;
    this.ownerDocument = dom;
    this.children = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.className = "";
    this.style = {};
    this.text = "";
    this.value = "";
    this.scrollTop = 0;
  }
  append(...children) {
    for (const child of children) {
      if (child.tagName === "#fragment") this.children.push(...child.children);
      else this.children.push(child);
    }
  }
  replaceChildren(...children) { this.children = []; this.text = ""; this.append(...children); }
  get firstChild() { return this.children[0]; }
  get textContent() { return this.text + this.children.map(child => child.textContent).join(""); }
  set textContent(value) { this.text = String(value); this.children = []; }
  set innerHTML(_) { assert.fail("Reviews must not parse HTML"); }
  insertAdjacentHTML() { assert.fail("Reviews must not parse HTML"); }
  setAttribute(name, value) { this.attributes.set(name, String(value)); }
  set src(value) { this.setAttribute("src", value); }
  get src() { return this.attributes.get("src"); }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  querySelector(tag) { return nodes(this, el => el.tagName === tag)[0]; }
  focus() { dom.activeElement = this; }
}

const dom = {
  createElement: tag => new Element(tag),
  createDocumentFragment: () => new Element("#fragment"),
};

function nodes(root, predicate = () => true) {
  const matched = [];
  function visit(el) {
    if (predicate(el)) matched.push(el);
    el.children.forEach(visit);
  }
  visit(root);
  return matched;
}

function withClass(root, name) {
  return nodes(root, el => el.className.split(" ").includes(name));
}

function button(root, name) {
  return nodes(root, el => el.tagName === "button" && el.textContent === name)[0];
}

const movedLines = [
  { kind: "moved_from", old_line: 3, text: "before", group_id: 7 },
  { kind: "moved_to", new_line: 5, text: "after", group_id: 7 },
];

const comparison = (files, extra = {}) => ({ base_rev: "main", head_rev: "review", files, ...extra });
const textFile = (path, lines, extra = {}) => ({
  path, file_kind: "text", hunks: [{ header: "@@ -3 +5 @@", lines }], ...extra,
});

function selectFile(root, index) {
  const select = root.querySelector("select");
  select.value = String(index);
  select.onchange();
}

test("Reviews switches between unified and split rows, shows moves and renames, and expands derived files", () => {
  const root = dom.createElement("main");
  renderReviews(root, comparison([
    textFile("new.rs", movedLines, { old_path: "old.rs", similarity: 93 }),
    textFile("caps.json", movedLines, { collapsed_by_default: true, derived_rule: "add_differences" }),
  ]));
  assert.match(root.textContent, /main \.\. review/);
  assert.match(root.textContent, /old.rs → new.rs \(93%\)/);
  assert.equal(withClass(root, "diff-lines").length, 2);
  assert.match(withClass(root, "diff-moved_from")[0].textContent, /Moved from #7/);
  assert.match(withClass(root, "diff-moved_to")[0].textContent, /Moved to #7/);
  button(root, "Split").onclick();
  assert.equal(button(root, "Split").attributes.get("aria-pressed"), "true");
  assert.equal(withClass(root, "diff-lines").length, 1);
  assert.equal(withClass(root, "diff-lines")[0].children.length, 2);
  button(root, "Unified").onclick();
  assert.equal(withClass(root, "diff-lines").length, 2);
  selectFile(root, 1);
  assert.match(root.textContent, /Derived · add_differences/);
  assert.equal(withClass(root, "diff-lines").length, 0);
  const toggle = button(root, "Expand");
  assert.equal(toggle.attributes.get("aria-expanded"), "false");
  toggle.onclick();
  assert.equal(button(root, "Collapse").attributes.get("aria-expanded"), "true");
  assert.equal(dom.activeElement, button(root, "Collapse"));
  assert.equal(withClass(root, "diff-lines").length, 2);
  button(root, "Collapse").onclick();
  assert.equal(withClass(root, "diff-lines").length, 0);
});

test("Reviews handles empty comparisons and renders only current anchors inline", () => {
  const root = dom.createElement("main");
  renderReviews(root, null);
  assert.match(root.textContent, /No review diff available/);
  renderReviews(root, comparison([], { compared_against_rev: "old", trunk_changes_removed: true }));
  assert.match(root.textContent, /Changes since last review · trunk changes removed/);
  assert.match(root.textContent, /Nothing changed since last review/);
  renderReviews(root, comparison([textFile("a.rs", movedLines)], { comments: [
    { author: "Inline reviewer", body: "check new line", placement: { kind: "current", path: "a.rs", line: 5, side: "new" } },
    { author: "Old reviewer", body: "old comment", placement: { kind: "outdated", original_revision: "old-oid",
      original_path: "old.rs", original_line: 6, reason: "ambiguous" } },
  ] }));
  assert.match(withClass(root, "diff-lines")[1].textContent, /after/);
  const comments = withClass(root, "review-comment");
  assert.equal(comments[0].textContent, "new line 5 · Inline reviewer: check new line");
  assert.equal(comments[1].textContent, "Old reviewer: old comment");
  assert.match(root.textContent, /Outdatedold-oid · old.rs:6 · ambiguous/);
  button(root, "Split").onclick();
  assert.equal(withClass(root, "review-comment")[0].textContent, comments[0].textContent);
});

test("Reviews renders unshown current comments for empty diffs, omitted files, and omitted hunks in unified and split modes", () => {
  const root = dom.createElement("main");
  renderReviews(root, comparison([], {
    compared_against_rev: "old",
    trunk_changes_removed: true,
    comments: [
      { author: "Reviewer A", body: "still applies on unchanged file", placement: { kind: "current", path: "unchanged.rs", side: "new", line: 42 } },
      { author: "Reviewer B", body: "stale note", placement: { kind: "outdated", original_revision: "old-oid", original_path: "old.rs", original_line: 6, reason: "ambiguous" } },
    ],
  }));
  const emptyUnshown = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "unshownComments-heading")[0];
  assert.ok(emptyUnshown);
  assert.equal(emptyUnshown.querySelector("h2").id, "unshownComments-heading");
  assert.equal(emptyUnshown.querySelector("h2").textContent, "Comments outside shown diff");
  assert.equal(withClass(emptyUnshown, "meta")[0].textContent, "unchanged.rs · new line 42");
  assert.equal(withClass(emptyUnshown, "review-comment")[0].textContent, "Reviewer A: still applies on unchanged file");
  assert.match(root.textContent, /Outdatedold-oid · old.rs:6 · ambiguous/);

  renderReviews(root, comparison([textFile("a.rs", movedLines)], {
    comments: [
      { author: "Inline", body: "visible anchor", placement: { kind: "current", path: "a.rs", side: "new", line: 5 } },
      { author: "Omitted file", body: "file not in diff", placement: { kind: "current", path: "missing.rs", side: "old", line: 12 } },
      { author: "Omitted hunk", body: "line outside hunk", placement: { kind: "current", path: "a.rs", side: "new", line: 99 } },
    ],
  }));
  const assertPartition = () => {
    const fileSection = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "reviewFile-heading")[0];
    const unshownSection = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "unshownComments-heading")[0];
    assert.deepEqual(withClass(fileSection, "review-comment").map(el => el.textContent), [
      "new line 5 · Inline: visible anchor",
    ]);
    assert.deepEqual(withClass(unshownSection, "meta").map(el => el.textContent), [
      "missing.rs · old line 12",
      "a.rs · new line 99",
    ]);
    assert.deepEqual(withClass(unshownSection, "review-comment").map(el => el.textContent), [
      "Omitted file: file not in diff",
      "Omitted hunk: line outside hunk",
    ]);
  };
  assertPartition();
  button(root, "Split").onclick();
  assertPartition();
  button(root, "Unified").onclick();
  assertPartition();
});

test("Reviews handles unselected, collapsed derived, non-text, row-based, and incomplete current comment anchors", () => {
  const root = dom.createElement("main");
  const png = { mime: "image/png", data_base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", byte_size: 68 };
  renderReviews(root, comparison([
    textFile("a.rs", movedLines),
    { path: "rows.rs", file_kind: "text", hunks: [{ header: "@@ -3 +5 @@", rows: [{ left: movedLines[0], right: movedLines[1] }] }] },
    textFile("caps.json", movedLines, { collapsed_by_default: true, derived_rule: "add_differences" }),
    { path: "plain.bin", file_kind: "binary", byte_size: 19 },
    { path: "pixel.png", file_kind: "image", image_new: png },
  ], {
    comments: [
      { author: "Other file", body: "inline on rows.rs", placement: { kind: "current", path: "rows.rs", side: "old", line: 3 } },
      { author: "Derived", body: "inline on derived", placement: { kind: "current", path: "caps.json", side: "new", line: 5 } },
      { author: "Binary", body: "binary note", placement: { kind: "current", path: "plain.bin", side: "new", line: 1 } },
      { author: "Image", body: "image note", placement: { kind: "current", path: "pixel.png", side: "new", line: 2 } },
      { author: "Missing fields", body: "fallback note", placement: { kind: "current" } },
      { author: "<script>alert(1)</script>", body: "rtl\u202E", placement: { kind: "current", path: "bad\u200F.rs", side: "new", line: 77 } },
    ],
  }));
  const unshownSection = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "unshownComments-heading")[0];
  assert.deepEqual(withClass(unshownSection, "meta").map(el => el.textContent), [
    "plain.bin · new line 1",
    "pixel.png · new line 2",
    "Unknown · Unknown line Unknown",
    "badU+200FBidirectional control character U+200F (RLM).rs · new line 77",
  ]);
  assert.deepEqual(withClass(unshownSection, "review-comment").map(el => el.textContent), [
    "Binary: binary note",
    "Image: image note",
    "Missing fields: fallback note",
    "<script>alert(1)</script>: rtlU+202EBidirectional control character U+202E (RLO)",
  ]);
  assert.equal(nodes(unshownSection, el => el.tagName === "script").length, 0);
  assert.doesNotMatch(unshownSection.textContent, /[\u200F\u202E]/);

  selectFile(root, 1);
  const rowsFile = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "reviewFile-heading")[0];
  assert.deepEqual(withClass(rowsFile, "review-comment").map(el => el.textContent), ["old line 3 · Other file: inline on rows.rs"]);

  selectFile(root, 2);
  assert.equal(withClass(rowsFile, "review-comment").length, 0);
  button(root, "Expand").onclick();
  assert.deepEqual(withClass(rowsFile, "review-comment").map(el => el.textContent), ["new line 5 · Derived: inline on derived"]);
});

test("Reviews lazily indexes comment anchors without reading hunks of uncommented files", () => {
  const trackedFile = (path, lines, extra = {}) => {
    let reads = 0;
    const hunks = [{ header: "@@ -3 +5 @@", lines }];
    const file = { path, file_kind: "text", ...extra };
    Object.defineProperty(file, "hunks", {
      enumerable: true,
      get() {
        reads += 1;
        return hunks;
      },
    });
    return { file, reads: () => reads };
  };

  // Pure zero-comment diff: unselected files never read hunks.
  const emptySelected = trackedFile("selected.rs", movedLines);
  const emptySkipped = trackedFile("unselected.rs", movedLines);
  const root = dom.createElement("main");
  renderReviews(root, comparison([emptySelected.file, emptySkipped.file]));
  assert.equal(emptySelected.reads(), 1);
  assert.equal(emptySkipped.reads(), 0);

  // Outdated and incomplete current comments: unselected files still never read hunks.
  const zeroSelected = trackedFile("selected.rs", movedLines);
  const zeroSkipped = trackedFile("unselected.rs", movedLines);
  renderReviews(root, comparison([zeroSelected.file, zeroSkipped.file], {
    comments: [
      { author: "Old", body: "stale", placement: { kind: "outdated", original_path: "unselected.rs", original_line: 3, reason: "shifted" } },
      { author: "Incomplete", body: "missing line", placement: { kind: "current", path: "unselected.rs", side: "new" } },
      { author: "Bad side", body: "invalid side", placement: { kind: "current", path: "unselected.rs", side: "both", line: 5 } },
    ],
  }));
  assert.equal(zeroSelected.reads(), 1);
  assert.equal(zeroSkipped.reads(), 0);

  // Sparse comments: only commented paths are indexed once; duplicate paths merge anchors; missing/binary/image paths cache empty sets.
  const first = trackedFile("first.rs", movedLines);
  const untouched = trackedFile("untouched.rs", movedLines);
  const commentedA = trackedFile("dup.rs", [{ kind: "removed", old_line: 10, text: "removed" }]);
  const commentedB = trackedFile("dup.rs", [{ kind: "added", new_line: 20, text: "added" }]);
  const binary = trackedFile("blob.bin", movedLines, { file_kind: "binary", byte_size: 8 });
  const image = trackedFile("shot.png", movedLines, { file_kind: "image", byte_size: 16 });
  renderReviews(root, comparison([first.file, untouched.file, commentedA.file, commentedB.file, binary.file, image.file], {
    comments: [
      { author: "A", body: "on first dup entry", placement: { kind: "current", path: "dup.rs", side: "old", line: 10 } },
      { author: "B", body: "on second dup entry", placement: { kind: "current", path: "dup.rs", side: "new", line: 20 } },
      { author: "C", body: "outside dup hunks", placement: { kind: "current", path: "dup.rs", side: "new", line: 99 } },
      { author: "D", body: "missing once", placement: { kind: "current", path: "absent.rs", side: "new", line: 1 } },
      { author: "E", body: "missing twice", placement: { kind: "current", path: "absent.rs", side: "new", line: 2 } },
      { author: "F", body: "binary once", placement: { kind: "current", path: "blob.bin", side: "new", line: 1 } },
      { author: "G", body: "binary twice", placement: { kind: "current", path: "blob.bin", side: "new", line: 2 } },
      { author: "H", body: "image once", placement: { kind: "current", path: "shot.png", side: "new", line: 1 } },
      { author: "I", body: "image twice", placement: { kind: "current", path: "shot.png", side: "new", line: 2 } },
    ],
  }));
  assert.equal(first.reads(), 1);
  assert.equal(untouched.reads(), 0);
  assert.equal(commentedA.reads(), 1);
  assert.equal(commentedB.reads(), 1);
  assert.equal(binary.reads(), 0);
  assert.equal(image.reads(), 0);

  const unshownSection = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "unshownComments-heading")[0];
  assert.deepEqual(withClass(unshownSection, "review-comment").map(el => el.textContent), [
    "C: outside dup hunks",
    "D: missing once",
    "E: missing twice",
    "F: binary once",
    "G: binary twice",
    "H: image once",
    "I: image twice",
  ]);

  selectFile(root, 2);
  const fileSection = nodes(root, el => el.tagName === "section" && el.attributes.get("aria-labelledby") === "reviewFile-heading")[0];
  assert.deepEqual(withClass(fileSection, "review-comment").map(el => el.textContent), ["old line 10 · A: on first dup entry"]);

  selectFile(root, 3);
  assert.deepEqual(withClass(fileSection, "review-comment").map(el => el.textContent), ["new line 20 · B: on second dup entry"]);
});

test("Reviews renders allowed raster data and plain fallbacks without accepting remote or SVG sources", () => {
  const root = dom.createElement("main");
  const png = { mime: "image/png", data_base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", byte_size: 68 };
  renderReviews(root, comparison([
    { path: "pixel.png", file_kind: "image", image_new: png },
    { path: "plain.bin", file_kind: "binary", byte_size: 19 },
    { path: "large.png", file_kind: "image", image_new: { ...png, truncated: true } },
    { path: "bad.svg", file_kind: "image", image_new: { ...png, mime: "image/svg+xml" } },
    { path: "remote.png", file_kind: "image", image_new: { ...png, data_base64: "https://evil.example/x.png" } },
  ]));
  assert.equal(root.querySelector("img").src, `data:image/png;base64,${png.data_base64}`);
  selectFile(root, 1);
  assert.match(root.textContent, /Binary file \(19 bytes\) — preview unavailable/);
  for (const index of [2, 3, 4]) {
    selectFile(root, index);
    assert.equal(root.querySelector("img"), undefined);
    assert.match(root.textContent, /Binary file \(68 bytes\) — preview unavailable/);
  }
});

test("Reviews never parses hostile SVG, HTML, or Markdown as markup", () => {
  const malicious = [
    "<script>alert(1)</script>", '<svg onload="alert(1)">',
    '<img src="https://evil.example/x.png" onerror="alert(1)">',
    "[click](javascript:alert(1)) ![](https://evil.example/y.png)",
  ];
  const root = dom.createElement("main");
  renderReviews(root, comparison([{
    ...textFile(malicious[1], malicious.map((text, i) => ({ kind: "added", text, new_line: i + 1 }))),
    old_path: malicious[0], similarity: 91,
  }], { comments: [
    { author: malicious[0], body: malicious[3], placement: { kind: "current", path: malicious[1], line: 1, side: "new" } },
    { author: malicious[1], body: malicious[2], placement: { kind: "outdated", original_path: malicious[3], reason: malicious[0] } },
  ] }));
  for (const text of malicious) assert.ok(root.textContent.includes(text));
  assert.equal(nodes(root, el => ["script", "svg", "img", "a"].includes(el.tagName)).length, 0);
  assert.equal(nodes(root, el => [...el.attributes].some(([name, value]) =>
    /^on(load|error)$/.test(name) || /^(src|href)$/.test(name) && /^(https?:|javascript:)/.test(value))).length, 0);
});

test("Reviews labels real diff sections and lines, and isolates bidi controls in diff content", () => {
  const root = dom.createElement("main");
  renderReviews(root, comparison([textFile("ملف\u202E", [
    { kind: "removed", old_line: 3, text: "עברית\u200F" },
    { kind: "added", new_line: 5, text: "العربية\u2066" },
  ], { additions: 1, deletions: 1 })]));
  assert.equal(root.querySelector("section").attributes.get("aria-labelledby"), "reviewFile-heading");
  assert.equal(root.querySelector("h2").id, "reviewFile-heading");
  assert.equal(root.querySelector("h3").textContent, "@@ -3 +5 @@");
  assert.match(root.textContent, /Additions: 1 · Deletions: 1/);
  assert.deepEqual(withClass(root, "diff-number").map(el => el.attributes.get("aria-hidden")), ["true", "true"]);
  assert.match(withClass(root, "diff-removed")[0].textContent, /^Removed line 3:/);
  assert.match(withClass(root, "diff-added")[0].textContent, /^Added line 5:/);
  assert.match(root.querySelector("option").textContent, /ملف\[Bidirectional control character U\+202E \(RLO\)\]/);
  assert.equal(root.querySelector("code").querySelector("bdi").attributes.get("dir"), "auto");
  const marks = withClass(root, "bidi-mark");
  const expected = [
    "Bidirectional control character U+202E (RLO)", "Bidirectional control character U+200F (RLM)",
    "Bidirectional control character U+2066 (LRI)",
  ];
  assert.ok(marks.every(el => !el.attributes.has("aria-label")));
  assert.deepEqual(marks.map(el => el.attributes.get("title")), expected);
  assert.deepEqual(marks.map(el => withClass(el, "sr-only")[0].textContent), expected);
  assert.doesNotMatch(root.textContent, /[\u202E\u200F\u2066]/);
});

test("Reviews badges zero-width, C0/C1, separator, and astral-plane tag controls without aria-label while preserving whitespace", () => {
  const root = dom.createElement("main");
  renderReviews(root, comparison([textFile("file\u200B.rs", [
    { kind: "added", new_line: 1, text: "\tindented\u0000\u0085\u2028\u{E0001}\n" },
    { kind: "context", old_line: 1, new_line: 2, text: "plain\ttext\r\n" },
  ])]));
  assert.equal(root.querySelector("option").textContent, "file[Invisible control character U+200B (ZWSP)].rs");
  const marks = withClass(root, "bidi-mark");
  const expected = [
    ["U+200B", "Invisible control character U+200B (ZWSP)"],
    ["U+0000", "Invisible control character U+0000 (NUL)"],
    ["U+0085", "Invisible control character U+0085 (C1)"],
    ["U+2028", "Invisible control character U+2028 (LS)"],
    ["U+E0001", "Invisible control character U+E0001 (TAG)"],
  ];
  assert.ok(marks.every(el => !el.attributes.has("aria-label")));
  assert.deepEqual(marks.map(el => el.attributes.get("title")), expected.map(([, desc]) => desc));
  assert.deepEqual(marks.map(el => withClass(el, "sr-only")[0].textContent), expected.map(([, desc]) => desc));
  assert.deepEqual(marks.map(el => el.children[0].textContent), expected.map(([point]) => point));
  const codes = nodes(root, el => el.tagName === "code");
  assert.ok(codes[0].textContent.includes("\tindented"));
  assert.equal(codes[1].textContent, "plain\ttext\r\n");
  assert.doesNotMatch(root.textContent, /[\u200B\u0000\u0085\u2028\u{E0001}]/u);
});

test("Reviews announces both sides of unified context and the corresponding split line numbers", () => {
  const root = dom.createElement("main");
  renderReviews(root, comparison([textFile("context.rs", [
    { kind: "context", old_line: 3, new_line: 5, text: "retained" },
    { kind: "context", new_line: 6, text: "only new number" },
  ])]));
  const labels = () => withClass(root, "sr-only").map(el => el.textContent);
  assert.deepEqual(labels(), ["Context, old line 3, new line 5: ", "Context line 6: "]);
  assert.ok(withClass(root, "diff-number").every(el => el.attributes.get("aria-hidden") === "true"));
  button(root, "Split").onclick();
  assert.deepEqual(labels().slice(0, 2), ["Context line 3: ", "Context line 5: "]);
});

test("Reviews target sizing, bidi isolate wrapping on renamed options, and path-aware image alt labels", () => {
  assert.match(index, /<label class="command-toggle"><input id="character-shortcuts" type="checkbox" checked>/);
  assert.match(css, /\.review-controls select\s*\{[^}]*min-height:\s*2\.75rem;[^}]*padding:[^}]*border:\s*1px solid var\(--border\);[^}]*border-radius:\s*var\(--corner\);/s);
  assert.match(css, /#command-palette label\.command-toggle\s*\{[^}]*min-height:\s*2\.75rem;/s);
  assert.match(css, /#character-shortcuts\s*\{[^}]*width:\s*1\.5rem;[^}]*height:\s*1\.5rem;/s);

  const root = dom.createElement("main");
  const png = { mime: "image/png", data_base64: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=", byte_size: 68 };
  renderReviews(root, comparison([
    textFile("src/new.rs", movedLines, { old_path: "قديم/ملف\u202E.rs", similarity: 88 }),
    textFile("plain.rs", movedLines),
    { path: "assets/new.png", old_path: "قديم/old\u202E.png", file_kind: "image", image_old: png, image_new: png },
    { path: "assets/same.png", file_kind: "image", image_old: png, image_new: png },
  ]));

  const options = nodes(root, el => el.tagName === "option");
  assert.equal(options[0].attributes.get("dir"), undefined);
  assert.equal(options[0].textContent, "\u2068قديم/ملف[Bidirectional control character U+202E (RLO)].rs\u2069 → \u2068src/new.rs\u2069 (88%)");
  assert.doesNotMatch(options[0].textContent, /\u202E/);
  assert.equal(options[1].attributes.get("dir"), "auto");
  assert.equal(options[1].textContent, "plain.rs");
  assert.doesNotMatch(options[1].textContent, /[\u2068\u2069]/);
  assert.deepEqual(nodes(root.querySelector("h2"), el => el.tagName === "bdi").map(el => el.attributes.get("dir")), ["auto", "auto", "auto"]);

  selectFile(root, 2);
  const renamedFigures = withClass(root, "review-image");
  assert.equal(renamedFigures.length, 2);
  assert.equal(renamedFigures[0].querySelector("img").alt, "Before: قديم/old[Bidirectional control character U+202E (RLO)].png");
  assert.equal(renamedFigures[0].querySelector("figcaption").textContent, "Before");
  assert.notEqual(renamedFigures[0].querySelector("img").alt, renamedFigures[0].querySelector("figcaption").textContent);
  assert.equal(renamedFigures[1].querySelector("img").alt, "After: assets/new.png");
  assert.equal(renamedFigures[1].querySelector("figcaption").textContent, "After");
  assert.notEqual(renamedFigures[1].querySelector("img").alt, renamedFigures[1].querySelector("figcaption").textContent);

  selectFile(root, 3);
  const sameFigures = withClass(root, "review-image");
  assert.equal(sameFigures.length, 2);
  assert.equal(sameFigures[0].querySelector("img").alt, "Before: assets/same.png");
  assert.equal(sameFigures[0].querySelector("figcaption").textContent, "Before");
  assert.equal(sameFigures[1].querySelector("img").alt, "After: assets/same.png");
  assert.equal(sameFigures[1].querySelector("figcaption").textContent, "After");
});

test("500 files and 10,000 lines mount bounded windows in under one second p95", t => {
  const lines = Array.from({ length: 10_000 }, (_, i) => ({ kind: "added", new_line: i + 1, text: `line ${i + 1}` }));
  const cases = [
    ["500 files", comparison(Array.from({ length: 500 }, (_, i) => textFile(`file-${i}`, lines.slice(0, 30))))],
    ["10,000 lines", comparison([textFile("large", lines)])],
  ];
  for (const [name, diff] of cases) {
    const timings = Array.from({ length: 20 }, () => {
      const root = dom.createElement("main");
      const start = performance.now();
      renderReviews(root, diff);
      const elapsed = performance.now() - start;
      assert.ok(withClass(root, "diff-row").length <= 120);
      assert.ok(nodes(root).length < 1000);
      if (diff.files.length > 1) {
        selectFile(root, 499);
        assert.match(withClass(root, "review-path")[0].textContent, /file-499/);
      } else {
        const scroller = withClass(root, "diff-scroll")[0];
        scroller.scrollTop = 9950 * 28;
        scroller.listeners.get("scroll")();
        assert.match(scroller.textContent, /line 10000/);
        assert.ok(withClass(root, "diff-row").length <= 120);
        assert.doesNotMatch(scroller.textContent, /@@ -3/);
      }
      return elapsed;
    }).sort((a, b) => a - b);
    const p95 = timings[18];
    t.diagnostic(`${name} DOM projection p95: ${p95.toFixed(1)} ms`);
    assert.ok(p95 < 1000);
  }
});
