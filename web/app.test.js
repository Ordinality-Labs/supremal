"use strict";

const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { performance } = require("node:perf_hooks");
const test = require("node:test");
const vm = require("node:vm");
const { landing, trunk } = require("../fixtures/ui-view.json");
const messages = require("./messages.js");
const { escapeHtml, formatAge, renderStatus, renderLanding, renderTrunk, renderDiff, safeText, start, t } = require("./app.js");

const read = path => readFileSync(require.resolve(path), "utf8");
const index = read("./index.html");
const css = read("./app.css");

const now = 1798648200000;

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
  const local = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(0);
  const age = formatAge(0, 90000);
  assert.ok(age.includes(`1m ago · ${escapeHtml(local)}`));
  assert.match(age, /title="1970-01-01T00:00:00.000Z \(UTC\)"/);
  assert.equal(formatAge(null), "Time unknown");
  assert.equal(formatAge(Number.MAX_VALUE), "Time unknown");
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
  for (const [point, name] of [["202E", "RLO"], ["2066", "LRI"], ["200F", "RLM"]]) {
    assert.ok(badge.includes(`aria-label="Bidirectional control character U+${point} (${name})"`));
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
  const local = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(0);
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
  for (const view of ["landing", "trunk"]) {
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

function keyboardFixture(t, views = { landing, trunk }) {
  const elements = new Map();
  const calls = [];
  let fail = false;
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
    querySelector(selector) { return this.children.find(child => child.selector === selector); }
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
  const location = { hash: "#/landing" };
  const history = {
    pushState: (_, __, hash) => { location.hash = hash; },
    replaceState: (_, __, hash) => { location.hash = hash; },
  };
  const tabs = ["landing", "trunk"].map(view => {
    const tab = new Element(`${view}-tab`, document);
    const panel = new Element(`${view}-panel`, document);
    const status = new Element("", panel);
    const content = new Element("", panel);
    status.selector = ".view-status";
    content.selector = ".content";
    panel.children.push(status, content);
    Object.defineProperty(content, "innerHTML", {
      get: () => content.html ?? "",
      set(html) {
        content.html = html;
        for (const heading of content.children) {
          heading.isConnected = false;
          elements.delete(heading.id);
        }
        content.children = Array.from(html.matchAll(/<h2 id="([^"]+)"/g), ([, id]) => new Element(id, content));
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
  const fetch = async url => {
    calls.push(url);
    return { ok: !fail, json: async () => url.endsWith("/landing") ? views.landing : views.trunk };
  };
  for (const [key, value] of Object.entries({ document, window, location, history, navigator: { onLine: true }, fetch })) {
    const previous = Object.getOwnPropertyDescriptor(globalThis, key);
    Object.defineProperty(globalThis, key, { value, configurable: true });
    t.after(() => previous ? Object.defineProperty(globalThis, key, previous) : delete globalThis[key]);
  }
  tabs[0].focus();
  start();
  return {
    get: document.getElementById, document, skip, calls, location,
    makeEditable: () => new Element("", document, true),
    rejectNext: () => { fail = true; },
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
  assert.equal(matches.textContent, "7 matching commands");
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
