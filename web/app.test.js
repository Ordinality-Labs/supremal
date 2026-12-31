"use strict";

const assert = require("node:assert/strict");
const { performance } = require("node:perf_hooks");
const test = require("node:test");
const { landing, trunk } = require("../fixtures/ui-view.json");
const { escapeHtml, formatAge, renderStatus, renderLanding, renderTrunk } = require("./app.js");

const now = 1798648200000;

test("Landing answers all three questions on the first screen", () => {
  const html = renderLanding(landing, now);
  assert.match(html, /Trunk state.*×<\/span> Broken/s);
  assert.match(html, /main.*6d3be48.*0 passed · 1 failed · 0 not evaluated.*Updated/s);
  assert.match(html, /Open incident.*INC-42.*Integration tests.*PR #218.*batch-77.*Batch ran check<\/dt><dd>No.*Affected changes<\/dt><dd>12/s);
  assert.match(html, /Decide · Needs a decision.*Approve the integration test repair.*Repair · Needs a fix.*Wait · Blocked or in progress.*Landing is paused while trunk is broken.*Unknown · Not enough evidence/s);
  assert.match(html, /Account: <bdi>工程 &amp; QA<\/bdi>.*Repository: <bdi>例\/forge<\/bdi>/s);
  assert.equal((html.match(/class="count">\(1\)/g) ?? []).length, 4);
  assert.match(html, /30m ago/);
});

test("Trunk shows verdict glyphs with words, accessible history, breakages, and exposure", () => {
  const html = renderTrunk(trunk, now);
  assert.match(html, /Check verdicts.*Integration tests.*×<\/span> Fail/s);
  assert.match(html, /aria-label="Recent commit history".*Commit 6d3be48: Fail.*Commit 2871ffd: Pass.*Commit ec4b281: Not evaluated/s);
  assert.match(html, /class="history-visible" aria-hidden="true"><code><bdi>6d3be48<\/bdi><\/code> × Fail<\/span>/);
  assert.match(html, /class="history-visible" aria-hidden="true"><code><bdi>2871ffd<\/bdi><\/code> ✓ Pass<\/span>/);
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
  assert.match(renderStatus(partial), /!<\/span> Partial data.*Missing or stale: Queue &lt;stale&gt;, Checks/);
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
