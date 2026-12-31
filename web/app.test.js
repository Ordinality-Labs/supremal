"use strict";

const assert = require("node:assert/strict");
const { performance } = require("node:perf_hooks");
const test = require("node:test");
const { landing, trunk } = require("../fixtures/ui-view.json");
const { escapeHtml, formatAge, renderStatus, renderLanding, renderTrunk, renderReviews } = require("./app.js");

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
