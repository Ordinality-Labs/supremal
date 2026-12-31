"use strict";

const BUCKETS = [
  ["decide", "Decide · Needs a decision", "!", "caution"],
  ["repair", "Repair · Needs a fix", "×", "negative"],
  ["wait", "Wait · Blocked or in progress", "…", "neutral"],
  ["unknown", "Unknown · Not enough evidence", "?", "neutral"],
];
const VERDICTS = new Map([
  ["working", ["Working", "✓", "positive"]],
  ["broken", ["Broken", "×", "negative"]],
  ["unknown", ["Unknown", "?", "neutral"]],
  ["pass", ["Pass", "✓", "positive"]],
  ["fail", ["Fail", "×", "negative"]],
  ["not_evaluated", ["Not evaluated", "–", "neutral"]],
]);
const LOCAL_TIME = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });

function escapeHtml(value) {
  const escapes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(value ?? "Unknown").replace(/[&<>"']/g, character => escapes[character]);
}

function code(value) {
  return value == null ? "Unknown" : `<code><bdi>${escapeHtml(value)}</bdi></code>`;
}

function formatAge(timestamp, now = Date.now()) {
  if (!Number.isFinite(timestamp)) return "Time unknown";
  const date = new Date(timestamp);
  if (!Number.isFinite(date.getTime())) return "Time unknown";
  const seconds = Math.max(0, Math.floor((now - timestamp) / 1000));
  let relative = "Just now";
  if (seconds >= 86400) relative = `${Math.floor(seconds / 86400)}d ago`;
  else if (seconds >= 3600) relative = `${Math.floor(seconds / 3600)}h ago`;
  else if (seconds >= 60) relative = `${Math.floor(seconds / 60)}m ago`;
  const utc = date.toISOString();
  return `<time datetime="${utc}" title="${utc} (UTC)">${relative} · ${escapeHtml(LOCAL_TIME.format(date))}<span class="sr-only"> local time; ${utc} (UTC)</span></time>`;
}

function label([text, glyph, tone]) {
  return `<span class="status state-${tone}"><span aria-hidden="true">${glyph}</span> ${text}</span>`;
}

function verdict(value) {
  return VERDICTS.get(value) ?? VERDICTS.get("unknown");
}

function fields(entries) {
  return `<dl class="fields">${entries.map(([name, value]) => `<div><dt>${name}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
}

function batchRan(value) {
  return value === true ? "Yes" : value === false ? "No" : "Unknown";
}

function notice(text, glyph, tone, detail, retry = false) {
  return `<div class="notice state-${tone}">${label([text, glyph, tone])}<p>${detail}</p>${retry ? '<button type="button" class="retry">Retry</button>' : ""}</div>`;
}

function renderStatus(data, { offline = false, loading = false } = {}) {
  if (offline || data?.data_status === "offline") {
    const lastKnown = data && data.data_status !== "empty";
    return notice("Offline", "×", "negative", lastKnown
      ? "Showing last-known observations. They may be out of date."
      : "No observations are available offline. Check that Supremal is running and retry.", true);
  }
  if (loading && !data) return notice("Loading", "…", "neutral", "Reading local observations.");
  if (data?.data_status === "empty") {
    return notice("No observations yet", "○", "neutral", "There is no local data to show. Load a view snapshot to see trunk health, open changes, and incidents.");
  }
  if (data?.data_status === "partial") {
    const sources = data.missing_sources.map(escapeHtml).join(", ");
    return notice("Partial data", "!", "caution", sources ? `Missing or stale: ${sources}.` : "Some sources are missing or stale.");
  }
  return "";
}

function renderLanding(data, now = Date.now()) {
  if (!data || data.data_status === "empty") return "";
  const trunk = data.trunk;
  const incident = data.open_incident;
  const groups = new Map(data.groups.map(group => [group.bucket, group.changes]));
  const summary = trunk ? fields([
    ["Branch", code(trunk.branch)], ["Commit", code(trunk.commit)],
    ["Checks", `${escapeHtml(trunk.passed)} passed · ${escapeHtml(trunk.failed)} failed · ${escapeHtml(trunk.not_evaluated)} not evaluated`],
    ["Updated", formatAge(trunk.age, now)],
  ]) : '<p class="muted">No trunk verdict available.</p>';
  const openIncident = incident ? fields([
    ["Incident", code(incident.id)], ["Failing check", escapeHtml(incident.check)],
    ["Culprit landing / PR", code(incident.culprit_landing)], ["Batch", code(incident.batch)],
    ["Batch ran check", batchRan(incident.batch_ran_check)], ["Affected changes", escapeHtml(incident.affected_count)],
    ["Opened", formatAge(incident.age, now)],
  ]) : `<p class="muted">${data.data_status === "ready" ? "No open incident." : "No open incident in the available data."}</p>`;
  return `
    <div class="overview">
      <section class="notice state-${verdict(trunk?.verdict)[2]}">
        <h2>Trunk state</h2>${label(verdict(trunk?.verdict))}${summary}
      </section>
      <section class="card"><h2>Open incident</h2>${openIncident}</section>
    </div>
    <section aria-labelledby="change-heading">
      <h2 class="section-title" id="change-heading">Changes by next step</h2>
      <div class="sections">${BUCKETS.map(([key, text, glyph, tone]) => {
        const rows = groups.get(key) ?? [];
        return `<section class="card bucket">
          <h3>${label([text, glyph, tone])}<span class="count">(${rows.length})</span></h3>
          ${rows.length ? `<ul class="rows" role="list">${rows.map(row => `<li class="change">
            <div><strong><bdi>${escapeHtml(row.change)}</bdi></strong>
            <span class="meta">Account: <bdi>${escapeHtml(row.account)}</bdi></span>
            <span class="meta">Repository: <bdi>${escapeHtml(row.repository)}</bdi></span></div>
            <div>${escapeHtml(row.reason)}</div><div class="meta">${formatAge(row.age, now)}</div>
          </li>`).join("")}</ul>` : '<p class="muted">No changes in this group.</p>'}
        </section>`;
      }).join("")}</div>
    </section>`;
}

function renderTrunk(data, now = Date.now()) {
  if (!data || data.data_status === "empty") return "";
  const sourceFields = row => [
    ["Account", escapeHtml(row.account)], ["Repository", escapeHtml(row.repository)],
    ["Reason", escapeHtml(row.reason)], ["Age", formatAge(row.age, now)],
  ];
  const renderList = (title, rows, renderRow, empty) => `<section class="card"><h2>${title}</h2>
    ${rows.length ? `<ul class="rows" role="list">${rows.map(row => `<li>${renderRow(row)}</li>`).join("")}</ul>` : `<p class="muted">${empty}</p>`}
    </section>`;
  return renderList("Check verdicts", data.checks, check => `
    <h3><bdi>${escapeHtml(check.name)}</bdi></h3>
    ${label(verdict(check.verdict))}${fields(sourceFields(check))}
    ${check.history.length ? `<ul class="history" role="list" aria-label="Recent commit history">${check.history.map(entry => {
      const [text, glyph, tone] = verdict(entry.verdict);
      const shortCommit = Array.from(entry.commit).slice(0, 12).join("");
      return `<li class="history-mark state-${tone}" title="${escapeHtml(entry.commit)}: ${text}">
        <span class="history-visible" aria-hidden="true">${code(shortCommit)} ${glyph} ${text}</span>
        <span class="sr-only">Commit ${escapeHtml(entry.commit)}: ${text}. ${formatAge(entry.age, now)}</span>
      </li>`;
    }).join("")}</ul>` : '<p class="meta">No recent commits recorded.</p>'}`,
  "No check verdicts recorded.") +
  renderList("Past breakages", data.breakages, entry => `
    <h3>Incident <bdi>${escapeHtml(entry.id)}</bdi></h3>${fields([
      ["Check", escapeHtml(entry.check)], ["Culprit landing / PR", code(entry.culprit_landing)],
      ["Batch", code(entry.batch)], ["Batch ran check", batchRan(entry.batch_ran_check)],
      ["Repairing change", code(entry.repairing_change)], ["Status", escapeHtml(entry.status)],
      ...sourceFields(entry),
    ])}`, "No past breakages recorded.") +
  renderList("Exposure report", data.exposure, entry => `
    <h3><bdi>${escapeHtml(entry.check)}</bdi></h3>
    ${fields([["Skipped path patterns", entry.skipped_paths.length ? entry.skipped_paths.map(code).join(", ") : "None recorded"],
      ...sourceFields(entry)])}`, "No landing batches are known to skip checks required on trunk.");
}

const ROW_HEIGHT = 28;
const WINDOW_SIZE = 120;
const OVERSCAN = 12;
const RASTER_MIMES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/avif"]);
const LINE_LABELS = new Map([
  ["added", "+"], ["removed", "−"], ["moved_from", "Moved from"], ["moved_to", "Moved to"],
]);

function node(parent, tag, className, text) {
  const child = parent.ownerDocument.createElement(tag);
  if (className) child.className = className;
  if (text !== undefined) child.textContent = text;
  parent.append(child);
  return child;
}

function list(value) {
  return Array.isArray(value) ? value : [];
}

function diffPath(file) {
  return file.old_path ? `${file.old_path} → ${file.path} (${file.similarity ?? 0}%)` : file.path;
}

function renderReviews(root, diff) {
  root.replaceChildren();
  if (!diff) {
    node(root, "p", "muted", "No review diff available.");
    return;
  }
  node(root, "p", "review-revisions", `${diff.base_rev} .. ${diff.head_rev}`);
  const sinceReview = diff.trunk_changes_removed || diff.compared_against_rev;
  if (sinceReview) {
    node(root, "p", "review-badge", diff.trunk_changes_removed
      ? "Changes since last review · trunk changes removed" : "Changes since last review");
  }

  const files = list(diff.files).filter(file => typeof file?.path === "string");
  const comments = new Map();
  let outdated;
  for (const comment of list(diff.comments)) {
    const placement = comment?.placement;
    if (placement?.kind === "outdated") {
      outdated ??= root.ownerDocument.createElement("section");
      outdated.className = "card";
      if (!outdated.firstChild) node(outdated, "h2", "", "Outdated");
      node(outdated, "p", "meta", `${placement.original_revision} · ${placement.original_path}:${placement.original_line} · ${placement.reason}`);
      node(outdated, "p", "review-comment", commentText(comment));
    } else if (placement?.kind === "current") {
      const byLine = comments.get(placement.path) ?? new Map();
      const key = `${placement.side}:${placement.line}`;
      if (!byLine.has(key)) byLine.set(key, []);
      byLine.get(key).push(comment);
      comments.set(placement.path, byLine);
    }
  }
  if (!files.length) {
    node(root, "p", "muted", sinceReview ? "Nothing changed since last review" : "No changed files.");
    if (outdated) root.append(outdated);
    return;
  }

  const controls = node(root, "div", "review-controls");
  const modes = node(controls, "div", "review-controls");
  modes.setAttribute("role", "group");
  modes.setAttribute("aria-label", "Diff mode");
  const unified = node(modes, "button", "", "Unified");
  const split = node(modes, "button", "", "Split");
  const fileLabel = node(controls, "label", "", "File ");
  const fileSelect = node(fileLabel, "select", "");
  for (const [index, file] of files.entries()) {
    node(fileSelect, "option", "", diffPath(file)).value = String(index);
  }
  const body = node(root, "section", "card review-file");
  if (outdated) root.append(outdated);
  let mode = "unified";
  const expanded = new Set();
  for (const button of [unified, split]) button.type = "button";
  unified.onclick = () => { mode = "unified"; paintFile(); };
  split.onclick = () => { mode = "split"; paintFile(); };
  fileSelect.onchange = paintFile;

  function paintFile() {
    unified.setAttribute("aria-pressed", String(mode === "unified"));
    split.setAttribute("aria-pressed", String(mode === "split"));
    const file = files[Number(fileSelect.value)] ?? files[0];
    body.replaceChildren();
    node(body, "h2", "review-path", diffPath(file));
    if (file.collapsed_by_default) {
      node(body, "p", "review-badge", `Derived · ${file.derived_rule ?? "configured rule"}`);
      const toggle = node(body, "button", "", expanded.has(file) ? "Collapse" : "Expand");
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", String(expanded.has(file)));
      toggle.onclick = () => {
        if (expanded.has(file)) expanded.delete(file);
        else expanded.add(file);
        paintFile();
        body.querySelector("button").focus();
      };
      if (!expanded.has(file)) return;
    }
    if (file.truncated && file.truncation_reason) {
      node(body, "p", "muted", file.truncation_reason);
    }
    if (file.file_kind === "binary") {
      binaryFallback(body, file.byte_size);
    } else if (file.file_kind === "image") {
      const sides = [["Before", file.image_old], ["After", file.image_new]].filter(([, blob]) => blob != null);
      if (!sides.length) binaryFallback(body, file.byte_size);
      for (const [label, blob] of sides) renderImage(body, label, blob, file.byte_size);
    } else {
      const rows = reviewRows(file, mode, comments.get(file.path));
      if (rows.length) windowRows(body, rows, mode);
      else node(body, "p", "muted", "No text changes.");
    }
  }
  paintFile();
}

function binaryFallback(parent, bytes) {
  node(parent, "p", "muted", `Binary file (${Number.isSafeInteger(bytes) && bytes >= 0 ? bytes : 0} bytes) — preview unavailable`);
}

function renderImage(parent, label, blob, bytes) {
  if (blob.truncated || !RASTER_MIMES.has(blob.mime) || typeof blob.data_base64 !== "string"
      || !blob.data_base64 || blob.data_base64.length % 4 !== 0 || /[^A-Za-z0-9+/=]/.test(blob.data_base64)) {
    binaryFallback(parent, blob.byte_size ?? bytes);
    return;
  }
  const figure = node(parent, "figure", "review-image");
  const img = node(figure, "img", "");
  img.alt = label;
  img.src = `data:${blob.mime};base64,${blob.data_base64}`;
  node(figure, "figcaption", "", label);
}

function commentText(comment) {
  return `${comment.author ?? "Reviewer"}: ${comment.body ?? ""}`;
}

function splitRows(lines) {
  const rows = [];
  let left = [], right = [];
  function flush() {
    for (let i = 0; i < Math.max(left.length, right.length); i++) rows.push([left[i], right[i]]);
    left = [];
    right = [];
  }
  for (const line of lines) {
    if (line?.kind === "removed" || line?.kind === "moved_from") left.push(line);
    else if (line?.kind === "added" || line?.kind === "moved_to") right.push(line);
    else { flush(); rows.push([line, line]); }
  }
  flush();
  return rows;
}

function reviewRows(file, mode, comments) {
  const rows = [];
  const added = new Set();
  for (const hunk of list(file.hunks)) {
    if (!hunk) continue;
    rows.push({ header: hunk.header ?? "" });
    const lines = list(hunk.lines);
    const pairs = mode === "split"
      ? (Array.isArray(hunk.rows) ? hunk.rows.map(row => [row?.left, row?.right]) : splitRows(lines))
      : (Array.isArray(hunk.lines) ? lines : list(hunk.rows).flatMap(row => {
        if (row?.left?.kind === "context") return [row.left];
        return [row?.left, row?.right].filter(Boolean);
      })).map(line => [line]);
    for (const pair of pairs) {
      rows.push({ pair });
      if (!comments?.size) continue;
      const [left, right] = pair;
      for (const [side, number] of [["old", left?.old_line], ["new", (mode === "split" ? right : left)?.new_line]]) {
        const key = `${side}:${number}`;
        if (!added.has(key) && comments.has(key)) {
          added.add(key);
          for (const comment of comments.get(key)) rows.push({ comment, anchor: `${side} line ${number}` });
        }
      }
    }
  }
  return rows;
}

function windowRows(parent, rows, mode) {
  const scroller = node(parent, "div", "diff-scroll");
  scroller.tabIndex = 0;
  scroller.setAttribute("role", "region");
  scroller.setAttribute("aria-label", "Diff rows");
  const before = node(scroller, "div", "");
  const mounted = node(scroller, "div", mode === "split" ? "diff-split" : "");
  const after = node(scroller, "div", "");
  let start = -1;
  function update() {
    const next = Math.max(0, Math.min(rows.length - 1, Math.floor(scroller.scrollTop / ROW_HEIGHT) - OVERSCAN));
    if (next === start) return;
    start = next;
    const end = Math.min(rows.length, start + WINDOW_SIZE);
    before.style.height = `${start * ROW_HEIGHT}px`;
    after.style.height = `${(rows.length - end) * ROW_HEIGHT}px`;
    const window = parent.ownerDocument.createDocumentFragment();
    for (let i = start; i < end; i++) {
      const row = rows[i];
      if ("header" in row) node(window, "div", "diff-row diff-heading", row.header);
      else if (row.comment) node(window, "div", "diff-row review-comment", `${row.anchor} · ${commentText(row.comment)}`);
      else {
        const line = node(window, "div", "diff-row diff-lines");
        for (const [side, entry] of row.pair.entries()) {
          const label = LINE_LABELS.get(entry?.kind);
          const cell = node(line, "div", label ? `diff-cell diff-${entry.kind}` : "diff-cell");
          if (!entry) continue;
          const number = mode === "split" ? (side === 0 ? entry.old_line : entry.new_line)
            : `${entry.old_line ?? ""} ${entry.new_line ?? ""}`;
          node(cell, "span", "diff-number", number ?? "");
          if (label) node(cell, "span", "diff-mark", entry.group_id == null ? label : `${label} #${entry.group_id}`);
          node(cell, "code", "", entry.text ?? "");
          if (entry.no_newline_at_eof) node(cell, "span", "diff-mark", "No newline at end of file");
        }
      }
    }
    mounted.replaceChildren(window);
  }
  scroller.addEventListener("scroll", update, { passive: true });
  update();
}

function start() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = tabs.map(tab => document.getElementById(tab.getAttribute("aria-controls")));
  const skipLink = document.querySelector(".skip");
  const cache = new Map();
  const pending = new Set();
  const failures = new Set();
  const renderers = [renderLanding, renderTrunk];
  let renderedReview = Symbol();
  let active = 0;

  function paint() {
    const panel = panels[active];
    const data = cache.get(active);
    const status = panel.querySelector(".view-status");
    const oldRetry = status.querySelector(".retry");
    const retryWasFocused = oldRetry && document.activeElement === oldRetry;
    const reviews = tabs[active].dataset.view === "reviews";
    const markup = renderStatus(reviews && data ? { data_status: "ready" } : data, {
      offline: !navigator.onLine || failures.has(active),
      loading: pending.has(active),
    });
    if (status.innerHTML !== markup) status.innerHTML = markup;
    const retry = status.querySelector(".retry");
    if (retry) retry.onclick = () => load(active);
    if (retryWasFocused && oldRetry !== retry) (retry ?? panel).focus();
    const content = panel.querySelector(".content");
    if (reviews) {
      if (renderedReview !== data) {
        renderReviews(content, data);
        renderedReview = data;
      }
    } else content.innerHTML = renderers[active](data);
  }

  async function load(index) {
    if (pending.has(index)) return;
    pending.add(index);
    paint();
    try {
      const response = await fetch(`/api/v1/views/${tabs[index].dataset.view}`, { cache: "no-store" });
      if (!response.ok) throw new Error("Cannot read local view");
      const data = await response.json();
      cache.set(index, data);
      failures.delete(index);
    } catch {
      failures.add(index);
    } finally {
      pending.delete(index);
      if (index === active) paint();
    }
  }

  function select(index, focus = false) {
    const restoreFocus = active !== index &&
      (tabs[active] === document.activeElement || panels[active].contains(document.activeElement));
    active = index;
    tabs.forEach((tab, i) => {
      tab.setAttribute("aria-selected", String(i === active));
      tab.tabIndex = i === active ? 0 : -1;
      panels[i].hidden = i !== active;
    });
    document.title = `${tabs[active].textContent} · Supremal`;
    if (focus || restoreFocus) tabs[active].focus();
    paint();
    if (!cache.has(active) || failures.has(active)) void load(active);
  }

  function navigate(index) {
    const hash = `#/${tabs[index].dataset.view}`;
    if (location.hash !== hash) history.pushState(null, "", hash);
    select(index, true);
  }

  function fromHash() {
    const index = tabs.findIndex(tab => location.hash === `#/${tab.dataset.view}`);
    if (index < 0) history.replaceState(null, "", "#/landing");
    select(Math.max(index, 0));
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => navigate(index));
    tab.addEventListener("keydown", event => {
      let next;
      if (event.key === "ArrowLeft") next = (index + tabs.length - 1) % tabs.length;
      else if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
      else if (event.key === "Home") next = 0;
      else if (event.key === "End") next = tabs.length - 1;
      else return;
      event.preventDefault();
      navigate(next);
    });
  });
  skipLink.addEventListener("click", event => {
    event.preventDefault();
    panels[active].focus();
  });
  window.addEventListener("hashchange", fromHash);
  window.addEventListener("offline", paint);
  window.addEventListener("online", () => load(active));
  fromHash();
}

if (typeof module !== "undefined") module.exports = { escapeHtml, formatAge, renderStatus, renderLanding, renderTrunk, renderReviews };
else start();
