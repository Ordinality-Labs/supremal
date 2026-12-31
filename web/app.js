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

function start() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = tabs.map(tab => document.getElementById(tab.getAttribute("aria-controls")));
  const skipLink = document.querySelector(".skip");
  const cache = new Map();
  const pending = new Set();
  const failures = new Set();
  const renderers = [renderLanding, renderTrunk];
  let active = 0;

  function paint() {
    const panel = panels[active];
    const data = cache.get(active);
    const status = panel.querySelector(".view-status");
    const oldRetry = status.querySelector(".retry");
    const retryWasFocused = oldRetry && document.activeElement === oldRetry;
    const markup = renderStatus(data, {
      offline: !navigator.onLine || failures.has(active),
      loading: pending.has(active),
    });
    if (status.innerHTML !== markup) status.innerHTML = markup;
    const retry = status.querySelector(".retry");
    if (retry) retry.onclick = () => load(active);
    if (retryWasFocused && oldRetry !== retry) (retry ?? panel).focus();
    panel.querySelector(".content").innerHTML = renderers[active](data);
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

if (typeof module !== "undefined") module.exports = { escapeHtml, formatAge, renderStatus, renderLanding, renderTrunk };
else start();
