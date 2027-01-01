"use strict";

const catalog = typeof module !== "undefined" ? require("./messages.js") : globalThis.SUPREMAL_MESSAGES;
function t(key, params = {}) {
  return catalog[key].replace(/\{(\w+)\}/g, (_, name) => String(params[name]));
}

const BUCKETS = [
  ["decide", "decide", "!", "caution"],
  ["repair", "repair", "×", "negative"],
  ["wait", "wait", "…", "neutral"],
  ["unknown", "unknownBucket", "?", "neutral"],
];
const VERDICTS = new Map([
  ["working", ["working", "✓", "positive"]],
  ["broken", ["broken", "×", "negative"]],
  ["unknown", ["unknown", "?", "neutral"]],
  ["pass", ["pass", "✓", "positive"]],
  ["fail", ["fail", "×", "negative"]],
  ["not_evaluated", ["notEvaluated", "–", "neutral"]],
]);
const SECTIONS = [
  ["trunkState", "openIncident", "changes"],
  ["verdicts", "breakages", "exposure"],
  ["reviewFile", "outdatedComments"],
  [],
];
const LOCAL_TIME = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric",
  hour: "numeric", minute: "2-digit", timeZoneName: "short",
});
const UTC_STORAGE_KEY = "supremal.showUtc";
const INVISIBLE_CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;
const INVISIBLE_CONTROL_PARTS = new RegExp(`(${INVISIBLE_CONTROL.source})`, "u");
const BIDI_NAMES = {
  "061C": "ALM", "200E": "LRM", "200F": "RLM", "202A": "LRE", "202B": "RLE",
  "202C": "PDF", "202D": "LRO", "202E": "RLO", "2066": "LRI", "2067": "RLI",
  "2068": "FSI", "2069": "PDI",
};
const CONTROL_NAMES = {
  "0000": "NUL", "0008": "BS", "000B": "VT", "000C": "FF", "001B": "ESC",
  "007F": "DEL", "00AD": "SHY", "200B": "ZWSP", "200C": "ZWNJ", "200D": "ZWJ",
  "2028": "LS", "2029": "PS", "2060": "WJ", "FEFF": "BOM",
};

function escapeHtml(value) {
  const escapes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  return String(value ?? t("unknown")).replace(/[&<>"']/g, character => escapes[character]);
}

function bidiInfo(character) {
  const codePoint = character.codePointAt(0);
  const hex = codePoint.toString(16).toUpperCase().padStart(4, "0");
  const isBidi = Object.hasOwn(BIDI_NAMES, hex);
  const name = isBidi ? BIDI_NAMES[hex]
    : CONTROL_NAMES[hex]
    ?? (codePoint >= 0xE0000 && codePoint <= 0xE007F ? "TAG"
      : codePoint <= 0x1F ? "C0"
      : codePoint >= 0x80 && codePoint <= 0x9F ? "C1"
      : "control");
  return { point: `U+${hex}`, name, isBidi };
}

function controlDescription(info) {
  return info.isBidi ? t("bidiControl", info) : t("invisibleControl", info);
}

function plainText(value) {
  return String(value ?? t("unknown")).replace(INVISIBLE_CONTROL, character => `[${controlDescription(bidiInfo(character))}]`);
}

function safeText(value) {
  const html = escapeHtml(value).replace(INVISIBLE_CONTROL, character => {
    const info = bidiInfo(character);
    const description = escapeHtml(controlDescription(info));
    return `<span class="bidi-mark" dir="ltr" title="${description}"><span aria-hidden="true">${info.point}</span><span class="sr-only">${description}</span></span>`;
  });
  return `<bdi dir="auto">${html}</bdi>`;
}

function code(value) {
  return value == null ? t("unknown") : `<code>${safeText(value)}</code>`;
}

function formatAge(timestamp, now = Date.now(), { showUtc = false } = {}) {
  if (!Number.isFinite(timestamp)) return t("timeUnknown");
  const date = new Date(timestamp);
  if (!Number.isFinite(date.getTime())) return t("timeUnknown");
  const deltaMs = now - timestamp;
  let age = t("justNow");
  if (deltaMs < 0) {
    const seconds = Math.max(1, Math.floor((timestamp - now) / 1000));
    if (seconds >= 86400) age = t("inDays", { count: Math.floor(seconds / 86400) });
    else if (seconds >= 3600) age = t("inHours", { count: Math.floor(seconds / 3600) });
    else if (seconds >= 60) age = t("inMinutes", { count: Math.floor(seconds / 60) });
    else age = t("inSeconds", { count: seconds });
  } else {
    const seconds = Math.floor(deltaMs / 1000);
    if (seconds >= 86400) age = t("daysAgo", { count: Math.floor(seconds / 86400) });
    else if (seconds >= 3600) age = t("hoursAgo", { count: Math.floor(seconds / 3600) });
    else if (seconds >= 60) age = t("minutesAgo", { count: Math.floor(seconds / 60) });
  }
  const utc = date.toISOString();
  const year = date.getUTCFullYear();
  const datetime = year >= 1 && year <= 9999 ? ` datetime="${utc}"` : "";
  const detail = escapeHtml(t("utcTime", { time: utc }));
  const local = escapeHtml(t("localAge", { age, time: LOCAL_TIME.format(date) }));
  return `<time${datetime} title="${detail}">${local}<span class="sr-only">${t("timeDetail", { utc: detail })}</span>${showUtc ? `<span class="utc" aria-hidden="true"> · ${detail}</span>` : ""}</time>`;
}

function label([key, glyph, tone]) {
  return `<span class="status state-${tone}"><span aria-hidden="true">${glyph}</span> ${t(key)}</span>`;
}

function verdict(value) {
  return VERDICTS.get(value) ?? VERDICTS.get("unknown");
}

function fields(entries) {
  return `<dl class="fields">${entries.map(([key, value]) => `<div><dt>${t(key)}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
}

function batchRan(value) {
  return t(value === true ? "yes" : value === false ? "no" : "unknown");
}

function notice(key, glyph, tone, detail, retry = false) {
  return `<div class="notice state-${tone}">${label([key, glyph, tone])}<p>${detail}</p>${retry ? `<button type="button" class="retry">${t("retry")}</button>` : ""}</div>`;
}

function viewStatus(data, { offline = false, loading = false } = {}, formatSource = safeText) {
  if (offline || data?.data_status === "offline") {
    const lastKnown = data && data.data_status !== "empty";
    return ["offline", "×", "negative", t(lastKnown ? "offlineCached" : "offlineEmpty"), true];
  }
  if (loading && !data) return ["loading", "…", "neutral", t("reading")];
  if (data?.data_status === "empty") {
    return ["noObservations", "○", "neutral", t("emptyObservations")];
  }
  if (data?.data_status === "partial") {
    const sources = data.missing_sources.map(formatSource).join(", ");
    return ["partial", "!", "caution", sources ? t("missingSources", { sources }) : t("unknownSources")];
  }
  return null;
}

function renderStatus(data, options) {
  const status = viewStatus(data, options);
  return status ? notice(...status) : "";
}

function sectionHeading(key, className = "") {
  return `<h2 id="${key}-heading" tabindex="-1"${className ? ` class="${className}"` : ""}>${t(key)}</h2>`;
}

function renderLanding(data, now = Date.now(), options) {
  if (!data || data.data_status === "empty") return "";
  const trunk = data.trunk;
  const incident = data.open_incident;
  const groups = new Map(data.groups.map(group => [group.bucket, group.changes]));
  const summary = trunk ? fields([
    ["branch", code(trunk.branch)], ["commit", code(trunk.commit)],
    ["checks", t("checkTotals", { passed: escapeHtml(trunk.passed), failed: escapeHtml(trunk.failed), notEvaluated: escapeHtml(trunk.not_evaluated) })],
    ["updated", formatAge(trunk.age, now, options)],
  ]) : `<p class="muted">${t("noTrunkVerdict")}</p>`;
  const openIncident = incident ? fields([
    ["incident", code(incident.id)], ["failingCheck", safeText(incident.check)],
    ["culprit", code(incident.culprit_landing)], ["batch", code(incident.batch)],
    ["batchRan", batchRan(incident.batch_ran_check)], ["affected", escapeHtml(incident.affected_count)],
    ["opened", formatAge(incident.age, now, options)],
  ]) : `<p class="muted">${t(data.data_status === "ready" ? "noIncident" : "noKnownIncident")}</p>`;
  return `
    <div class="overview">
      <section class="notice state-${verdict(trunk?.verdict)[2]}" aria-labelledby="trunkState-heading">
        ${sectionHeading("trunkState")}${label(verdict(trunk?.verdict))}${summary}
      </section>
      <section class="card" aria-labelledby="openIncident-heading">${sectionHeading("openIncident")}${openIncident}</section>
    </div>
    <section aria-labelledby="changes-heading">
      ${sectionHeading("changes", "section-title")}
      <div class="sections">${BUCKETS.map(([key, text, glyph, tone]) => {
        const rows = groups.get(key) ?? [];
        return `<section class="card bucket" aria-labelledby="${key}-heading">
          <h3 id="${key}-heading">${label([text, glyph, tone])}<span class="count">${t("groupCount", { count: rows.length })}</span></h3>
          ${rows.length ? `<ul class="rows" role="list">${rows.map(row => `<li class="change">
            <div><strong>${safeText(row.change)}</strong>
            <span class="meta">${t("rowAccount", { account: safeText(row.account) })}</span>
            <span class="meta">${t("rowRepository", { repository: safeText(row.repository) })}</span></div>
            <div>${safeText(row.reason)}</div><div class="meta">${formatAge(row.age, now, options)}</div>
          </li>`).join("")}</ul>` : `<p class="muted">${t("noChanges")}</p>`}
        </section>`;
      }).join("")}</div>
    </section>`;
}

function renderTrunk(data, now = Date.now(), options) {
  if (!data || data.data_status === "empty") return "";
  const sourceFields = row => [
    ["account", safeText(row.account)], ["repository", safeText(row.repository)],
    ["reason", safeText(row.reason)], ["age", formatAge(row.age, now, options)],
  ];
  const renderList = (key, rows, renderRow, empty) => `<section class="card" aria-labelledby="${key}-heading">${sectionHeading(key)}
    ${rows.length ? `<ul class="rows" role="list">${rows.map(row => `<li>${renderRow(row)}</li>`).join("")}</ul>` : `<p class="muted">${t(empty)}</p>`}
    </section>`;
  return renderList("verdicts", data.checks, check => `
    <h3>${safeText(check.name)}</h3>
    ${label(verdict(check.verdict))}${fields(sourceFields(check))}
    ${check.history.length ? `<ul class="history" role="list" aria-label="${escapeHtml(t("recentHistory"))}">${check.history.map(entry => {
      const [key, glyph, tone] = verdict(entry.verdict);
      const text = t(key);
      const shortCommit = entry.commit.search(INVISIBLE_CONTROL) < 0 ? Array.from(entry.commit).slice(0, 12).join("") : entry.commit;
      return `<li class="history-mark state-${tone}" title="${escapeHtml(t("commitTitle", { commit: plainText(entry.commit), verdict: text }))}">
        <span class="history-visible" aria-hidden="true">${code(shortCommit)} ${glyph} ${text}</span>
        <span class="sr-only">${t("commitHistoryItem", { commit: safeText(entry.commit), verdict: text, age: formatAge(entry.age, now) })}</span>
        <span class="history-time" aria-hidden="true">${formatAge(entry.age, now, options)}</span>
      </li>`;
    }).join("")}</ul>` : `<p class="meta">${t("noRecentCommits")}</p>`}`,
  "noChecks") +
  renderList("breakages", data.breakages, entry => `
    <h3>${t("incidentHeading", { id: safeText(entry.id) })}</h3>${fields([
      ["check", safeText(entry.check)], ["culprit", code(entry.culprit_landing)],
      ["batch", code(entry.batch)], ["batchRan", batchRan(entry.batch_ran_check)],
      ["repairingChange", code(entry.repairing_change)], ["status", safeText(entry.status)],
      ...sourceFields(entry),
    ])}`, "noBreakages") +
  renderList("exposure", data.exposure, entry => `
    <h3>${safeText(entry.check)}</h3>
    ${fields([["skippedPaths", entry.skipped_paths.length ? entry.skipped_paths.map(code).join(", ") : t("noneRecorded")],
      ...sourceFields(entry)])}`, "noExposure");
}

const DIFF_LINES = new Map([
  ["add", ["addedLine", "+", "positive"]],
  ["remove", ["removedLine", "−", "negative"]],
  ["context", ["contextLine", " ", "neutral"]],
]);

function renderDiff({ path, hunks = [] }) {
  let additions = 0;
  let deletions = 0;
  const markup = hunks.map(({ header, lines }) => {
    const rows = lines.map(({ kind, oldLine, newLine, text }) => {
      const [key, sign, tone] = DIFF_LINES.get(kind) ?? DIFF_LINES.get("context");
      if (kind === "add") additions++;
      if (kind === "remove") deletions++;
      const number = escapeHtml((kind === "remove" ? oldLine : newLine ?? oldLine) ?? "");
      return `<li class="diff-line state-${tone}"><span class="sr-only">${t(key, { number })}: </span><span aria-hidden="true">${escapeHtml(oldLine ?? "")}</span><span aria-hidden="true">${escapeHtml(newLine ?? "")}</span><span aria-hidden="true">${sign}</span><code>${safeText(text ?? "")}</code></li>`;
    }).join("");
    return `<h3><code>${safeText(header)}</code></h3>${rows ? `<ul class="diff-lines" role="list">${rows}</ul>` : `<p>${t("noDiff")}</p>`}`;
  }).join("");
  return `<section class="card diff" role="region" aria-label="${escapeHtml(t("diff", { path: plainText(path) }))}">
    <h2>${t("diff", { path: code(path) })}</h2>
    <p>${t("diffSummary", { additions, deletions })}</p>
    ${markup || `<p>${t("noDiff")}</p>`}
  </section>`;
}

function globalShortcut(event) {
  if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey) return;
  const key = event.key.toLowerCase();
  if (key === "k" && (event.ctrlKey !== event.metaKey)) return "palette";
  if (event.ctrlKey || event.metaKey || event.target?.isContentEditable ||
      event.target?.closest("input, textarea, select, [contenteditable]:not([contenteditable='false'])")) return;
  return ({ "1": "landing", "2": "trunk", "3": "reviews", "4": "repositories", r: "refresh", u: "utc" })[key];
}

function filterCommands(commands, value) {
  const terms = value.toLocaleLowerCase().trim().split(/\s+/);
  return commands.filter(command => terms.every(term => command.label.toLocaleLowerCase().includes(term)));
}

const ROW_HEIGHT = 28;
const WINDOW_SIZE = 100;
const OVERSCAN = 12;
const RASTER_MIMES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "image/avif"]);
const LINE_LABELS = new Map([
  ["added", ["+", "addedLine"]], ["removed", ["−", "removedLine"]],
  ["moved_from", ["movedFrom", "movedFromLine"]], ["moved_to", ["movedTo", "movedToLine"]],
]);

function node(parent, tag, className, text) {
  const child = parent.ownerDocument.createElement(tag);
  if (className) child.className = className;
  if (text !== undefined) child.textContent = text;
  parent.append(child);
  return child;
}

function isolated(value) {
  return typeof value === "function" ? value : parent => {
    const bdi = node(parent, "bdi", "");
    bdi.setAttribute("dir", "auto");
    for (const [index, part] of String(value ?? t("unknown")).split(INVISIBLE_CONTROL_PARTS).entries()) {
      if (!part) continue;
      if (index % 2 === 0) node(bdi, "span", "", part);
      else {
        const info = bidiInfo(part);
        const description = controlDescription(info);
        const badge = node(bdi, "span", "bidi-mark");
        badge.setAttribute("dir", "ltr");
        badge.setAttribute("title", description);
        node(badge, "span", "", info.point).setAttribute("aria-hidden", "true");
        node(badge, "span", "sr-only", description);
      }
    }
  };
}

function appendMessage(parent, key, params) {
  for (const [index, part] of catalog[key].split(/\{(\w+)\}/).entries()) {
    if (index % 2) isolated(params[part])(parent);
    else if (part) node(parent, "span", "", part);
  }
}

function list(value) {
  return Array.isArray(value) ? value : [];
}

function diffPath(file, format) {
  return { old: format(file.old_path), path: format(file.path), similarity: file.similarity ?? 0 };
}

function parseSuggestionBlocks(body) {
  const source = String(body ?? "").replace(/\r\n/g, "\n");
  const lines = source.split("\n");
  const segments = [];
  let textLines = [];
  let inSuggestion = false;
  let fenceLen = 0;
  let codeLines = [];
  let hasSuggestion = false;

  const flushText = () => {
    if (!textLines.length) return;
    const text = textLines.join("\n");
    if (text.trim().length > 0) segments.push({ kind: "text", text });
    textLines = [];
  };

  for (const line of lines) {
    if (!inSuggestion) {
      const open = /^(`{3,})suggestion[ \t]*$/i.exec(line);
      if (open) {
        flushText();
        inSuggestion = true;
        fenceLen = open[1].length;
        codeLines = [];
        continue;
      }
      textLines.push(line);
    } else {
      const close = /^(`{3,})[ \t]*$/.exec(line);
      if (close && close[1].length >= fenceLen) {
        hasSuggestion = true;
        segments.push({ kind: "suggestion", code: codeLines.join("\n") });
        inSuggestion = false;
        fenceLen = 0;
        codeLines = [];
      } else {
        codeLines.push(line);
      }
    }
  }
  if (inSuggestion) {
    textLines.push("`".repeat(fenceLen) + "suggestion", ...codeLines);
  }
  flushText();
  return { hasSuggestion, segments };
}

function formatLineAnchor(side, startLine, line) {
  if (line == null) return t("fileCommentAnchor");
  const hasRange = startLine != null && startLine !== line;
  if (hasRange) {
    const start = Math.min(startLine, line);
    const end = Math.max(startLine, line);
    return t(side === "old" ? "oldLineRange" : "newLineRange", { start, end });
  }
  return t(side === "old" ? "oldLine" : "newLine", { number: line });
}

function extractFileLines(file, side, startLine, endLine) {
  if (!file || startLine == null || endLine == null) return [];
  const low = Math.min(startLine, endLine);
  const high = Math.max(startLine, endLine);
  const byNumber = new Map();
  for (const hunk of list(file.hunks)) {
    for (const entry of list(hunk?.lines)) {
      const num = side === "old" ? entry?.old_line : entry?.new_line;
      if (num != null && num >= low && num <= high && !byNumber.has(num)) {
        byNumber.set(num, entry.text ?? "");
      }
    }
  }
  const result = [];
  for (let n = low; n <= high; n++) {
    if (byNumber.has(n)) result.push(byNumber.get(n));
  }
  return result;
}

function renderReviews(root, diff) {
  root.replaceChildren();
  if (!diff) {
    node(root, "p", "muted", t("noReviewDiff"));
    return;
  }
  appendMessage(node(root, "p", "review-revisions"), "revisions", { base: diff.base_rev, head: diff.head_rev });
  const sinceReview = diff.trunk_changes_removed || diff.compared_against_rev;
  if (sinceReview) {
    node(root, "p", "review-badge", t(diff.trunk_changes_removed ? "sinceReviewWithoutTrunk" : "sinceReview"));
  }

  const files = list(diff.files).filter(file => typeof file?.path === "string");
  const lineComments = new Map();
  const fileComments = new Map();
  let outdated;
  for (const comment of list(diff.comments)) {
    const placement = comment?.placement;
    if (placement?.kind === "outdated") {
      outdated ??= root.ownerDocument.createElement("section");
      outdated.className = "card";
      if (!outdated.firstChild) {
        outdated.setAttribute("aria-labelledby", "outdatedComments-heading");
        reviewHeading(outdated, "outdatedComments", t("outdatedComments"));
      }
      const origLine = placement.original_start_line != null && placement.original_start_line !== placement.original_line
        ? `${placement.original_start_line}–${placement.original_line ?? ""}`
        : (placement.original_line ?? "");
      appendMessage(node(outdated, "p", "meta"), "outdatedLocation", {
        revision: placement.original_revision ?? "", path: placement.original_path ?? "",
        line: origLine, reason: placement.reason ?? "",
      });
      appendComment(node(outdated, "p", "review-comment"), comment);
    } else if (placement?.kind === "file") {
      const listForFile = fileComments.get(placement.path) ?? [];
      listForFile.push(comment);
      fileComments.set(placement.path, listForFile);
    } else if (placement?.kind === "current") {
      const byLine = lineComments.get(placement.path) ?? new Map();
      const key = `${placement.side}:${placement.line}`;
      if (!byLine.has(key)) byLine.set(key, []);
      byLine.get(key).push(comment);
      lineComments.set(placement.path, byLine);
    }
  }
  if (!files.length) {
    node(root, "p", "muted", t(sinceReview ? "noChangesSinceReview" : "noChangedFiles"));
    if (outdated) root.append(outdated);
    return;
  }

  const reviewMeta = {
    provider: diff.provider ?? "github",
    instance: diff.instance ?? "github.com",
    account: diff.account ?? "local",
    repository: diff.repository ?? "local/repo",
    change: String(diff.change ?? "1"),
    revision: String(diff.head_rev ?? "HEAD"),
  };
  const draftId = `review-${reviewMeta.repository.replace(/[^a-zA-Z0-9_-]/g, "-")}-${reviewMeta.change}`;
  const draft = {
    id: draftId,
    verdict: "comment",
    body: "",
    comments: [],
    statusNote: "",
    previewOpen: false,
  };
  let nextDraftCommentId = 1;
  let selection = null;
  let fileComposerOpen = false;
  let mode = "unified";
  const expanded = new Set();

  const workspace = node(root, "div", "review-workspace");
  const mainCol = node(workspace, "div", "review-main");

  const controls = node(mainCol, "div", "review-controls");
  const modes = node(controls, "div", "review-controls");
  modes.setAttribute("role", "group");
  modes.setAttribute("aria-label", t("diffMode"));
  const unified = node(modes, "button", "", t("unified"));
  const split = node(modes, "button", "", t("split"));
  const fileLabel = node(controls, "label", "", t("fileLabel"));
  const fileSelect = node(fileLabel, "select", "");
  fileSelect.setAttribute("aria-label", t("fileLabel").trim());
  for (const [index, file] of files.entries()) {
    const option = node(fileSelect, "option", "", file.old_path ? t("renamedPath", diffPath(file, plainText)) : plainText(file.path));
    option.setAttribute("dir", "auto");
    option.value = String(index);
  }
  const addFileBtn = node(controls, "button", "", t("addFileComment"));
  addFileBtn.type = "button";

  const body = node(mainCol, "section", "card review-file");
  body.setAttribute("aria-labelledby", "reviewFile-heading");
  if (outdated) mainCol.append(outdated);

  const sidebar = node(workspace, "aside", "card review-sidebar");
  sidebar.setAttribute("aria-label", t("pendingReviewHeading"));

  for (const button of [unified, split]) button.type = "button";
  unified.onclick = () => { mode = "unified"; paintFile(); };
  split.onclick = () => { mode = "split"; paintFile(); };
  fileSelect.onchange = () => { selection = null; fileComposerOpen = false; paintFile(); };
  addFileBtn.onclick = () => { fileComposerOpen = !fileComposerOpen; paintFile(); };

  function currentFile() {
    return files[Number(fileSelect.value)] ?? files[0];
  }

  function draftPayload() {
    return {
      id: draft.id,
      provider: reviewMeta.provider,
      instance: reviewMeta.instance,
      account: reviewMeta.account,
      repository: reviewMeta.repository,
      change: reviewMeta.change,
      revision: reviewMeta.revision,
      body: draft.body,
      verdict: draft.verdict,
      comments: draft.comments.map(c => ({
        id: c.id,
        path: c.path,
        start_line: c.start_line ?? null,
        line: c.line ?? null,
        side: c.side ?? null,
        body: c.body,
      })),
    };
  }

  async function persistDraft() {
    if (typeof fetch !== "function") return;
    try {
      const hasContent = draft.body.trim().length > 0 || draft.comments.length > 0 || draft.verdict === "approve";
      if (!hasContent) {
        await fetch(`/api/v1/reviews/drafts?id=${encodeURIComponent(draft.id)}`, { method: "DELETE", cache: "no-store" });
        draft.statusNote = "";
      } else {
        const resp = await fetch("/api/v1/reviews/drafts", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(draftPayload()),
          cache: "no-store",
        });
        draft.statusNote = resp.ok ? t("draftSavedLocal") : t("draftOfflineLocal");
      }
    } catch {
      draft.statusNote = t("draftOfflineLocal");
    }
    paintSidebar();
  }

  async function hydrateDraft() {
    if (typeof fetch !== "function") return;
    try {
      const resp = await fetch("/api/v1/reviews/drafts", { cache: "no-store" });
      if (!resp.ok) return;
      const json = await resp.json();
      const match = list(json?.data?.items).find(item => item?.id === draft.id);
      if (!match) return;
      draft.body = match.body ?? "";
      draft.verdict = match.verdict ?? "comment";
      draft.comments = list(match.comments).map(c => ({
        id: String(c.id),
        path: String(c.path),
        start_line: c.start_line ?? null,
        line: c.line ?? null,
        side: c.side ?? null,
        body: String(c.body ?? ""),
      }));
      nextDraftCommentId = draft.comments.length + 1;
      paintFile();
      paintSidebar();
    } catch {
      // Offline or unavailable: keep empty in-memory draft.
    }
  }

  function queueDraftComment(entry) {
    draft.comments.push({
      id: `draft-c-${nextDraftCommentId++}`,
      path: entry.path,
      start_line: entry.start_line ?? null,
      line: entry.line ?? null,
      side: entry.side ?? null,
      body: entry.body.trim(),
    });
    selection = null;
    fileComposerOpen = false;
    paintFile();
    paintSidebar();
    void persistDraft();
  }

  function removeDraftComment(id) {
    draft.comments = draft.comments.filter(c => c.id !== id);
    paintFile();
    paintSidebar();
    void persistDraft();
  }

  function jumpToDraftComment(item) {
    const idx = files.findIndex(f => f.path === item.path);
    if (idx >= 0) fileSelect.value = String(idx);
    selection = item.line != null
      ? { path: item.path, side: item.side ?? "new", startLine: item.start_line ?? item.line, endLine: item.line }
      : null;
    paintFile();
  }

  function mergedCommentsForFile(file) {
    const merged = new Map();
    const existing = lineComments.get(file.path);
    if (existing) {
      for (const [key, items] of existing.entries()) merged.set(key, [...items]);
    }
    for (const item of draft.comments) {
      if (item.path !== file.path || item.line == null) continue;
      const key = `${item.side ?? "new"}:${item.line}`;
      const bucket = merged.get(key) ?? [];
      bucket.push({
        author: t("sqliteDraftBadge"),
        body: item.body,
        placement: { kind: "current", path: item.path, side: item.side ?? "new", start_line: item.start_line, line: item.line },
      });
      merged.set(key, bucket);
    }
    return merged;
  }

  function renderComposer(parent, file, target) {
    const form = node(parent, "div", "review-composer");
    const isFile = target.endLine == null;
    const anchorText = isFile
      ? t("commentFileTitle", { path: file.path })
      : t("commentRangeTitle", { path: file.path, anchor: formatLineAnchor(target.side, target.startLine, target.endLine) });
    isolated(anchorText)(node(form, "strong", ""));
    const textarea = node(form, "textarea", "");
    textarea.setAttribute("aria-label", anchorText);
    textarea.placeholder = t("commentPlaceholder");
    const actions = node(form, "div", "review-composer-actions");
    if (!isFile) {
      const suggestBtn = node(actions, "button", "", t("insertSuggestion"));
      suggestBtn.type = "button";
      suggestBtn.onclick = () => {
        const original = extractFileLines(file, target.side, target.startLine, target.endLine);
        const snippet = "```suggestion\n" + original.join("\n") + "\n```";
        textarea.value = textarea.value ? `${textarea.value}\n${snippet}` : snippet;
        textarea.focus();
      };
    }
    const queueBtn = node(actions, "button", "review-primary-btn", t("addToPendingReview"));
    queueBtn.type = "button";
    queueBtn.onclick = () => {
      if (!textarea.value.trim()) return;
      queueDraftComment({
        path: file.path,
        start_line: isFile ? null : target.startLine,
        line: isFile ? null : target.endLine,
        side: isFile ? null : target.side,
        body: textarea.value,
      });
    };
    const cancelBtn = node(actions, "button", "", t("cancel"));
    cancelBtn.type = "button";
    cancelBtn.onclick = () => {
      if (isFile) fileComposerOpen = false;
      else selection = null;
      paintFile();
    };
  }

  function paintSidebar() {
    sidebar.replaceChildren();
    const head = node(sidebar, "div", "review-sidebar-head");
    node(head, "h3", "", t("pendingReviewHeading"));
    node(head, "span", "review-badge", `${t("sqliteDraftBadge")} · ${t("queuedCount", { count: draft.comments.length })}`);

    if (!draft.comments.length) {
      node(sidebar, "p", "muted", t("noQueuedComments"));
    } else {
      const ul = node(sidebar, "ul", "review-draft-list");
      for (const item of draft.comments) {
        const li = node(ul, "li", "review-draft-item");
        const meta = node(li, "div", "review-draft-meta");
        isolated(item.path)(node(meta, "span", ""));
        node(meta, "span", "review-badge", formatLineAnchor(item.side, item.start_line, item.line));
        isolated(item.body)(node(li, "p", "review-comment"));
        const actions = node(li, "div", "review-draft-actions");
        const jumpBtn = node(actions, "button", "", t("jumpToComment"));
        jumpBtn.type = "button";
        jumpBtn.onclick = () => jumpToDraftComment(item);
        const delBtn = node(actions, "button", "", t("deleteComment"));
        delBtn.type = "button";
        delBtn.onclick = () => removeDraftComment(item.id);
      }
    }

    const summaryLabel = node(sidebar, "label", "", t("reviewSummaryLabel"));
    const summaryInput = node(summaryLabel, "textarea", "");
    summaryInput.value = draft.body;
    summaryInput.placeholder = t("reviewSummaryPlaceholder");
    summaryInput.oninput = () => {
      draft.body = summaryInput.value;
      updateSubmitButton();
      void persistDraft();
    };

    const verdictSet = node(sidebar, "fieldset", "review-verdict-group");
    node(verdictSet, "legend", "", t("reviewVerdictLabel"));
    for (const [value, key] of [
      ["comment", "verdictComment"],
      ["approve", "verdictApprove"],
      ["request_changes", "verdictRequestChanges"],
    ]) {
      const optionLabel = node(verdictSet, "label", "");
      const radio = node(optionLabel, "input", "");
      radio.type = "radio";
      radio.name = "review-verdict";
      radio.value = value;
      radio.checked = draft.verdict === value;
      radio.onchange = () => {
        draft.verdict = value;
        updateSubmitButton();
        void persistDraft();
      };
      node(optionLabel, "span", "", t(key));
    }

    const previewBtn = node(sidebar, "button", "review-primary-btn", t("previewAndSubmit"));
    previewBtn.type = "button";
    function updateSubmitButton() {
      const ready = draft.body.trim().length > 0 || draft.comments.length > 0 || draft.verdict === "approve";
      previewBtn.disabled = !ready;
    }
    updateSubmitButton();
    previewBtn.onclick = () => {
      draft.previewOpen = !draft.previewOpen;
      paintSidebar();
    };

    if (draft.previewOpen) {
      const panel = node(sidebar, "div", "batch-preview");
      node(panel, "h4", "", t("batchPreviewHeading"));
      const verdictLabel = draft.verdict === "approve"
        ? t("verdictApprove")
        : draft.verdict === "request_changes" ? t("verdictRequestChanges") : t("verdictComment");
      node(panel, "p", "meta", t("batchPreviewMeta", {
        target: `${reviewMeta.repository}#${reviewMeta.change}`,
        revision: reviewMeta.revision,
        verdict: verdictLabel,
        count: draft.comments.length,
      }));
      if (draft.body.trim()) isolated(draft.body)(node(panel, "p", "review-comment"));
      const confirmActions = node(panel, "div", "review-composer-actions");
      const confirmBtn = node(confirmActions, "button", "review-primary-btn", t("confirmSubmitBatch"));
      confirmBtn.type = "button";
      confirmBtn.onclick = async () => {
        confirmBtn.disabled = true;
        try {
          if (typeof fetch !== "function") {
            draft.statusNote = t("batchSubmitError", { detail: "offline" });
            paintSidebar();
            return;
          }
          const resp = await fetch("/api/v1/actions", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Idempotency-Key": `review-batch-${Date.now()}`,
            },
            body: JSON.stringify({
              kind: "submit_review_batch",
              repository: reviewMeta.repository,
              subject: `pull/${reviewMeta.change}`,
              expected_revision: reviewMeta.revision,
              verdict: draft.verdict,
              body: draft.body,
              draft_id: draft.id,
              comments: draft.comments,
            }),
            cache: "no-store",
          });
          const payload = await resp.json().catch(() => ({}));
          if (!resp.ok) {
            draft.statusNote = t("batchSubmitError", { detail: payload?.error?.message ?? `HTTP ${resp.status}` });
          } else {
            draft.body = "";
            draft.comments = [];
            draft.verdict = "comment";
            draft.previewOpen = false;
            draft.statusNote = t("batchSubmitSuccess");
            paintFile();
          }
        } catch (err) {
          draft.statusNote = t("batchSubmitError", { detail: err?.message ?? "network error" });
        }
        paintSidebar();
      };
      const cancelBtn = node(confirmActions, "button", "", t("cancel"));
      cancelBtn.type = "button";
      cancelBtn.onclick = () => { draft.previewOpen = false; paintSidebar(); };
    }

    if (draft.statusNote) {
      node(sidebar, "p", "review-status-note", draft.statusNote);
    }
  }

  function paintFile() {
    unified.setAttribute("aria-pressed", String(mode === "unified"));
    split.setAttribute("aria-pressed", String(mode === "split"));
    const file = currentFile();
    body.replaceChildren();
    const heading = reviewHeading(body, "reviewFile", undefined, "review-path");
    if (file.old_path) appendMessage(heading, "renamedPath", diffPath(file, value => value));
    else isolated(file.path)(heading);
    if (file.collapsed_by_default) {
      appendMessage(node(body, "p", "review-badge"), "derived", { rule: file.derived_rule ?? t("configuredRule") });
      const toggle = node(body, "button", "review-expand-toggle", t(expanded.has(file) ? "collapse" : "expand"));
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", String(expanded.has(file)));
      toggle.onclick = () => {
        if (expanded.has(file)) expanded.delete(file);
        else expanded.add(file);
        paintFile();
        body.querySelector("button")?.focus();
      };
      if (!expanded.has(file)) return;
    }
    if (file.truncated && file.truncation_reason) {
      isolated(file.truncation_reason)(node(body, "p", "muted"));
    }

    const existingFileNotes = fileComments.get(file.path) ?? [];
    const draftFileNotes = draft.comments.filter(c => c.path === file.path && c.line == null);
    if (existingFileNotes.length || draftFileNotes.length || fileComposerOpen) {
      const fileBox = node(body, "div", "review-file-comments");
      node(fileBox, "h3", "", t("fileCommentAnchor"));
      for (const note of existingFileNotes) {
        appendComment(node(fileBox, "div", "review-comment"), note, { file, revision: reviewMeta.revision });
      }
      for (const note of draftFileNotes) {
        appendComment(node(fileBox, "div", "review-comment"), { author: t("sqliteDraftBadge"), body: note.body }, { file, revision: reviewMeta.revision });
      }
      if (fileComposerOpen) {
        renderComposer(fileBox, file, { line: null });
      }
    }

    if (file.file_kind === "binary") {
      binaryFallback(body, file.byte_size);
    } else if (file.file_kind === "image") {
      const sides = [[t("beforeImage"), file.image_old], [t("afterImage"), file.image_new]].filter(([, blob]) => blob != null);
      if (!sides.length) binaryFallback(body, file.byte_size);
      for (const [label, blob] of sides) renderImage(body, label, blob, file.byte_size);
    } else {
      const additions = file.additions ?? 0;
      const deletions = file.deletions ?? 0;
      node(body, "p", "", t("diffSummary", { additions, deletions }));
      const rows = reviewRows(file, mode, mergedCommentsForFile(file));
      if (rows.length) {
        windowRows(body, rows, mode, {
          file,
          revision: reviewMeta.revision,
          selection: selection?.path === file.path ? selection : null,
          onSelectLine(side, lineNumber, shiftKey) {
            if (lineNumber == null) return;
            if (shiftKey && selection && selection.path === file.path && selection.side === side) {
              selection = {
                path: file.path,
                side,
                startLine: Math.min(selection.startLine, lineNumber),
                endLine: Math.max(selection.endLine, lineNumber),
              };
            } else {
              selection = { path: file.path, side, startLine: lineNumber, endLine: lineNumber };
            }
            paintFile();
          },
          renderRangeComposer(container) {
            if (selection && selection.path === file.path) {
              renderComposer(container, file, selection);
            }
          },
        });
      } else node(body, "p", "muted", t("noTextChanges"));
    }
  }

  paintFile();
  paintSidebar();
  void hydrateDraft();
}

function reviewHeading(parent, id, text, className = "") {
  const heading = node(parent, "h2", className, text);
  heading.id = `${id}-heading`;
  heading.tabIndex = -1;
  return heading;
}

function binaryFallback(parent, bytes) {
  node(parent, "p", "muted", t("binaryPreview", { bytes: Number.isSafeInteger(bytes) && bytes >= 0 ? bytes : 0 }));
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

function appendComment(parent, comment, context = null) {
  const parsed = parseSuggestionBlocks(comment?.body ?? "");
  if (!parsed.hasSuggestion) {
    appendMessage(parent, "reviewComment", { author: comment.author ?? t("reviewer"), body: comment.body ?? "" });
    return;
  }
  const author = comment.author ?? t("reviewer");
  isolated(`${author}: `)(node(parent, "strong", ""));
  const placement = comment.placement;
  const startLine = placement?.start_line ?? placement?.line ?? null;
  const endLine = placement?.line ?? startLine;
  const side = placement?.side ?? "new";
  const originalLines = context?.file && startLine != null && endLine != null
    ? extractFileLines(context.file, side, startLine, endLine)
    : [];

  for (const segment of parsed.segments) {
    if (segment.kind === "text") {
      isolated(segment.text)(node(parent, "p", ""));
    } else {
      const box = node(parent, "div", "suggestion-box");
      const header = node(box, "div", "suggestion-header");
      node(header, "strong", "", t("suggestedChange"));
      const actions = node(header, "div", "suggestion-actions");
      const previewBtn = node(actions, "button", "", t("previewPatch"));
      previewBtn.type = "button";
      const applyBtn = node(actions, "button", "review-primary-btn", t("applyLocally"));
      applyBtn.type = "button";

      const diffPre = node(box, "pre", "suggestion-diff");
      for (const orig of originalLines) {
        isolated(`- ${orig}`)(node(diffPre, "code", "suggestion-line-del"));
      }
      const replacementLines = segment.code === "" ? [] : segment.code.split("\n");
      for (const rep of replacementLines) {
        isolated(`+ ${rep}`)(node(diffPre, "code", "suggestion-line-add"));
      }

      const previewSlot = node(box, "div", "");
      async function openPreview() {
        previewSlot.replaceChildren();
        const panel = node(previewSlot, "div", "suggestion-preview");
        const targetPath = placement?.path ?? context?.file?.path ?? "";
        const expectedRevision = context?.revision ?? "HEAD";
        let unifiedText = "";
        let errorText = "";
        if (typeof fetch === "function" && targetPath && startLine != null && endLine != null) {
          try {
            const resp = await fetch("/api/v1/reviews/suggestions/preview", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({
                path: targetPath,
                start_line: startLine,
                end_line: endLine,
                expected_revision: expectedRevision,
                replacement: segment.code,
              }),
              cache: "no-store",
            });
            const payload = await resp.json().catch(() => ({}));
            if (resp.ok && payload?.data?.unified_diff) {
              unifiedText = payload.data.unified_diff;
            } else {
              errorText = t("suggestionPreviewError", { detail: payload?.error?.message ?? `HTTP ${resp.status}` });
            }
          } catch (err) {
            errorText = t("suggestionPreviewError", { detail: err?.message ?? "offline" });
          }
        }
        if (!unifiedText && !errorText) {
          unifiedText = [
            `--- a/${targetPath}`,
            `+++ b/${targetPath}`,
            ...originalLines.map(l => `-${l}`),
            ...replacementLines.map(l => `+${l}`),
          ].join("\n");
        }
        if (errorText) {
          node(panel, "p", "review-status-note", errorText);
        } else {
          isolated(unifiedText)(node(panel, "pre", "suggestion-diff"));
          const confirmRow = node(panel, "div", "suggestion-actions");
          const confirmBtn = node(confirmRow, "button", "review-primary-btn", t("confirmApplyLocal"));
          confirmBtn.type = "button";
          confirmBtn.onclick = async () => {
            confirmBtn.disabled = true;
            try {
              const resp = await fetch("/api/v1/reviews/suggestions/apply", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                  path: targetPath,
                  start_line: startLine,
                  end_line: endLine,
                  expected_revision: expectedRevision,
                  replacement: segment.code,
                  confirmed: true,
                }),
                cache: "no-store",
              });
              const payload = await resp.json().catch(() => ({}));
              node(panel, "p", "review-status-note", resp.ok
                ? t("suggestionApplied")
                : t("suggestionApplyError", { detail: payload?.error?.message ?? `HTTP ${resp.status}` }));
            } catch (err) {
              node(panel, "p", "review-status-note", t("suggestionApplyError", { detail: err?.message ?? "offline" }));
            }
          };
          const cancelBtn = node(confirmRow, "button", "", t("cancel"));
          cancelBtn.type = "button";
          cancelBtn.onclick = () => previewSlot.replaceChildren();
        }
      }
      previewBtn.onclick = openPreview;
      applyBtn.onclick = openPreview;
    }
  }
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
          for (const comment of comments.get(key)) {
            const startLine = comment?.placement?.start_line;
            rows.push({ comment, anchor: formatLineAnchor(side, startLine, number) });
          }
        }
      }
    }
  }
  return rows;
}

function windowRows(parent, rows, mode, opts = null) {
  const scroller = node(parent, "div", "diff-scroll");
  scroller.tabIndex = 0;
  scroller.setAttribute("role", "region");
  scroller.setAttribute("aria-label", t("diffRows"));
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
    const sel = opts?.selection;
    for (let i = start; i < end; i++) {
      const row = rows[i];
      if ("header" in row) isolated(row.header)(node(window, "h3", "diff-row diff-heading"));
      else if (row.comment) {
        const hasSuggestion = parseSuggestionBlocks(row.comment.body ?? "").hasSuggestion;
        const cls = hasSuggestion ? "diff-row review-comment review-comment-rich" : "diff-row review-comment";
        appendMessage(node(window, "div", cls), "anchoredComment", {
          anchor: row.anchor,
          comment: target => appendComment(target, row.comment, opts),
        });
      } else {
        const line = node(window, "div", "diff-row diff-lines");
        let renderComposerAfter = false;
        for (const [side, entry] of row.pair.entries()) {
          const marker = LINE_LABELS.get(entry?.kind);
          const entrySide = mode === "split"
            ? (side === 0 ? "old" : "new")
            : (entry?.new_line != null ? "new" : "old");
          const lineNumber = mode === "split" && side === 0 ? entry?.old_line : entry?.new_line ?? entry?.old_line;
          const isSelected = Boolean(
            sel && entry && sel.side === entrySide && lineNumber != null
            && lineNumber >= sel.startLine && lineNumber <= sel.endLine
          );
          if (isSelected && lineNumber === sel.endLine) renderComposerAfter = true;
          const baseClass = marker ? `diff-cell diff-${entry.kind}` : "diff-cell";
          const cellClass = entry
            ? (isSelected ? `${baseClass} diff-cell-selectable diff-cell-selected` : `${baseClass} diff-cell-selectable`)
            : baseClass;
          const cell = node(line, "div", cellClass);
          if (!entry) {
            cell.setAttribute("aria-hidden", "true");
            continue;
          }
          if (opts?.onSelectLine && lineNumber != null) {
            cell.onclick = event => opts.onSelectLine(entrySide, lineNumber, Boolean(event?.shiftKey));
          }
          const lineLabel = mode === "unified" && entry.kind === "context" &&
              entry.old_line != null && entry.new_line != null
            ? t("contextBothLines", { old: entry.old_line, new: entry.new_line })
            : t(marker?.[1] ?? "contextLine", { number: lineNumber ?? "" });
          node(cell, "span", "sr-only", `${lineLabel}: `);
          const number = mode === "split" ? (side === 0 ? entry.old_line : entry.new_line)
            : `${entry.old_line ?? ""} ${entry.new_line ?? ""}`;
          node(cell, "span", "diff-number", number ?? "").setAttribute("aria-hidden", "true");
          if (marker) {
            const label = ["+", "−"].includes(marker[0]) ? marker[0] : t(marker[0]);
            const mark = node(cell, "span", "diff-mark", entry.group_id == null ? label : t("moveGroup", { label, group: entry.group_id }));
            if (entry.group_id == null) mark.setAttribute("aria-hidden", "true");
          }
          isolated(entry.text ?? "")(node(cell, "code", ""));
          if (entry.no_newline_at_eof) node(cell, "span", "diff-mark", t("noNewline"));
        }
        if (renderComposerAfter && opts?.renderRangeComposer) {
          opts.renderRangeComposer(window);
        }
      }
    }
    mounted.replaceChildren(window);
  }
  scroller.addEventListener("scroll", update, { passive: true });
  update();
}

const REPO_STATES = { active: "repoStateActive", archived: "repoStateArchived", deleted: "repoStateDeleted" };

function repoSettings(repo) {
  return {
    repo: `${repo.owner}/${repo.name}`,
    state: t(REPO_STATES[repo.state] ?? "unknown"),
    visibility: t(repo.visibility === "public" ? "repoVisibilityPublic" : "repoVisibilityPrivate"),
    size: repo.size_bytes,
    description: repo.description,
  };
}

function renderRepositories(data) {
  if (!data) return "";
  if (!data.items.length) return `<p>${t("repoEmpty")}</p>`;
  return `<ul class="repo-list">${data.items.map(repo => {
    const settings = repoSettings(repo);
    const name = safeText(settings.repo);
    const id = escapeHtml(repo.id);
    const address = `data-owner="${escapeHtml(repo.owner)}" data-name="${escapeHtml(repo.name)}" data-id="${id}"`;
    const form = (action, key, input = "") => `<form data-repo-action="${action}" ${address}>${input}
      <button id="repo-${action}-${id}" type="submit" aria-label="${escapeHtml(`${t(key)} ${settings.repo}`)}">${t(key)}</button></form>`;
    const field = (prefix, key, required) => `<label for="${prefix}-${id}">${t(key)}</label>
      <input id="${prefix}-${id}" name="new_name" maxlength="100"${required ? " required" : ""}>`;
    const deleted = repo.state === "deleted";
    const own = repo.owner.toLowerCase() === data.actor.toLowerCase();
    const deadline = deleted && Number.isFinite(repo.purge_after_ms)
      ? `<p>${escapeHtml(t("repoRecoverUntil", { date: LOCAL_TIME.format(repo.purge_after_ms) }))}</p>` : "";
    const actions = !own ? "" : deleted
      ? form("restore", "repoRestore", field("restore-name", "repoRestoreName", false))
      : form("rename", "repoRename", field("rename-name", "repoNewName", true)) +
        (repo.state === "archived" ? form("unarchive", "repoUnarchive") : form("archive", "repoArchive")) +
        form("delete", "repoDelete");
    return `<li><h2>${name}</h2><p>${escapeHtml(t("repoSettings", settings))}</p>
      ${repo.description ? `<p>${safeText(repo.description)}</p>` : ""}${deadline}${actions}</li>`;
  }).join("")}</ul>`;
}

function repositoryRequest(action, fields, repo) {
  const base = "/api/repos";
  const path = (owner, name) => `${base}/${encodeURIComponent(owner)}/${encodeURIComponent(name)}`;
  if (action === "create") return [base, "POST", { name: fields.get("name"), description: fields.get("description"),
    visibility: fields.has("public") ? "public" : "private" }];
  if (action === "show") {
    const match = /^([^/]+)\/([^/]+)$/.exec(fields.get("address")?.trim());
    return match ? [path(match[1], match[2]), "GET"] : null;
  }
  const target = path(repo.owner, repo.name);
  const expected = `?expected_id=${encodeURIComponent(repo.id)}`;
  if (action === "delete") return [target + expected, "DELETE"];
  const name = fields.get("new_name");
  if (action === "restore") return [`${base}/id/${encodeURIComponent(repo.id)}/restore`, "POST", name ? { new_name: name } : {}];
  return [`${target}/${action}${expected}`, "POST", action === "rename" ? { new_name: name } : undefined];
}

function start() {
  for (const element of document.querySelectorAll("[data-message]")) element.textContent = t(element.dataset.message);
  for (const element of document.querySelectorAll("[data-label]")) element.setAttribute("aria-label", t(element.dataset.label));
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  const panels = tabs.map(tab => document.getElementById(tab.getAttribute("aria-controls")));
  const skipLink = document.querySelector(".skip");
  const announcer = document.getElementById("live-announcer");
  const utcButton = document.getElementById("utc-toggle");
  const commandsButton = document.getElementById("commands-button");
  const dialog = document.getElementById("command-palette");
  const search = document.getElementById("command-search");
  const list = document.getElementById("command-options");
  const matches = document.getElementById("command-matches");
  const closeButton = document.getElementById("command-close");
  const characterShortcuts = document.getElementById("character-shortcuts");
  const paletteFocus = [search, characterShortcuts, closeButton];
  const cache = new Map();
  const pending = new Map();
  const failures = new Set();
  const renderers = [renderLanding, renderTrunk];
  const repoIndex = tabs.findIndex(tab => tab.dataset.view === "repositories");
  let repositoryRequestPending = false;
  let renderedReview = Symbol();
  let cachedReviewSnapshot;
  let active = 0;
  let showUtc = false;
  try {
    showUtc = globalThis.localStorage?.getItem(UTC_STORAGE_KEY) === "true";
  } catch {
    showUtc = false;
  }
  utcButton.setAttribute("aria-pressed", String(showUtc));
  let returnFocus;
  let returnFocusId;
  let results = [];
  let selected = -1;

  function announce(key, params) {
    announcer.textContent = t(key, params);
  }

  function paint() {
    const panel = panels[active];
    const data = cache.get(active);
    const status = panel.querySelector(".view-status");
    const oldRetry = status.querySelector(".retry");
    const retryWasFocused = oldRetry && document.activeElement === oldRetry;
    const reviews = tabs[active].dataset.view === "reviews";
    const repositories = active === repoIndex;
    const markup = renderStatus((reviews || repositories) && data ? { data_status: "ready" } : data, {
      offline: failures.has(active),
      loading: pending.has(active),
    });
    if (status.innerHTML !== markup) status.innerHTML = markup;
    const retry = status.querySelector(".retry");
    if (retry) retry.onclick = () => load(active, true);
    if (retryWasFocused && oldRetry !== retry) (retry ?? panel).focus();
    const content = panel.querySelector(".content");
    if (reviews) {
      if (renderedReview !== data) {
        const focused = content.contains(document.activeElement) ? document.activeElement : null;
        renderReviews(content, data);
        renderedReview = data;
        if (focused) (document.getElementById(focused.id) ?? panel).focus();
      }
    } else {
      const markupView = repositories ? renderRepositories(data) : renderers[active](data, Date.now(), { showUtc });
      if (content.innerHTML !== markupView) {
        const focused = content.contains(document.activeElement) ? document.activeElement : null;
        content.innerHTML = markupView;
        if (focused) (document.getElementById(focused.id) ?? panel).focus();
      }
    }
  }

  async function load(index, refresh = false) {
    if (pending.has(index)) return pending.get(index);
    const done = Promise.withResolvers();
    pending.set(index, done.promise);
    paint();
    try {
      const url = index === repoIndex ? "/api/repos?include_deleted=true" : `/api/v1/views/${tabs[index].dataset.view}`;
      const response = await fetch(url, { cache: "no-store" });
      if (!response.ok) {
        failures.add(index);
        return;
      }
      const data = await response.json();
      if (tabs[index].dataset.view === "reviews") {
        const snapshot = JSON.stringify(data);
        if (snapshot !== cachedReviewSnapshot) {
          cache.set(index, data);
          cachedReviewSnapshot = snapshot;
        }
      } else cache.set(index, index === repoIndex ? { ...data.data, data_status: "ready" } : data);
      failures.delete(index);
    } catch {
      failures.add(index);
    } finally {
      pending.delete(index);
      done.resolve();
      if (index === active) {
        paint();
        const data = cache.get(index);
        const offline = failures.has(index);
        const status = viewStatus(data, { offline }, plainText);
        const view = t(tabs[index].dataset.view);
        const complete = t(offline || data?.data_status === "offline"
          ? (refresh ? "viewRefreshFailed" : "viewLoadFailed")
          : (refresh ? "viewRefreshed" : "viewLoaded"), { view });
        if (status) {
          const [label, , , detail] = status;
          announce("viewStatus", { complete, status: t(label), detail });
        } else if (tabs[index].dataset.view === "reviews" && !data) {
          announce("reviewLoadEmpty", { complete, detail: t("noReviewDiff") });
        } else announcer.textContent = complete;
        if (dialog.open) updateCommands();
      }
    }
  }

  if (repoIndex >= 0) {
    const panel = panels[repoIndex];
    panel.addEventListener("submit", async event => {
      const form = event.target;
      const action = form.dataset.repoAction;
      if (!action) return;
      event.preventDefault();
      if (repositoryRequestPending) return;
      const result = panel.querySelector(".repo-result");
      const request = repositoryRequest(action, new FormData(form), form.dataset);
      if (!request) { result.textContent = t("repoInvalidAddress"); return; }
      const [url, method, payload] = request;
      if (action === "delete" && !window.confirm(t("repoConfirmDelete", { repo: `${form.dataset.owner}/${form.dataset.name}` }))) return;
      repositoryRequestPending = true;
      try {
        const options = { method, cache: "no-store" };
        if (payload) {
          options.headers = { "Content-Type": "application/json" };
          options.body = JSON.stringify(payload);
        }
        const response = await fetch(url, options);
        const value = await response.json();
        if (!response.ok) {
          result.textContent = value.error?.message ?? t("repoError");
          return;
        }
        if (action === "show") {
          const found = t("repoFound", repoSettings(value.data.repo));
          result.textContent = value.data.redirected_from
            ? `${found} ${t("repoRedirected", { name: value.data.redirected_from })}` : found;
        } else {
          form.reset();
          await pending.get(repoIndex);
          await load(repoIndex, true);
          result.textContent = t("repoUpdated", repoSettings(value.data));
        }
      } catch {
        result.textContent = t("repoError");
      } finally {
        repositoryRequestPending = false;
      }
    });
  }

  function select(index, focus = false) {
    const changed = active !== index;
    const restoreFocus = active !== index &&
      (tabs[active] === document.activeElement || panels[active].contains(document.activeElement));
    active = index;
    tabs.forEach((tab, i) => {
      tab.setAttribute("aria-selected", String(i === active));
      tab.tabIndex = i === active ? 0 : -1;
      panels[i].hidden = i !== active;
    });
    skipLink.href = `#${panels[active].id}`;
    const view = t(tabs[active].dataset.view);
    document.title = t("viewTitle", { view });
    if (changed) announce("viewChanged", { view });
    if (focus || restoreFocus) tabs[active].focus();
    paint();
    if (!cache.has(active) || failures.has(active)) void load(active);
    if (dialog.open) updateCommands();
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

  function toggleUtc() {
    showUtc = !showUtc;
    try {
      globalThis.localStorage?.setItem(UTC_STORAGE_KEY, String(showUtc));
    } catch {}
    utcButton.setAttribute("aria-pressed", String(showUtc));
    paint();
    if (tabs[active].dataset.view === "reviews") {
      announce(showUtc ? "utcSavedOn" : "utcSavedOff");
    } else {
      announce(showUtc ? "utcOn" : "utcOff");
    }
  }

  function commands() {
    const views = tabs.map((tab, index) => ({
      label: t("switchView", { view: t(tab.dataset.view) }),
      run: () => navigate(index),
    }));
    const sections = SECTIONS[active].flatMap(key => {
      const id = `${key}-heading`;
      return document.getElementById(id) ? [{
        label: t("jumpTo", { section: t(key) }),
        run: () => document.getElementById(id)?.focus(),
      }] : [];
    });
    return [...views, ...sections,
      { label: t("refresh"), run: () => load(active, true) },
      { label: t("toggleUtc"), run: toggleUtc },
    ];
  }

  function highlight(index, scroll = false) {
    selected = index;
    Array.from(list.children).forEach((option, i) => option.setAttribute("aria-selected", String(i === index)));
    const option = list.children[index];
    if (option) {
      search.setAttribute("aria-activedescendant", option.id);
      if (scroll) option.scrollIntoView({ block: "nearest" });
    } else search.removeAttribute("aria-activedescendant");
  }

  function updateCommands() {
    const filtered = filterCommands(commands(), search.value);
    if (matches.textContent && filtered.length === results.length &&
        filtered.every((command, index) => command.label === results[index].label)) return;
    results = filtered;
    list.replaceChildren(...results.map((command, index) => {
      const option = document.createElement("li");
      option.id = `command-option-${index}`;
      option.setAttribute("role", "option");
      option.textContent = command.label;
      option.addEventListener("click", () => execute(index));
      return option;
    }));
    highlight(results.length ? 0 : -1);
    list.scrollTop = 0;
    const count = results.length;
    const message = t(count === 0 ? "noMatches" : count === 1 ? "oneMatch" : "matches", { count });
    if (matches.textContent !== message) matches.textContent = message;
  }

  function openPalette() {
    if (dialog.open) return;
    returnFocus = document.activeElement;
    returnFocusId = returnFocus?.id;
    search.value = "";
    dialog.showModal();
    search.focus();
    updateCommands();
  }

  function closePalette() {
    dialog.close();
    const previous = returnFocus?.isConnected ? returnFocus : document.getElementById(returnFocusId);
    const target = previous && !previous.closest("[hidden]") ? previous : commandsButton;
    target.focus();
    returnFocus = null;
    returnFocusId = null;
    matches.textContent = "";
  }

  function execute(index) {
    const command = results[index];
    if (!command) return;
    closePalette();
    command.run();
  }

  commandsButton.addEventListener("click", openPalette);
  utcButton.addEventListener("click", toggleUtc);
  closeButton.addEventListener("click", closePalette);
  dialog.addEventListener("cancel", event => {
    event.preventDefault();
    closePalette();
  });
  search.addEventListener("input", updateCommands);
  dialog.addEventListener("keydown", event => {
    if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return;
    if (event.key === "Tab") {
      event.preventDefault();
      const index = paletteFocus.indexOf(document.activeElement);
      const next = index < 0 ? 0 : (index + (event.shiftKey ? -1 : 1) + paletteFocus.length) % paletteFocus.length;
      paletteFocus[next].focus();
    } else if (event.key === "Escape") {
      event.preventDefault();
      closePalette();
    } else if (event.target === search && results.length) {
      if (event.shiftKey && (event.key === "Home" || event.key === "End")) return;
      const count = results.length;
      const next = { ArrowDown: (selected + 1) % count, ArrowUp: (selected + count - 1) % count, Home: 0, End: count - 1 };
      if (Object.hasOwn(next, event.key)) {
        event.preventDefault();
        highlight(next[event.key], true);
      } else if (event.key === "Enter") {
        event.preventDefault();
        execute(selected);
      }
    }
  });
  document.addEventListener("keydown", event => {
    if (dialog.open || event.repeat) return;
    const shortcut = globalShortcut(event);
    if (!shortcut || (shortcut !== "palette" && !characterShortcuts.checked)) return;
    event.preventDefault();
    if (shortcut === "palette") openPalette();
    else if (shortcut === "refresh") void load(active, true);
    else if (shortcut === "utc") toggleUtc();
    else navigate(tabs.findIndex(tab => tab.dataset.view === shortcut));
  });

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
  window.addEventListener("online", () => load(active));
  fromHash();
}

if (typeof module !== "undefined") module.exports = { t, escapeHtml, plainText, safeText, formatAge, parseSuggestionBlocks, renderStatus, renderLanding, renderTrunk, renderDiff, renderReviews, renderRepositories, repositoryRequest, start };
else start();
