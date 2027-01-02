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
  ["changedFiles", "reviewComments", "reviewFile", "unshownComments", "outdatedComments"],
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

function isolatedPlainText(value) {
  return `\u2068${plainText(value)}\u2069`;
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
const WINDOW_SIZE = 120;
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

function commentCountLabel(count) {
  return t(count === 1 ? "commentCountOne" : "commentCountMany", { count });
}

function fileCommandLabel(file, count) {
  const path = file.old_path ? t("renamedPath", diffPath(file, isolatedPlainText)) : plainText(file.path);
  return count > 0 ? t("openFileCommandWithComments", { path, comments: commentCountLabel(count) }) : t("openFileCommand", { path });
}

function renderReviews(root, diff) {
  root.replaceChildren();
  if (!diff) {
    node(root, "p", "muted", t("noReviewDiff"));
    return { commands: () => [] };
  }

  const files = list(diff.files).filter(file => typeof file?.path === "string");
  const fileIndexByPath = new Map();
  for (const [index, file] of files.entries()) {
    if (!fileIndexByPath.has(file.path)) fileIndexByPath.set(file.path, index);
  }
  for (const [index, file] of files.entries()) {
    if (typeof file.old_path === "string" && !fileIndexByPath.has(file.old_path)) {
      fileIndexByPath.set(file.old_path, index);
    }
  }
  let filesByPath;
  let visibleAnchors;
  function anchorsFor(path) {
    visibleAnchors ??= new Map();
    if (visibleAnchors.has(path)) return visibleAnchors.get(path);
    if (!filesByPath) {
      filesByPath = new Map();
      for (const file of files) {
        const entries = filesByPath.get(file.path);
        if (entries) entries.push(file);
        else filesByPath.set(file.path, [file]);
      }
    }
    const keys = new Set();
    for (const file of filesByPath.get(path) ?? []) anchorKeys(file, keys);
    visibleAnchors.set(path, keys);
    return keys;
  }
  const comments = new Map();
  const fileCommentCounts = new Map();
  const inlineComments = [];
  const unshownItems = [];
  const outdatedItems = [];
  for (const comment of list(diff.comments)) {
    const placement = comment?.placement;
    if (placement?.kind === "outdated") {
      outdatedItems.push(comment);
    } else if (placement?.kind === "current") {
      const key = `${placement.side}:${placement.line}`;
      if (typeof placement.path === "string" && (placement.side === "old" || placement.side === "new")
          && placement.line != null && anchorsFor(placement.path).has(key)) {
        const byLine = comments.get(placement.path) ?? new Map();
        if (!byLine.has(key)) byLine.set(key, []);
        byLine.get(key).push(comment);
        comments.set(placement.path, byLine);
        fileCommentCounts.set(placement.path, (fileCommentCounts.get(placement.path) ?? 0) + 1);
        const fileIndex = fileIndexByPath.get(placement.path);
        if (fileIndex !== undefined) {
          inlineComments.push({ fileIndex, file: files[fileIndex], side: placement.side, line: placement.line, comment });
        }
      } else {
        unshownItems.push(comment);
      }
    }
  }

  function buildCommentCard(id, items, formatMeta, getPath, onJump) {
    if (!items.length) return null;
    const card = commentCard(root, id);
    for (const comment of items) {
      const entry = node(card, "div", "review-card-entry");
      const header = node(entry, "div", "review-card-entry-header");
      formatMeta(node(header, "p", "meta"), comment);
      const path = getPath(comment);
      const targetIndex = onJump && typeof path === "string" ? fileIndexByPath.get(path) : undefined;
      if (targetIndex !== undefined) {
        const jump = node(header, "button", "review-jump-button", t("jumpToFile"));
        jump.type = "button";
        jump.onclick = () => onJump(targetIndex);
      }
      appendComment(node(entry, "p", "review-comment"), comment);
    }
    return card;
  }

  const sinceReview = diff.trunk_changes_removed || diff.compared_against_rev;
  if (!files.length) {
    appendMessage(node(root, "p", "review-revisions"), "revisions", { base: diff.base_rev, head: diff.head_rev });
    if (sinceReview) {
      node(root, "p", "review-badge", t(diff.trunk_changes_removed ? "sinceReviewWithoutTrunk" : "sinceReview"));
    }
    node(root, "p", "muted", t(sinceReview ? "noChangesSinceReview" : "noChangedFiles"));
    const unshown = buildCommentCard("unshownComments", unshownItems, formatUnshownMeta, c => c.placement?.path);
    const outdated = buildCommentCard("outdatedComments", outdatedItems, formatOutdatedMeta, c => c.placement?.original_path);
    if (unshown) root.append(unshown);
    if (outdated) root.append(outdated);
    return { commands: () => [] };
  }

  const header = node(root, "div", "review-header");
  const headerMeta = node(header, "div", "review-header-meta");
  appendMessage(node(headerMeta, "p", "review-revisions"), "revisions", { base: diff.base_rev, head: diff.head_rev });
  if (sinceReview) {
    node(headerMeta, "p", "review-badge", t(diff.trunk_changes_removed ? "sinceReviewWithoutTrunk" : "sinceReview"));
  }
  const controls = node(header, "div", "review-controls");
  const modes = node(controls, "div", "review-controls");
  modes.setAttribute("role", "group");
  modes.setAttribute("aria-label", t("diffMode"));
  const unified = node(modes, "button", "", t("unified"));
  const split = node(modes, "button", "", t("split"));
  const nav = node(controls, "div", "review-controls");
  nav.setAttribute("role", "group");
  nav.setAttribute("aria-label", t("fileNavigation"));
  const prevButton = node(nav, "button", "", t("previousFile"));
  const position = node(nav, "span", "review-position");
  const nextButton = node(nav, "button", "", t("nextFile"));
  for (const button of [unified, split, prevButton, nextButton]) button.type = "button";

  const workspace = node(root, "div", "review-workspace");
  const sidebar = node(workspace, "aside", "card review-sidebar");
  sidebar.setAttribute("aria-labelledby", "changedFiles-heading");
  const sidebarHeader = node(sidebar, "div", "review-sidebar-header");
  reviewHeading(sidebarHeader, "changedFiles", t("changedFilesHeading", { count: files.length }));
  const fileList = node(sidebar, "ul", "review-file-list");
  fileList.setAttribute("role", "list");
  const fileButtons = files.map((file, index) => {
    const item = node(fileList, "li", "");
    const button = node(item, "button", "review-file-item");
    button.type = "button";
    const top = node(button, "span", "review-file-item-top");
    const pathEl = node(top, "span", "review-file-item-path");
    if (file.old_path) appendMessage(pathEl, "renamedPath", diffPath(file, value => value));
    else isolated(file.path)(pathEl);
    if (file.file_kind !== "binary" && file.file_kind !== "image") {
      const stats = node(top, "span", "review-file-stats");
      node(stats, "span", "review-stat-add", `+${file.additions ?? 0}`);
      node(stats, "span", "review-stat-del", `−${file.deletions ?? 0}`);
    }
    const count = fileCommentCounts.get(file.path) ?? 0;
    if (file.collapsed_by_default || count > 0) {
      const meta = node(button, "span", "review-file-item-meta");
      if (file.collapsed_by_default) node(meta, "span", "review-pill review-pill-derived", t("derivedShort"));
      if (count > 0) node(meta, "span", "review-pill review-pill-comments", commentCountLabel(count));
    }
    button.onclick = () => selectFile(index);
    return button;
  });

  const main = node(workspace, "div", "review-main");
  if (inlineComments.length) {
    const indexCard = node(main, "div", "card review-comment-index");
    const indexToggle = node(indexCard, "button", "review-comment-index-toggle");
    indexToggle.type = "button";
    indexToggle.id = "reviewComments-heading";
    indexToggle.setAttribute("aria-expanded", "true");
    node(indexToggle, "span", "", t("reviewCommentsHeading", { count: inlineComments.length }));
    const chevron = node(indexToggle, "span", "", "▾");
    chevron.setAttribute("aria-hidden", "true");
    const indexList = node(indexCard, "ul", "review-comment-index-list");
    indexList.setAttribute("role", "list");
    let indexOpen = true;
    indexToggle.onclick = () => {
      indexOpen = !indexOpen;
      indexToggle.setAttribute("aria-expanded", String(indexOpen));
      indexList.hidden = !indexOpen;
      chevron.textContent = indexOpen ? "▾" : "▸";
    };
    for (const entry of inlineComments) {
      const row = node(indexList, "li", "review-comment-entry");
      const entryMain = node(row, "div", "review-comment-entry-main");
      const location = node(entryMain, "span", "review-comment-entry-location");
      appendMessage(location, entry.file.collapsed_by_default ? "commentIndexLocationDerived" : "commentIndexLocation", {
        path: entry.file.path, side: entry.side, line: entry.line,
      });
      const jump = node(entryMain, "button", "review-jump-button", t("jumpToComment"));
      jump.type = "button";
      jump.onclick = () => jumpToComment(entry.fileIndex, entry.comment);
      isolated(entry.comment.author ?? t("reviewer"))(node(row, "span", "review-comment-entry-author"));
    }
  }

  const body = node(main, "section", "card review-file");
  body.setAttribute("aria-labelledby", "reviewFile-heading");
  let selectedIndex = 0;
  let mode = "unified";
  const expanded = new Set();

  function selectFile(index, options) {
    if (index < 0 || index >= files.length) return;
    selectedIndex = index;
    paintFile(options);
  }

  function jumpToComment(fileIndex, comment) {
    if (fileIndex < 0 || fileIndex >= files.length) return;
    selectedIndex = fileIndex;
    const file = files[selectedIndex];
    if (file.collapsed_by_default) expanded.add(file);
    paintFile({ targetComment: comment });
  }

  const unshown = buildCommentCard("unshownComments", unshownItems, formatUnshownMeta, c => c.placement?.path,
    index => selectFile(index, { focusHeading: true }));
  const outdated = buildCommentCard("outdatedComments", outdatedItems, formatOutdatedMeta, c => c.placement?.original_path,
    index => selectFile(index, { focusHeading: true }));
  if (unshown) main.append(unshown);
  if (outdated) main.append(outdated);

  unified.onclick = () => { mode = "unified"; paintFile(); };
  split.onclick = () => { mode = "split"; paintFile(); };
  prevButton.onclick = () => selectFile(selectedIndex - 1);
  nextButton.onclick = () => selectFile(selectedIndex + 1);

  function paintFile({ focusHeading = false, targetComment = null } = {}) {
    unified.setAttribute("aria-pressed", String(mode === "unified"));
    split.setAttribute("aria-pressed", String(mode === "split"));
    prevButton.disabled = selectedIndex <= 0;
    nextButton.disabled = selectedIndex >= files.length - 1;
    position.textContent = t("filePosition", { current: selectedIndex + 1, total: files.length });
    fileButtons.forEach((button, index) => {
      if (index === selectedIndex) button.setAttribute("aria-current", "true");
      else if (typeof button.removeAttribute === "function") button.removeAttribute("aria-current");
      else button.setAttribute("aria-current", "false");
    });
    const file = files[selectedIndex] ?? files[0];
    body.replaceChildren();
    const heading = reviewHeading(body, "reviewFile", undefined, "review-path");
    if (file.old_path) appendMessage(heading, "renamedPath", diffPath(file, value => value));
    else isolated(file.path)(heading);
    if (file.collapsed_by_default) {
      appendMessage(node(body, "p", "review-badge"), "derived", { rule: file.derived_rule ?? t("configuredRule") });
      const derivedActions = node(body, "div", "review-derived-actions");
      const toggle = node(derivedActions, "button", "", t(expanded.has(file) ? "collapse" : "expand"));
      toggle.type = "button";
      toggle.setAttribute("aria-expanded", String(expanded.has(file)));
      toggle.onclick = () => {
        if (expanded.has(file)) expanded.delete(file);
        else expanded.add(file);
        paintFile();
        body.querySelector("button").focus();
      };
      const count = fileCommentCounts.get(file.path) ?? 0;
      if (!expanded.has(file) && count > 0) {
        node(derivedActions, "span", "review-pill review-pill-comments", commentCountLabel(count));
      }
      if (!expanded.has(file)) {
        if (focusHeading) heading.focus();
        return;
      }
    }
    if (file.truncated && file.truncation_reason) {
      isolated(file.truncation_reason)(node(body, "p", "muted"));
    }
    if (file.file_kind === "binary") {
      binaryFallback(body, file.byte_size);
    } else if (file.file_kind === "image") {
      const sides = [
        [t("beforeImage"), t("beforeImageAlt", { path: plainText(file.old_path || file.path) }), file.image_old],
        [t("afterImage"), t("afterImageAlt", { path: plainText(file.path) }), file.image_new],
      ].filter(([, , blob]) => blob != null);
      if (!sides.length) binaryFallback(body, file.byte_size);
      for (const [label, alt, blob] of sides) renderImage(body, label, alt, blob, file.byte_size);
    } else {
      const additions = file.additions ?? 0;
      const deletions = file.deletions ?? 0;
      node(body, "p", "", t("diffSummary", { additions, deletions }));
      const rows = reviewRows(file, mode, comments.get(file.path));
      if (rows.length) windowRows(body, rows, mode, targetComment);
      else node(body, "p", "muted", t("noTextChanges"));
    }
    if (focusHeading && !targetComment) heading.focus();
  }
  paintFile();
  return {
    commands: () => files.map((file, index) => ({
      label: fileCommandLabel(file, fileCommentCounts.get(file.path) ?? 0),
      run: () => selectFile(index, { focusHeading: true }),
    })),
  };
}

function formatUnshownMeta(parent, comment) {
  const placement = comment.placement;
  appendMessage(parent, "unshownLocation", {
    path: placement.path || t("unknown"),
    side: placement.side || t("unknown"),
    line: placement.line == null || placement.line === "" ? t("unknown") : placement.line,
  });
}

function formatOutdatedMeta(parent, comment) {
  const placement = comment.placement;
  appendMessage(parent, "outdatedLocation", {
    revision: placement.original_revision ?? "",
    path: placement.original_path ?? "",
    line: placement.original_line ?? "",
    reason: placement.reason ?? "",
  });
}

function commentCard(root, id) {
  const card = root.ownerDocument.createElement("section");
  card.className = "card";
  card.setAttribute("aria-labelledby", `${id}-heading`);
  reviewHeading(card, id, t(id));
  return card;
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

function renderImage(parent, label, alt, blob, bytes) {
  if (blob.truncated || !RASTER_MIMES.has(blob.mime) || typeof blob.data_base64 !== "string"
      || !blob.data_base64 || blob.data_base64.length % 4 !== 0 || /[^A-Za-z0-9+/=]/.test(blob.data_base64)) {
    binaryFallback(parent, blob.byte_size ?? bytes);
    return;
  }
  const figure = node(parent, "figure", "review-image");
  const img = node(figure, "img", "");
  img.alt = alt;
  img.src = `data:${blob.mime};base64,${blob.data_base64}`;
  node(figure, "figcaption", "", label);
}

function appendComment(parent, comment) {
  appendMessage(parent, "reviewComment", { author: comment.author ?? t("reviewer"), body: comment.body ?? "" });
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

function anchorKeys(file, keys = new Set()) {
  if (file.file_kind === "binary" || file.file_kind === "image") return keys;
  const addLine = line => {
    if (line?.old_line != null) keys.add(`old:${line.old_line}`);
    if (line?.new_line != null) keys.add(`new:${line.new_line}`);
  };
  for (const hunk of list(file.hunks)) {
    if (!hunk) continue;
    if (Array.isArray(hunk.lines)) {
      for (const line of hunk.lines) addLine(line);
    } else {
      for (const row of list(hunk.rows)) {
        if (row?.left?.old_line != null) keys.add(`old:${row.left.old_line}`);
        if (row?.left?.kind === "context" && row?.left?.new_line != null) keys.add(`new:${row.left.new_line}`);
        if (row?.right?.new_line != null) keys.add(`new:${row.right.new_line}`);
      }
    }
  }
  return keys;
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
          for (const comment of comments.get(key)) rows.push({ comment, anchor: t(side === "old" ? "oldLine" : "newLine", { number }) });
        }
      }
    }
  }
  return rows;
}

function windowRows(parent, rows, mode, targetComment = null) {
  const scroller = node(parent, "div", "diff-scroll");
  scroller.tabIndex = 0;
  scroller.setAttribute("role", "region");
  scroller.setAttribute("aria-label", t("diffRows"));
  const before = node(scroller, "div", "");
  const mounted = node(scroller, "div", mode === "split" ? "diff-split" : "");
  const after = node(scroller, "div", "");
  const targetIndex = targetComment ? rows.findIndex(row => row.comment === targetComment) : -1;
  let targetElement = null;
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
      if ("header" in row) isolated(row.header)(node(window, "h3", "diff-row diff-heading"));
      else if (row.comment) {
        const isTarget = i === targetIndex;
        const commentRow = node(window, "div", isTarget ? "diff-row review-comment review-comment-target" : "diff-row review-comment");
        if (isTarget) {
          commentRow.tabIndex = -1;
          targetElement = commentRow;
        }
        appendMessage(commentRow, "anchoredComment", {
          anchor: row.anchor, comment: parent => appendComment(parent, row.comment),
        });
      } else {
        const line = node(window, "div", "diff-row diff-lines");
        for (const [side, entry] of row.pair.entries()) {
          const marker = LINE_LABELS.get(entry?.kind);
          const cell = node(line, "div", marker ? `diff-cell diff-${entry.kind}` : "diff-cell");
          if (!entry) {
            cell.setAttribute("aria-hidden", "true");
            continue;
          }
          const lineNumber = mode === "split" && side === 0 ? entry.old_line : entry.new_line ?? entry.old_line;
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
      }
    }
    mounted.replaceChildren(window);
  }
  scroller.addEventListener("scroll", update, { passive: true });
  if (targetIndex >= 0) scroller.scrollTop = Math.max(0, (targetIndex - 2) * ROW_HEIGHT);
  update();
  if (targetElement) targetElement.focus();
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

function renderRepositories(data, now = Date.now(), { showUtc = false } = {}) {
  if (!data) return "";
  if (!data.items.length) return `<p>${t("repoEmpty")}</p>`;
  return `<ul class="repo-list">${data.items.map(repo => {
    const settings = repoSettings(repo);
    const name = safeText(settings.repo);
    const id = escapeHtml(repo.id);
    const address = `data-owner="${escapeHtml(repo.owner)}" data-name="${escapeHtml(repo.name)}" data-id="${id}"`;
    const form = (action, key, input = "") => `<form data-repo-action="${action}" ${address}>${input}
      <button id="repo-${action}-${id}" type="submit" aria-label="${escapeHtml(`${t(key)} ${plainText(settings.repo)}`)}">${t(key)}</button></form>`;
    const field = (prefix, key, required) => `<label for="${prefix}-${id}">${t(key)}</label>
      <input id="${prefix}-${id}" name="new_name" maxlength="100"${required ? " required" : ""}>`;
    const deleted = repo.state === "deleted";
    const own = repo.owner.toLowerCase() === data.actor.toLowerCase();
    const deadline = deleted && Number.isFinite(repo.purge_after_ms)
      ? `<p>${t("repoRecoverUntil", { date: formatAge(repo.purge_after_ms, now, { showUtc }) })}</p>` : "";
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
  let reviewCommands = () => [];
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
        const reviewState = renderReviews(content, data);
        reviewCommands = reviewState?.commands ?? (() => []);
        renderedReview = data;
        if (focused) (document.getElementById(focused.id) ?? panel).focus();
      }
    } else {
      const markupView = repositories ? renderRepositories(data, Date.now(), { showUtc }) : renderers[active](data, Date.now(), { showUtc });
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
          result.textContent = plainText(value.error?.message ?? t("repoError"));
          return;
        }
        if (action === "show") {
          const settings = repoSettings(value.data.repo);
          const found = t("repoFound", {
            repo: safeText(settings.repo),
            visibility: escapeHtml(settings.visibility),
            state: escapeHtml(settings.state),
            description: settings.description ? safeText(settings.description) : "",
          }).trimEnd();
          result.innerHTML = value.data.redirected_from
            ? `${found} ${t("repoRedirected", { name: safeText(value.data.redirected_from) })}` : found;
        } else {
          form.reset();
          await pending.get(repoIndex);
          await load(repoIndex, true);
          result.textContent = plainText(t("repoUpdated", repoSettings(value.data)));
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
    const view = tabs[active].dataset.view;
    const hasTimestamps = view === "reviews"
      ? false
      : view === "repositories"
        ? Boolean(panels[active].querySelector(".content")?.querySelector("time"))
        : true;
    if (!hasTimestamps) {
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
    const reviewFiles = tabs[active].dataset.view === "reviews" ? reviewCommands() : [];
    return [...views, ...sections, ...reviewFiles,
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

if (typeof module !== "undefined") module.exports = { t, escapeHtml, plainText, safeText, formatAge, renderStatus, renderLanding, renderTrunk, renderDiff, renderReviews, renderRepositories, repositoryRequest, start };
else start();
