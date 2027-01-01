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
  ["reviewInbox", "reviewDrafts", "reviewFile", "outdatedComments"],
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

function parseSubject(change) {
  const text = String(change ?? "").trim();
  const explicit = /^(pull|issue)\/([1-9]\d*)$/i.exec(text);
  if (explicit) return `${explicit[1].toLowerCase()}/${explicit[2]}`;
  const pr = /\b(?:pr|pull)\s*#?([1-9]\d*)\b/i.exec(text);
  if (pr) return `pull/${pr[1]}`;
  const issue = /\bissue\s*#?([1-9]\d*)\b/i.exec(text);
  if (issue) return `issue/${issue[1]}`;
  const hash = /^#([1-9]\d*)$/.exec(text);
  if (hash) return `pull/${hash[1]}`;
  return "";
}

function shellQuote(value) {
  return `'${String(value ?? "").replace(/'/g, "'\\''")}'`;
}

function cliCommandFor(kind, payload = {}) {
  if (kind === "landing-change") {
    const target = payload.repository ? `${payload.repository}#${payload.change ?? ""}` : (payload.change ?? "");
    return `sup why ${shellQuote(target)}`;
  }
  if (kind === "landing-incident" || kind === "trunk-breakage") {
    return "sup incident --json";
  }
  if (kind === "action-disabled") {
    return "sup serve --actor <name> --account github:github.com:<user-id>";
  }
  return "sup ui --input fixtures/ui-view.json";
}

function notice(key, glyph, tone, detail, opts = false) {
  const options = typeof opts === "boolean" ? { retry: opts } : (opts ?? {});
  const retryMarkup = options.retry ? `<button type="button" class="retry">${t("retry")}</button>` : "";
  const cliMarkup = options.cliCommand
    ? `<div class="cli-hint"><span>${t("emptyCliHint", { command: `<code>${safeText(options.cliCommand)}</code>` })}</span><button type="button" class="copy-cli" data-cli-command="${escapeHtml(options.cliCommand)}">${t("copyCli")}</button></div>`
    : "";
  const snapshotMarkup = options.empty
    ? `<div class="notice-actions"><button type="button" class="snapshot-button">${t("loadSnapshot")}</button><input type="file" class="snapshot-input" accept="application/json,.json" aria-label="${escapeHtml(t("loadSnapshot"))}"></div>`
    : "";
  return `<div class="notice state-${tone}">${label([key, glyph, tone])}<p>${detail}</p>${retryMarkup}${cliMarkup}${snapshotMarkup}</div>`;
}

function viewStatus(data, { offline = false, loading = false } = {}, formatSource = safeText) {
  if (offline || data?.data_status === "offline") {
    const lastKnown = data && data.data_status !== "empty";
    return ["offline", "×", "negative", t(lastKnown ? "offlineCached" : "offlineEmpty"), { retry: true }];
  }
  if (loading && !data) return ["loading", "…", "neutral", t("reading")];
  if (data?.data_status === "empty") {
    return ["noObservations", "○", "neutral", t("emptyObservations"), { empty: true, cliCommand: "sup ui --input fixtures/ui-view.json" }];
  }
  if (data?.data_status === "partial") {
    const sources = data.missing_sources.map(formatSource).join(", ");
    return ["partial", "!", "caution", sources ? t("missingSources", { sources }) : t("unknownSources"), { retry: true }];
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
  const openIncident = incident ? `${fields([
    ["incident", code(incident.id)], ["failingCheck", safeText(incident.check)],
    ["culprit", code(incident.culprit_landing)], ["batch", code(incident.batch)],
    ["batchRan", batchRan(incident.batch_ran_check)], ["affected", escapeHtml(incident.affected_count)],
    ["opened", formatAge(incident.age, now, options)],
  ])}<div class="row-actions"><button type="button" class="action-trigger" data-action-source="landing-incident">${t("previewAction")}</button><button type="button" class="copy-cli" data-cli-source="landing-incident">${t("copyCli")}</button></div>` : `<p class="muted">${t(data.data_status === "ready" ? "noIncident" : "noKnownIncident")}</p>`;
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
        const actionable = key === "decide" || key === "repair";
        return `<section class="card bucket" aria-labelledby="${key}-heading">
          <h3 id="${key}-heading">${label([text, glyph, tone])}<span class="count">${t("groupCount", { count: rows.length })}</span></h3>
          ${rows.length ? `<ul class="rows" role="list">${rows.map((row, index) => `<li class="change">
            <div><strong>${safeText(row.change)}</strong>
            <span class="meta">${t("rowAccount", { account: safeText(row.account) })}</span>
            <span class="meta">${t("rowRepository", { repository: safeText(row.repository) })}</span></div>
            <div>${safeText(row.reason)}${actionable ? `<div class="row-actions"><button type="button" class="action-trigger" data-action-source="landing-change" data-bucket="${key}" data-index="${index}">${t("previewAction")}</button><button type="button" class="copy-cli" data-cli-source="landing-change" data-bucket="${key}" data-index="${index}">${t("copyCli")}</button></div>` : ""}</div><div class="meta">${formatAge(row.age, now, options)}</div>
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
    ${rows.length ? `<ul class="rows" role="list">${rows.map((row, index) => `<li>${renderRow(row, index)}</li>`).join("")}</ul>` : `<p class="muted">${t(empty)}</p>`}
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
  renderList("breakages", data.breakages, (entry, index) => `
    <h3>${t("incidentHeading", { id: safeText(entry.id) })}</h3>${fields([
      ["check", safeText(entry.check)], ["culprit", code(entry.culprit_landing)],
      ["batch", code(entry.batch)], ["batchRan", batchRan(entry.batch_ran_check)],
      ["repairingChange", code(entry.repairing_change)], ["status", safeText(entry.status)],
      ...sourceFields(entry),
    ])}<div class="row-actions"><button type="button" class="action-trigger" data-action-source="trunk-breakage" data-index="${index}">${t("previewAction")}</button><button type="button" class="copy-cli" data-cli-source="trunk-breakage" data-index="${index}">${t("copyCli")}</button></div>`, "noBreakages") +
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

function renderReviews(root, diff, onCopyCli) {
  root.replaceChildren();
  if (!diff) {
    node(root, "p", "muted", t("noReviewDiff"));
    const hint = node(root, "div", "cli-hint");
    appendMessage(node(hint, "span", ""), "reviewEmptyCliHint", { command: parent => node(parent, "code", "", "sup diff --json") });
    const copy = node(hint, "button", "copy-cli", t("copyCli"));
    copy.type = "button";
    copy.setAttribute("data-cli-command", "sup diff --json");
    if (onCopyCli) copy.onclick = () => onCopyCli("sup diff --json");
    return;
  }
  appendMessage(node(root, "p", "review-revisions"), "revisions", { base: diff.base_rev, head: diff.head_rev });
  const sinceReview = diff.trunk_changes_removed || diff.compared_against_rev;
  if (sinceReview) {
    node(root, "p", "review-badge", t(diff.trunk_changes_removed ? "sinceReviewWithoutTrunk" : "sinceReview"));
  }

  const files = list(diff.files).filter(file => typeof file?.path === "string");
  const comments = new Map();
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
      appendMessage(node(outdated, "p", "meta"), "outdatedLocation", {
        revision: placement.original_revision ?? "", path: placement.original_path ?? "",
        line: placement.original_line ?? "", reason: placement.reason ?? "",
      });
      appendComment(node(outdated, "p", "review-comment"), comment);
    } else if (placement?.kind === "current") {
      const byLine = comments.get(placement.path) ?? new Map();
      const key = `${placement.side}:${placement.line}`;
      if (!byLine.has(key)) byLine.set(key, []);
      byLine.get(key).push(comment);
      comments.set(placement.path, byLine);
    }
  }
  if (!files.length) {
    node(root, "p", "muted", t(sinceReview ? "noChangesSinceReview" : "noChangedFiles"));
    if (outdated) root.append(outdated);
    return;
  }

  const controls = node(root, "div", "review-controls");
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
  const body = node(root, "section", "card review-file");
  body.setAttribute("aria-labelledby", "reviewFile-heading");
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
    const heading = reviewHeading(body, "reviewFile", undefined, "review-path");
    if (file.old_path) appendMessage(heading, "renamedPath", diffPath(file, value => value));
    else isolated(file.path)(heading);
    if (file.collapsed_by_default) {
      appendMessage(node(body, "p", "review-badge"), "derived", { rule: file.derived_rule ?? t("configuredRule") });
      const toggle = node(body, "button", "", t(expanded.has(file) ? "collapse" : "expand"));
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
      isolated(file.truncation_reason)(node(body, "p", "muted"));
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
      const rows = reviewRows(file, mode, comments.get(file.path));
      if (rows.length) windowRows(body, rows, mode);
      else node(body, "p", "muted", t("noTextChanges"));
    }
  }
  paintFile();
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

function windowRows(parent, rows, mode) {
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
    for (let i = start; i < end; i++) {
      const row = rows[i];
      if ("header" in row) isolated(row.header)(node(window, "h3", "diff-row diff-heading"));
      else if (row.comment) appendMessage(node(window, "div", "diff-row review-comment"), "anchoredComment", {
        anchor: row.anchor, comment: parent => appendComment(parent, row.comment),
      });
      else {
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
  update();
}

function renderReviewWorkspace(root, state, handlers = {}) {
  root.replaceChildren();
  const inboxItems = list(state?.inbox);
  const drafts = list(state?.drafts);
  const selectedId = state?.selectedId ?? inboxItems[0]?.id ?? "";
  const selectedItem = inboxItems.find(item => item.id === selectedId) ?? inboxItems[0] ?? null;

  const inboxSection = node(root, "section", "card");
  inboxSection.setAttribute("aria-labelledby", "reviewInbox-heading");
  reviewHeading(inboxSection, "reviewInbox", t("reviewInbox"));
  if (!inboxItems.length) {
    node(inboxSection, "p", "muted", t("reviewInboxEmpty"));
    const hint = node(inboxSection, "div", "cli-hint");
    appendMessage(node(hint, "span", ""), "reviewEmptyCliHint", { command: parent => node(parent, "code", "", "sup reviews --json") });
    const copy = node(hint, "button", "copy-cli", t("copyCli"));
    copy.type = "button";
    copy.setAttribute("data-cli-command", "sup reviews --json");
    if (handlers.onCopyCli) copy.onclick = () => handlers.onCopyCli("sup reviews --json");
  } else {
    const pickerLabel = node(inboxSection, "label", "", t("reviewSelectItem"));
    const picker = node(pickerLabel, "select", "");
    picker.setAttribute("aria-label", t("reviewSelectItem"));
    picker.setAttribute("data-review-inbox", "true");
    for (const item of inboxItems) {
      const option = node(picker, "option", "", `${plainText(item.repository)} · ${plainText(item.change)} · ${plainText(item.title)} (${plainText(item.next_action)})`);
      option.setAttribute("dir", "auto");
      option.value = item.id;
    }
    if (selectedItem) picker.value = selectedItem.id;
    picker.onchange = () => handlers.onSelectItem?.(picker.value);
    if (selectedItem) {
      const details = node(inboxSection, "dl", "fields");
      const addField = (labelKey, value) => {
        const group = node(details, "div", "");
        node(group, "dt", "", t(labelKey));
        const dd = node(group, "dd", "");
        isolated(value)(dd);
      };
      addField("repository", selectedItem.repository);
      addField("reviewNextAction", selectedItem.next_action);
      addField("reviewRevision", selectedItem.supremal_saw?.revision ?? t("unknown"));
      addField("reviewApprovalState", selectedItem.host_says?.approval_state ?? t("unknown"));
      addField("reviewAllowedNow", list(selectedItem.allowed_now).join(", ") || t("noneRecorded"));
    }
  }

  const draftSection = node(root, "section", "card");
  draftSection.setAttribute("aria-labelledby", "reviewDrafts-heading");
  reviewHeading(draftSection, "reviewDrafts", t("reviewDrafts"));
  const defaults = state?.draftForm ?? (selectedItem ? {
    id: `draft-${selectedItem.id}`,
    provider: selectedItem.provider ?? "",
    instance: selectedItem.instance ?? "",
    account: selectedItem.account ?? "",
    repository: selectedItem.repository ?? "",
    change: selectedItem.change ?? "",
    revision: selectedItem.supremal_saw?.revision ?? "",
    body: "",
  } : { id: "", provider: "", instance: "", account: "", repository: "", change: "", revision: "", body: "" });

  const form = node(draftSection, "form", "draft-form");
  const inputs = {};
  const addInput = (name, key, tag = "input") => {
    const labelEl = node(form, "label", "");
    node(labelEl, "span", "", t(key));
    const control = node(labelEl, tag, "");
    control.setAttribute("name", name);
    control.value = defaults[name] ?? "";
    inputs[name] = control;
    return control;
  };
  addInput("id", "reviewDraftId");
  addInput("provider", "reviewDraftProvider");
  addInput("instance", "reviewDraftInstance");
  addInput("account", "reviewDraftAccount");
  addInput("repository", "reviewDraftRepository");
  addInput("change", "reviewDraftChange");
  addInput("revision", "reviewDraftRevision");
  addInput("body", "reviewDraftBody", "textarea");

  const readDraft = () => Object.fromEntries(Object.entries(inputs).map(([k, el]) => [k, el.value.trim()]));
  const buttons = node(form, "div", "draft-actions");
  const saveBtn = node(buttons, "button", "", t("reviewSaveDraft"));
  saveBtn.type = "submit";
  const checkBtn = node(buttons, "button", "", t("reviewCheckDraft"));
  checkBtn.type = "button";
  checkBtn.onclick = () => handlers.onCheckDraft?.(inputs.id.value.trim(), selectedItem?.supremal_saw?.revision ?? inputs.revision.value.trim());
  const deleteBtn = node(buttons, "button", "", t("reviewDeleteDraft"));
  deleteBtn.type = "button";
  deleteBtn.onclick = () => handlers.onDeleteDraft?.(inputs.id.value.trim());
  form.addEventListener("submit", event => {
    event.preventDefault();
    handlers.onSaveDraft?.(readDraft());
  });

  const statusBox = node(draftSection, "div", "draft-status");
  statusBox.setAttribute("role", "status");
  statusBox.setAttribute("aria-live", "polite");
  statusBox.setAttribute("aria-atomic", "true");
  if (state?.status) {
    const tone = state.status.tone ?? "neutral";
    const banner = node(statusBox, "div", `notice state-${tone}`);
    isolated(state.status.text)(node(banner, "p", ""));
  }

  if (!drafts.length) {
    node(draftSection, "p", "muted", t("reviewDraftsEmpty"));
  } else {
    const ul = node(draftSection, "ul", "draft-list");
    for (const draft of drafts) {
      const li = node(ul, "li", "");
      isolated(`${draft.id} · ${draft.repository} · ${draft.change} (${draft.revision})`)(node(li, "strong", ""));
      isolated(draft.body)(node(li, "p", ""));
      const rowActions = node(li, "div", "draft-actions");
      const editBtn = node(rowActions, "button", "", t("reviewLoadDraft"));
      editBtn.type = "button";
      editBtn.onclick = () => handlers.onEditDraft?.(draft);
      const rowCheck = node(rowActions, "button", "", t("reviewCheckDraft"));
      rowCheck.type = "button";
      const currentRev = selectedItem && selectedItem.repository === draft.repository && selectedItem.change === draft.change
        ? selectedItem.supremal_saw?.revision
        : inputs.revision.value.trim() || draft.revision;
      rowCheck.onclick = () => handlers.onCheckDraft?.(draft.id, currentRev);
      const rowDelete = node(rowActions, "button", "", t("reviewDeleteDraft"));
      rowDelete.type = "button";
      rowDelete.onclick = () => handlers.onDeleteDraft?.(draft.id);
    }
  }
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
  const refreshButton = document.getElementById("refresh-button");
  const utcButton = document.getElementById("utc-toggle");
  const commandsButton = document.getElementById("commands-button");
  const dialog = document.getElementById("command-palette");
  const search = document.getElementById("command-search");
  const commandList = document.getElementById("command-options");
  const matches = document.getElementById("command-matches");
  const closeButton = document.getElementById("command-close");
  const characterShortcuts = document.getElementById("character-shortcuts");
  const actionDialog = document.getElementById("action-dialog");
  const actionForm = document.getElementById("action-preview-form");
  const actionConfirm = document.getElementById("action-confirm-submit");
  const actionClose = document.getElementById("action-dialog-close");
  const actionOutput = document.getElementById("action-preview-output");
  const actionCliHandoff = document.getElementById("action-cli-handoff");
  const paletteFocus = [search, characterShortcuts, closeButton];
  const cache = new Map();
  const pending = new Map();
  const failures = new Set();
  const renderers = [renderLanding, renderTrunk];
  const reviewsIndex = tabs.findIndex(tab => tab.dataset.view === "reviews");
  const repoIndex = tabs.findIndex(tab => tab.dataset.view === "repositories");
  const reviewWorkspace = reviewsIndex >= 0 ? panels[reviewsIndex]?.querySelector(".review-workspace") : null;
  let session = { interactive: false, actions_enabled: false, actor: null, account: null };
  let sessionLoaded = false;
  let lastActionPreview = null;
  let reviewState = { inbox: [], drafts: [], selectedId: "", draftForm: null, status: null };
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

  async function copyCli(command) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
        announce("copiedCli", { command });
        return;
      }
    } catch {}
    announce("copyFailed", { command });
  }

  async function loadSession() {
    if (sessionLoaded) return session;
    sessionLoaded = true;
    try {
      const response = await fetch("/api/v1/session", { cache: "no-store" });
      if (response.ok) {
        const body = await response.json();
        if (body?.data) session = body.data;
      }
    } catch {}
    return session;
  }

  function makeIdempotencyKey() {
    if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") return `ui-${crypto.randomUUID()}`;
    return `ui-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  }

  function renderActionCliHandoff(command) {
    if (!actionCliHandoff) return;
    actionCliHandoff.innerHTML = `<div class="notice state-caution"><p>${escapeHtml(t("actionsDisabledNotice"))}</p><div class="cli-hint"><code>${safeText(command)}</code><button type="button" class="copy-cli" data-cli-command="${escapeHtml(command)}">${t("copyCli")}</button></div></div>`;
    const btn = actionCliHandoff.querySelector(".copy-cli");
    if (btn) btn.onclick = () => void copyCli(command);
  }

  async function openActionDialog(prefill = {}) {
    if (!actionDialog || !actionForm) return;
    await loadSession();
    lastActionPreview = null;
    actionForm.elements.kind.value = "add_label";
    actionForm.elements.repository.value = prefill.repository ?? "";
    actionForm.elements.subject.value = prefill.subject ?? "";
    actionForm.elements.expected_revision.value = prefill.expected_revision ?? "";
    actionForm.elements.label.value = prefill.label ?? "";
    actionForm.elements.grant_id.value = "";
    if (actionConfirm) {
      actionConfirm.disabled = true;
      actionConfirm.hidden = !session.actions_enabled;
    }
    if (actionOutput) actionOutput.textContent = t("previewRequired");
    if (actionCliHandoff) {
      if (!session.actions_enabled) renderActionCliHandoff(cliCommandFor("action-disabled"));
      else actionCliHandoff.innerHTML = "";
    }
    actionDialog.showModal();
  }

  function actionPayloadFromForm() {
    const payload = {
      kind: actionForm.elements.kind.value.trim() || "add_label",
      repository: actionForm.elements.repository.value.trim(),
      subject: actionForm.elements.subject.value.trim(),
      expected_revision: actionForm.elements.expected_revision.value.trim(),
      label: actionForm.elements.label.value.trim(),
    };
    const grant = actionForm.elements.grant_id.value.trim();
    if (grant) payload.grant_id = grant;
    return payload;
  }

  if (actionDialog && actionForm) {
    void loadSession();
    actionClose?.addEventListener("click", () => actionDialog.close());
    actionForm.addEventListener("input", () => {
      lastActionPreview = null;
      if (actionConfirm) actionConfirm.disabled = true;
    });
    actionForm.addEventListener("submit", async event => {
      event.preventDefault();
      const payload = actionPayloadFromForm();
      lastActionPreview = null;
      if (actionConfirm) actionConfirm.disabled = true;
      try {
        const response = await fetch("/api/v1/actions/preview", {
          method: "POST",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        const body = await response.json();
        if (!response.ok) {
          const message = body?.error?.message ?? String(response.status);
          actionOutput.innerHTML = notice("previewAction", "×", "negative", escapeHtml(t("previewFailed", { message })));
          return;
        }
        const preview = body.data;
        lastActionPreview = payload;
        actionOutput.innerHTML = `<div class="notice state-positive">${label(["previewSummary", "✓", "positive"])}${fields([
          ["repository", code(preview.repository)],
          ["actionSubject", code(preview.subject)],
          ["actionRevision", code(preview.expected_revision)],
          ["actionLabel", code(preview.label)],
          ["previewEffect", safeText(preview.effect)],
          ["previewActor", safeText(preview.actor ?? t("unknown"))],
          ["previewAccount", safeText(preview.account ?? t("unknown"))],
        ])}</div>`;
        if (preview.actions_enabled) {
          actionConfirm.hidden = false;
          actionConfirm.disabled = false;
        } else {
          actionConfirm.hidden = true;
          actionConfirm.disabled = true;
          renderActionCliHandoff(cliCommandFor("action-disabled"));
        }
      } catch (error) {
        actionOutput.innerHTML = notice("previewAction", "×", "negative", escapeHtml(t("previewFailed", { message: error?.message ?? "network" })));
      }
    });
    actionConfirm?.addEventListener("click", async () => {
      if (!lastActionPreview) return;
      actionConfirm.disabled = true;
      try {
        const response = await fetch("/api/v1/actions", {
          method: "POST",
          cache: "no-store",
          headers: { "Content-Type": "application/json", "Idempotency-Key": makeIdempotencyKey() },
          body: JSON.stringify(lastActionPreview),
        });
        const body = await response.json();
        if (!response.ok) {
          const message = body?.error?.message ?? String(response.status);
          actionOutput.innerHTML = notice("previewAction", "×", "negative", escapeHtml(t("actionFailed", { message })));
          return;
        }
        const text = t("actionSubmitted", { id: body.data.id, state: body.data.state });
        actionOutput.innerHTML = notice("previewAction", "✓", "positive", escapeHtml(text));
        announcer.textContent = text;
        lastActionPreview = null;
      } catch (error) {
        actionOutput.innerHTML = notice("previewAction", "×", "negative", escapeHtml(t("actionFailed", { message: error?.message ?? "network" })));
      }
    });
  }

  function paintReviewWorkspace() {
    if (!reviewWorkspace) return;
    renderReviewWorkspace(reviewWorkspace, reviewState, {
      onCopyCli: command => void copyCli(command),
      onSelectItem: id => {
        const item = reviewState.inbox.find(entry => entry.id === id);
        reviewState = {
          ...reviewState,
          selectedId: id,
          draftForm: item ? {
            id: `draft-${item.id}`,
            provider: item.provider ?? "",
            instance: item.instance ?? "",
            account: item.account ?? "",
            repository: item.repository ?? "",
            change: item.change ?? "",
            revision: item.supremal_saw?.revision ?? "",
            body: "",
          } : reviewState.draftForm,
        };
        paintReviewWorkspace();
      },
      onEditDraft: draft => {
        reviewState = { ...reviewState, draftForm: { ...draft } };
        paintReviewWorkspace();
      },
      onSaveDraft: async draft => {
        try {
          const response = await fetch("/api/v1/reviews/drafts", {
            method: "POST",
            cache: "no-store",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(draft),
          });
          const body = await response.json();
          if (!response.ok) {
            reviewState = { ...reviewState, status: { tone: "negative", text: t("reviewDraftError", { message: body?.error?.message ?? response.status }) } };
            paintReviewWorkspace();
            return;
          }
          const saved = t("reviewDraftSaved", { id: draft.id });
          reviewState = { ...reviewState, draftForm: { ...draft }, status: { tone: "positive", text: saved } };
          announcer.textContent = saved;
          await loadReviewWorkspace(false);
        } catch (error) {
          reviewState = { ...reviewState, status: { tone: "negative", text: t("reviewDraftError", { message: error?.message ?? "network" }) } };
          paintReviewWorkspace();
        }
      },
      onCheckDraft: async (id, revision) => {
        try {
          const response = await fetch("/api/v1/reviews/drafts/check", {
            method: "POST",
            cache: "no-store",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ id, revision }),
          });
          const body = await response.json();
          if (!response.ok) {
            reviewState = { ...reviewState, status: { tone: "negative", text: t("reviewDraftError", { message: body?.error?.message ?? response.status }) } };
            paintReviewWorkspace();
            return;
          }
          const data = body.data;
          const status = data.status === "stale"
            ? { tone: "caution", text: t("reviewDraftStale", { id: data.id, draftRevision: data.draft_revision, currentRevision: data.current_revision, warning: data.warning ?? "" }) }
            : { tone: "positive", text: t("reviewDraftCurrent", { id: data.id, revision: data.current_revision }) };
          reviewState = { ...reviewState, status };
          announcer.textContent = status.text;
          paintReviewWorkspace();
        } catch (error) {
          reviewState = { ...reviewState, status: { tone: "negative", text: t("reviewDraftError", { message: error?.message ?? "network" }) } };
          paintReviewWorkspace();
        }
      },
      onDeleteDraft: async id => {
        try {
          const response = await fetch(`/api/v1/reviews/drafts?id=${encodeURIComponent(id)}`, { method: "DELETE", cache: "no-store" });
          const body = await response.json();
          if (!response.ok) {
            reviewState = { ...reviewState, status: { tone: "negative", text: t("reviewDraftError", { message: body?.error?.message ?? response.status }) } };
            paintReviewWorkspace();
            return;
          }
          const deleted = t("reviewDraftDeleted", { id });
          reviewState = { ...reviewState, status: { tone: "positive", text: deleted } };
          announcer.textContent = deleted;
          await loadReviewWorkspace(false);
        } catch (error) {
          reviewState = { ...reviewState, status: { tone: "negative", text: t("reviewDraftError", { message: error?.message ?? "network" }) } };
          paintReviewWorkspace();
        }
      },
    });
  }

  async function loadReviewWorkspace(clearStatus = true) {
    if (!reviewWorkspace) return;
    try {
      const [inboxResp, draftsResp] = await Promise.all([
        fetch("/api/v1/reviews", { cache: "no-store" }),
        fetch("/api/v1/reviews/drafts", { cache: "no-store" }),
      ]);
      if (!inboxResp.ok && !draftsResp.ok) return;
      const inbox = inboxResp.ok ? list((await inboxResp.json())?.data?.items) : [];
      const drafts = draftsResp.ok ? list((await draftsResp.json())?.data?.items) : [];
      const selectedId = reviewState.selectedId && inbox.some(item => item.id === reviewState.selectedId)
        ? reviewState.selectedId
        : (inbox[0]?.id ?? "");
      reviewState = {
        ...reviewState,
        inbox,
        drafts,
        selectedId,
        status: clearStatus ? null : reviewState.status,
      };
      paintReviewWorkspace();
    } catch {}
  }

  async function loadLocalSnapshot(file) {
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text());
      if (!parsed || typeof parsed !== "object" || !parsed.landing || !parsed.trunk) {
        announce("snapshotInvalid");
        return;
      }
      const landingIdx = tabs.findIndex(tab => tab.dataset.view === "landing");
      const trunkIdx = tabs.findIndex(tab => tab.dataset.view === "trunk");
      if (landingIdx >= 0) { cache.set(landingIdx, parsed.landing); failures.delete(landingIdx); }
      if (trunkIdx >= 0) { cache.set(trunkIdx, parsed.trunk); failures.delete(trunkIdx); }
      if (reviewsIndex >= 0 && "diff" in parsed) {
        cache.set(reviewsIndex, parsed.diff);
        cachedReviewSnapshot = JSON.stringify(parsed.diff);
        failures.delete(reviewsIndex);
      }
      paint();
      announce("snapshotLoaded", { view: t(tabs[active].dataset.view) });
    } catch {
      announce("snapshotInvalid");
    }
  }

  function resolveRowTarget(button) {
    const source = button.dataset.actionSource ?? button.dataset.cliSource;
    const data = cache.get(active);
    if (!data) return null;
    if (source === "landing-change") {
      const group = list(data.groups).find(g => g.bucket === button.dataset.bucket);
      const row = list(group?.changes)[Number(button.dataset.index)];
      if (!row) return null;
      return {
        kind: source,
        repository: row.repository,
        change: row.change,
        subject: parseSubject(row.change),
        expected_revision: data.trunk?.commit ?? "",
        label: button.dataset.bucket === "repair" ? "repair" : "needs-decision",
      };
    }
    if (source === "landing-incident" && data.open_incident) {
      return {
        kind: source,
        repository: "",
        change: data.open_incident.culprit_landing ?? data.open_incident.id,
        subject: parseSubject(data.open_incident.culprit_landing),
        expected_revision: data.trunk?.commit ?? "",
        label: "incident",
      };
    }
    if (source === "trunk-breakage") {
      const entry = list(data.breakages)[Number(button.dataset.index)];
      if (!entry) return null;
      return {
        kind: source,
        repository: entry.repository ?? "",
        change: entry.culprit_landing ?? entry.id,
        subject: parseSubject(entry.culprit_landing),
        expected_revision: "",
        label: "incident",
      };
    }
    return null;
  }

  for (const panel of panels) {
    panel?.addEventListener("click", event => {
      const target = event.target?.closest?.("button");
      if (!target) return;
      if (target.classList?.contains("action-trigger")) {
        const prefill = resolveRowTarget(target);
        if (prefill) void openActionDialog(prefill);
      } else if (target.classList?.contains("copy-cli")) {
        const explicit = target.dataset?.cliCommand;
        if (explicit) void copyCli(explicit);
        else {
          const info = resolveRowTarget(target);
          if (info) void copyCli(cliCommandFor(info.kind, info));
        }
      } else if (target.classList?.contains("snapshot-button")) {
        const input = panel.querySelector(".snapshot-input");
        input?.click?.();
      }
    });
    panel?.addEventListener("change", event => {
      if (event.target?.classList?.contains("snapshot-input")) {
        void loadLocalSnapshot(event.target.files?.[0]);
      }
    });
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
        renderReviews(content, data, command => void copyCli(command));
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
        if (reviewWorkspace) await loadReviewWorkspace();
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
      label: `${t("switchView", { view: t(tab.dataset.view) })} (${index + 1})`,
      run: () => navigate(index),
    }));
    const sections = SECTIONS.flatMap((keys, tabIndex) => keys.map(key => {
      const id = `${key}-heading`;
      return {
        label: t("jumpTo", { section: t(key) }),
        run: async () => {
          if (tabIndex !== active) {
            navigate(tabIndex);
            await pending.get(tabIndex);
          }
          (document.getElementById(id) ?? panels[tabIndex])?.focus();
        },
      };
    }));
    return [...views, ...sections,
      { label: `${t("refresh")} (R)`, run: () => load(active, true) },
      { label: `${t("toggleUtc")} (U)`, run: toggleUtc },
    ];
  }

  function highlight(index, scroll = false) {
    selected = index;
    Array.from(commandList.children).forEach((option, i) => option.setAttribute("aria-selected", String(i === index)));
    const option = commandList.children[index];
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
    commandList.replaceChildren(...results.map((command, index) => {
      const option = document.createElement("li");
      option.id = `command-option-${index}`;
      option.setAttribute("role", "option");
      option.textContent = command.label;
      option.addEventListener("click", () => execute(index));
      return option;
    }));
    highlight(results.length ? 0 : -1);
    commandList.scrollTop = 0;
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

  refreshButton?.addEventListener("click", () => void load(active, true));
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

if (typeof module !== "undefined") module.exports = { t, escapeHtml, plainText, safeText, formatAge, parseSubject, cliCommandFor, renderStatus, renderLanding, renderTrunk, renderDiff, renderReviews, renderReviewWorkspace, renderRepositories, repositoryRequest, start };
else start();
