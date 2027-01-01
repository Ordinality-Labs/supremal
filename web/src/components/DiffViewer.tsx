import { useEffect, useRef, useState } from "preact/hooks";
import { t, type MessageKey } from "../messages";
import type { DiffFile, DiffLine, ReviewComment } from "../types";
import { BidiText, MessageText } from "./BidiText";

export const ROW_HEIGHT = 28;
export const WINDOW_SIZE = 120;
export const OVERSCAN = 12;

export type DiffMode = "unified" | "split";

const LINE_LABELS = new Map<string, readonly [string, MessageKey]>([
  ["added", ["+", "addedLine"]],
  ["removed", ["−", "removedLine"]],
  ["moved_from", ["movedFrom", "movedFromLine"]],
  ["moved_to", ["movedTo", "movedToLine"]],
]);

export type ReviewRow =
  | { kind: "header"; header: string }
  | { kind: "comment"; comment: ReviewComment; anchor: string }
  | { kind: "pair"; pair: readonly (DiffLine | null | undefined)[] };

export function splitRows(lines: readonly (DiffLine | null | undefined)[]): [DiffLine | undefined, DiffLine | undefined][] {
  const rows: [DiffLine | undefined, DiffLine | undefined][] = [];
  let left: DiffLine[] = [];
  let right: DiffLine[] = [];
  function flush() {
    const count = Math.max(left.length, right.length);
    for (let i = 0; i < count; i++) {
      rows.push([left[i], right[i]]);
    }
    left = [];
    right = [];
  }
  for (const line of lines) {
    if (line?.kind === "removed" || line?.kind === "moved_from") left.push(line);
    else if (line?.kind === "added" || line?.kind === "moved_to") right.push(line);
    else {
      flush();
      rows.push([line ?? undefined, line ?? undefined]);
    }
  }
  flush();
  return rows;
}

export function buildReviewRows(
  file: DiffFile,
  mode: DiffMode,
  comments?: ReadonlyMap<string, readonly ReviewComment[]>,
): ReviewRow[] {
  const rows: ReviewRow[] = [];
  const added = new Set<string>();
  const hunks = Array.isArray(file.hunks) ? file.hunks : [];
  for (const hunk of hunks) {
    if (!hunk) continue;
    rows.push({ kind: "header", header: hunk.header ?? "" });
    const lines = Array.isArray(hunk.lines) ? hunk.lines : [];
    const pairs: readonly (DiffLine | null | undefined)[][] =
      mode === "split"
        ? Array.isArray(hunk.rows)
          ? hunk.rows.map((row) => [row?.left, row?.right])
          : splitRows(lines)
        : (Array.isArray(hunk.lines)
            ? lines
            : (Array.isArray(hunk.rows) ? hunk.rows : []).flatMap((row) => {
                if (row?.left?.kind === "context") return [row.left];
                return [row?.left, row?.right].filter((item): item is DiffLine => Boolean(item));
              })
          ).map((line) => [line]);

    for (const pair of pairs) {
      rows.push({ kind: "pair", pair });
      if (!comments?.size) continue;
      const [left, right] = pair;
      const checks: readonly ["old" | "new", number | null | undefined][] = [
        ["old", left?.old_line],
        ["new", (mode === "split" ? right : left)?.new_line],
      ];
      for (const [side, number] of checks) {
        const key = `${side}:${number}`;
        const list = comments.get(key);
        if (!added.has(key) && list) {
          added.add(key);
          for (const comment of list) {
            rows.push({
              kind: "comment",
              comment,
              anchor: t(side === "old" ? "oldLine" : "newLine", { number }),
            });
          }
        }
      }
    }
  }
  return rows;
}

export interface DiffViewerProps {
  rows: readonly ReviewRow[];
  mode: DiffMode;
  resetKey: string;
}

export function DiffViewer({ rows, mode, resetKey }: DiffViewerProps) {
  const scrollerRef = useRef<HTMLDivElement>(null);
  const prevResetKeyRef = useRef(resetKey);
  const [start, setStart] = useState(0);

  useEffect(() => {
    if (prevResetKeyRef.current !== resetKey) {
      prevResetKeyRef.current = resetKey;
      setStart(0);
      if (scrollerRef.current) {
        scrollerRef.current.scrollTop = 0;
      }
    }
  }, [resetKey]);

  const clampedStart = rows.length > 0 ? Math.min(start, rows.length - 1) : 0;
  const end = Math.min(rows.length, clampedStart + WINDOW_SIZE);

  function handleScroll() {
    const el = scrollerRef.current;
    if (!el || rows.length === 0) return;
    const next = Math.max(0, Math.min(rows.length - 1, Math.floor(el.scrollTop / ROW_HEIGHT) - OVERSCAN));
    if (next !== clampedStart) {
      setStart(next);
    }
  }

  return (
    <div
      ref={scrollerRef}
      class="diff-scroll"
      tabIndex={0}
      role="region"
      aria-label={t("diffRows")}
      onScroll={handleScroll}
    >
      <div style={{ height: `${clampedStart * ROW_HEIGHT}px` }} />
      <div class={mode === "split" ? "diff-split" : undefined}>
        {rows.slice(clampedStart, end).map((row, offset) => {
          const rowIndex = clampedStart + offset;
          if (row.kind === "header") {
            return (
              <h3 key={rowIndex} class="diff-row diff-heading">
                <BidiText value={row.header} />
              </h3>
            );
          }
          if (row.kind === "comment") {
            return (
              <div key={rowIndex} class="diff-row review-comment">
                <MessageText
                  messageKey="anchoredComment"
                  params={{
                    anchor: row.anchor,
                    comment: () => (
                      <MessageText
                        messageKey="reviewComment"
                        params={{
                          author: row.comment.author ?? t("reviewer"),
                          body: row.comment.body ?? "",
                        }}
                      />
                    ),
                  }}
                />
              </div>
            );
          }
          return (
            <div key={rowIndex} class="diff-row diff-lines">
              {row.pair.map((entry, side) => {
                const marker = entry?.kind ? LINE_LABELS.get(entry.kind) : undefined;
                const cellClass = marker && entry?.kind ? `diff-cell diff-${entry.kind}` : "diff-cell";
                if (!entry) {
                  return <div key={side} class={cellClass} aria-hidden="true" />;
                }
                const lineNumber = mode === "split" && side === 0 ? entry.old_line : entry.new_line ?? entry.old_line;
                const lineLabel =
                  mode === "unified" && entry.kind === "context" && entry.old_line != null && entry.new_line != null
                    ? t("contextBothLines", { old: entry.old_line, new: entry.new_line })
                    : t(marker?.[1] ?? "contextLine", { number: lineNumber ?? "" });
                const numberText =
                  mode === "split"
                    ? side === 0
                      ? (entry.old_line ?? "")
                      : (entry.new_line ?? "")
                    : `${entry.old_line ?? ""} ${entry.new_line ?? ""}`;
                const markLabel = marker
                  ? marker[0] === "+" || marker[0] === "−"
                    ? marker[0]
                    : t(marker[0] as MessageKey)
                  : null;
                return (
                  <div key={side} class={cellClass}>
                    <span class="sr-only">{`${lineLabel}: `}</span>
                    <span class="diff-number" aria-hidden="true">
                      {numberText}
                    </span>
                    {markLabel !== null ? (
                      <span class="diff-mark" aria-hidden={entry.group_id == null ? "true" : undefined}>
                        {entry.group_id == null
                          ? markLabel
                          : t("moveGroup", { label: markLabel, group: entry.group_id })}
                      </span>
                    ) : null}
                    <code>
                      <BidiText value={entry.text ?? ""} />
                    </code>
                    {entry.no_newline_at_eof ? <span class="diff-mark">{t("noNewline")}</span> : null}
                  </div>
                );
              })}
            </div>
          );
        })}
      </div>
      <div style={{ height: `${(rows.length - end) * ROW_HEIGHT}px` }} />
    </div>
  );
}
