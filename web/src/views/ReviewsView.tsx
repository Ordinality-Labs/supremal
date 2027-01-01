import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { BdiText, plainText } from "../bidi";
import { type MessageKey, renderMessage, t } from "../messages";
import type {
  ReviewComment,
  ReviewDiffData,
  ReviewDiffFile,
  ReviewDiffLine,
  ReviewImageBlob,
} from "../types";

export const ROW_HEIGHT = 28;
export const WINDOW_SIZE = 120;
export const OVERSCAN = 12;

const RASTER_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/bmp",
  "image/avif",
]);

const LINE_LABELS = new Map<string, readonly [signOrKey: string, labelKey: MessageKey]>([
  ["added", ["+", "addedLine"]],
  ["removed", ["−", "removedLine"]],
  ["moved_from", ["movedFrom", "movedFromLine"]],
  ["moved_to", ["movedTo", "movedToLine"]],
]);

type DiffMode = "unified" | "split";

type VirtualRow =
  | { kind: "header"; header: string }
  | { kind: "comment"; comment: ReviewComment; anchor: string }
  | { kind: "lines"; pair: readonly (ReviewDiffLine | null | undefined)[] };

function safeList<T>(value: readonly T[] | null | undefined): readonly T[] {
  return Array.isArray(value) ? value : [];
}

function splitRows(
  lines: readonly ReviewDiffLine[],
): Array<readonly [ReviewDiffLine | undefined, ReviewDiffLine | undefined]> {
  const rows: Array<
    readonly [ReviewDiffLine | undefined, ReviewDiffLine | undefined]
  > = [];
  let left: ReviewDiffLine[] = [];
  let right: ReviewDiffLine[] = [];
  const flush = () => {
    const count = Math.max(left.length, right.length);
    for (let i = 0; i < count; i++) rows.push([left[i], right[i]]);
    left = [];
    right = [];
  };
  for (const line of lines) {
    if (line?.kind === "removed" || line?.kind === "moved_from") left.push(line);
    else if (line?.kind === "added" || line?.kind === "moved_to") right.push(line);
    else {
      flush();
      rows.push([line, line]);
    }
  }
  flush();
  return rows;
}

function buildReviewRows(
  file: ReviewDiffFile,
  mode: DiffMode,
  commentsByLine: Map<string, ReviewComment[]> | undefined,
): VirtualRow[] {
  const rows: VirtualRow[] = [];
  const added = new Set<string>();
  for (const hunk of safeList(file.hunks)) {
    if (!hunk) continue;
    rows.push({ kind: "header", header: hunk.header ?? "" });
    const lines = safeList(hunk.lines);
    const pairs: ReadonlyArray<readonly (ReviewDiffLine | null | undefined)[]> =
      mode === "split"
        ? Array.isArray(hunk.rows)
          ? hunk.rows.map(row => [row?.left, row?.right])
          : splitRows(lines)
        : (Array.isArray(hunk.lines)
            ? lines
            : safeList(hunk.rows).flatMap(row => {
                if (row?.left?.kind === "context") return [row.left];
                return [row?.left, row?.right].filter(
                  (entry): entry is ReviewDiffLine => Boolean(entry),
                );
              })
          ).map(line => [line]);

    for (const pair of pairs) {
      rows.push({ kind: "lines", pair });
      if (!commentsByLine?.size) continue;
      const [left, right] = pair;
      const anchors: ReadonlyArray<readonly ["old" | "new", number | null | undefined]> = [
        ["old", left?.old_line],
        ["new", (mode === "split" ? right : left)?.new_line],
      ];
      for (const [side, number] of anchors) {
        const key = `${side}:${number}`;
        if (!added.has(key) && commentsByLine.has(key)) {
          added.add(key);
          for (const comment of commentsByLine.get(key) ?? []) {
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

function CommentText({ comment }: { comment: ReviewComment }) {
  return (
    <>
      {renderMessage("reviewComment", {
        author: <BdiText value={comment.author ?? t("reviewer")} />,
        body: <BdiText value={comment.body ?? ""} />,
      })}
    </>
  );
}

function BinaryFallback({ bytes }: { bytes: number | undefined }) {
  const safeBytes =
    typeof bytes === "number" && Number.isSafeInteger(bytes) && bytes >= 0
      ? bytes
      : 0;
  return <p class="muted">{t("binaryPreview", { bytes: safeBytes })}</p>;
}

function ReviewImage({
  label,
  blob,
  bytes,
}: {
  label: string;
  blob: ReviewImageBlob;
  bytes: number | undefined;
}) {
  if (
    blob.truncated ||
    !RASTER_MIMES.has(blob.mime) ||
    typeof blob.data_base64 !== "string" ||
    !blob.data_base64 ||
    blob.data_base64.length % 4 !== 0 ||
    /[^A-Za-z0-9+/=]/.test(blob.data_base64)
  ) {
    return <BinaryFallback bytes={blob.byte_size ?? bytes} />;
  }
  return (
    <figure class="review-image">
      <img alt={label} src={`data:${blob.mime};base64,${blob.data_base64}`} />
      <figcaption>{label}</figcaption>
    </figure>
  );
}

function VirtualDiffScroller({
  rows,
  mode,
}: {
  rows: readonly VirtualRow[];
  mode: DiffMode;
}) {
  const scrollerRef = useRef<HTMLDivElement>(null);
  const [start, setStart] = useState(0);
  const prevRef = useRef<{ rows: readonly VirtualRow[]; mode: DiffMode }>({
    rows,
    mode,
  });

  useEffect(() => {
    if (prevRef.current.rows === rows && prevRef.current.mode === mode) return;
    prevRef.current = { rows, mode };
    setStart(0);
    if (scrollerRef.current) {
      scrollerRef.current.scrollTop = 0;
    }
  }, [rows, mode]);

  const handleScroll = () => {
    const scroller = scrollerRef.current;
    if (!scroller) return;
    const next = Math.max(
      0,
      Math.min(rows.length - 1, Math.floor(scroller.scrollTop / ROW_HEIGHT) - OVERSCAN),
    );
    setStart(previous => (previous === next ? previous : next));
  };

  const end = Math.min(rows.length, start + WINDOW_SIZE);
  const visible = rows.slice(start, end);

  return (
    <div
      ref={scrollerRef}
      class="diff-scroll"
      tabIndex={0}
      role="region"
      aria-label={t("diffRows")}
      onScroll={handleScroll}
    >
      <div style={{ height: `${start * ROW_HEIGHT}px` }} />
      <div class={mode === "split" ? "diff-split" : undefined}>
        {visible.map((row, offset) => {
          const rowIndex = start + offset;
          if (row.kind === "header") {
            return (
              <h3 key={rowIndex} class="diff-row diff-heading">
                <BdiText value={row.header} />
              </h3>
            );
          }
          if (row.kind === "comment") {
            return (
              <div key={rowIndex} class="diff-row review-comment">
                {renderMessage("anchoredComment", {
                  anchor: <BdiText value={row.anchor} />,
                  comment: <CommentText comment={row.comment} />,
                })}
              </div>
            );
          }
          return (
            <div key={rowIndex} class="diff-row diff-lines">
              {row.pair.map((entry, side) => {
                const marker = entry ? LINE_LABELS.get(entry.kind) : undefined;
                const cellClass =
                  entry && marker ? `diff-cell diff-${entry.kind}` : "diff-cell";
                if (!entry) {
                  return <div key={side} class={cellClass} aria-hidden="true" />;
                }
                const lineNumber =
                  mode === "split" && side === 0
                    ? entry.old_line
                    : (entry.new_line ?? entry.old_line);
                const lineLabel =
                  mode === "unified" &&
                  entry.kind === "context" &&
                  entry.old_line != null &&
                  entry.new_line != null
                    ? t("contextBothLines", {
                        old: entry.old_line,
                        new: entry.new_line,
                      })
                    : t(marker?.[1] ?? "contextLine", {
                        number: lineNumber ?? "",
                      });
                const numberText =
                  mode === "split"
                    ? side === 0
                      ? entry.old_line
                      : entry.new_line
                    : `${entry.old_line ?? ""} ${entry.new_line ?? ""}`;
                const markLabel = marker
                  ? marker[0] === "+" || marker[0] === "−"
                    ? marker[0]
                    : t(marker[0] as MessageKey)
                  : null;
                return (
                  <div key={side} class={cellClass}>
                    <span class="sr-only">{lineLabel}: </span>
                    <span class="diff-number" aria-hidden="true">
                      {numberText ?? ""}
                    </span>
                    {markLabel != null ? (
                      <span
                        class="diff-mark"
                        aria-hidden={entry.group_id == null ? "true" : undefined}
                      >
                        {entry.group_id == null
                          ? markLabel
                          : t("moveGroup", {
                              label: markLabel,
                              group: entry.group_id,
                            })}
                      </span>
                    ) : null}
                    <code>
                      <BdiText value={entry.text ?? ""} />
                    </code>
                    {entry.no_newline_at_eof ? (
                      <span class="diff-mark">{t("noNewline")}</span>
                    ) : null}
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

export interface ReviewsViewProps {
  diff: ReviewDiffData | null | undefined;
}

export function ReviewsView({ diff }: ReviewsViewProps) {
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [mode, setMode] = useState<DiffMode>("unified");
  const [expanded, setExpanded] = useState<ReadonlySet<ReviewDiffFile>>(
    () => new Set(),
  );
  const toggleRef = useRef<HTMLButtonElement>(null);
  const prevDiffRef = useRef(diff);

  useEffect(() => {
    if (prevDiffRef.current === diff) return;
    prevDiffRef.current = diff;
    setSelectedIndex(0);
    setMode("unified");
    setExpanded(new Set());
  }, [diff]);

  const files = useMemo(
    () =>
      safeList(diff?.files).filter(
        (file): file is ReviewDiffFile => typeof file?.path === "string",
      ),
    [diff],
  );

  const { currentComments, outdatedComments } = useMemo(() => {
    const current = new Map<string, Map<string, ReviewComment[]>>();
    const outdated: ReviewComment[] = [];
    for (const comment of safeList(diff?.comments)) {
      const placement = comment?.placement;
      if (placement?.kind === "outdated") {
        outdated.push(comment);
      } else if (placement?.kind === "current") {
        const byLine =
          current.get(placement.path) ?? new Map<string, ReviewComment[]>();
        const key = `${placement.side}:${placement.line}`;
        const bucket = byLine.get(key) ?? [];
        bucket.push(comment);
        byLine.set(key, bucket);
        current.set(placement.path, byLine);
      }
    }
    return { currentComments: current, outdatedComments: outdated };
  }, [diff]);

  const activeFile = files[selectedIndex] ?? files[0];
  const isExpanded = activeFile ? expanded.has(activeFile) : false;

  const rows = useMemo(() => {
    if (
      !activeFile ||
      (activeFile.collapsed_by_default && !isExpanded) ||
      activeFile.file_kind === "binary" ||
      activeFile.file_kind === "image"
    ) {
      return [];
    }
    return buildReviewRows(activeFile, mode, currentComments.get(activeFile.path));
  }, [activeFile, isExpanded, mode, currentComments]);

  if (!diff) {
    return <p class="muted">{t("noReviewDiff")}</p>;
  }

  const sinceReview = Boolean(
    diff.trunk_changes_removed || diff.compared_against_rev,
  );

  const outdatedSection =
    outdatedComments.length > 0 ? (
      <section class="card" aria-labelledby="outdatedComments-heading">
        <h2 id="outdatedComments-heading" tabIndex={-1}>
          {t("outdatedComments")}
        </h2>
        {outdatedComments.map((comment, index) => {
          const placement =
            comment.placement?.kind === "outdated" ? comment.placement : null;
          return (
            <div key={index}>
              <p class="meta">
                {renderMessage("outdatedLocation", {
                  revision: <BdiText value={placement?.original_revision ?? ""} />,
                  path: <BdiText value={placement?.original_path ?? ""} />,
                  line: <BdiText value={placement?.original_line ?? ""} />,
                  reason: <BdiText value={placement?.reason ?? ""} />,
                })}
              </p>
              <p class="review-comment">
                <CommentText comment={comment} />
              </p>
            </div>
          );
        })}
      </section>
    ) : null;

  const handleToggleDerived = () => {
    if (!activeFile) return;
    setExpanded(previous => {
      const next = new Set(previous);
      if (next.has(activeFile)) next.delete(activeFile);
      else next.add(activeFile);
      return next;
    });
    toggleRef.current?.focus();
  };

  return (
    <>
      <p class="review-revisions">
        {renderMessage("revisions", {
          base: <BdiText value={diff.base_rev} />,
          head: <BdiText value={diff.head_rev} />,
        })}
      </p>
      {sinceReview ? (
        <p class="review-badge">
          {t(
            diff.trunk_changes_removed
              ? "sinceReviewWithoutTrunk"
              : "sinceReview",
          )}
        </p>
      ) : null}

      {files.length === 0 ? (
        <>
          <p class="muted">
            {t(sinceReview ? "noChangesSinceReview" : "noChangedFiles")}
          </p>
          {outdatedSection}
        </>
      ) : (
        <>
          <div class="review-controls">
            <div
              class="review-controls"
              role="group"
              aria-label={t("diffMode")}
            >
              <button
                type="button"
                aria-pressed={mode === "unified" ? "true" : "false"}
                onClick={() => setMode("unified")}
              >
                {t("unified")}
              </button>
              <button
                type="button"
                aria-pressed={mode === "split" ? "true" : "false"}
                onClick={() => setMode("split")}
              >
                {t("split")}
              </button>
            </div>
            <label>
              {t("fileLabel")}
              <select
                aria-label={t("fileLabel").trim()}
                value={String(selectedIndex)}
                onChange={event => {
                  const target = event.currentTarget as HTMLSelectElement;
                  setSelectedIndex(Number(target.value));
                }}
              >
                {files.map((file, index) => (
                  <option key={index} dir="auto" value={String(index)}>
                    {file.old_path
                      ? t("renamedPath", {
                          old: plainText(file.old_path),
                          path: plainText(file.path),
                          similarity: file.similarity ?? 0,
                        })
                      : plainText(file.path)}
                  </option>
                ))}
              </select>
            </label>
          </div>

          {activeFile ? (
            <section
              class="card review-file"
              aria-labelledby="reviewFile-heading"
            >
              <h2 id="reviewFile-heading" tabIndex={-1} class="review-path">
                {activeFile.old_path ? (
                  renderMessage("renamedPath", {
                    old: <BdiText value={activeFile.old_path} />,
                    path: <BdiText value={activeFile.path} />,
                    similarity: <BdiText value={activeFile.similarity ?? 0} />,
                  })
                ) : (
                  <BdiText value={activeFile.path} />
                )}
              </h2>

              {activeFile.collapsed_by_default ? (
                <>
                  <p class="review-badge">
                    {renderMessage("derived", {
                      rule: (
                        <BdiText
                          value={activeFile.derived_rule ?? t("configuredRule")}
                        />
                      ),
                    })}
                  </p>
                  <button
                    ref={toggleRef}
                    type="button"
                    aria-expanded={isExpanded ? "true" : "false"}
                    onClick={handleToggleDerived}
                  >
                    {t(isExpanded ? "collapse" : "expand")}
                  </button>
                </>
              ) : null}

              {!activeFile.collapsed_by_default || isExpanded ? (
                <>
                  {activeFile.truncated && activeFile.truncation_reason ? (
                    <p class="muted">
                      <BdiText value={activeFile.truncation_reason} />
                    </p>
                  ) : null}

                  {activeFile.file_kind === "binary" ? (
                    <BinaryFallback bytes={activeFile.byte_size} />
                  ) : activeFile.file_kind === "image" ? (
                    (() => {
                      const sides: Array<readonly [string, ReviewImageBlob]> = [];
                      if (activeFile.image_old != null) {
                        sides.push([t("beforeImage"), activeFile.image_old]);
                      }
                      if (activeFile.image_new != null) {
                        sides.push([t("afterImage"), activeFile.image_new]);
                      }
                      if (sides.length === 0) {
                        return <BinaryFallback bytes={activeFile.byte_size} />;
                      }
                      return sides.map(([label, blob]) => (
                        <ReviewImage
                          key={label}
                          label={label}
                          blob={blob}
                          bytes={activeFile.byte_size}
                        />
                      ));
                    })()
                  ) : (
                    <>
                      <p>
                        {t("diffSummary", {
                          additions: activeFile.additions ?? 0,
                          deletions: activeFile.deletions ?? 0,
                        })}
                      </p>
                      {rows.length > 0 ? (
                        <VirtualDiffScroller rows={rows} mode={mode} />
                      ) : (
                        <p class="muted">{t("noTextChanges")}</p>
                      )}
                    </>
                  )}
                </>
              ) : null}
            </section>
          ) : null}

          {outdatedSection}
        </>
      )}
    </>
  );
}
