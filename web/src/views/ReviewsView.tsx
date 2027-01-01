import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { BidiText, MessageText, plainText } from "../components/BidiText";
import { Button } from "../components/Button";
import { Card } from "../components/Card";
import { buildReviewRows, DiffViewer, type DiffMode } from "../components/DiffViewer";
import { t } from "../messages";
import type { DiffFile, DiffImageBlob, ReviewComment, ReviewDiffData } from "../types";

const RASTER_MIMES = new Set([
  "image/png",
  "image/jpeg",
  "image/gif",
  "image/webp",
  "image/bmp",
  "image/avif",
]);

function isSafeRasterBlob(blob: DiffImageBlob): boolean {
  return (
    !blob.truncated &&
    RASTER_MIMES.has(blob.mime) &&
    typeof blob.data_base64 === "string" &&
    blob.data_base64.length > 0 &&
    blob.data_base64.length % 4 === 0 &&
    !/[^A-Za-z0-9+/=]/.test(blob.data_base64)
  );
}

function BinaryFallback({ bytes }: { bytes: number | undefined }) {
  const safeBytes = typeof bytes === "number" && Number.isSafeInteger(bytes) && bytes >= 0 ? bytes : 0;
  return <p class="muted">{t("binaryPreview", { bytes: safeBytes })}</p>;
}

function ReviewImage({ label, blob, bytes }: { label: string; blob: DiffImageBlob; bytes: number | undefined }) {
  if (!isSafeRasterBlob(blob)) {
    return <BinaryFallback bytes={blob.byte_size ?? bytes} />;
  }
  return (
    <figure class="review-image">
      <img alt={label} src={`data:${blob.mime};base64,${blob.data_base64}`} />
      <figcaption>{label}</figcaption>
    </figure>
  );
}

function ReviewCommentBody({ comment }: { comment: ReviewComment }) {
  return (
    <MessageText
      messageKey="reviewComment"
      params={{ author: comment.author ?? t("reviewer"), body: comment.body ?? "" }}
    />
  );
}

export interface ReviewsViewProps {
  diff: ReviewDiffData | null | undefined;
}

export function ReviewsView({ diff }: ReviewsViewProps) {
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [mode, setMode] = useState<DiffMode>("unified");
  const [expandedFiles, setExpandedFiles] = useState<ReadonlySet<DiffFile>>(() => new Set());
  const toggleButtonRef = useRef<HTMLButtonElement>(null);
  const prevDiffRef = useRef<ReviewDiffData | null | undefined>(diff);

  useEffect(() => {
    if (prevDiffRef.current !== diff) {
      const hadDiff = prevDiffRef.current != null;
      prevDiffRef.current = diff;
      if (hadDiff) {
        setSelectedIndex(0);
        setMode("unified");
        setExpandedFiles(new Set());
      }
    }
  }, [diff]);

  const files = useMemo(
    () => (Array.isArray(diff?.files) ? diff.files.filter((file): file is DiffFile => typeof file?.path === "string") : []),
    [diff],
  );

  const { currentComments, outdatedComments } = useMemo(() => {
    const byFile = new Map<string, Map<string, ReviewComment[]>>();
    const outdated: ReviewComment[] = [];
    const list = Array.isArray(diff?.comments) ? diff.comments : [];
    for (const comment of list) {
      const placement = comment?.placement;
      if (placement?.kind === "outdated") {
        outdated.push(comment);
      } else if (placement?.kind === "current") {
        let byLine = byFile.get(placement.path);
        if (!byLine) {
          byLine = new Map();
          byFile.set(placement.path, byLine);
        }
        const key = `${placement.side}:${placement.line}`;
        let bucket = byLine.get(key);
        if (!bucket) {
          bucket = [];
          byLine.set(key, bucket);
        }
        bucket.push(comment);
      }
    }
    return { currentComments: byFile, outdatedComments: outdated };
  }, [diff]);

  const currentFile = files[selectedIndex] ?? files[0];
  const rows = useMemo(() => {
    if (!currentFile || currentFile.file_kind === "binary" || currentFile.file_kind === "image") {
      return [];
    }
    if (currentFile.collapsed_by_default && !expandedFiles.has(currentFile)) {
      return [];
    }
    return buildReviewRows(currentFile, mode, currentComments.get(currentFile.path));
  }, [currentFile, mode, currentComments, expandedFiles]);

  if (!diff) {
    return <p class="muted">{t("noReviewDiff")}</p>;
  }

  const sinceReview = Boolean(diff.trunk_changes_removed || diff.compared_against_rev);

  const outdatedCard =
    outdatedComments.length > 0 ? (
      <Card labelledBy="outdatedComments-heading">
        <h2 id="outdatedComments-heading" tabIndex={-1}>
          {t("outdatedComments")}
        </h2>
        {outdatedComments.map((comment, index) => {
          const placement = comment.placement;
          const isOutdated = placement?.kind === "outdated";
          return (
            <div key={index}>
              {isOutdated ? (
                <p class="meta">
                  <MessageText
                    messageKey="outdatedLocation"
                    params={{
                      revision: placement.original_revision ?? "",
                      path: placement.original_path ?? "",
                      line: placement.original_line ?? "",
                      reason: placement.reason ?? "",
                    }}
                  />
                </p>
              ) : null}
              <p class="review-comment">
                <ReviewCommentBody comment={comment} />
              </p>
            </div>
          );
        })}
      </Card>
    ) : null;

  if (files.length === 0 || !currentFile) {
    return (
      <>
        <p class="review-revisions">
          <MessageText messageKey="revisions" params={{ base: diff.base_rev, head: diff.head_rev }} />
        </p>
        {sinceReview ? (
          <p class="review-badge">
            {t(diff.trunk_changes_removed ? "sinceReviewWithoutTrunk" : "sinceReview")}
          </p>
        ) : null}
        <p class="muted">{t(sinceReview ? "noChangesSinceReview" : "noChangedFiles")}</p>
        {outdatedCard}
      </>
    );
  }

  const isExpanded = expandedFiles.has(currentFile);
  const imageSides: readonly [string, DiffImageBlob][] =
    currentFile.file_kind === "image"
      ? (
          [
            [t("beforeImage"), currentFile.image_old],
            [t("afterImage"), currentFile.image_new],
          ] as const
        ).filter((pair): pair is [string, DiffImageBlob] => pair[1] != null)
      : [];

  function toggleExpanded() {
    setExpandedFiles((prev) => {
      const next = new Set(prev);
      if (next.has(currentFile)) next.delete(currentFile);
      else next.add(currentFile);
      return next;
    });
    queueMicrotask(() => toggleButtonRef.current?.focus());
  }

  return (
    <>
      <p class="review-revisions">
        <MessageText messageKey="revisions" params={{ base: diff.base_rev, head: diff.head_rev }} />
      </p>
      {sinceReview ? (
        <p class="review-badge">
          {t(diff.trunk_changes_removed ? "sinceReviewWithoutTrunk" : "sinceReview")}
        </p>
      ) : null}

      <div class="review-controls">
        <div class="review-controls" role="group" aria-label={t("diffMode")}>
          <Button pressed={mode === "unified"} onClick={() => setMode("unified")}>
            {t("unified")}
          </Button>
          <Button pressed={mode === "split"} onClick={() => setMode("split")}>
            {t("split")}
          </Button>
        </div>
        <label>
          {t("fileLabel")}
          <select
            aria-label={t("fileLabel").trim()}
            value={String(selectedIndex)}
            onChange={(event) => setSelectedIndex(Number((event.currentTarget as HTMLSelectElement).value))}
          >
            {files.map((file, index) => (
              <option key={`${file.path}-${index}`} dir="auto" value={String(index)}>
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

      <Card className="review-file" labelledBy="reviewFile-heading">
        <h2 id="reviewFile-heading" tabIndex={-1} class="review-path">
          {currentFile.old_path ? (
            <MessageText
              messageKey="renamedPath"
              params={{
                old: currentFile.old_path,
                path: currentFile.path,
                similarity: currentFile.similarity ?? 0,
              }}
            />
          ) : (
            <BidiText value={currentFile.path} />
          )}
        </h2>

        {currentFile.collapsed_by_default ? (
          <>
            <p class="review-badge">
              <MessageText
                messageKey="derived"
                params={{ rule: currentFile.derived_rule ?? t("configuredRule") }}
              />
            </p>
            <Button buttonRef={toggleButtonRef} expanded={isExpanded} onClick={toggleExpanded}>
              {t(isExpanded ? "collapse" : "expand")}
            </Button>
          </>
        ) : null}

        {!currentFile.collapsed_by_default || isExpanded ? (
          <>
            {currentFile.truncated && currentFile.truncation_reason ? (
              <p class="muted">
                <BidiText value={currentFile.truncation_reason} />
              </p>
            ) : null}

            {currentFile.file_kind === "binary" ? (
              <BinaryFallback bytes={currentFile.byte_size} />
            ) : currentFile.file_kind === "image" ? (
              imageSides.length > 0 ? (
                imageSides.map(([label, blob]) => (
                  <ReviewImage key={label} label={label} blob={blob} bytes={currentFile.byte_size} />
                ))
              ) : (
                <BinaryFallback bytes={currentFile.byte_size} />
              )
            ) : (
              <>
                <p>
                  {t("diffSummary", {
                    additions: currentFile.additions ?? 0,
                    deletions: currentFile.deletions ?? 0,
                  })}
                </p>
                {rows.length > 0 ? (
                  <DiffViewer rows={rows} mode={mode} resetKey={`${selectedIndex}:${mode}`} />
                ) : (
                  <p class="muted">{t("noTextChanges")}</p>
                )}
              </>
            )}
          </>
        ) : null}
      </Card>

      {outdatedCard}
    </>
  );
}
