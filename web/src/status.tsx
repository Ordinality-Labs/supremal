import type { ComponentChildren } from "preact";
import { BdiText, plainText } from "./bidi";
import { type MessageKey, renderMessage, t } from "./messages";
import type { StatusBearing, Tone } from "./types";

export type VerdictTuple = readonly [labelKey: MessageKey, glyph: string, tone: Tone];

const UNKNOWN_VERDICT: VerdictTuple = ["unknown", "?", "neutral"];

const VERDICTS = new Map<string, VerdictTuple>([
  ["working", ["working", "✓", "positive"]],
  ["broken", ["broken", "×", "negative"]],
  ["unknown", UNKNOWN_VERDICT],
  ["pass", ["pass", "✓", "positive"]],
  ["fail", ["fail", "×", "negative"]],
  ["not_evaluated", ["notEvaluated", "–", "neutral"]],
]);

export function verdictInfo(value: string | null | undefined): VerdictTuple {
  if (!value) return UNKNOWN_VERDICT;
  return VERDICTS.get(value) ?? UNKNOWN_VERDICT;
}

export function StatusLabel({
  labelKey,
  glyph,
  tone,
}: {
  labelKey: MessageKey;
  glyph: string;
  tone: Tone;
}) {
  return (
    <span class={`status state-${tone}`}>
      <span aria-hidden="true">{glyph}</span> {t(labelKey)}
    </span>
  );
}

export function SectionHeading({
  idKey,
  className,
}: {
  idKey: MessageKey;
  className?: string;
}) {
  return (
    <h2 id={`${idKey}-heading`} tabIndex={-1} class={className || undefined}>
      {t(idKey)}
    </h2>
  );
}

export function FieldList({
  entries,
}: {
  entries: ReadonlyArray<readonly [MessageKey, ComponentChildren]>;
}) {
  return (
    <dl class="fields">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{t(key)}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

export function batchRanLabel(value: boolean | null | undefined): string {
  return t(value === true ? "yes" : value === false ? "no" : "unknown");
}

export interface ViewStatusInfo {
  labelKey: MessageKey;
  glyph: string;
  tone: Tone;
  detailText: string;
  detailNode: ComponentChildren;
  retry: boolean;
}

export interface ViewStatusOptions {
  offline?: boolean;
  loading?: boolean;
}

export function getViewStatus(
  data: StatusBearing | null | undefined,
  { offline = false, loading = false }: ViewStatusOptions = {},
): ViewStatusInfo | null {
  if (offline || data?.data_status === "offline") {
    const lastKnown = Boolean(data && data.data_status !== "empty");
    const detail = t(lastKnown ? "offlineCached" : "offlineEmpty");
    return {
      labelKey: "offline",
      glyph: "×",
      tone: "negative",
      detailText: detail,
      detailNode: detail,
      retry: true,
    };
  }
  if (loading && !data) {
    const detail = t("reading");
    return {
      labelKey: "loading",
      glyph: "…",
      tone: "neutral",
      detailText: detail,
      detailNode: detail,
      retry: false,
    };
  }
  if (data?.data_status === "empty") {
    const detail = t("emptyObservations");
    return {
      labelKey: "noObservations",
      glyph: "○",
      tone: "neutral",
      detailText: detail,
      detailNode: detail,
      retry: false,
    };
  }
  if (data?.data_status === "partial") {
    const sources = data.missing_sources ?? [];
    if (sources.length > 0) {
      const textSources = sources.map(plainText).join(", ");
      const nodeSources: ComponentChildren[] = [];
      sources.forEach((source, index) => {
        if (index > 0) nodeSources.push(", ");
        nodeSources.push(<BdiText key={index} value={source} />);
      });
      return {
        labelKey: "partial",
        glyph: "!",
        tone: "caution",
        detailText: t("missingSources", { sources: textSources }),
        detailNode: renderMessage("missingSources", { sources: nodeSources }),
        retry: false,
      };
    }
    const detail = t("unknownSources");
    return {
      labelKey: "partial",
      glyph: "!",
      tone: "caution",
      detailText: detail,
      detailNode: detail,
      retry: false,
    };
  }
  return null;
}

export function StatusBanner({
  data,
  offline = false,
  loading = false,
  onRetry,
}: {
  data: StatusBearing | null | undefined;
  offline?: boolean;
  loading?: boolean;
  onRetry?: () => void;
}) {
  const status = getViewStatus(data, { offline, loading });
  if (!status) return null;
  return (
    <div class={`notice state-${status.tone}`}>
      <StatusLabel
        labelKey={status.labelKey}
        glyph={status.glyph}
        tone={status.tone}
      />
      <p>{status.detailNode}</p>
      {status.retry ? (
        <button type="button" class="retry" onClick={onRetry}>
          {t("retry")}
        </button>
      ) : null}
    </div>
  );
}
