import type { ComponentChildren, Ref } from "preact";
import { t, type MessageKey } from "../messages";
import type { DataStatus, StatusTone } from "../types";
import { BidiText, plainText } from "./BidiText";
import { Button } from "./Button";
import { StatusBadge } from "./StatusBadge";

export interface ViewStatusDescriptor {
  key: MessageKey;
  glyph: string;
  tone: StatusTone;
  detailKey?: MessageKey;
  detailText?: string;
  missingSources?: readonly string[];
  retry: boolean;
}

export interface StatusDataLike {
  data_status?: DataStatus;
  missing_sources?: readonly string[];
}

export function computeViewStatus(
  data: StatusDataLike | null | undefined,
  options: { offline?: boolean; loading?: boolean } = {},
): ViewStatusDescriptor | null {
  const { offline = false, loading = false } = options;
  if (offline || data?.data_status === "offline") {
    const lastKnown = Boolean(data && data.data_status !== "empty");
    return {
      key: "offline",
      glyph: "×",
      tone: "negative",
      detailKey: lastKnown ? "offlineCached" : "offlineEmpty",
      retry: true,
    };
  }
  if (loading && !data) {
    return {
      key: "loading",
      glyph: "…",
      tone: "neutral",
      detailKey: "reading",
      retry: false,
    };
  }
  if (data?.data_status === "empty") {
    return {
      key: "noObservations",
      glyph: "○",
      tone: "neutral",
      detailKey: "emptyObservations",
      retry: false,
    };
  }
  if (data?.data_status === "partial") {
    const sources = data.missing_sources ?? [];
    return {
      key: "partial",
      glyph: "!",
      tone: "caution",
      detailKey: sources.length > 0 ? "missingSources" : "unknownSources",
      missingSources: sources,
      retry: false,
    };
  }
  return null;
}

export function formatViewStatusPlain(status: ViewStatusDescriptor): { label: string; detail: string } {
  const label = t(status.key);
  if (status.detailKey === "missingSources" && status.missingSources?.length) {
    const sources = status.missingSources.map((src) => plainText(src)).join(", ");
    return { label, detail: t("missingSources", { sources }) };
  }
  return { label, detail: status.detailKey ? t(status.detailKey) : (status.detailText ?? "") };
}

export interface NoticeProps {
  as?: "div" | "section";
  tone: StatusTone;
  labelledBy?: string;
  heading?: ComponentChildren;
  badgeKey?: MessageKey;
  badgeGlyph?: string;
  detail?: ComponentChildren;
  onRetry?: () => void;
  retryRef?: Ref<HTMLButtonElement>;
  children?: ComponentChildren;
}

export function Notice({
  as = "div",
  tone,
  labelledBy,
  heading,
  badgeKey,
  badgeGlyph,
  detail,
  onRetry,
  retryRef,
  children,
}: NoticeProps) {
  const body = (
    <>
      {heading}
      {badgeKey && badgeGlyph ? <StatusBadge messageKey={badgeKey} glyph={badgeGlyph} tone={tone} /> : null}
      {detail ? <p>{detail}</p> : null}
      {children}
      {onRetry ? (
        <Button className="retry btn-retry" buttonRef={retryRef} onClick={onRetry}>
          {t("retry")}
        </Button>
      ) : null}
    </>
  );
  if (as === "section") {
    return (
      <section class={`notice state-${tone}`} aria-labelledby={labelledBy}>
        {body}
      </section>
    );
  }
  return <div class={`notice state-${tone}`}>{body}</div>;
}

export interface ViewStatusBannerProps {
  data: StatusDataLike | null | undefined;
  offline?: boolean;
  loading?: boolean;
  onRetry?: () => void;
  retryRef?: Ref<HTMLButtonElement>;
}

export function ViewStatusBanner({ data, offline, loading, onRetry, retryRef }: ViewStatusBannerProps) {
  const status = computeViewStatus(data, { offline, loading });
  if (!status) return null;

  let detail: ComponentChildren;
  if (status.detailKey === "missingSources" && status.missingSources?.length) {
    const [prefix, , suffix] = t("missingSources", { sources: "{sources}" }).split(/\{(\w+)\}/);
    detail = (
      <>
        {prefix}
        {status.missingSources.map((source, index) => (
          <span key={index}>
            {index > 0 ? ", " : null}
            <BidiText value={source} />
          </span>
        ))}
        {suffix}
      </>
    );
  } else {
    detail = status.detailKey ? t(status.detailKey) : status.detailText;
  }

  return (
    <Notice
      tone={status.tone}
      badgeKey={status.key}
      badgeGlyph={status.glyph}
      detail={detail}
      onRetry={status.retry ? onRetry : undefined}
      retryRef={retryRef}
    />
  );
}
