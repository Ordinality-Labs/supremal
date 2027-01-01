import type { ComponentChildren } from "preact";
import { t, type MessageKey } from "../messages";
import type { StatusTone } from "../types";
import { BidiText } from "./BidiText";

export interface StatusDescriptor {
  key: MessageKey;
  glyph: string;
  tone: StatusTone;
}

const VERDICTS = new Map<string, StatusDescriptor>([
  ["working", { key: "working", glyph: "✓", tone: "positive" }],
  ["broken", { key: "broken", glyph: "×", tone: "negative" }],
  ["unknown", { key: "unknown", glyph: "?", tone: "neutral" }],
  ["pass", { key: "pass", glyph: "✓", tone: "positive" }],
  ["fail", { key: "fail", glyph: "×", tone: "negative" }],
  ["not_evaluated", { key: "notEvaluated", glyph: "–", tone: "neutral" }],
]);

const UNKNOWN_VERDICT: StatusDescriptor = { key: "unknown", glyph: "?", tone: "neutral" };

export function verdictDescriptor(value: string | null | undefined): StatusDescriptor {
  if (!value) return UNKNOWN_VERDICT;
  return VERDICTS.get(value) ?? UNKNOWN_VERDICT;
}

export function breakageStatusTone(status: string | null | undefined): { glyph: string; tone: StatusTone } {
  const normalized = String(status ?? "").trim().toLowerCase();
  if (normalized === "resolved" || normalized === "repaired" || normalized === "closed" || normalized === "fixed") {
    return { glyph: "✓", tone: "positive" };
  }
  if (normalized === "open" || normalized === "broken" || normalized === "active" || normalized === "failed") {
    return { glyph: "×", tone: "negative" };
  }
  if (normalized === "investigating" || normalized === "mitigated" || normalized === "pending" || normalized === "in_progress") {
    return { glyph: "!", tone: "caution" };
  }
  return { glyph: "○", tone: "neutral" };
}

export interface StatusBadgeProps {
  label?: ComponentChildren;
  messageKey?: MessageKey;
  glyph: string;
  tone: StatusTone;
}

export function StatusBadge({ label, messageKey, glyph, tone }: StatusBadgeProps) {
  const text = label !== undefined ? label : messageKey ? t(messageKey) : "";
  return (
    <span class={`status state-${tone}`}>
      <span aria-hidden="true">{glyph}</span> {text}
    </span>
  );
}

export function BreakageStatusBadge({ status }: { status: string | null | undefined }) {
  const { glyph, tone } = breakageStatusTone(status);
  return <StatusBadge glyph={glyph} tone={tone} label={<BidiText value={status} />} />;
}
