import type { ComponentChildren } from "preact";
import { splitMessage, t, type MessageKey } from "../messages";

export const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
const BIDI_PARTS = new RegExp(`(${BIDI.source})`);

const BIDI_NAMES: Record<string, string> = {
  "061C": "ALM",
  "200E": "LRM",
  "200F": "RLM",
  "202A": "LRE",
  "202B": "RLE",
  "202C": "PDF",
  "202D": "LRO",
  "202E": "RLO",
  "2066": "LRI",
  "2067": "RLI",
  "2068": "FSI",
  "2069": "PDI",
};

export interface BidiInfo {
  point: string;
  name: string;
}

export function bidiInfo(character: string): BidiInfo {
  const hex = character.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0");
  return { point: `U+${hex}`, name: BIDI_NAMES[hex] ?? "BIDI" };
}

export function plainText(value: unknown): string {
  return String(value ?? t("unknown")).replace(BIDI, (character) => `[${t("bidiControl", { ...bidiInfo(character) })}]`);
}

export interface BidiTextProps {
  value: string | number | null | undefined;
}

export function BidiText({ value }: BidiTextProps) {
  const text = String(value ?? t("unknown"));
  const parts = text.split(BIDI_PARTS);
  return (
    <bdi dir="auto">
      {parts.map((part, index) => {
        if (!part) return null;
        if (index % 2 === 0) return part;
        const info = bidiInfo(part);
        const description = t("bidiControl", { ...info });
        return (
          <span key={index} class="bidi-mark" dir="ltr" title={description} aria-label={description}>
            <span aria-hidden="true">{info.point}</span>
            <span class="sr-only">{description}</span>
          </span>
        );
      })}
    </bdi>
  );
}

export interface CodeTextProps {
  value: string | number | null | undefined;
}

export function CodeText({ value }: CodeTextProps) {
  if (value == null) return <>{t("unknown")}</>;
  return (
    <code>
      <BidiText value={value} />
    </code>
  );
}

export interface MessageTextProps {
  messageKey: MessageKey;
  params: Record<string, string | number | null | undefined | (() => ComponentChildren)>;
}

export function MessageText({ messageKey, params }: MessageTextProps) {
  const parts = splitMessage(messageKey);
  return (
    <>
      {parts.map((part, index) => {
        if (index % 2 === 0) {
          return part ? <span key={index}>{part}</span> : null;
        }
        const param = params[part];
        if (typeof param === "function") {
          return <span key={index}>{param()}</span>;
        }
        return <BidiText key={index} value={param} />;
      })}
    </>
  );
}
