import type { ComponentChildren } from "preact";
import { splitMessage, t, type MessageKey } from "../messages";

export const INVISIBLE_CONTROL =
  /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u00AD\u061C\u200B-\u200F\u2028-\u202E\u2060\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]/gu;
const INVISIBLE_CONTROL_PARTS = new RegExp(`(${INVISIBLE_CONTROL.source})`, "u");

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

const CONTROL_NAMES: Record<string, string> = {
  "0000": "NUL",
  "0008": "BS",
  "000B": "VT",
  "000C": "FF",
  "001B": "ESC",
  "007F": "DEL",
  "00AD": "SHY",
  "200B": "ZWSP",
  "200C": "ZWNJ",
  "200D": "ZWJ",
  "2028": "LS",
  "2029": "PS",
  "2060": "WJ",
  FEFF: "BOM",
};

export interface BidiInfo {
  point: string;
  name: string;
  isBidi: boolean;
}

export function bidiInfo(character: string): BidiInfo {
  const codePoint = character.codePointAt(0) ?? 0;
  const hex = codePoint.toString(16).toUpperCase().padStart(4, "0");
  const isBidi = Object.prototype.hasOwnProperty.call(BIDI_NAMES, hex);
  const name = isBidi
    ? BIDI_NAMES[hex]
    : (CONTROL_NAMES[hex] ??
      (codePoint >= 0xe0000 && codePoint <= 0xe007f
        ? "TAG"
        : codePoint <= 0x1f
          ? "C0"
          : codePoint >= 0x80 && codePoint <= 0x9f
            ? "C1"
            : "control"));
  return { point: `U+${hex}`, name, isBidi };
}

export function controlDescription(info: BidiInfo): string {
  return info.isBidi
    ? t("bidiControl", { point: info.point, name: info.name })
    : t("invisibleControl", { point: info.point, name: info.name });
}

export function plainText(value: unknown): string {
  return String(value ?? t("unknown")).replace(
    INVISIBLE_CONTROL,
    (character) => `[${controlDescription(bidiInfo(character))}]`,
  );
}

export interface BidiTextProps {
  value: string | number | null | undefined;
}

export function BidiText({ value }: BidiTextProps) {
  const text = String(value ?? t("unknown"));
  const parts = text.split(INVISIBLE_CONTROL_PARTS);
  return (
    <bdi dir="auto">
      {parts.map((part, index) => {
        if (!part) return null;
        if (index % 2 === 0) return part;
        const info = bidiInfo(part);
        const description = controlDescription(info);
        return (
          <span key={index} class="bidi-mark" dir="ltr" title={description}>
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
