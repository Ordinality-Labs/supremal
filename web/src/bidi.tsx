import { t } from "./messages";

export const BIDI = /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/g;
export const BIDI_PARTS = new RegExp(`(${BIDI.source})`);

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

export type BidiInfo = {
  point: string;
  name: string;
};

export function bidiInfo(character: string): BidiInfo {
  const hex = character.charCodeAt(0).toString(16).toUpperCase().padStart(4, "0");
  return { point: `U+${hex}`, name: BIDI_NAMES[hex] ?? "BIDI" };
}

export function plainText(value: unknown): string {
  return String(value ?? t("unknown")).replace(
    BIDI,
    character => `[${t("bidiControl", bidiInfo(character))}]`,
  );
}

export function BdiText({ value }: { value: unknown }) {
  const raw = String(value ?? t("unknown"));
  const parts = raw.split(BIDI_PARTS);
  return (
    <bdi dir="auto">
      {parts.map((part, index) => {
        if (!part) return null;
        if (index % 2 === 0) return part;
        const info = bidiInfo(part);
        const description = t("bidiControl", info);
        return (
          <span
            key={index}
            class="bidi-mark"
            dir="ltr"
            title={description}
            aria-label={description}
          >
            <span aria-hidden="true">{info.point}</span>
            <span class="sr-only">{description}</span>
          </span>
        );
      })}
    </bdi>
  );
}

export function CodeText({ value }: { value: string | null | undefined }) {
  if (value == null) return <>{t("unknown")}</>;
  return (
    <code>
      <BdiText value={value} />
    </code>
  );
}
