import type { ComponentChildren } from "preact";
import { t, type MessageKey } from "../messages";

export type MetadataEntry = readonly [MessageKey, ComponentChildren];

export interface MetadataGridProps {
  entries: readonly MetadataEntry[];
}

export function MetadataGrid({ entries }: MetadataGridProps) {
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
