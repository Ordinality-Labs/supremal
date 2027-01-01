import type { MessageKey } from "./messages";
import type { CommandItem, ViewKey } from "./types";

export const VIEWS: readonly ViewKey[] = [
  "landing",
  "trunk",
  "reviews",
  "repositories",
];

export const SECTIONS: Record<ViewKey, readonly MessageKey[]> = {
  landing: ["trunkState", "openIncident", "changes"],
  trunk: ["verdicts", "breakages", "exposure"],
  reviews: ["reviewFile", "outdatedComments"],
  repositories: [],
};

export type ShortcutAction = ViewKey | "palette" | "refresh" | "utc";

export interface ShortcutEventLike {
  defaultPrevented: boolean;
  isComposing?: boolean;
  altKey: boolean;
  shiftKey: boolean;
  ctrlKey: boolean;
  metaKey: boolean;
  key: string;
  target: EventTarget | null;
}

interface EditableTarget {
  isContentEditable?: boolean;
  closest?: (selector: string) => Element | null;
}

export function parseViewHash(hash: string): ViewKey | null {
  for (const view of VIEWS) {
    if (hash === `#/${view}`) return view;
  }
  return null;
}

export function viewHash(view: ViewKey): string {
  return `#/${view}`;
}

export function globalShortcut(event: ShortcutEventLike): ShortcutAction | undefined {
  if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey) {
    return undefined;
  }
  const key = event.key.toLowerCase();
  if (key === "k" && event.ctrlKey !== event.metaKey) return "palette";
  const target = event.target as EditableTarget | null;
  if (
    event.ctrlKey ||
    event.metaKey ||
    target?.isContentEditable ||
    target?.closest?.("input, textarea, select, [contenteditable]:not([contenteditable='false'])")
  ) {
    return undefined;
  }
  const mapping: Record<string, ShortcutAction> = {
    "1": "landing",
    "2": "trunk",
    "3": "reviews",
    "4": "repositories",
    r: "refresh",
    u: "utc",
  };
  return mapping[key];
}

export function filterCommands(commands: readonly CommandItem[], value: string): CommandItem[] {
  const terms = value.toLocaleLowerCase().trim().split(/\s+/);
  return commands.filter(command =>
    terms.every(term => command.label.toLocaleLowerCase().includes(term)),
  );
}
