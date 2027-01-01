import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { t } from "../messages";
import { filterCommands } from "../routing";
import type { CommandItem } from "../types";

export interface CommandPaletteProps {
  open: boolean;
  commands: readonly CommandItem[];
  shortcutsEnabled: boolean;
  onToggleShortcuts: (enabled: boolean) => void;
  onClose: () => void;
  onExecute: (command: CommandItem) => void;
}

export function CommandPalette({
  open,
  commands,
  shortcutsEnabled,
  onToggleShortcuts,
  onClose,
  onExecute,
}: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const shortcutsRef = useRef<HTMLInputElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);

  const results = useMemo(
    () => filterCommands(commands, query),
    [commands, query],
  );

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      setQuery("");
      setSelected(0);
      if (!dialog.open) dialog.showModal?.();
      searchRef.current?.focus();
    } else if (dialog.open) {
      dialog.close?.();
    }
  }, [open]);

  useEffect(() => {
    setSelected(results.length > 0 ? 0 : -1);
    if (listRef.current) listRef.current.scrollTop = 0;
  }, [query, results.length]);

  const activeIndex =
    results.length === 0 ? -1 : Math.max(0, Math.min(selected, results.length - 1));
  const activeOptionId =
    open && activeIndex >= 0 ? `command-option-${activeIndex}` : undefined;

  const matchesMessage = !open
    ? ""
    : results.length === 0
      ? t("noMatches")
      : results.length === 1
        ? t("oneMatch")
        : t("matches", { count: results.length });

  const selectAndScroll = (index: number) => {
    setSelected(index);
    const option = listRef.current?.children[index] as HTMLElement | undefined;
    option?.scrollIntoView?.({ block: "nearest" });
  };

  const handleKeyDown = (event: KeyboardEvent) => {
    if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey) {
      return;
    }
    if (event.key === "Tab") {
      event.preventDefault();
      const focusOrder = [
        searchRef.current,
        shortcutsRef.current,
        closeRef.current,
      ].filter((el): el is HTMLInputElement | HTMLButtonElement => el != null);
      if (focusOrder.length === 0) return;
      const currentIndex = focusOrder.indexOf(
        document.activeElement as HTMLInputElement | HTMLButtonElement,
      );
      const nextIndex =
        currentIndex < 0
          ? 0
          : (currentIndex + (event.shiftKey ? -1 : 1) + focusOrder.length) %
            focusOrder.length;
      focusOrder[nextIndex]?.focus();
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.target === searchRef.current && results.length > 0) {
      if (event.shiftKey && (event.key === "Home" || event.key === "End")) {
        return;
      }
      const count = results.length;
      const nextMap: Record<string, number> = {
        ArrowDown: (activeIndex + 1) % count,
        ArrowUp: (activeIndex + count - 1) % count,
        Home: 0,
        End: count - 1,
      };
      if (Object.hasOwn(nextMap, event.key)) {
        event.preventDefault();
        const nextIdx = nextMap[event.key];
        if (nextIdx !== undefined) selectAndScroll(nextIdx);
      } else if (event.key === "Enter") {
        event.preventDefault();
        const command = results[activeIndex];
        if (command) onExecute(command);
      }
    }
  };

  return (
    <dialog
      ref={dialogRef}
      id="command-palette"
      role="dialog"
      aria-modal="true"
      aria-labelledby="command-title"
      onCancel={event => {
        event.preventDefault();
        onClose();
      }}
      onKeyDown={handleKeyDown}
    >
      <h2 id="command-title">{t("commands")}</h2>
      <label htmlFor="command-search">{t("searchCommands")}</label>
      <input
        ref={searchRef}
        id="command-search"
        type="text"
        role="combobox"
        aria-expanded="true"
        aria-controls="command-options"
        aria-autocomplete="list"
        aria-activedescendant={activeOptionId}
        autoComplete="off"
        value={query}
        onInput={event => {
          const target = event.currentTarget as HTMLInputElement;
          setQuery(target.value);
        }}
      />
      <p
        id="command-matches"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {matchesMessage}
      </p>
      <ul
        ref={listRef}
        id="command-options"
        role="listbox"
        aria-label={t("matchingCommands")}
      >
        {open
          ? results.map((command, index) => (
              <li
                key={command.label}
                id={`command-option-${index}`}
                role="option"
                aria-selected={index === activeIndex ? "true" : "false"}
                onClick={() => onExecute(command)}
              >
                {command.label}
              </li>
            ))
          : null}
      </ul>
      <label>
        <input
          ref={shortcutsRef}
          id="character-shortcuts"
          type="checkbox"
          checked={shortcutsEnabled}
          onChange={event => {
            const target = event.currentTarget as HTMLInputElement;
            onToggleShortcuts(target.checked);
          }}
        />{" "}
        <span>{t("enableCharacterShortcuts")}</span>
      </label>
      <button
        ref={closeRef}
        type="button"
        id="command-close"
        onClick={onClose}
      >
        {t("close")}
      </button>
    </dialog>
  );
}
