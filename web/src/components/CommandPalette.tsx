import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { t } from "../messages";
import type { CommandItem } from "../types";
import { Button } from "./Button";

export function filterCommands(commands: readonly CommandItem[], value: string): CommandItem[] {
  const terms = value.toLocaleLowerCase().trim().split(/\s+/).filter(Boolean);
  if (terms.length === 0) return [...commands];
  return commands.filter((command) => {
    const label = command.label.toLocaleLowerCase();
    return terms.every((term) => label.includes(term));
  });
}

export interface CommandPaletteProps {
  open: boolean;
  commands: readonly CommandItem[];
  characterShortcuts: boolean;
  onToggleCharacterShortcuts: (enabled: boolean) => void;
  onClose: (restoreFocus: boolean) => void;
}

export function CommandPalette({
  open,
  commands,
  characterShortcuts,
  onToggleCharacterShortcuts,
  onClose,
}: CommandPaletteProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const shortcutsRef = useRef<HTMLInputElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState(0);

  const results = useMemo(() => filterCommands(commands, query), [commands, query]);
  const activeIndex = results.length > 0 ? Math.min(Math.max(selected, 0), results.length - 1) : -1;

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      setQuery("");
      setSelected(0);
      if (!dialog.open) {
        if (typeof dialog.showModal === "function") dialog.showModal();
        else dialog.setAttribute("open", "");
      }
      searchRef.current?.focus();
    } else if (dialog.open) {
      if (typeof dialog.close === "function") dialog.close();
      else dialog.removeAttribute("open");
    }
  }, [open]);

  function scrollOptionIntoView(index: number) {
    const option = listRef.current?.children[index] as HTMLElement | undefined;
    option?.scrollIntoView?.({ block: "nearest" });
  }

  function execute(index: number) {
    const command = results[index];
    if (!command) return;
    onClose(false);
    command.run();
  }

  function handleKeyDown(event: KeyboardEvent) {
    if (event.isComposing || event.altKey || event.ctrlKey || event.metaKey) return;
    const focusables = [searchRef.current, shortcutsRef.current, closeRef.current].filter(
      (el): el is HTMLInputElement | HTMLButtonElement => el !== null,
    );
    if (event.key === "Tab" && focusables.length > 0) {
      event.preventDefault();
      const index = focusables.indexOf(document.activeElement as HTMLInputElement | HTMLButtonElement);
      const next = index < 0 ? 0 : (index + (event.shiftKey ? -1 : 1) + focusables.length) % focusables.length;
      focusables[next]?.focus();
    } else if (event.key === "Escape") {
      event.preventDefault();
      onClose(true);
    } else if (event.target === searchRef.current && results.length > 0) {
      if (event.shiftKey && (event.key === "Home" || event.key === "End")) return;
      const count = results.length;
      if (event.key === "ArrowDown") {
        event.preventDefault();
        const next = (activeIndex + 1) % count;
        setSelected(next);
        scrollOptionIntoView(next);
      } else if (event.key === "ArrowUp") {
        event.preventDefault();
        const next = (activeIndex + count - 1) % count;
        setSelected(next);
        scrollOptionIntoView(next);
      } else if (event.key === "Home") {
        event.preventDefault();
        setSelected(0);
        scrollOptionIntoView(0);
      } else if (event.key === "End") {
        event.preventDefault();
        const next = count - 1;
        setSelected(next);
        scrollOptionIntoView(next);
      } else if (event.key === "Enter") {
        event.preventDefault();
        execute(activeIndex);
      }
    }
  }

  const count = results.length;
  const matchText = open
    ? t(count === 0 ? "noMatches" : count === 1 ? "oneMatch" : "matches", { count })
    : "";

  return (
    <dialog
      ref={dialogRef}
      id="command-palette"
      role="dialog"
      aria-modal="true"
      aria-labelledby="command-title"
      onCancel={(event) => {
        event.preventDefault();
        onClose(true);
      }}
      onKeyDown={handleKeyDown}
    >
      <h2 id="command-title">{t("commands")}</h2>
      <label for="command-search">{t("searchCommands")}</label>
      <input
        ref={searchRef}
        id="command-search"
        type="text"
        role="combobox"
        aria-expanded="true"
        aria-controls="command-options"
        aria-autocomplete="list"
        aria-activedescendant={activeIndex >= 0 ? `command-option-${activeIndex}` : undefined}
        autocomplete="off"
        value={query}
        onInput={(event) => {
          setQuery((event.currentTarget as HTMLInputElement).value);
          setSelected(0);
          if (listRef.current) listRef.current.scrollTop = 0;
        }}
      />
      <p id="command-matches" role="status" aria-live="polite" aria-atomic="true">
        {matchText}
      </p>
      <ul ref={listRef} id="command-options" role="listbox" aria-label={t("matchingCommands")}>
        {open
          ? results.map((command, index) => (
              <li
                key={command.label}
                id={`command-option-${index}`}
                role="option"
                aria-selected={index === activeIndex ? "true" : "false"}
                onClick={() => execute(index)}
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
          checked={characterShortcuts}
          onChange={(event) => onToggleCharacterShortcuts((event.currentTarget as HTMLInputElement).checked)}
        />{" "}
        <span>{t("enableCharacterShortcuts")}</span>
      </label>
      <Button id="command-close" buttonRef={closeRef} onClick={() => onClose(true)}>
        {t("close")}
      </Button>
    </dialog>
  );
}
