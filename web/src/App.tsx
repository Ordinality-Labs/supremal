import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { Button } from "./components/Button";
import { CommandPalette } from "./components/CommandPalette";
import { computeViewStatus, formatViewStatusPlain, ViewStatusBanner, type StatusDataLike } from "./components/Notice";
import { t } from "./messages";
import type {
  CommandItem,
  LandingData,
  RepositoriesData,
  ReviewDiffData,
  TrunkData,
  ViewDefinition,
  ViewId,
} from "./types";
import { LandingView } from "./views/LandingView";
import { RepositoriesView } from "./views/RepositoriesView";
import { ReviewsView } from "./views/ReviewsView";
import { TrunkView } from "./views/TrunkView";

export const VIEWS: readonly ViewDefinition[] = [
  {
    id: "landing",
    labelKey: "landing",
    shortcutKey: "1",
    endpoint: "/api/v1/views/landing",
    sections: ["trunkState", "openIncident", "changes"],
  },
  {
    id: "trunk",
    labelKey: "trunk",
    shortcutKey: "2",
    endpoint: "/api/v1/views/trunk",
    sections: ["verdicts", "breakages", "exposure"],
  },
  {
    id: "reviews",
    labelKey: "reviews",
    shortcutKey: "3",
    endpoint: "/api/v1/views/reviews",
    sections: ["reviewFile", "outdatedComments"],
  },
  {
    id: "repositories",
    labelKey: "repositories",
    shortcutKey: "4",
    endpoint: "/api/repos?include_deleted=true",
    sections: [],
  },
];

export function globalShortcut(event: KeyboardEvent): "palette" | "refresh" | "utc" | ViewId | undefined {
  if (event.defaultPrevented || event.isComposing || event.altKey || event.shiftKey) return undefined;
  const key = event.key.toLowerCase();
  if (key === "k" && event.ctrlKey !== event.metaKey) return "palette";
  const target = event.target as HTMLElement | null;
  if (
    event.ctrlKey ||
    event.metaKey ||
    target?.isContentEditable ||
    target?.closest?.("input, textarea, select, [contenteditable]:not([contenteditable='false'])")
  ) {
    return undefined;
  }
  if (key === "r") return "refresh";
  if (key === "u") return "utc";
  const view = VIEWS.find((item) => item.shortcutKey === key);
  return view?.id;
}

function initialViewIndex(): number {
  if (typeof location === "undefined") return 0;
  const index = VIEWS.findIndex((view) => location.hash === `#/${view.id}`);
  if (index < 0 && typeof history !== "undefined") {
    history.replaceState(null, "", `#/${VIEWS[0].id}`);
  }
  return Math.max(index, 0);
}

const UTC_STORAGE_KEY = "supremal.showUtc";

function initialShowUtc(): boolean {
  try {
    return globalThis.localStorage?.getItem(UTC_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

export function App() {
  const [activeIndex, setActiveIndex] = useState<number>(initialViewIndex);
  const [showUtc, setShowUtc] = useState<boolean>(initialShowUtc);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [characterShortcuts, setCharacterShortcuts] = useState(true);
  const [announcement, setAnnouncement] = useState("");
  const [version, setVersion] = useState(0);

  const activeRef = useRef(activeIndex);
  activeRef.current = activeIndex;

  const paletteOpenRef = useRef(paletteOpen);
  paletteOpenRef.current = paletteOpen;

  const characterShortcutsRef = useRef(characterShortcuts);
  characterShortcutsRef.current = characterShortcuts;

  const cacheRef = useRef<Map<ViewId, unknown>>(new Map());
  const pendingRef = useRef<Map<ViewId, Promise<void>>>(new Map());
  const failuresRef = useRef<Set<ViewId>>(new Set());
  const cachedReviewSnapshotRef = useRef<string | undefined>(undefined);

  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);
  const panelRefs = useRef<(HTMLDivElement | null)[]>([]);
  const commandsButtonRef = useRef<HTMLButtonElement>(null);
  const returnFocusRef = useRef<HTMLElement | null>(null);
  const returnFocusIdRef = useRef<string | null>(null);

  const bump = useCallback(() => setVersion((v) => v + 1), []);

  const load = useCallback(
    async (index: number, refresh = false): Promise<void> => {
      const view = VIEWS[index];
      if (!view) return;
      const existing = pendingRef.current.get(view.id);
      if (existing) return existing;

      let resolveDone!: () => void;
      const promise = new Promise<void>((resolve) => {
        resolveDone = resolve;
      });
      pendingRef.current.set(view.id, promise);
      bump();

      try {
        const response = await fetch(view.endpoint, { cache: "no-store" });
        if (!response.ok) {
          failuresRef.current.add(view.id);
          return;
        }
        const data: unknown = await response.json();
        if (view.id === "reviews") {
          const snapshot = JSON.stringify(data);
          if (snapshot !== cachedReviewSnapshotRef.current) {
            cacheRef.current.set(view.id, data);
            cachedReviewSnapshotRef.current = snapshot;
          }
        } else if (view.id === "repositories") {
          const wrapped = data as { data?: RepositoriesData } | null;
          cacheRef.current.set(view.id, wrapped?.data ? { ...wrapped.data, data_status: "ready" } : data);
        } else {
          cacheRef.current.set(view.id, data);
        }
        failuresRef.current.delete(view.id);
      } catch {
        failuresRef.current.add(view.id);
      } finally {
        pendingRef.current.delete(view.id);
        resolveDone();
        bump();

        if (index === activeRef.current) {
          const data = cacheRef.current.get(view.id);
          const offline = failuresRef.current.has(view.id);
          const statusData =
            (view.id === "reviews" || view.id === "repositories") && data
              ? ({ data_status: "ready" } satisfies StatusDataLike)
              : (data as StatusDataLike | undefined);
          const status = computeViewStatus(statusData, { offline });
          const viewLabel = t(view.labelKey);
          const complete = t(
            offline || statusData?.data_status === "offline"
              ? refresh
                ? "viewRefreshFailed"
                : "viewLoadFailed"
              : refresh
                ? "viewRefreshed"
                : "viewLoaded",
            { view: viewLabel },
          );
          if (status) {
            const formatted = formatViewStatusPlain(status);
            setAnnouncement(t("viewStatus", { complete, status: formatted.label, detail: formatted.detail }));
          } else if (view.id === "reviews" && !data) {
            setAnnouncement(t("reviewLoadEmpty", { complete, detail: t("noReviewDiff") }));
          } else {
            setAnnouncement(complete);
          }
        }
      }
    },
    [bump],
  );

  const selectView = useCallback(
    (index: number, focusTab = false) => {
      const clamped = Math.max(0, Math.min(index, VIEWS.length - 1));
      const prev = activeRef.current;
      const changed = prev !== clamped;
      const activeEl = typeof document !== "undefined" ? document.activeElement : null;
      const restoreFocus =
        changed &&
        (tabRefs.current[prev] === activeEl || Boolean(panelRefs.current[prev]?.contains(activeEl)));

      activeRef.current = clamped;
      setActiveIndex(clamped);

      const view = VIEWS[clamped];
      const label = t(view.labelKey);
      if (typeof document !== "undefined") {
        document.title = t("viewTitle", { view: label });
      }
      if (changed) {
        setAnnouncement(t("viewChanged", { view: label }));
      }
      if (focusTab || restoreFocus) {
        tabRefs.current[clamped]?.focus();
      }
      if (!cacheRef.current.has(view.id) || failuresRef.current.has(view.id)) {
        void load(clamped);
      }
    },
    [load],
  );

  const navigate = useCallback(
    (index: number) => {
      const view = VIEWS[index];
      if (!view) return;
      const hash = `#/${view.id}`;
      if (typeof location !== "undefined" && typeof history !== "undefined" && location.hash !== hash) {
        history.pushState(null, "", hash);
      }
      selectView(index, true);
    },
    [selectView],
  );

  const toggleUtc = useCallback(() => {
    setShowUtc((prev) => {
      const next = !prev;
      try {
        globalThis.localStorage?.setItem(UTC_STORAGE_KEY, String(next));
      } catch {
        // Ignore storage errors (e.g., private browsing or restricted storage).
      }
      if (VIEWS[activeRef.current]?.id === "reviews") {
        setAnnouncement(t(next ? "utcSavedOn" : "utcSavedOff"));
      } else {
        setAnnouncement(t(next ? "utcOn" : "utcOff"));
      }
      return next;
    });
  }, []);

  const openPalette = useCallback(() => {
    if (paletteOpenRef.current) return;
    const activeEl = typeof document !== "undefined" ? (document.activeElement as HTMLElement | null) : null;
    returnFocusRef.current = activeEl;
    returnFocusIdRef.current = activeEl?.id || null;
    setPaletteOpen(true);
  }, []);

  const closePalette = useCallback((restoreFocus: boolean) => {
    setPaletteOpen(false);
    if (restoreFocus) {
      const saved = returnFocusRef.current;
      const fallbackById = returnFocusIdRef.current ? document.getElementById(returnFocusIdRef.current) : null;
      const previous = saved?.isConnected ? saved : fallbackById;
      const target = previous && !previous.closest("[hidden]") ? previous : commandsButtonRef.current;
      target?.focus();
    }
    returnFocusRef.current = null;
    returnFocusIdRef.current = null;
  }, []);

  // Initial load & title sync
  useEffect(() => {
    const view = VIEWS[activeRef.current];
    if (typeof document !== "undefined") {
      document.title = t("viewTitle", { view: t(view.labelKey) });
    }
    void load(activeRef.current);
  }, [load]);

  // Global keyboard shortcuts, hashchange, online/offline
  useEffect(() => {
    function handleKeyDown(event: KeyboardEvent) {
      if (paletteOpenRef.current || event.repeat) return;
      const shortcut = globalShortcut(event);
      if (!shortcut || (shortcut !== "palette" && !characterShortcutsRef.current)) return;
      event.preventDefault();
      if (shortcut === "palette") openPalette();
      else if (shortcut === "refresh") void load(activeRef.current, true);
      else if (shortcut === "utc") toggleUtc();
      else {
        const targetIndex = VIEWS.findIndex((view) => view.id === shortcut);
        if (targetIndex >= 0) navigate(targetIndex);
      }
    }

    function handleHashChange() {
      const index = VIEWS.findIndex((view) => location.hash === `#/${view.id}`);
      if (index < 0) history.replaceState(null, "", `#/${VIEWS[0].id}`);
      selectView(Math.max(index, 0), false);
    }

    function handleOnline() {
      void load(activeRef.current);
    }

    document.addEventListener("keydown", handleKeyDown);
    window.addEventListener("hashchange", handleHashChange);
    window.addEventListener("online", handleOnline);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener("hashchange", handleHashChange);
      window.removeEventListener("online", handleOnline);
    };
  }, [load, navigate, openPalette, selectView, toggleUtc]);

  const commands: CommandItem[] = useMemo(() => {
    // Re-evaluate section presence when palette opens or view data updates.
    void version;
    const viewCommands: CommandItem[] = VIEWS.map((view, index) => ({
      label: t("switchView", { view: t(view.labelKey) }),
      run: () => navigate(index),
    }));
    const activeSections = VIEWS[activeIndex]?.sections ?? [];
    const sectionCommands: CommandItem[] = activeSections.flatMap((sectionKey) => {
      const id = `${sectionKey}-heading`;
      const heading = typeof document !== "undefined" ? document.getElementById(id) : null;
      return heading
        ? [
            {
              label: t("jumpTo", { section: t(sectionKey) }),
              run: () => document.getElementById(id)?.focus(),
            },
          ]
        : [];
    });
    return [
      ...viewCommands,
      ...sectionCommands,
      { label: t("refresh"), run: () => void load(activeRef.current, true) },
      { label: t("toggleUtc"), run: toggleUtc },
    ];
  }, [activeIndex, load, navigate, paletteOpen, toggleUtc, version]);

  const activeView = VIEWS[activeIndex];
  const now = Date.now();

  return (
    <>
      <a
        class="skip"
        href={`#${activeView.id}-panel`}
        onClick={(event) => {
          event.preventDefault();
          panelRefs.current[activeIndex]?.focus();
        }}
      >
        {t("skip")}
      </a>

      <header class="masthead">
        <div class="frame masthead-inner">
          <div class="wordmark">
            <span aria-hidden="true">◆</span> <strong>{t("brand")}</strong>
          </div>
          <div role="tablist" aria-label={t("forgeViews")}>
            {VIEWS.map((view, index) => (
              <button
                key={view.id}
                ref={(el) => {
                  tabRefs.current[index] = el;
                }}
                type="button"
                role="tab"
                id={`${view.id}-tab`}
                aria-controls={`${view.id}-panel`}
                aria-selected={index === activeIndex ? "true" : "false"}
                data-view={view.id}
                tabIndex={index === activeIndex ? 0 : -1}
                onClick={() => navigate(index)}
                onKeyDown={(event) => {
                  let next: number | undefined;
                  if (event.key === "ArrowLeft") next = (index + VIEWS.length - 1) % VIEWS.length;
                  else if (event.key === "ArrowRight") next = (index + 1) % VIEWS.length;
                  else if (event.key === "Home") next = 0;
                  else if (event.key === "End") next = VIEWS.length - 1;
                  else return;
                  event.preventDefault();
                  navigate(next);
                }}
              >
                {t(view.labelKey)}
              </button>
            ))}
          </div>
          <div class="toolbar" role="group" aria-label={t("viewControls")}>
            <Button
              id="commands-button"
              buttonRef={commandsButtonRef}
              aria-haspopup="dialog"
              aria-controls="command-palette"
              aria-keyshortcuts="Control+K Meta+K"
              onClick={openPalette}
            >
              {t("commands")}
            </Button>
            <Button id="utc-toggle" pressed={showUtc} onClick={toggleUtc}>
              {t("showUtc")}
            </Button>
          </div>
        </div>
      </header>

      <main class="frame">
        {VIEWS.map((view, index) => {
          const isActive = index === activeIndex;
          const data = cacheRef.current.get(view.id);
          const statusData =
            (view.id === "reviews" || view.id === "repositories") && data
              ? ({ data_status: "ready" } satisfies StatusDataLike)
              : (data as StatusDataLike | undefined);
          const offline = failuresRef.current.has(view.id);
          const loading = pendingRef.current.has(view.id);

          return (
            <div
              key={view.id}
              ref={(el) => {
                panelRefs.current[index] = el;
              }}
              id={`${view.id}-panel`}
              role="tabpanel"
              aria-labelledby={`${view.id}-tab`}
              tabIndex={0}
              hidden={!isActive}
            >
              <h1>{t(view.labelKey)}</h1>
              <div class="view-status">
                {isActive ? (
                  <ViewStatusBanner
                    data={statusData}
                    offline={offline}
                    loading={loading}
                    onRetry={() => void load(index, true)}
                  />
                ) : null}
              </div>

              {view.id === "repositories" ? (
                <RepositoriesView
                  data={data as RepositoriesData | undefined}
                  onRefresh={async () => {
                    await pendingRef.current.get("repositories");
                    await load(index, true);
                  }}
                />
              ) : (
                <div class="content">
                  {view.id === "landing" ? (
                    <LandingView data={data as LandingData | undefined} now={now} showUtc={showUtc} />
                  ) : null}
                  {view.id === "trunk" ? (
                    <TrunkView data={data as TrunkData | undefined} now={now} showUtc={showUtc} />
                  ) : null}
                  {view.id === "reviews" ? <ReviewsView diff={data as ReviewDiffData | undefined} /> : null}
                </div>
              )}
            </div>
          );
        })}
      </main>

      <div id="live-announcer" class="sr-only" role="status" aria-live="polite" aria-atomic="true">
        {announcement}
      </div>

      <CommandPalette
        open={paletteOpen}
        commands={commands}
        characterShortcuts={characterShortcuts}
        onToggleCharacterShortcuts={setCharacterShortcuts}
        onClose={closePalette}
      />
    </>
  );
}
