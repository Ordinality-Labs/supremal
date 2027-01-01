import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { CommandPalette } from "./components/CommandPalette";
import { type MessageKey, t } from "./messages";
import {
  globalShortcut,
  parseViewHash,
  SECTIONS,
  viewHash,
  VIEWS,
} from "./routing";
import { getViewStatus, StatusBanner } from "./status";
import type {
  CommandItem,
  LandingViewData,
  RepositoriesViewData,
  ReviewDiffData,
  StatusBearing,
  TrunkViewData,
  ViewKey,
} from "./types";
import { LandingView } from "./views/LandingView";
import { RepositoriesView } from "./views/RepositoriesView";
import { ReviewsView } from "./views/ReviewsView";
import { TrunkView } from "./views/TrunkView";

const UTC_STORAGE_KEY = "supremal.showUtc";

function readStoredShowUtc(): boolean {
  try {
    return globalThis.localStorage?.getItem(UTC_STORAGE_KEY) === "true";
  } catch {
    return false;
  }
}

interface ViewCache {
  landing?: LandingViewData;
  trunk?: TrunkViewData;
  reviews?: ReviewDiffData | null;
  repositories?: RepositoriesViewData;
}

function initialViewFromHash(): ViewKey {
  if (typeof location === "undefined") return "landing";
  const parsed = parseViewHash(location.hash);
  if (parsed) return parsed;
  if (typeof history !== "undefined") {
    history.replaceState(null, "", viewHash("landing"));
  }
  return "landing";
}

export function App() {
  const [active, setActive] = useState<ViewKey>(initialViewFromHash);
  const [cache, setCache] = useState<ViewCache>({});
  const [loadingViews, setLoadingViews] = useState<ReadonlySet<ViewKey>>(
    () => new Set(),
  );
  const [failedViews, setFailedViews] = useState<ReadonlySet<ViewKey>>(
    () => new Set(),
  );
  const [isOnline, setIsOnline] = useState<boolean>(() =>
    typeof navigator === "undefined" ? true : navigator.onLine !== false,
  );
  const [showUtc, setShowUtc] = useState<boolean>(readStoredShowUtc);
  const [shortcutsEnabled, setShortcutsEnabled] = useState(true);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [announcement, setAnnouncement] = useState("");
  const [renderTick, setRenderTick] = useState(0);

  const activeRef = useRef<ViewKey>(active);
  activeRef.current = active;
  const cacheRef = useRef<ViewCache>(cache);
  cacheRef.current = cache;
  const failedRef = useRef<ReadonlySet<ViewKey>>(failedViews);
  failedRef.current = failedViews;
  const pendingRef = useRef<Map<ViewKey, Promise<void>>>(new Map());
  const cachedReviewSnapshotRef = useRef<string | undefined>(undefined);
  const paletteOpenRef = useRef<boolean>(paletteOpen);
  paletteOpenRef.current = paletteOpen;
  const shortcutsEnabledRef = useRef<boolean>(shortcutsEnabled);
  shortcutsEnabledRef.current = shortcutsEnabled;

  const returnFocusRef = useRef<HTMLElement | null>(null);
  const returnFocusIdRef = useRef<string | null>(null);

  const tabRefs = useRef<Record<ViewKey, HTMLButtonElement | null>>({
    landing: null,
    trunk: null,
    reviews: null,
    repositories: null,
  });
  const panelRefs = useRef<Record<ViewKey, HTMLDivElement | null>>({
    landing: null,
    trunk: null,
    reviews: null,
    repositories: null,
  });
  const commandsButtonRef = useRef<HTMLButtonElement>(null);

  const announce = useCallback(
    (key: MessageKey, params?: Record<string, string | number>) => {
      setAnnouncement(t(key, params));
    },
    [],
  );

  const loadView = useCallback(
    async (view: ViewKey, refresh = false): Promise<void> => {
      const existing = pendingRef.current.get(view);
      if (existing) return existing;

      let resolveDone!: () => void;
      const done = new Promise<void>(resolve => {
        resolveDone = resolve;
      });
      pendingRef.current.set(view, done);
      setLoadingViews(prev => {
        const next = new Set(prev);
        next.add(view);
        return next;
      });

      let failed = false;
      let latestData: unknown = cacheRef.current[view];

      try {
        const url =
          view === "repositories"
            ? "/api/repos?include_deleted=true"
            : `/api/v1/views/${view}`;
        const response = await fetch(url, { cache: "no-store" });
        if (!response.ok) {
          failed = true;
        } else {
          const raw = (await response.json()) as unknown;
          if (view === "reviews") {
            const snapshot = JSON.stringify(raw);
            if (snapshot !== cachedReviewSnapshotRef.current) {
              cachedReviewSnapshotRef.current = snapshot;
              latestData = raw as ReviewDiffData | null;
              setCache(prev => {
                const next: ViewCache = {
                  ...prev,
                  reviews: raw as ReviewDiffData | null,
                };
                cacheRef.current = next;
                return next;
              });
            } else {
              latestData = cacheRef.current.reviews;
            }
          } else if (view === "repositories") {
            const wrapped = raw as { data?: RepositoriesViewData };
            const normalized: RepositoriesViewData = {
              ...(wrapped.data ?? { items: [] }),
              data_status: "ready",
            };
            latestData = normalized;
            setCache(prev => {
              const next: ViewCache = { ...prev, repositories: normalized };
              cacheRef.current = next;
              return next;
            });
          } else {
            latestData = raw;
            setCache(prev => {
              const next: ViewCache = { ...prev, [view]: raw };
              cacheRef.current = next;
              return next;
            });
          }
        }
      } catch {
        failed = true;
      } finally {
        pendingRef.current.delete(view);
        setLoadingViews(prev => {
          const next = new Set(prev);
          next.delete(view);
          return next;
        });
        setFailedViews(prev => {
          const next = new Set(prev);
          if (failed) next.add(view);
          else next.delete(view);
          failedRef.current = next;
          return next;
        });
        setRenderTick(tick => tick + 1);
        resolveDone();

        if (view === activeRef.current) {
          const offline =
            (typeof navigator !== "undefined" && navigator.onLine === false) ||
            failed;
          const statusData = latestData as StatusBearing | null | undefined;
          const status = getViewStatus(statusData, { offline });
          const viewName = t(view);
          const complete = t(
            offline || statusData?.data_status === "offline"
              ? refresh
                ? "viewRefreshFailed"
                : "viewLoadFailed"
              : refresh
                ? "viewRefreshed"
                : "viewLoaded",
            { view: viewName },
          );
          if (status) {
            setAnnouncement(
              t("viewStatus", {
                complete,
                status: t(status.labelKey),
                detail: status.detailText,
              }),
            );
          } else if (view === "reviews" && !latestData) {
            setAnnouncement(
              t("reviewLoadEmpty", {
                complete,
                detail: t("noReviewDiff"),
              }),
            );
          } else {
            setAnnouncement(complete);
          }
        }
      }
    },
    [],
  );

  const selectView = useCallback(
    (view: ViewKey, focus = false) => {
      const previous = activeRef.current;
      const changed = previous !== view;
      const prevTab = tabRefs.current[previous];
      const prevPanel = panelRefs.current[previous];
      const activeElement =
        typeof document !== "undefined" ? document.activeElement : null;
      const restoreFocus =
        changed &&
        (prevTab === activeElement ||
          Boolean(prevPanel?.contains(activeElement as Node | null)));

      activeRef.current = view;
      setActive(view);
      if (typeof document !== "undefined") {
        document.title = t("viewTitle", { view: t(view) });
      }
      if (changed) {
        announce("viewChanged", { view: t(view) });
      }
      if (focus || restoreFocus) {
        tabRefs.current[view]?.focus();
      }
      if (!(view in cacheRef.current) || failedRef.current.has(view)) {
        void loadView(view);
      }
    },
    [announce, loadView],
  );

  const navigate = useCallback(
    (view: ViewKey) => {
      const hash = viewHash(view);
      if (typeof location !== "undefined" && location.hash !== hash) {
        history.pushState(null, "", hash);
      }
      selectView(view, true);
    },
    [selectView],
  );

  const toggleUtc = useCallback(() => {
    setShowUtc(previous => {
      const next = !previous;
      try {
        globalThis.localStorage?.setItem(UTC_STORAGE_KEY, String(next));
      } catch {
        // Ignore storage errors (e.g. restricted storage environments).
      }
      if (activeRef.current === "reviews") {
        announce(next ? "utcSavedOn" : "utcSavedOff");
      } else {
        announce(next ? "utcOn" : "utcOff");
      }
      return next;
    });
  }, [announce]);

  const openPalette = useCallback(() => {
    if (paletteOpenRef.current) return;
    const current =
      typeof document !== "undefined"
        ? (document.activeElement as HTMLElement | null)
        : null;
    returnFocusRef.current = current;
    returnFocusIdRef.current = current?.id ?? null;
    paletteOpenRef.current = true;
    setPaletteOpen(true);
  }, []);

  const closePalette = useCallback(() => {
    paletteOpenRef.current = false;
    setPaletteOpen(false);
    const saved = returnFocusRef.current;
    const savedId = returnFocusIdRef.current;
    const previous = saved?.isConnected
      ? saved
      : savedId && typeof document !== "undefined"
        ? document.getElementById(savedId)
        : null;
    const target =
      previous && !previous.closest?.("[hidden]")
        ? previous
        : commandsButtonRef.current;
    target?.focus();
    returnFocusRef.current = null;
    returnFocusIdRef.current = null;
  }, []);

  const executeCommand = useCallback(
    (command: CommandItem) => {
      closePalette();
      command.run();
    },
    [closePalette],
  );

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.title = t("viewTitle", { view: t(activeRef.current) });
    }
    void loadView(activeRef.current);
  }, [loadView]);

  useLayoutEffect(() => {
    if (typeof window === "undefined" || typeof document === "undefined") return;

    const handleHashChange = () => {
      const parsed = parseViewHash(location.hash);
      if (!parsed) {
        history.replaceState(null, "", viewHash("landing"));
        selectView("landing");
      } else {
        selectView(parsed);
      }
    };

    const handleOffline = () => setIsOnline(false);
    const handleOnline = () => {
      setIsOnline(true);
      void loadView(activeRef.current);
    };

    const handleKeyDown = (event: KeyboardEvent) => {
      if (paletteOpenRef.current || event.repeat) return;
      const shortcut = globalShortcut(event);
      if (
        !shortcut ||
        (shortcut !== "palette" && !shortcutsEnabledRef.current)
      ) {
        return;
      }
      event.preventDefault();
      if (shortcut === "palette") openPalette();
      else if (shortcut === "refresh") void loadView(activeRef.current, true);
      else if (shortcut === "utc") toggleUtc();
      else navigate(shortcut);
    };

    window.addEventListener("hashchange", handleHashChange);
    window.addEventListener("offline", handleOffline);
    window.addEventListener("online", handleOnline);
    document.addEventListener("keydown", handleKeyDown);
    return () => {
      window.removeEventListener("hashchange", handleHashChange);
      window.removeEventListener("offline", handleOffline);
      window.removeEventListener("online", handleOnline);
      document.removeEventListener("keydown", handleKeyDown);
    };
  }, [loadView, navigate, openPalette, selectView, toggleUtc]);

  const buildCommands = (): CommandItem[] => {
    const viewCommands: CommandItem[] = VIEWS.map(view => ({
      label: t("switchView", { view: t(view) }),
      run: () => navigate(view),
    }));
    const sectionCommands: CommandItem[] = SECTIONS[active].flatMap(key => {
      const id = `${key}-heading`;
      const exists =
        typeof document !== "undefined" && Boolean(document.getElementById(id));
      return exists
        ? [
            {
              label: t("jumpTo", { section: t(key) }),
              run: () => document.getElementById(id)?.focus(),
            },
          ]
        : [];
    });
    return [
      ...viewCommands,
      ...sectionCommands,
      { label: t("refresh"), run: () => void loadView(active, true) },
      { label: t("toggleUtc"), run: toggleUtc },
    ];
  };

  // Recompute commands on render (including after load completes via renderTick)
  void renderTick;
  const commands = buildCommands();
  const now = Date.now();

  const handleTabKeyDown = (index: number, event: KeyboardEvent) => {
    let next: number | undefined;
    if (event.key === "ArrowLeft") next = (index + VIEWS.length - 1) % VIEWS.length;
    else if (event.key === "ArrowRight") next = (index + 1) % VIEWS.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = VIEWS.length - 1;
    else return;
    event.preventDefault();
    const nextView = VIEWS[next];
    if (nextView) navigate(nextView);
  };

  const statusDataFor = (view: ViewKey): StatusBearing | null | undefined => {
    const data = cache[view];
    if (view === "reviews" || view === "repositories") {
      return data ? { data_status: "ready" } : undefined;
    }
    return data as StatusBearing | undefined;
  };

  return (
    <>
      <a
        class="skip"
        href={`#${active}-panel`}
        onClick={event => {
          event.preventDefault();
          panelRefs.current[active]?.focus();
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
            {VIEWS.map((view, index) => {
              const selected = view === active;
              return (
                <button
                  key={view}
                  ref={el => {
                    tabRefs.current[view] = el;
                  }}
                  type="button"
                  role="tab"
                  id={`${view}-tab`}
                  aria-controls={`${view}-panel`}
                  aria-selected={selected ? "true" : "false"}
                  data-view={view}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => navigate(view)}
                  onKeyDown={event => handleTabKeyDown(index, event)}
                >
                  {t(view)}
                </button>
              );
            })}
          </div>
          <div class="toolbar" role="group" aria-label={t("viewControls")}>
            <button
              ref={commandsButtonRef}
              type="button"
              id="commands-button"
              aria-haspopup="dialog"
              aria-controls="command-palette"
              aria-keyshortcuts="Control+K Meta+K"
              onClick={openPalette}
            >
              {t("commands")}
            </button>
            <button
              type="button"
              id="utc-toggle"
              aria-pressed={showUtc ? "true" : "false"}
              onClick={toggleUtc}
            >
              {t("showUtc")}
            </button>
          </div>
        </div>
      </header>

      <main class="frame">
        {VIEWS.map(view => {
          const isCurrent = view === active;
          const offline = !isOnline || failedViews.has(view);
          const loading = loadingViews.has(view);
          return (
            <div
              key={view}
              ref={el => {
                panelRefs.current[view] = el;
              }}
              id={`${view}-panel`}
              role="tabpanel"
              aria-labelledby={`${view}-tab`}
              tabIndex={0}
              hidden={!isCurrent}
            >
              <h1>{t(view)}</h1>
              <div class="view-status">
                <StatusBanner
                  data={statusDataFor(view)}
                  offline={offline}
                  loading={loading}
                  onRetry={() => void loadView(view, true)}
                />
              </div>
              {view === "repositories" ? (
                <RepositoriesView
                  data={cache.repositories}
                  onRefresh={async () => {
                    await pendingRef.current.get("repositories");
                    await loadView("repositories", true);
                  }}
                />
              ) : (
                <div class="content">
                  {view === "landing" ? (
                    <LandingView
                      data={cache.landing}
                      now={now}
                      showUtc={showUtc}
                    />
                  ) : view === "trunk" ? (
                    <TrunkView data={cache.trunk} now={now} showUtc={showUtc} />
                  ) : (
                    <ReviewsView diff={cache.reviews} />
                  )}
                </div>
              )}
            </div>
          );
        })}
      </main>

      <div
        id="live-announcer"
        class="sr-only"
        role="status"
        aria-live="polite"
        aria-atomic="true"
      >
        {announcement}
      </div>

      <CommandPalette
        open={paletteOpen}
        commands={commands}
        shortcutsEnabled={shortcutsEnabled}
        onToggleShortcuts={setShortcutsEnabled}
        onClose={closePalette}
        onExecute={executeCommand}
      />
    </>
  );
}
