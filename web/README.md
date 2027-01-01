# Web

Run `sup ui` and open the printed loopback URL. It contains the private
session token; do not share it. The Landing view opens
first; use the Landing, Trunk, Reviews and Repositories tabs to switch views. The browser makes
no requests outside the local server.

## Keyboard and screen reader

- Press Tab to reach **Skip to view**, then Enter to focus the active view.
- On the view tabs, use Left/Right or Home/End to switch views. Tab moves
  into the toolbar and view contents.
- Open **Commands** with its button or Ctrl+K (Command+K on macOS). Type
  to filter, use Up/Down or Home/End to choose a result, and press Enter
  to run it. Commands switch views, jump to available section headings,
  refresh the current view, or toggle UTC. Escape closes the dialog and
  returns focus. Tab and Shift+Tab cycle through the dialog controls.
- Outside editable controls, **1** opens Landing, **2** opens Trunk, **3** opens Reviews, **4** opens Repositories,
  **R** refreshes, and **U** toggles UTC. To turn these single-key shortcuts
  off for the current page session, uncheck **Enable single-key shortcuts**
  in Commands. The buttons and command palette still work.
- **Show UTC** adds the UTC timestamp alongside local time. UTC is always
  available in the timestamp's tooltip and to screen readers. Bidi control
  characters in data are shown as labeled Unicode code-point badges.

Verification gap: a person who relies on assistive technology has not
yet tried these workflows, and a manual NVDA run has not been recorded.
Automated tests do not substitute for listening to the announcements
and reading order in a browser with NVDA.

Without a snapshot, the UI reports that no observations are available.
To try both views with example observations, run:

```sh
sup ui --input fixtures/ui-view.json
sup ui --input fixtures/ui-view.json --json
```

`--input` accepts a local JSON object in the shape of the JSON command's
`data` field. The server reads it at startup. Observation ages are Unix
timestamps in milliseconds; unavailable optional fields can be `null`.
A snapshot can mark either view `partial` with a list of
`missing_sources`, or `offline` to show its observations as last known.
Include an optional `diff` field (the `data` object from `sup diff --json`)
to browse that comparison in Reviews.

`--port PORT` picks a port; the default, `0`, lets the OS choose an
available port. `--json` prints the snapshot views without starting a listener.

## Frontend development

The web app is written in strict TypeScript with Preact under `web/src/` and
bundled into `web/dist/app.js`, which `crates/forge-server/src/web.rs` embeds
alongside `web/index.html`, `web/tokens.css`, and `web/app.css`. Node is
required only at build and test time; the compiled `sup` binary serves the
embedded static assets offline.

Run from `web/`:

```sh
npm ci
npm run typecheck
npm test
npm run build
npm run build:check
```

`npm run build:check` verifies that `web/dist/app.js` matches the current
TypeScript sources and contains no external `http://` or `https://` URLs.

Repositories works with the local store. Use `sup ui --store PATH` to open
the same database as `sup repo list --store PATH`. The web session uses the
`local` actor. Repositories
are private unless made public at creation. Deleted repositories can be restored
for 30 days; choose a new name if the original has been reused.

In Reviews, Tab to the diff mode buttons and file selector. Tab to the diff
rows to scroll through the comparison with the arrow and Page Up/Page Down
keys. The view mounts rows as you scroll to keep large diffs responsive.
