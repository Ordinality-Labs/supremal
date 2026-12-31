# Web

Run `sup ui` and open the printed loopback URL. It contains the private
session token; do not share it. The Landing view opens
first; use the Landing and Trunk tabs to switch views. The browser makes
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
- Outside editable controls, **1** opens Landing, **2** opens Trunk,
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

`--port PORT` picks a port; the default, `0`, lets the OS choose an
available port. `--json` prints both views without starting a listener.

Run the browser rendering tests with `node --test web/app.test.js`.

The diff renderer is available for a future diff view; the current server
only exposes Landing and Trunk. It accepts a file `path` and `hunks`, each
with a `header` and `lines`. A line has `kind` (`add`, `remove`, or
`context`), `oldLine` and/or `newLine` numbers, and `text`.
