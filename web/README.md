# Web

Run `sup ui` and open the printed loopback URL. It contains the private
session token; do not share it. The Landing view opens
first; use the Landing, Trunk and Reviews tabs to switch views. The browser makes
no requests outside the local server.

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

Run the browser rendering tests with `node --test web/app.test.js`.
