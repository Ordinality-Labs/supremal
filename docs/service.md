# Local service and optional login startup (ORD-18)

`sup serve` opens a local-only HTTP API, bound to `127.0.0.1:0` by default
(pass `--bind [::1]:0` for IPv6). On startup it prints its bound address and
a new session token (use `--json` for machine-readable output) and atomically
writes an owner-private discovery file (`0600` on Unix; owner-only protected
ACL on Windows). Treat both stdout and the discovery file as credentials and do
not send them to logs or shared files. The store defaults to `SUP_STORE_PATH`
or `.supremal/supremal.db`; override it with `--db PATH`.

The discovery file defaults to `<data-root>/serve.runtime.json` (where
`<data-root>` is `SUP_DATA_DIR`, the parent directory of `--db`, or
`.supremal`), and can be overridden with `--runtime-file PATH`. It contains
JSON metadata with `address`, `url`, `session_token`, `pid`, and
`started_at_ms`. On startup `sup serve` detects and overwrites stale discovery
files left by exited processes, while refusing to overwrite a file owned by a
live process or a symlink. On `SIGINT` or `SIGTERM` (or Windows console control
events), `sup serve`, `sup serve --git`, and `sup ui` stop accepting new
connections, drain active requests, Git transfers, and scheduled SQLite backups
within a bounded shutdown timeout, remove the discovery file, and exit with
code `0`.

Use `Authorization: Bearer <session token>` and the exact bound address as
the HTTP Host on every request. Cross-origin requests are not supported.
See the [OpenAPI contract](schemas/openapi.json) for routes and parameters.
For `GET /api/v1/events`, reconnect using the last received event ID as the
`Last-Event-ID` header or `after` query argument. Use `once=1` to replay a
finite snapshot of committed events and close the stream.

The authenticated API can save and delete local review drafts without
contacting a host. To enable host actions, start the API with
`--actor NAME --account github:HOST:USER-ID`
and point `--db` to that account's profile database.
The supported action is `add_label`; it requires a matching, unexpired
grant for that actor and repository, an active account selected by the
profile's repository binding rules, Supremal's credential with host
permissions, and the expected revision. Retries use the same
`Idempotency-Key` and intent.

The background service design also calls for:

- Keeps repository observations current and judges new trunk commits.
- Emits desktop notifications only for: a new incident, a changed blocker, or a new decision. Everything else stays quiet. One incident produces one notification, however many batches fail.
- Resumes cleanly from the last committed `seq` after sleep, network loss, restart, or kill.
- Design §19 budgets: `< 150 MB` idle memory, `< 90 s` p95 host-change-to-visible. Three consecutive runs more than 20% slower than baseline fail the build (`check_perf_regression`).

## Optional start at login

Background launchers should discard stdout (`StandardOutput=null` on Linux) so
the session token never enters system journals or logs. Local clients read the
owner-private discovery file written by `sup serve` instead of capturing stdout.

### Windows (user startup, no admin required)

Register a logon task with `schtasks` using an explicit `--db` and
`--runtime-file` under your local user profile:

```powershell
schtasks /Create /TN "SupremalService" /SC ONLOGON `
  /TR "sup.exe serve --db %LOCALAPPDATA%\Supremal\supremal.db --runtime-file %LOCALAPPDATA%\Supremal\serve.runtime.json" `
  /RL LIMITED
```

`sup serve` creates `serve.runtime.json` with an owner-only protected DACL
before writing its contents and moves it atomically into place. A local client
can discover the running service and read a snapshot of events without
interactive stdout capture:

```powershell
$runtime = Get-Content "$env:LOCALAPPDATA\Supremal\serve.runtime.json" | ConvertFrom-Json
Invoke-WebRequest `
  -Uri "http://$($runtime.address)/api/v1/events?once=1" `
  -Headers @{ Authorization = "Bearer $($runtime.session_token)" }
```

### Linux (systemd user unit)

Create `~/.config/systemd/user/supremal.service`:

This unit discards stdout so the session token is never written to the systemd
journal, writes the mode `0600` discovery file under `%t/supremal/` (or
`%h/.local/share/supremal/serve.runtime.json`), and sends `SIGTERM` for a
graceful drain and discovery-file cleanup on stop or restart.

```ini
[Unit]
Description=Supremal local service

[Service]
ExecStart=%h/.local/bin/sup serve --db %h/.local/share/supremal/supremal.db --runtime-file %h/.local/share/supremal/serve.runtime.json
StandardOutput=null
StandardError=journal
KillSignal=SIGTERM
TimeoutStopSec=15
Restart=on-failure

[Install]
WantedBy=default.target
```

Enable and start the service with:

```sh
systemctl --user enable --now supremal.service
```

Local clients can then read the private discovery file and query the API:

```sh
runtime="${HOME}/.local/share/supremal/serve.runtime.json"
addr="$(jq -r .address "$runtime")"
token="$(jq -r .session_token "$runtime")"
curl -fsS -H "Authorization: Bearer ${token}" "http://${addr}/api/v1/events?once=1"
```
