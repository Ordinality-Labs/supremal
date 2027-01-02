# Local service and optional login startup (ORD-18)

`sup serve` opens a local-only HTTP API, bound to `127.0.0.1:0` by default
(pass `--bind [::1]:0` for IPv6). It prints its bound address and a new
session token on startup; use `--json` to read them programmatically. Treat
the output as a credential and do not send it to logs or shared files. The
store defaults to `SUP_STORE_PATH` or `.supremal/supremal.db`; override it
with `--db PATH`.

Use `Authorization: Bearer <session token>` and the exact bound address as
the HTTP Host on every request. Cross-origin requests are not supported.
See the [OpenAPI contract](schemas/openapi.json) for routes and parameters.
For `GET /api/v1/events`, reconnect using the last received event ID as the
`Last-Event-ID` header or `after` query argument. Use `once=1` to replay a
finite snapshot of committed events and close the stream.

The authenticated API can list synced review items (`GET /api/v1/reviews`) and
save or delete local review drafts (`GET`/`POST`/`DELETE /api/v1/reviews/drafts`)
without contacting a host. To enable host sync and actions, start the API with
`--actor NAME --account github:HOST:USER-ID`
and point `--db` to that account's profile database.
`POST /api/v1/reviews/sync` refreshes GitHub review requests, open review
threads, and mentions for the bound session account, preserving existing SQLite
items if the fetch is partial or fails.
`POST /api/v1/actions` supports `add_label`, `comment`, `reply_review`,
`resolve_thread`, `approve_review`, and `request_changes` (with optional
`draft_id`, `thread`, and `body` fields for review actions). Every mutation
requires a matching, unexpired grant for that actor and repository, an active
account selected by the profile's repository binding rules, Supremal's
credential with host permissions, and the expected revision. Submitting a stale
saved draft returns HTTP `409` before contacting the host. Retries use the same
`Idempotency-Key` and intent to replay terminal outcomes or reconcile
unconfirmed sends via host read-back.

The background service design also calls for:

- Keeps repository observations current and judges new trunk commits.
- Emits desktop notifications only for: a new incident, a changed blocker, or a new decision. Everything else stays quiet. One incident produces one notification, however many batches fail.
- Resumes cleanly from the last committed `seq` after sleep, network loss, restart, or kill.
- Design §19 budgets: `< 150 MB` idle memory, `< 90 s` p95 host-change-to-visible. Three consecutive runs more than 20% slower than baseline fail the build (`check_perf_regression`).

## Optional start at login

Only use a login launcher if it keeps the startup output private and makes
it available to your local client. The following examples do not configure
credential handoff.

### Windows (user startup, no admin required)

Register a logon task with `schtasks`:

```powershell
schtasks /Create /TN "SupremalService" /SC ONLOGON /TR "sup.exe serve" /RL LIMITED
```

### Linux (systemd user unit)

Create `~/.config/systemd/user/supremal.service`:

This example discards the startup address and token instead of writing them
to the journal. Run `sup serve` interactively if a client needs those values.

```ini
[Unit]
Description=Supremal local service

[Service]
ExecStart=%h/.local/bin/sup serve
StandardOutput=null
StandardError=journal
Restart=on-failure

[Install]
WantedBy=default.target
```

Then enable with `systemctl --user enable --now supremal.service`.
