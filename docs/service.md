# Local service and optional login startup (ORD-18)

`sup serve` runs locally with no open network ports:

- Keeps repository observations current and judges new trunk commits.
- Emits desktop notifications only for: a new incident, a changed blocker, or a new decision. Everything else stays quiet. One incident produces one notification, however many batches fail.
- Resumes cleanly from the last committed `seq` after sleep, network loss, restart, or kill.
- Design §19 budgets: `< 150 MB` idle memory, `< 90 s` p95 host-change-to-visible. Three consecutive runs more than 20% slower than baseline fail the build (`check_perf_regression`).

## Optional start at login

### Windows (user startup, no admin required)

Register a logon task with `schtasks`:

```powershell
schtasks /Create /TN "SupremalService" /SC ONLOGON /TR "sup.exe serve" /RL LIMITED
```

### Linux (systemd user unit)

Create `~/.config/systemd/user/supremal.service`:

```ini
[Unit]
Description=Supremal local service

[Service]
ExecStart=%h/.local/bin/sup serve
Restart=on-failure

[Install]
WantedBy=default.target
```

Then enable with `systemctl --user enable --now supremal.service`.
