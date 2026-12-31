# Stitch Loop CLI

Install Node.js 20+ and Python 3.11+, then run from the Supremal checkout:

```sh
npm install -g @google/stitch
stitch --version
stitch enable loop
stitch agent-skills add
stitch status --json
```

Use `stitch agent-skills add --target antigravity` if your client requires it.
If status shows no authentication, get approval before running `stitch login`
(the command opens a browser). For headless use, supply `STITCH_API_KEY` or
`STITCH_ACCESS_TOKEN` through the environment; never commit credentials.

The tracked `.stitch.json` binds this repository to workspace
`23be8478-b6e0-4b53-8479-e282cb1cfec9`. To restore the binding, run
`stitch config set workspace 23be8478-b6e0-4b53-8479-e282cb1cfec9`.

## Validate or publish

```sh
python scripts/automation/stitch_snapshot.py check
python scripts/automation/stitch_snapshot.py workspace-map --compact
stitch create context --schema
python scripts/stitch_loop_sync.py --dry-run --allow-missing-spannercg
```

Use `--allow-dirty` only when previewing local changes. Dry-run calls the
installed CLI with `stitch create context --json … --dry-run`, which does not
send data; without an installed CLI it validates locally instead. To include
graph status, pass `--spannercg-json <path>` with the output of
`spannercg status --json --repo Ordinality-Labs/supremal`.

After approval, use `--update` with a signed-in CLI or environment credentials
to create a context, or add `--context-id <id>`
to refresh an existing context via `stitch edit context <id> --json …`. Use
`stitch find contexts` to find the ID of an existing context. The repository
snapshot includes Git IDs and state, workspace package names and paths, core
doc hashes, and optional SpannerCG status. It does not collect logs, SQL results,
analytics, transcripts, or arbitrary source content. Confirm any additional data
streams and workspace access before enabling live publication. To attach a
separately approved local file, use `stitch upload file <path>`.

## GitHub Actions

- Set repository variables `GCP_WIF_PROVIDER` and the read-only
  `GCP_WIF_SERVICE_ACCOUNT` to include SpannerCG status. Provision a WIF
  binding for `Ordinality-Labs/supremal`; the Ordinality repository binding
  does not authorize this repository. The separate SCIP index workflow also
  needs `GCP_WIF_INDEX_SERVICE_ACCOUNT` for writes.
- Optional SpannerCG variables: `SPANNERCG_PROJECT` (default
  `ordinality-spannercg`), `SPANNERCG_INSTANCE` (default `spannercg-free`),
  `SPANNERCG_DATABASE`, and `SPANNERCG_REPO_ID` (default
  `Ordinality-Labs/supremal`).
- Set the repository secret `STITCH_API_KEY` only when ready to publish to
  the bound workspace. Set the optional repository variable
  `STITCH_CONTEXT_ID` to refresh one context instead of creating a new one
  on each update.
- Schedules and manual dry-runs preview only. Main pushes publish when the
  Stitch key and SpannerCG WIF are configured; otherwise they preview.
  Manual `update` requires the Stitch key and can publish without graph
  status when SpannerCG WIF is not configured.
