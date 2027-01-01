# Supremal Export Bundle Format (`supremal.export.v1`)

This document specifies the on-disk format produced by `sup export` and `sup backup run`, and consumed by `sup restore`. The format is plain JSON, JSON Lines, raw content-addressed files, and standard Git bundles so another tool can inspect, verify, or recover data without running Supremal.

## Directory Layout

An export bundle is a directory containing:

```text
<bundle>/
├── manifest.json            # Written last; format version, inventory counts, SHA-256 of every part
├── records/
│   ├── observations.jsonl   # One JSON object per SQLite row, UTF-8, LF-delimited
│   ├── view_meta.jsonl
│   ├── actions.jsonl
│   ├── action_grants.jsonl
│   ├── action_log.jsonl
│   ├── view_*.jsonl         # Derived view tables (repositories, changes, incidents, etc.)
│   ├── claims.jsonl
│   ├── automation_state.jsonl
│   ├── profile_accounts.jsonl
│   ├── credential_refs.jsonl
│   └── ...                  # All 32 authoritative/state tables
├── files/
│   └── <sha256>             # Raw file bytes; filename equals lowercase hex SHA-256 of content
├── git/
│   └── <repo>.bundle        # Standard `git bundle create ... --all` archive
└── config/
    └── storage.json         # Optional storage role configuration (when present in source)
```

`manifest.json` is written and `fsync`ed last. A directory without `manifest.json` is incomplete and refused on restore.

## `manifest.json`

`manifest.json` is a UTF-8 JSON object with the following fields:

| Field | Type | Meaning |
|---|---|---|
| `format_version` | string | Always `"supremal.export.v1"`. |
| `exported_at_ms` | integer | Unix timestamp in milliseconds when the export ran. |
| `schema_version` | integer | SQLite `PRAGMA user_version` of the exported database. |
| `counts` | object | `{ "tables": { "<name>": <row_count>, ... }, "files": <n>, "git_repositories": <n>, "git_refs": <n> }`. |
| `parts` | array | Every file in the bundle (excluding `manifest.json`), sorted by `path`: `{ "path", "kind", "size_bytes", "sha256" }`. |
| `git_repositories` | array | One entry per bare Git repository: `{ "name", "bundle", "empty", "ref_count", "refs": [{"name", "oid"}] }`. |
| `excluded` | array | Items intentionally left out of the bundle: `{ "item", "category", "reason" }`. |
| `reconnect` | array | Accounts/credentials that must be reconnected after restore: `{ "provider", "instance", "account_id", "login", "scopes", "source", "reason" }`. |

Part `kind` values are `"records"`, `"file"`, `"git_bundle"`, and `"config"`. All `path` values use forward slashes (`/`) and are relative to the bundle root with no `..` components.

## Consistency

Records are read from SQLite inside a single read-only WAL snapshot transaction (`OpenFlags::SQLITE_OPEN_READ_ONLY`), so concurrent writers continue without blocking and all 32 record tables reflect one consistent point in time. Content-addressed files under `files/` are immutable write-once objects verified against their SHA-256 filenames. Git repositories are exported with `git bundle create <out> --all` and their manifest `refs` list is read back directly from the created bundle (`git bundle list-heads`).

## Record JSON Lines (`records/<table>.jsonl`)

- Each line is a single compact JSON object mapping column name to value, terminated by `\n`.
- Empty tables produce a 0-byte file.
- SQLite types map to JSON as: `NULL` → `null`, `INTEGER` → JSON integer, `REAL` → JSON number, `TEXT` → JSON string, `BLOB` → `{"$blob_hex": "<lowercase hex>"}`.
- `profile_accounts.credential_key` is omitted from `records/profile_accounts.jsonl` so local OS keyring references never leave the machine.
- On restore, any `credential_refs` row with `status = "active"` is restored with `status = "missing"` until the operator reconnects the account.

## Secrets and Excluded Data

Secrets are **never** written into a bundle. The following are always excluded and documented in `manifest.json` under `excluded`:

- OS credential store tokens and isolated CLI configs (`gh/`).
- `profile_accounts.credential_key`.
- Rebuildable caches (`rehearsal_cache`, `repository_cache`).
- Rebuildable indexes (`relationships`, `search`).
- Runtime lock files, WAL/SHM sidecars, and pre-migration SQLite backups.

Every non-revoked credential or active profile account is listed in `manifest.json` under `reconnect` so the operator knows exactly what to reconnect after restoring.

## Recovering Git Data with Git Alone

Each non-empty repository in `git/*.bundle` is a standard Git bundle created with `git bundle create`. Without Supremal installed, you can verify and clone it using only `git`:

```sh
git bundle verify path/to/bundle/git/default.bundle
git clone path/to/bundle/git/default.bundle recovered-repo
```

## Verification and Restore Invariants

`sup restore --bundle <dir> --target <dir>` (and `--verify-only`) works completely offline with no network access:

1. Verifies `manifest.json`, `format_version`, `schema_version`, every part's existence, byte size, and SHA-256, every JSONL file's syntax/columns/row count, and every Git bundle before touching the target directory. Any failure is refused and names the damaged part.
2. Refuses a non-empty target directory.
3. Restores records into a fresh SQLite database as historical state: recorded actions are **not** replayed, revoked grants and stopped automation state are **not** revived, and closed incidents are **not** reopened.
4. Recomputes the post-restore inventory and verifies it matches `manifest.counts`.

## Scheduled Backups and Tested Restores

Scheduled backup settings and restore-test history are stored in `<data_root>/backup.json`:

- `sup backup schedule --interval 24h --destination <dir> [--retain 7]` configures periodic consistent exports.
- `sup backup run [--force]` runs an export when due (or immediately with `--force`) and prunes older backups beyond `retain`.
- `sup backup test-restore [--bundle <dir>]` performs an offline restore into a clean temporary directory, verifies inventory match, cleans up, and records `last_tested_restore_at_ms` and `last_tested_restore_ok`.
- `sup backup exit-drill [--data-dir <dir>] [--db <path>] [--keep-temp] [--record-status] [--json]` runs a full offline export -> restore -> re-export -> semantic comparison round-trip plus local command smoke checks (`doctor`, `trunk`, `next`, `rehearse`, `serve`, `ui`).
- `sup export compare --left <dir> --right <dir> [--json]` verifies two bundles and checks semantic equivalence while ignoring `exported_at_ms` and raw `git/*.bundle` packfile bytes.
- `sup backup status` and `sup doctor` display the backup schedule, last backup time, and the date of the last tested restore side by side.

See [docs/exit-drill.md](exit-drill.md) for the complete offline exit-drill runbook, network-isolated execution (`unshare -rn`), backend migration checks, and standalone Git recovery steps.
