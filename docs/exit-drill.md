# Offline Exit Drill and Backend Migration Verification

This runbook documents how operators and CI verify Supremal's Phase F5 portability guarantees:

- **R12.6 / R20.3**: Offline export, restore, and cross-machine release verification.
- **R12.7**: Semantic bundle equivalence across storage backend migrations.
- **R12.8**: Single-machine offline exit drill with all external and credit-funded services blocked.

## 1. Single-Machine Offline Exit Drill (R12.8)

The `sup backup exit-drill` command runs a complete offline round-trip against a local Supremal installation:

1. Exports the source store into a temporary `supremal.export.v1` bundle.
2. Restores that bundle offline into a clean temporary directory.
3. Re-exports the restored store into a second bundle with a distinct timestamp.
4. Runs `compare_bundles` to prove semantic equivalence across the round-trip.
5. Exercises core local commands against the restored store (`doctor`, `trunk`, `next`, `rehearse`, plus loopback-only `127.0.0.1:0` health checks for `serve` and `ui`).
6. Removes all temporary directories unless `--keep-temp` is passed.

### Standard Invocation

```sh
sup backup exit-drill --data-dir /path/to/supremal-data --json
```

Useful flags:

- `--db <path>`: Explicit SQLite database path (optional; defaults to `<data-dir>/supremal.db`).
- `--keep-temp`: Retain the temporary directory containing `bundle-a/`, `restored/`, and `bundle-b/` for inspection.
- `--record-status`: Record `last_tested_restore_at_ms` and `last_tested_restore_ok` in `<data-dir>/backup.json`.
- `--json`: Emit a structured JSON envelope (`ordinality.forge.v1`).

### Running with Outbound Networking Blocked (Linux)

To prove zero external network egress (no DNS, no cloud APIs, no credit-funded services), run the exit drill inside an isolated network namespace with only loopback enabled:

```sh
unshare -rn bash -euo pipefail -c '
  ip link set lo up
  sup backup exit-drill --data-dir "$1" --json
' _ /path/to/supremal-data
```

All local API (`serve`) and web (`ui`) checks bind to `127.0.0.1:0` (ephemeral loopback port), so no external network access or port reservation is required.

### Safety Invariants

- Secrets, OS keyring tokens, isolated CLI configs (`gh/`), and `profile_accounts.credential_key` are **never** exported or logged.
- Restored stores never replay historical actions, never revive revoked grants or stopped automation state, and never reopen closed incidents.

## 2. Backend Migration Equivalence Check (R12.7)

When moving an installation from SQLite to another backend and back, export a bundle before and after the migration and run `sup export compare`:

```sh
sup export --output /tmp/bundle-before --data-dir /path/to/source --json
# ... migrate to target backend and back ...
sup export --output /tmp/bundle-after --data-dir /path/to/migrated --json

sup export compare --left /tmp/bundle-before --right /tmp/bundle-after --json
```

`sup export compare`:

1. Verifies both bundles first with `verify_bundle` (refusing tampered or incomplete bundles).
2. Compares `format_version`, `schema_version`, `counts`, `excluded`, and `reconnect`.
3. Compares SHA-256 digests of every `records/*.jsonl`, `files/*`, and `config/*` part (recognizing the expected restore-time downgrade of `credential_refs.status` from `active` to `missing`).
4. Compares `git_repositories` entries by repository name, `empty` flag, `head`, and sorted `(ref_name, oid)` maps.
5. Ignores wall-clock `exported_at_ms` timestamps and raw `git/*.bundle` packfile bytes/SHA-256 digests.

Exit codes:

- `0`: Bundles are semantically equivalent.
- `1`: Bundles differ (every differing table, file digest, or Git ref is reported) or one of the bundles failed integrity verification.
- `64`: Invalid CLI usage.

## 3. Independent Git Recovery Without Supremal

Every non-empty repository in `<bundle>/git/*.bundle` is a standard Git bundle created with `git bundle create ... --all`. You can verify and recover it using only stock `git`:

```sh
# Verify bundle integrity and prerequisites inside an empty bare repository
git init --bare /tmp/verify-git
git --git-dir=/tmp/verify-git bundle verify /path/to/bundle/git/default.bundle

# Recover a working checkout using only Git
git clone /path/to/bundle/git/default.bundle /tmp/recovered-repo
```

## 4. CI and Release Automation

- **Pull Requests (`.github/workflows/ci.yml`)**: The `offline-exit-drill` job builds `sup`, seeds a reference fixture via `scripts/seed_exit_drill_store.py`, and runs `sup backup exit-drill --json` plus `git bundle verify` inside `unshare -rn`. It is required by `merge-gate`.
- **Releases (`.github/workflows/release.yml`)**: On every `v*` tag (or manual `workflow_dispatch`), `release-export` builds the release `sup` binary, seeds a reference store, exports a bundle, and uploads only the binary and bundle artifact. `release-restore-verify` runs on a fresh runner with no source checkout, isolates networking with `unshare -rn`, and verifies `sup restore`, `sup export`, `sup export compare`, `sup doctor`, and `git bundle verify` before `release-publish` is allowed to proceed.
