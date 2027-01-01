# ORD-20 implementation verification

Verified January 1, 2027 in the cloud Linux workspace, based on main
`1bd85d6fb30db804349a59d7b9fe836801efd79c`. This verifies the evidence checker
and current entry points, not a seven-day live trial. No production trial was
started, no real comparison records were fabricated, and ORD-20 remains open.

## Delivered

- `scripts/f1_gate.py`: standard-library-only, offline evidence assessment with
  passed/failed/incomplete outcomes and strict validation.
- A deliberately incomplete template and [runbook](f1-live-trial.md), including
  selection rationale, staged-breakage procedure and remaining readiness work.
- Fourteen automated tests, run by the existing three-OS build workflow.

## Checks on this branch

| Check | Result |
| -- | -- |
| Stable Rust | 1.101.0, rustfmt and clippy installed in the cloud workspace |
| `cargo build --locked --workspace` | Passed |
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --locked --workspace --all-targets -- -D warnings` | Passed |
| `cargo test --locked --workspace` | 599 passed, 0 failed, 3 ignored |
| `cargo nextest run --locked --workspace --no-tests fail` | 599 passed, 3 skipped (nextest 0.9.152) |
| `cargo run -p forge-cli -- --version --json` | Passed: `{"name":"sup","version":"0.1.0"}` |
| `python -m unittest scripts.test_f1_gate -v` | 14 passed, including subprocess CLI exit/status checks |
| Template through `python scripts/f1_gate.py … --json` | Exit 2, `ok: false`, `status: incomplete`, 0/7 days |
| `python -m py_compile scripts/f1_gate.py scripts/test_f1_gate.py` | Passed |
| `git diff --check` | Passed |
| `python scripts/automation/stitch_snapshot.py check` | Passed |
| Stitch workspace map and sync dry-run with `--allow-missing-spannercg --allow-dirty` | Passed locally; no publication |

The three ignored Rust tests require disposable Forgejo/Gitea services or an
Azure login and disposable PR. They were not run. No macOS or Windows execution
was available in this session; CI will run the new tests on those platforms.

## Entry-point readiness

Invoked the built `sup` binary in disposable temporary directories. Queried
`trunk --json`, `next --json`, `incident --json`; launched
`mcp --actor f1-readiness --store <temporary db>` and called `forge_trunk` over
JSON-RPC; launched `serve --bind 127.0.0.1:0 --db <temporary db> --json` and sent
an authenticated `GET /api/v1/trunk`. Processes were terminated and temporary
databases removed after the probes. No host requests or user checkout changes
were needed. Session tokens were omitted from the saved output.

[Recorded responses](../fixtures/f1-live-trial/readiness-2027-01-01.json) show
`unknown` / `no_observations` from CLI, MCP and HTTP despite successful exits
and HTTP 200. Next steps and incidents are empty. This is a readiness blocker
for live accuracy measurement, not a passing comparison. PR #29 already owns
the shared observation/query integration. The staged end-to-end breakage and
seven consecutive live days cannot be verified until actual ingestion works;
the synthetic checker tests do not substitute for them.

## Existing Python baseline failures

`python -m unittest discover -s scripts -p 'test_*.py'` runs 34 tests on this
branch before the final trial-identity test was added: 4 errors and 1 skip.
All four errors are in `test_baseline_report`:

- `test_cli_json_and_text_modes`
- `test_date_range_filtering_scopes_landings_and_batches`
- `test_recorded_refreshes_distinguish_clean_conflicted_and_unknown`
- `test_recorded_window_matches_d2_and_evidence_offline`

Each reaches `ValueError: unexpected event kind: pairwise_conflict` (directly
or through the baseline CLI). Repeated the same discovery command in a clean
detached worktree at unchanged `1bd85d6`: 21 tests, the same 4 errors and 1 skip.
All 14 new tests on this branch pass in the targeted suite. The baseline report and replay
fixtures were not changed; reporting work is already represented by PR #62.

The live week, external API budget measurement, staged-breakage ingestion,
independent comparison logs, actual agent usability feedback and Daniel's
keep-running decision remain unverified. The checker assesses operator
assertions; a reviewer must inspect their source evidence before closing the
gate.
