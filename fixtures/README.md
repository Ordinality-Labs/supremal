# Fixtures

Record a GitHub change page with the selected Supremal profile, or a Mergify queue
snapshot with `curl` and `SUP_MERGIFY_READ_KEY` (`merge_queue: read`):

```sh
sup fixture record github owner/repo --profile work --output github-page.json
sup fixture record mergify owner/repo --output mergify-status.json
sup fixture clean raw-response.json --output cleaned.json
```

Without `--output`, the cleaned provider response is written to stdout. The
recorders only read from the host. Feed the cleaned JSON directly to a scripted
provider transport to replay it. Cleaning removes known credentials and email
addresses; review the remaining provider content before publishing a fixture.

`ordinality-2026-12-28/` records the pinned Ordinality window in
[Evidence](../docs/evidence.md):

- `events.jsonl.gz`: PRs, revisions, check completions, batch openings, trunk
  ratchet results, and precomputed merge facts. Events are ordered by UTC
  milliseconds and a sequence number for equal timestamps. Commit timestamps
  stand in for push times, as in the original replay.
- `failed_batch_logs.json.gz`: 60 sampled failed batches with redacted job
  excerpts, the trunk ratchet status at opening, and a label with a reason.
  An excerpt that doesn't isolate the cause is labeled `unknown`.
- `rejected-ci-trees.json`: 50 closed, unmerged Mergify drafts from that
  sample. Each row gives the draft PR number, base SHA, draft SHA, and draft
  tree; then the failing job ID, name, and conclusion; and finally the
  actual checkout SHA, its tree, and the independently resolved rejected
  draft tree. The checkout SHAs come from `actions/checkout` logs, not
  check-run head SHAs. Base and checkout tree come from GitHub's Git Commit
  API; the rejected trees come from the fetched draft refs in Ordinality's
  Git history. Jobs were matched by name and failure against `events.jsonl.gz`.
- `expected.json`: the original replay's numbers and ratchet incidents. The
  source report distinguishes 30% ratchet-broken from 44% ratchet-broken **or**
  Linux-gate red. One-off measurements outside the original report are not
  replayed.
- `refreshes.csv`: historical PR commits that merged first-parent `main` into
  a branch head, with the old head, the observed trunk, and the rehearsal
  result. Same-second order is treated as unknown. This records merge commits,
  not push events or the author's intent. Reproduce it from Ordinality Git
  history with `python scripts/refresh_replay.py --repo ORDINALITY_DIR`. The
  offline `python scripts/baseline_report.py --json` report names the refreshes
  that a clean text rehearsal would have avoided.

Run from the Supremal root with Python 3.10 or newer. No Git checkout, credentials,
or network are needed:

```sh
python scripts/replay_check.py fixtures/ordinality-2026-12-28
python scripts/replay_check.py --scan
python -m unittest scripts/test_replay.py -v
```

To also compare landing-order advice against the recorded order, build
`sup`, set `SUP_REPLAY_BIN` to the built executable, and rerun the unittest
command. The comparison models one repair per distinct conflict pair; it
includes only pairs that the replay reproduced and identified unambiguously
with both changes in the recorded order. This is a retrospective comparison
of that subset, not a prediction of production savings.

The offline clock reveals checks at completion and precomputed merge facts only
after their inputs are available. The main-history snapshot has verdicts without
completion times; they are exposed only at the end and associated with their
commits for retrospective reporting.

To rebuild the gzip files from the pinned Ordinality checkout, supply the
original raw JSON (including separately collected `logs.json`):

```sh
python scripts/replay_fetch.py build RAW_DIR --repo ORDINALITY_DIR --output fixtures/ordinality-2026-12-28
```

`replay_fetch.py fetch` (requires authenticated `gh`) and `compute` produce
the other raw inputs in `RAW_DIR`; keep those unredacted inputs outside this
repository. `expected.json` is the independent reference, not generator output.

`open-changes-2026-12-30/` contains a redacted synthetic open-PR replay fixture
(`events.jsonl`) covering review-required, changes-requested, approved, draft,
hold-label, trunk-conflict, `mergeable: "UNKNOWN"` (with and without local
merge rehearsal), unfamiliar provider enums, and partial-label states. The
offline Rust replay harness (`crates/forge-connect/tests/replay_harness.rs`)
replays both `ordinality-2026-12-28/` and `open-changes-2026-12-30/` with
`forge_core::sim::ReplayClock` via `cargo test`.
