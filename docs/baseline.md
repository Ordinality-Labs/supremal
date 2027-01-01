# Baseline: time to verified landing (ORD-7)

**Pre-fix baseline recorded December 30, 2026** from `fixtures/ordinality-2026-12-28` (`Ordinality-Labs/ordinality` at `628e9a62e`), before the ratchet repair in [ORD-2](https://linear.app/ordinality/issue/ORD-2/stop-ordinalitys-main-from-breaking-its-own-file-size-ratchet).

## Run the report

```sh
python scripts/baseline_report.py fixtures/ordinality-2026-12-28
python scripts/baseline_report.py fixtures/ordinality-2026-12-28 --from 2026-12-30 --to 2026-12-30
python scripts/baseline_report.py fixtures/ordinality-2026-12-28 --json
```

JSON output uses schema `ordinality.forge.v1` with command `baseline-report`.

## Pre-fix results (2026-12-28T23:02:53Z to 2026-12-30T18:07:08Z)

| Metric | Result |
| -- | -- |
| Window | 1.79 days (454 `main` commits) |
| Landed PRs | 200 |
| Landings/day (window) | 111.4 (active span 1.24d: 161.5/day) |
| Queue batches | 941 (659 failed, 70%) |
| Trunk broken | ratchet 30%, linux-gate red 32%, either 44% (5.1h broken while gate not red) |
| Publication -> merge | median 234.1m, p90 643.1m, max 2747.3m (n=200) |
| Publication -> ratchet verified | median 240.5m, p90 612.7m, max 2747.3m (n=193; 7 unverified at end) |
| Publication -> strict verified | median 271.5m, p90 612.7m, max 2747.3m (n=192; 8 unverified at end) |
| First green -> merge (D2) | median 203.1m, p90 600.0m, max 2691.0m (n=200) |
| First green -> ratchet verified | median 208.8m, p90 577.7m, max 2691.0m (n=193) |

### Time breakdown

| Part | Result |
| -- | -- |
| Broken trunk (ratchet, total) | median 0.0m, p90 440.6m, max 747.1m (n=200) |
| Broken trunk (either, total) | median 221.7m, p90 444.0m, max 775.5m (n=200) |
| Broken trunk (ratchet, after first green) | median 0.0m, p90 438.5m, max 690.2m (28% of green->merge) |
| Broken trunk (either, after first green) | median 144.7m, p90 438.5m, max 690.2m (57% of green->merge) |
| Queue wall time (batches) | median 16.4m, p90 72.1m, max 143.9m (n=200) |
| Batch CI wall time | median 15.5m, p90 69.5m, max 139.1m (n=200) |
| Batch CI job time | median 128.1m, p90 456.2m, max 1116.8m (n=200) |
| Repair (post-anchor revisions) | median 23.4m, p90 467.6m, max 2674.2m (n=200) |
| Review | Not measured (no review events in fixture) |

### Open and closed unmerged PRs

The checked-in fixture records merged PRs only (`open: 0`, `closed_unmerged: 0`). The script reports `open` and `closed_unmerged` separately when `pr_opened` without landing or `pr_closed` events are present.

## D2 evaluation

- **Target:** median < 60.0m from first passing checks to merge at >= 80.0 landings/day.
- **Pre-fix actual:** median 203.1m at 111.4 landings/day -> **FAIL** (volume met, time target missed by 143.1m).

These are descriptive performance targets, not an activity-volume or calendar
gate. Use available representative evidence and disclose its limits. The
January 1, 2027 owner decision in [Requirements](requirements.md#5-phases)
allows independent implementation and merging without waiting for elapsed
time, intervention counts or feedback.

## Design section 19 baselines

| Operation | Budget (p95) | Status / baseline |
| -- | -- | -- |
| A landing to a verdict from a fast check | 60s | Ratchet ~0.6s (Evidence) |
| Trunk breaks to incident open | 2m | Not measured yet |
| `next --json` for 200 changes | 200ms | Not built yet |
| Rehearse 1 new head against 200 others | 2s | ~0.3s at 666 pairs/s (Evidence) |
| Full rehearsal of 200 heads | 45s | ~30s estimated at 666 pairs/s (Evidence) |
| GitHub API use | 1,000 pts/hr | ~480 pts/hr estimated (Design §10) |
| Web app, diff, memory, store, hosting, restore | Varies | Not built yet |

## Limits

- Recorded fixture covers 200 merged PRs only; open and closed-unmerged PRs are not in `events.jsonl.gz`.
- Review timing is not measured because review events are not recorded in the fixture.
- PR-level check `started_at` timestamps are absent; CI time is reported from queue batch checks only.
- Commit timestamps stand in for push times.
- Strict verified landing requires both `ratchet_broken=false` and `linux_gate=SUCCESS`; missing gate verdicts stay unverified.
- Time overlapping a broken trunk indicates when waiting happened, not a proven causal saving.

## Remaining for ORD-7

1. **Intervention evidence:** record minutes spent and what had to be looked up when representative interventions are available. Missing human feedback remains unmeasured and does not block independent development.
2. **Post-fix comparison:** re-run `scripts/baseline_report.py` using available representative post-fix observations. Publish the window, volume and limits; no waiting period is required.
