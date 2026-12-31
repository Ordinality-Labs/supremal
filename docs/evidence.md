# Evidence: where landing time goes

**Measured December 30, 2026** on `Ordinality-Labs/ordinality` at `628e9a62e`, from the last 200 merged pull requests, 941 merge-queue batches and 454 commits on `main`. All times are UTC.

See the [Requirements](requirements.md) and [Design](design.md) for how Supremal uses these findings.

**This replaces the first ranking in the discovery workbook** (`docs/forge-discovery.md` in the Ordinality checkout). The workbook put earlier detection of conflicts with `main` first. The replay shows that would save a median of 18 seconds, because the queue already reports those conflicts almost at once. What held changes up was a broken `main`.

## Main was broken, and every batch inherited it

Ordinality keeps a file-size ratchet: a recorded line count per large file, which must match exactly. On December 30 `main` broke its own ratchet three times.

| Broken from | Until | Landed by | Queue batches opened meanwhile | Did the landing batch run the ratchet? |
| -- | -- | -- | -- | -- |
| 03:22 | 10:42 | [#4568](<https://github.com/Ordinality-Labs/ordinality/pull/4568>) | 205, of which 200 failed | No, both jobs were skipped |
| 11:46 | 16:53 | [#4884](<https://github.com/Ordinality-Labs/ordinality/pull/4884>) | 144, of which 137 failed | No, both jobs were skipped |
| 17:26 | Still broken at the 17:42 snapshot | [#4851](<https://github.com/Ordinality-Labs/ordinality/pull/4851>) | 7, of which 4 failed | No, both jobs were skipped |

* For the newest 100 merged PRs, **75% of the time between first passing their checks and merging passed while the ratchet was broken on** `main`**.** For the 100 before them it was 0%, but 44% passed while `main` was red for another reason.
* Across the 42.7-hour window `main` was broken 44% of the time. For 5.1 of those hours CI did not show it as red.
* 659 of 941 batches failed. They used 76% of the queue's 38,354 job-minutes.
* With the ratchet broken, 96% of batches failed. With it intact, 53% did.

### Why it happened

1. The ratchet runs only inside `check (linux static)` and `check (linux automation)`.
2. Those jobs are skipped when a change touches only paths such as `docs/prototypes/` or `scripts/experiment-2/`.
3. The required `check (linux)` gate counts a skipped job as fine, so the batch landed.
4. Every later batch that did run those jobs failed on a problem that was already on `main`.

### Why it lasted

The queue treats each failure as the fault of something in the batch, so it splits the batch and tries again. The repair waits in the same line. [Ordinality-Labs/ordinality#5092](https://github.com/Ordinality-Labs/ordinality/pull/5092) repairs the ratchet. It joined the queue at 15:02, was dropped at 17:27 for a conflict with `main`, and rejoined at 17:45. Merging its 17:41 revision into `628e9a62e` makes the ratchet pass.

### The ratchet also collides with itself

Two PRs that each change the same large file both rewrite its recorded count. Separately they pass. Together the count is wrong. The shared baseline file appears in 24 of the 96 conflicts below and in 29 of the 55 conflicts between PRs open today.

## What else the replay shows

### The three red Windows shards on `628e9a62e`

`sup classify --input fixtures/ordinality-2026-12-28/windows-shard-failures.json`
classifies all three as **code** (observed test failures, not proof of
determinism). The fixture records nextest failures and assertion excerpts
from the [first and only recorded check run on this commit](https://github.com/Ordinality-Labs/ordinality/actions/runs/52805143944).

| Shard | Evidence |
| -- | -- |
| [2](https://github.com/Ordinality-Labs/ordinality/actions/runs/52805143944/job/163454867877) | The keep-alive benchmark expected lower p50 latency, but measured 2.5716 ms with keep-alive versus 2.5464 ms without. |
| [6](https://github.com/Ordinality-Labs/ordinality/actions/runs/52805143944/job/163454868004) | The SCIM audit test expected a limit of five to be faster than a full scan; it measured 900.6341 ms versus 608.5044 ms. |
| [7](https://github.com/Ordinality-Labs/ordinality/actions/runs/52805143944/job/163454867894) | Two tests failed assertions about reconnecting after a stale pooled socket; each got Windows error 10053. These are test failures, not reports of a lost runner. |

The timing failures are not labelled flaky without a matching passing
execution on the same tree. Nextest's end-of-run failure summaries repeat the
same lines in the job logs; they are not reruns. The checked-in 60-batch
sample labels batch *attribution* (28 trunk, 32 unknown) and contains no
infrastructure-labelled batch. An unknown culprit can still have a known
failure class, such as a ratchet violation.

### Other findings

| Question | Result |
| -- | -- |
| How fast does the queue report a conflict with `main`? | Median 0.3 minutes after it exists. All 96 reported conflicts reproduced. |
| Could the conflict have been seen earlier? | Yes. In all 96 cases the two PR heads already conflicted with each other, a median of 59 minutes before the queue's report. |
| Do false alarms matter? | None of the 200 heads that landed had conflicted with `main` beforehand. |
| What ends a queue attempt most often? | "Pull request manually updated": 210 attempts across 59 PRs. Pushing to a waiting branch loses its place. |
| Is CI the slow part? | Not mainly. In the 289 attempts where Mergify reports it, CI was 14% of the time in the queue. |
| What does rehearsal cost? | 4,186 pairs of open heads merged in 6.3 seconds on this workstation. |

## What this means for Supremal

1. **Know whether the trunk works**, by evaluating it directly and never treating a skipped check as a pass.
2. **Tell a shared failure from a change's own failure**, so agents leave healthy branches alone and one of them fixes the cause.
3. **Rehearse open changes against each other**, and run whole-tree checks on what the next batch would produce.
4. Runner speed and CI routing come later. They act on a small share of the wait.

## Fix this in Ordinality now

This does not need Supremal. The ratchet takes under a second and `Privacy & hygiene guard` already runs on every PR and batch, so adding the ratchet there would have stopped all three breakages. To see the current state from the repository root:

```sh
python scripts/check-file-size-ratchet.py --check-slack
```

## Reproduce it

`docs/forge/replay.py` fetches the pinned data with `gh`, repeats the merges locally and prints these numbers. It writes nothing to GitHub or to your branches.

```sh
python docs/forge/replay.py fetch   <dir>
python docs/forge/replay.py compute <dir>
python docs/forge/replay.py report  <dir>
```

Three results came from one-off reads and are not in the script: the CI share, the pairs of open heads, and the [Ordinality-Labs/ordinality#5092](https://github.com/Ordinality-Labs/ordinality/pull/5092) merge. The dequeue reasons are in the workbook.

**Do not use** `git merge-tree --quiet` **for this.** In Git 2.56.0.windows.4 it reported 23 of the 96 real conflicts as clean. The full mode found all of them.

**Limits.** This is one busy repository over two days, and only merged PRs are timed. Commit times stand in for push times. The overlap with a broken `main` shows when the waiting happened. It does not prove that all of it would have been saved.
