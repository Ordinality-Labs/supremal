# Bounded F2 verification (ORD-34)

The baseline command failed on main `1bd85d6` because the recorded stream now
includes `pairwise_conflict` rehearsal annotations. The report now accepts
those alongside `landing_replay`, without turning either into a landed change,
passing check or failed check. Unfamiliar event kinds still fail explicitly.
The existing three-OS build workflow runs the baseline regression suite.

## Reproduce

```sh
python -m unittest scripts.test_baseline_report -v
python scripts/baseline_report.py fixtures/ordinality-2026-12-28 --json
python scripts/baseline_report.py fixtures/ordinality-2026-12-28 --from 2026-12-30 --to 2026-12-30
SUP_REPLAY_BIN=target/debug/sup python -m unittest scripts.test_replay -v
```

Verified January 1, 2027 in the cloud Linux session. The actual report entry
point succeeds in both JSON and date-filtered text modes. Eleven baseline
tests pass, including the recorded window, annotation isolation and rejection
of unfamiliar events. Twelve replay tests pass with the built `sup` binary,
including the recorded landing-order comparison; no replay test is skipped
when `SUP_REPLAY_BIN` points to the executable. The complete scripts discovery
suite also passes (its optional native replay test requires that variable).

## Measured evidence and limits

The available pre-fix window is December 28, 2026 at 23:02:53 UTC through
December 30 at 18:07:08 UTC: 200 merged changes, 454 trunk commits and 941 queue
batches, of which 659 failed. The median first-green-to-merge time is 203.1
minutes at 111.4 observed landings/day. The 60-minute performance target is not
met. The report exits successfully because it computed the evidence, not
because a performance or development gate passed.

The recorded refresh comparisons identify 608 merges from trunk into change
heads: 291 clean text merges, 314 conflicts and 3 ambiguous orders. Clean text
merges are candidates for avoiding a refresh; they do not establish safe
whole-tree results or prove production savings. The landing-order replay tests
the existing advice through `sup` and verifies the recorded concentration of
repairs. None of this changes a queue or authorizes a host action.

This restores reproducible baseline measurement for ORD-34, not a claim that
F2's production benefit is established. There is no comparable post-fix live
observation set, intervention feedback or measured causal queue-time savings
in this run. Fault/action tests provide separate correctness evidence; they
are not observed production outcomes. Record those limits and continue
independent implementation without elapsed-time or minimum-volume waits.
The owner cancelled ORD-20; no live trial is marked passed.
