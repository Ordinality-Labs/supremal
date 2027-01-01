# Bounded SQLite budget contention (ORD-108)

The existing 50-connection budget admission test intermittently exhausted
SQLite's five-second busy timeout while waiting for `BEGIN IMMEDIATE`.
For example, [Linux job 164564590418](https://github.com/Ordinality-Labs/supremal/actions/runs/53142933872/job/164564590418)
failed two reservations with `database is locked`. This is an availability
failure; the evidence does not show an overbooked budget.

SQLite's default busy timeout increases its sleep intervals to 100 ms. With
many short transactions, contenders can remain asleep after a writer releases
the database. Budget connections now install a busy handler that retries after
a one-millisecond sleep, under the same five-second wall-clock budget per
SQLite busy event. The deadline uses `Instant`, independent of budget-day and
credit-expiry timestamps. An operating system may schedule a sleeping thread
later than requested; elapsed time is checked again before another retry.

The handler only waits and retries SQLite's lock acquisition. It does not retry
an entire reservation, send any job, or convert an error into approval. The
transaction and all limit, credit, account, duplicate-ID and clock checks are
unchanged. A held writer still returns an error at the deadline. Callers can
query the job's status before deciding whether to retry. Shorter sleeps trade
more lock attempts and CPU work for more opportunities to acquire the writer;
this does not guarantee admission under sustained overload.

## Reproducible verification

```sh
cargo test --locked -p forge-store budget::tests::
cargo test --locked -p forge-cli --test integration budget::
```

The original 50-request test and its assertions are unchanged: exactly ten
reservations fit, and the other forty require approval. A real competing-writer
test uses the same handler with a short test deadline; a timeout reads no
business clock, writes no job and reserves no credit. Releasing the writer
then permits the same job ID normally. Another test starts eight actual
`sup budget reserve` processes together against a local temporary store: three
fit the configured limit, five require approval, and the stored total is exact.
No jobs are dispatched and no external service is contacted.

Eight diagnostic runs of the unchanged 50-request test on this cloud session
were 2.337–4.140 seconds before and 0.181–0.602 seconds after the handler change;
all sixteen runs passed. The sporadic CI failure was not reproduced in those
baseline runs. These measurements explain the candidate and are not a live
throughput claim, a guaranteed latency bound, or an additional merge gate.
Required cross-platform CI must pass independently.
