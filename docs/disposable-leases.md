# Disposable Git lease release (ORD-107)

Worktree and scratch guards hold shared file locks so reopening a managed
mirror cannot remove live disposable data. Cleanup takes an exclusive lock
and skips removal while any shared lease remains.

Closing a guard's file handle alone can leave its lock alive when a duplicate
or inherited handle still refers to the same open description. On Unix, a
process spawned concurrently by another thread can briefly inherit that
description before exec closes it. Parallel workspace tests reproduced the
symptom: after both worktree guards were dropped, cleanup still left the
synthetic `wt-crashed-999` directory behind.

Both guard destructors now explicitly unlock their own lease after removing
their disposable data. Another guard's independently opened shared lease
continues to prevent cleanup. No sleeps, test skips, timeout changes or weaker
assertions are used.

Deterministic unit tests retain cloned handles while dropping the owning
guards. Both regressions fail with `WouldBlock` without explicit release and
pass with it. The scratch test also keeps a second live guard and verifies
that cleanup stays blocked until that guard drops. Existing managed-mirror
integration tests verify actual Git worktrees and remain unchanged.

```sh
cargo test --locked -p forge-git lease_tests
cargo test --locked -p forge-git --test integration managed_mirror::
cargo test --locked --workspace
cargo nextest run --locked --workspace --no-tests fail
cargo run -p forge-cli -- --version --json
```
