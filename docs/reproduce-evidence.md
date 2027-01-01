# ORD-57 verification

Verified on Windows on December 31, 2026, using Docker Desktop's Linux engine.

| Acceptance criterion | Evidence |
| -- | -- |
| Recorded ratchet, Rust test, and Python test failures reproduce | `live_recorded_failures_and_a_local_pass` executes all three in fresh containers using the committed fixture trees |
| Environment differences appear before execution | CLI preflight reports platform, architecture, immutable local image ID, tool-version comparisons, unavailable services, and named secret placeholders before invoking the job |
| User checkout is untouched | `preparation_preserves_dirty_checkout_refs_index_and_worktree_registration` compares dirty contents, index bytes, refs, and worktree registration before and after |
| A local pass is not called fixed | Both the live test and wrapper tests require `did_not_reproduce` and `fix_verified: false` |
| Credentials are not fetched or inherited | The live Python fixture checks the named placeholder and absence of a seeded ambient variable; CLI assertions check that the seeded host credential is absent from output |

Commands completed successfully:

```sh
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo nextest run --workspace --no-tests fail
cargo run -p forge-cli -- --version --json
```

The workspace and nextest runs each passed 603 tests, with four explicitly
ignored tests. The new ignored live acceptance test was then run explicitly
against the image built from `scripts/reproduction/Dockerfile` and passed.
Linux CI now runs that acceptance test as well.

The first workspace run stopped in the existing HTTPS certificate test because
the host's Strawberry OpenSSL executable referenced a nonexistent configuration.
The successful rerun used `OPENSSL_CONF=C:/Program Files/Git/usr/ssl/openssl.cnf`.
No repository change was needed for that machine configuration.

See [usage and limitations](reproduce.md) and the [design review](reproduce-design.md).
