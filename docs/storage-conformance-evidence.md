# ORD-60 verification

The [design review](storage-conformance-design.md) maps R12.3 and design sections
14 and 23 to the shared suites and fault-driver contract. The
[usage guide](storage-conformance.md) explains how another backend runs them.

| Acceptance criterion | Evidence |
| -- | -- |
| SQLite and the filesystem pass | [Recorded seed-42 reports](storage-conformance-local.json), produced from the passing local suites |
| Each required data-role guarantee rejects a broken backend | Negative adapters for records, files, Git data, relationships, and search run through the same public suites and fail admission |
| Acknowledged writes survive | Independent observation/content ledgers and derived-record snapshots are checked after interruptions and restore |
| Lost replies do not lose or duplicate writes | Real writers are killed after durable commit/publication; reads by original key and retries are checked; separate negative controls lose data or duplicate only after the lost reply |
| Repeatable from a seed | Repeated seed-42 SQLite/filesystem runs produce equal reports; seed 43 changes the records workload digest and also passes |

Local Windows validation completed successfully:

```sh
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo nextest run --workspace --no-tests fail
cargo run -p forge-cli -- --version --json
```

The final workspace and nextest runs each passed 607 tests. Four test entry
points are explicitly ignored by default; the new ignored checkpoint worker is
started and exercised by its parent suites. All 11 conformance tests passed.
The host uses Git's installed OpenSSL configuration through `OPENSSL_CONF` for
the existing HTTPS fixture, as in ORD-57; no repository change was needed.

SQLite exhaustion uses a real page limit. Filesystem exhaustion is injected at
the prepared publication boundary. These are process-interruption and recovery
tests, not physical power-loss or destructive host-disk exhaustion tests. The
OS credential store is not certified by the data-backend reports. No new remote
backend, provider choice, or external data transfer is introduced.
