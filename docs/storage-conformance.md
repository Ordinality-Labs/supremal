# Storage conformance

`forge_store::conformance` provides reusable suites over the storage role ports.
Use an empty, disposable namespace for each run. The suites write, corrupt test
objects, interrupt writers, and restore snapshots. They must never run on user
data.

Run the local suites and print their JSON reports:

```sh
cargo test -p forge-store conformance:: -- --nocapture
```

The [recorded local reports](storage-conformance-local.json) contain a passing
Windows seed-42 run for SQLite and the filesystem, including their versions,
effective settings, individual checks, and workload digests.

The suites run as part of the normal workspace tests on Windows, Linux, and
macOS. The ignored `process_worker` is a child-process entry point, not a skipped
scenario: the parent suites start it explicitly, wait for a named checkpoint,
then terminate it. Each wait is bounded by 15 seconds and an owned process guard
terminates and reaps the child on every exit path.

## Writing a backend fixture

Implement `RecordsFixture` or `FilesFixture` in your backend's test crate. Their
`open` methods return the existing `RecordsStore` or `FileStore` interfaces;
there are no provider queries in the shared suites. Every open addresses the
same empty test namespace. Records handles are opened independently for racing
compare-and-set attempts. `WriterLocked` is an allowed losing outcome for a
single-writer implementation; there must still be exactly one accepted winner,
and a stale expected revision must be refused afterwards.

The fixture must actually exercise each requested fault:

| Fault | Required boundary and recovery |
| -- | -- |
| `KillPrepared` | Terminate a writer after staging, before publication; no new record or content key may appear |
| `KillDurable` | Terminate after durable commit/publication but before replying; the write must be found by key and a retry must not apply it twice |
| `DropConnection` | Abort an uncommitted operation and reopen; previously acknowledged data must remain intact |
| `StorageFull` | Force a storage-full failure before commit/publication; no partial write may appear |

Records fixtures also interrupt a transaction containing two derived records
and their view revision. The previous revision and both previous records must
survive unchanged. A restore must snapshot and round-trip the namespace; the
suite then compares the complete log against its accepted-write ledger. File
fixtures round-trip all published content and deliberately corrupt a separate
probe object after the accepted-file audit.

Call `records_suite(&fixture, seed)` or `files_suite(&fixture, seed)`. Other
pluggable data roles use `git_suite`, `relationships_suite`, and `search_suite`.
Git additionally races ref updates and checks that an invalid object cannot be
published. The existing `push_safety` suite covers the hosted Git publication
protocol's real crash and disk-full boundaries. Rebuildable index suites check
repeatable upsert, exact source revisions, replacement, and deletion.

The fixed OS credential store has no alternate data backend. These suites do
not claim to prove OS secret isolation and cannot admit a secrets backend.
Credential-store validation remains part of the authentication boundary.

## Reports and admission

`Report::to_json()` returns `supremal.storage-conformance.v1` with the suite
version, backend name/version/effective settings, seed, workload digest, role,
per-check results, and guarantees covered. Keep settings descriptive; do not
include passwords or connection strings. Repeating a local run with the same
seed produces the same report; changing the seed changes the generated workload.
Failure entries retain the case and error category, without raw provider error
messages that might contain credentials or connection parameters.

An integration can call `report.admit(descriptor, &current_backend_info)` in its
trusted qualification runner. A failed/incomplete suite, a different role or
backend, or changed software/settings is refused. Report fields cannot be
constructed or deserialized by external callers. This is a test qualification
gate, not a signed authorization token. The application's storage configuration
continues to allow only the built-in local adapters; this work adds no provider
selection or external data transfer.

## Local fault coverage

SQLite tests use the actual observation and multi-record commit paths with
internal checkpoints. Killed child processes exercise WAL recovery and OS lock
release. Storage exhaustion is induced with SQLite's page limit. The connection
case aborts an uncommitted local operation and closes/reopens its handle; it does
not claim to test a network transport.

Filesystem tests use the normal staged, synced, hard-link publication path.
The full-storage error is injected at the prepared publication boundary so a
test never fills the machine's disk. It verifies the error/rollback boundary,
not a physical volume exhaustion or power-loss simulation. Git's existing
fault suite and the export/restore suite continue to run alongside these tests.

Negative adapters break each required guarantee for records, files, Git data,
relationships, and search. Additional controls lose acknowledged records/files
or duplicate a write specifically after a lost reply. The same shared suites
must detect and refuse all of them.
