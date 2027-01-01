# Storage conformance review (ORD-60)

R12.3 and design sections 14 and 23 require behavioral evidence before a backend
holds authoritative data. Declaring guarantees is insufficient. This change is
one reviewable slice: reusable suites over the existing role interfaces, local
fault drivers, negative controls, and a report/admission gate. It adds no remote
provider or database choice.

Each pluggable data role gets a public suite. Records and files take a fixture
that can reopen independent handles, interrupt writes at defined boundaries,
and perform a restore. Backend authors supply these controls in their own test
environment; the suite never contains provider queries. Git and rebuildable
indexes run against their existing role interfaces. The fixed OS credential
store has no alternate backend in this design and cannot be certified through
a generic data-store test; no report from these suites admits a secrets backend.

The seeded workload records every acknowledged observation and content-addressed
file. An independent checker compares the entire observed log, payloads, sequence
ordering, and acknowledged content after interruptions and restore. Retrying a
write whose reply was lost must find its original key and cannot add a second
application. Wall-clock observations deliberately move backwards; append order
must still follow sequence numbers. Competing writes share one expected revision.

Local fault drivers terminate real child writers after staging and after durable
commit. They wait for explicit checkpoints, not a timed guess. Narrow internal
checkpoint callbacks share the normal SQLite/filesystem write path and are not
new product APIs. SQLite exhaustion uses its page limit. Filesystem exhaustion
is injected at the staged publication boundary so tests do not fill the host
disk. Dropping a local SQLite connection exercises rollback, not a claimed test
of a nonexistent network transport. Restore drivers round-trip a fresh snapshot.

Reports include suite version, backend version/settings, seed, workload digest,
role, individual checks, and guarantees covered. Admission requires a complete,
passing report for that exact backend/role; failed or incomplete suites refuse
admission. Reports are evidence from a trusted test runner, not signed credentials
or a substitute for review. The existing configuration still restricts selection
to built-in local adapters. Each required data-role guarantee has a deliberately
broken adapter that the same suite must reject.
