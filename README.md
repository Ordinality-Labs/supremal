# Supremal

Supremal is a local-first software forge that gets finished changes onto a working trunk quickly.
The single-machine core is open source under [Apache-2.0](LICENSE). Team and hosted features are paid offerings under Supremal's open-core model.

## Initialize and check setup

Run `sup init` to create the local SQLite store and (when inside a Git repository)
write a starter `.supremal.json` without overwriting existing files:

```sh
sup init
sup doctor
sup stop
```

Every store-backed command resolves the SQLite database path in the same order:

1. `--store PATH` (or legacy `--db PATH` where supported)
2. `SUP_STORE_PATH` environment variable
3. `.supremal/supremal.db`

Run `sup --help` (or `sup <command> --help`) to inspect available commands and flags.

## Rehearse open changes

`sup rehearse --repo .` checks unmerged local branch heads that share history with
`main` (or `HEAD` if there is no local `main`), then compares heads that passed
that check. On a fresh clone with no local feature branches, `sup rehearse` prints
a hint when unmerged remote-tracking branches exist; pass `--include-remotes`
(and optionally `--remote <name>`) to rehearse `refs/remotes/` branches. To choose
revisions explicitly, pass `--trunk <rev>` and repeat `--head <rev>`. Use `--store <path>`
(or legacy `--db <path>`, or `SUP_STORE_PATH`) to
reuse comparisons for unchanged commits across runs. The default limits are 200
heads and 60 seconds; use `--max-heads` and `--timeout-secs` to override them.
An incomplete run exits 2; its pair coverage counts only heads known to pass the
trunk check. A complete run exits 0 and reports text merge results, not whether
the combined changes pass tests.

In a colocated Ordinality repository, Supremal also shows `ord rehearse`
pair verdicts and highlights disagreements with Git. Plain Git reports are
unchanged. Set `SUP_ORD_BIN` to use a different path to the `ord` executable.

With `jj` on PATH, `sup rehearse` and local `sup next` also work in colocated
and standalone Jujutsu workspaces. Supremal reads Jujutsu without snapshotting
or changing its working copy or operation log. It checks trunk and candidates
through the Git backend, not Jujutsu's merge engine. Git does not interpret
stored Jujutsu conflicts or group divergent revisions by change ID. When Git
branch discovery omits a commit, use its full commit ID with `--trunk` or
`--head`. The report lists these limitations and unsupported operations. If
Jujutsu has concurrent operations, Supremal asks Jujutsu to read without
reconciling them, so it can fail until you resolve them in Jujutsu.
When there is no Git `main` and no explicit `--trunk`, Supremal uses Jujutsu's
`trunk()` before falling back to Git's `HEAD`.

Pass `--landing-order` to compare direct conflicts against earlier heads with
conflicts found by merging onto an accumulated tree in the supplied order.
The measurement counts affected heads and skips conflicted merges. For local
queue guidance, pass the heads to `sup next --head <first> --head <second>`
in queue order.

## Reproduce a failed job

`sup reproduce JOB --input job.json --repo PATH --image IMAGE` prepares the
recorded tree and lists environment differences. Add `--run` to execute in a
fresh local container. See [job reproduction](docs/reproduce.md) for the recording
format, secret placeholders, and result meanings.

## Build and test

Use a stable Rust toolchain with `rustfmt` and `clippy` installed. CI uses
[cargo-nextest](https://nexte.st/) for per-test timeouts.

```sh
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo nextest run --workspace --no-tests fail
cargo run -p forge-cli -- --version --json
```

See [merge gate setup](docs/merge-gate.md) for the required checks and repository settings.

See [storage conformance](docs/storage-conformance.md) for the reusable backend
qualification suites, fault-driver contract, and seeded reports.

## Serve Git

`sup serve --git` serves bare repositories to ordinary Git clients. An
existing bare repository at `PATH/team/project.git` is available as
`/team/project.git`. Repository names are case-sensitive; use letters, digits,
dots, hyphens and underscores in each path segment. Manage the repository
root and Git configuration as trusted server files.

```sh
sup serve --git --repos-dir PATH --bind 127.0.0.1:8443 \
  --tls-cert chain.pem --tls-key key.pem \
  --token-file tokens.json --access-log git-access.jsonl
git clone https://127.0.0.1:8443/team/project.git
```

The certificate file is a PEM certificate chain, and the key file is an
unencrypted PKCS#8 PEM private key. Trust the issuing CA on clients. Plain HTTP
is allowed only on loopback. HTTPS uses the operating system TLS stack on
Windows and macOS and requires OpenSSL on Linux. On Windows, put the leaf
certificate first and use an RSA private key: the Schannel PEM loader does not
support ECDSA keys. Supremal loads only the leaf on Windows; ensure any required
intermediate certificates are available separately for chain building.

The token file is a JSON array with `id`, `user`, `repo` (for example,
`team/project`), `secret`, `allowed_action` (`read` or `write`), and
`expires_at_ms` (Unix milliseconds) for each record. Keep the file private, use
unique random secrets, and restart the server to reload credentials. Without
a token file, no requests are authorized. For HTTP Basic, enter the
configured user and use the secret as the password; avoid putting secrets in
remote URLs. Bearer authentication also works. Writes include read access.

Access logs are JSON Lines (stderr by default); they include the authenticated
identity and route template, not request headers or raw request targets.
Use `--max-concurrent-per-user`, `--transfer-timeout-secs`, and
`--max-memory-mb` to tune the defaults of four transfers per user, five
minutes per connection, and a 64 MiB Git packing and pack-cache budget.
The memory budget is not an operating-system process memory limit.
RPC request bodies are staged in temporary files so Git can read the request
while its response streams to the client. The default 1 GiB limit applies per
request and across all active staging files; the server returns HTTP 503 when
the shared staging budget is full.
`--json` prints the startup address and URL as JSON.

## Budget CI and agent jobs

Use `sup budget` to set and check spending limits in the local SQLite store.
Limits can combine repository, provider, agent, and a UTC date (`YYYY-MM-DD`)
or recurring `daily` period. An omitted date gives an all-time limit. Run
`sup budget --help` for the complete command list and flags.

```sh
sup budget set --day daily --repository org/repo --money 2000000 --minutes 120
sup budget credit --provider ci --account work --balance 0 --expires-at-ms 0
sup budget reserve --id job-1 --repository org/repo --provider ci --account work --agent build --money 100000 --minutes 5 --quota-minutes 60
sup budget settle --id job-1 --money 80000 --minutes 4 --net-money 80000
```

Money is in integer USD microdollars. Limits use list price before credits, so
expired or depleted credits cannot make an otherwise over-budget job look safe.
The estimate shows list price, net price and credit expiry separately. Record a
zero balance explicitly when there are no credits; an absent credit record is
unknown. Unbilled jobs retain first claim on available credits up to their
authorized list prices, even after a balance refresh. If the refreshed balance
already reflects a job that is still reserved locally, pass `--billed-job JOB`
for each such job so settlement does not debit its credits again. Quota is the
provider account's remaining minutes before subtracting active reservations in
this store. `sup budget list` shows reserved and settled totals as exact decimal
strings.

Only start a job after its state is `reserved`. When a job is
`pending_approval`, inspect its estimate and reason with `sup budget status`,
then use `approve` or `deny`. Approval is a one-job override and requires a
ceiling for any unknown estimated amount. Cancel a reservation only if there
is no charge; otherwise settle with the provider's actual list and net costs
and actual minutes. Settlement releases the reservation, records any overage,
and compares the actual cost with the original estimate.

This is a local admission ledger, not a runner or a provider billing integration.
Use the same store and trusted inputs for all jobs charged to a budget. Only
trusted operators should change limits or approve exceptions. The dispatching
process must enforce the authorized amounts; the ledger cannot stop a job
running elsewhere.

## Explain a CI result

```sh
sup result explain --input comparison.json --json
sup result declare-inputs --input declaration.json
sup result reuse-policy --check lint --enable
sup result reuse-log --check lint
```

The comparison file contains a `result` and a `candidate`, each with `tree`,
`base_commit`, `check_name`, `workflow_digest`, `environment`, `reporter`,
and `reporter_trusted`. Omit fields or use `null` for unknown values. The
recorded result also has an `id` and a `verdict` (`pass`, `fail`, or
`not-evaluated`). Each side can provide an `inputs` array, for example
`[{"kind":"lockfile","name":"Cargo.lock","fingerprint":"recorded-digest"}]`.
The other input kinds are `path` and `tool-version`. Supply evidence from
trusted sources; this command compares supplied metadata, not CI artifacts or
attestations. Do not include credentials in these files.

The declaration file contains a `declaration` object with `check_name`,
`class` (such as `composable`), and optional `paths`, `lockfiles`, and
`tool_versions` arrays of names. It also contains a `history` array of
previous results in the same format as `result`. A contradictory history
names the pass and fail that invalidate the declaration.

Only composable checks with a verified declaration, matching non-tree
bindings, and identical declared inputs may be reused across trees. Reuse is
off by default and resets when the declaration or its evidence changes.
`reuse-policy --check lint` shows the setting; use `--disable` to turn it off.
`explain` exits 0 for applies, 1 for stale, and 2 when it cannot tell.
Applicability does not change the recorded verdict.

## Classify check failures

```sh
sup classify --input attempts.json --json
```

The input is an object with an `attempts` array; use `--input -` to read from
stdin. Each attempt needs a distinct execution `id` within its `check` and
an `exit_reason`: `passed`, `failed`, `infrastructure`, `quota`, or
`unknown`. Optional `diagnostics` are excerpts, one per failure diagnostic;
an excerpt may include continuation lines. The report distinguishes a code
or test failure from a provider failure, quota exhaustion, and an unknown
failure. A report can list several failures from a single check.

For comparable attempts, supply a `scope` with `tree`, `base`, `workflow`
(check/workflow digest), `environment`, and `reporter` (trusted reporter
identity). A flaky label requires the same test to fail and appear in another
attempt's `passed_tests` under the same scope and check. Use the signature's
`subject` as the test name. A repeated matching failure takes precedence
over a pass. Keep missing scope unknown rather than filling in guessed values.

For each test observed to be flaky, the report gives observed failed and
passed executions (the denominator for frequency), and counts distinct
`delayed_landings` IDs associated with its failures. An infrastructure
failure can suggest a rerun; a repeatable failure never does.

## Sign in directly

`sup auth login` uses a public OAuth client you register with the provider.
For GitHub, use a dedicated OAuth App with device flow enabled. For GitLab
17.9 or later, use a non-confidential app with the device grant enabled and
allow `read_user`. For Forgejo 15 or later, register a public client with
`http://127.0.0.1/` as its redirect URI. The browser and `sup` must run on the
same machine for Forgejo's loopback callback.

```sh
sup auth login --provider github --client-id YOUR_APP_ID
sup auth login --provider gitlab --client-id YOUR_APP_ID
sup auth login --provider forgejo --instance https://forge.example.com --client-id YOUR_APP_ID
sup auth status
sup auth logout --id CREDENTIAL_REFERENCE
```

These sign-ins identify your account and request no write permissions. Existing
commands that reuse a provider CLI continue to use their existing login. Direct
sign-in needs `curl` and an available Windows Credential Manager, macOS
Keychain, or Linux Secret Service with `secret-tool`. The SQLite store keeps
only account metadata and a credential reference. `sup auth status` checks
the host, refreshes expired credentials when possible, and indicates when to
sign in again. Logout removes local credentials; remove the app's authorization
on the host to revoke its tokens there.

## Keep remote accounts in separate profiles

Use a distinct name such as `work` or `personal` for each profile. Profiles
live under `SUP_DATA_DIR` (default `.supremal`) and do not share account
bindings or repository caches. The commands that work on a local clone still
require no account.

For a GitHub account, use its numeric GitHub user ID, not its login or email.
`connect` uses GitHub CLI 2.103 or later to import the existing login
without refreshing its credential, verifies its permanent user ID, and
keeps a separate copy in the operating system credential store.
Use `--gh-user <login>` to import a non-active login
without switching accounts in `gh`. On Linux, an available Secret Service
session and `secret-tool` (from libsecret) are required.
`sup profile work gh-config github:github.com:123`
prints the isolated `GH_CONFIG_DIR` that Supremal uses after connecting.

```sh
sup profile work connect github:github.com:123
sup profile work bind owner/repo github:github.com:123
sup profile work fetch github.com owner/repo
sup profile work open github.com owner/repo
sup profile work search repo
sup profile work suggest repo
sup profile work disconnect github:github.com:123
```

With more than one account for a host, bind that repository explicitly.
Disconnecting invalidates the profile cache and deletes Supremal's copy of
the credential. It does not log out of `gh`, change its active account,
or remove a credential used outside the profile.

## Explain a change

`sup why <change> --events PATH` explains a pull request from a local JSONL
or gzip-compressed JSONL replay. Add `--json` for the machine-readable timeline,
or `--html PATH` to write a single change page to a new file (`--html -` prints it).

```sh
sup why 4791 --events fixtures/ordinality-2026-12-28/events.jsonl.gz --html 4791.html
```

The explanation is current as of the end of the replay, not a live GitHub
read. Missing evidence and unavailable exact job URLs are not inferred.
An operator can pass the same `--events PATH` at `sup mcp` launch to enable
replay-backed answers from `forge_why`; clients cannot supply a file path.

## Stop automation

`sup stop` and `sup resume` resolve the SQLite store in the same order as every
other store-backed command (`--store PATH` / `--db PATH`, then `SUP_STORE_PATH`,
then `.supremal/supremal.db`). Both commands require an
existing store (created by `sup init` or another store command). Run `sup stop` (optionally `--reason <text>`, `--store <path>`, or `--json`). The stop
survives a restart and does not depend on reaching the service or the host. The report
lists recorded sends, uncertain outcomes, and any pauses Supremal recorded.
Mergify read-back uses the optional `SUP_MERGIFY_READ_KEY` with queue read
access. With no key or no connection, unconfirmed Mergify outcomes stay unknown.
Check that a pause still belongs to Supremal before resuming that queue on the
host. Use interactive `sup resume` to reenable automation; revoked grants and
claims are not restored.

## Claim work

Claims resolve the SQLite store from `--store PATH` (or `--db PATH`), then
`SUP_STORE_PATH`, then `.supremal/supremal.db`. For example:

```sh
sup delegate --human oncall --agent repair-bot --delegation-id repair-42 --scope incident --repository org/repo --target 42 --ttl-ms 600000 --max-attempts 2
sup claim --actor repair-bot --delegation-id repair-42 --scope incident --repository org/repo --target 42 --ttl-ms 30000 --json
sup claims --json
sup heartbeat --actor repair-bot --claim-id 1 --ttl-ms 30000
sup release --actor repair-bot --claim-id 1
sup takeover --human oncall --claim-id 1 --ttl-ms 30000
```

Release and takeover are alternatives for an active claim. Use the ID returned
by `sup claim`. Incident reservations consume one repair attempt even if
released or left to expire. A third attempt reports `decision_required`.
Claims on changes (`--scope change`) are advisory. A heartbeat extends a claim
without consuming another attempt, but never past the delegation's expiry.

`sup mcp --actor repair-bot` exposes the same claims, heartbeats, releases and
active-claim list over stdio. Its identity is bound at launch, not by MCP tool
arguments. Use `sup mcp --human NAME` for a human-operated session with takeover
authority. Run human administration commands from a trusted local environment
and keep untrusted clients out of the operator's shell and database. Claims
coordinate work; they do not grant permission for host writes.

## Suggest a landing order

`sup suggest order [--input FILE] [--json]` gives read-only advice from a local
rehearsal snapshot. Without a snapshot it reports that no observations are
available. It does not run rehearsals or change the queue.

The JSON input has `changes` and `conflicts` arrays. Each change has a unique
`id`, optional `agent`, `changed_lines`, `queue_position`, and a `rehearsal`
object with `state: "rehearsed"` or `state: "not_rehearsed"` and a `reason`.
Each conflict has `change_a`, `change_b`, `paths`, an optional `check` and
`derived_rule`, and a `collision_count`. See the
[example snapshot](crates/forge-cli/tests/rehearsal.json).

## Prepare a branch refresh

`sup refresh REPO DATA_DIR TRUNK HEAD <near|waiting> <no-incident|incident-open>`
outputs a JSON decision using the supplied queue and incident state. It never
pushes. A clean branch is left alone, source conflicts produce a bounded agent
packet, and derived conflicts use the rules from the pinned trunk before a
second rehearsal. The CLI runs text and derived-rule checks; callers with
configured whole-tree checks pass them to `ManagedMirror::prepare_refresh`.

The GitHub adapter (`GitHubRefresh`) binds an A2 preview to a rehearsed
candidate. Execution uses the action store and a repository-scoped grant,
rechecks policy through the caller's live conditions, and uses an exact-head
lease to prevent replacing a branch that moved.

See [the recorded refresh replay](fixtures/README.md) for the offline report.

## Get a repair packet

`sup packet <change or incident> [--input FILE] [--max-log-bytes N] [--json]`
returns read-only repair guidance. Use `incident:<id>` to identify an incident
without a snapshot. With no snapshot, the packet reports `data_missing_or_stale`.

The JSON snapshot uses the same fields as the MCP tool `forge_packet`. Supply
the exact `revision` and `base`, `failure_kind`, `signature`, `log_excerpt`,
`reproduction_command` (from a clean checkout of the packet revision), `paths`,
and `checks`. If the snapshot also specifies a different `current_revision`
or a `replaced_by` revision, the command refuses the packet.

For conflicts, supply `other_change`, optionally separate `conflict_paths`, and
an `ord_repair_package` when available (the JSON from `ord rehearse package`
or its inner `pqvcs/repair-package/v1` data).
The response's conflict fields reference the matching sources in
`untrusted_context`; an untruncated repair-package entry contains JSON text.
Targets, logs, and other untrusted context are redacted before being cut to
the byte limit (4,096 by default). Supremal does not run the reproduction
command or change any branch. See the [output schema](docs/schemas/packet.schema.json).

## Browse a local repository

`sup browse tree --repo . --rev HEAD --json` lists a pinned committed tree.
Use `file`, `history`, or `blame` for bounded object reads without a checkout.
See [local repository browsing](docs/browse.md) for byte paths, pagination,
raw downloads, limits, and remaining hosted-browser scope.

## CLI command reference

Run `sup --help` or `sup <command> --help` for full usage details.

| Command | Summary |
| --- | --- |
| `sup init` | Initialize local SQLite store and starter `.supremal.json` |
| `sup doctor` | Check local store, repository config, storage roles, and backups |
| `sup trunk` | Show trunk health and host gate status |
| `sup next` | Show next steps for open changes or local queue guidance |
| `sup why` | Explain why a change is waiting, blocked, or failing |
| `sup incident` | List open trunk or batch incidents |
| `sup report` | Print landing and wait-time reports (`sup report landing`) |
| `sup rehearse` | Trial-merge open branch heads against trunk and each other |
| `sup suggest` | Suggest a landing order from a rehearsal snapshot (`sup suggest order`) |
| `sup diff` | Compare revisions with derived-file and since-last-review awareness |
| `sup packet` | Build a bounded, redacted repair packet for a change or incident |
| `sup refresh` | Prepare a read-only branch refresh decision with derived-file checks |
| `sup classify` | Classify check failures and detect flaky tests |
| `sup reproduce` | Prepare or run a recorded CI failure locally in a container |
| `sup reviews` | Manage local review queue items and drafts |
| `sup route-sim` | Simulate check and job routing decisions |
| `sup claim` | Acquire a work claim for a change or incident |
| `sup claims` | List active claims in the local store |
| `sup delegate` | Grant a scoped delegation to an agent |
| `sup heartbeat` | Extend an active claim lease |
| `sup release` | Release an active claim |
| `sup takeover` | Take over an active claim as a human operator |
| `sup mcp` | Serve claim and why tools over MCP stdio |
| `sup stop` | Emergency stop for all local automation |
| `sup resume` | Interactively re-enable local automation after a stop |
| `sup budget` | Set limits, record credits, and reserve/settle job budgets |
| `sup result` | Explain CI result applicability and manage reuse policies |
| `sup runner` | Register runners, lease jobs, and report runner outcomes |
| `sup repo` | Manage tracked repositories in the local store |
| `sup browse` | Browse committed Git trees, files, history, and blame |
| `sup mirror` | Manage isolated bare Git mirrors |
| `sup fixture` | Record and clean offline event fixtures |
| `sup serve` | Run the local Supremal HTTP API or Git HTTP server |
| `sup ui` | Launch the local Supremal web UI |
| `sup auth` | Sign in directly with OAuth and manage credentials |
| `sup profile` | Isolate remote accounts and repository caches per profile |
| `sup export` | Export local Supremal data into a portable bundle |
| `sup restore` | Verify or restore a Supremal export bundle |
| `sup backup` | Schedule, run, inspect, and test-restore local backups |
