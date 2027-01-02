# Design

**Status:** draft, December 30, 2026. It implements the [Requirements document](requirements.md) and rests on the [Evidence document](evidence.md). Sections 3 to 11 are detailed enough to build from. Sections 12 to 17 fix the boundaries and rules, and each gets a short design review when its phase starts.

## 1. Shape

```text
GitHub  GitLab  Forgejo  Azure  Mergify        Git, ord and jj repositories
   |       |       |       |       |                        |
   +-------+--- connectors --------+                managed mirrors
                    |                                       |
                    v                                       v
             observation log ----> views <---- trunk monitor and rehearsal
                    |                |
                    v                v
              storage roles    incidents, next steps, evidence, routing
                                     |
                                     v
                 CLI and JSON | MCP | HTTP API and web app
                                     |
                                     v
                      actions: grant, preview, send, confirm
```

Supremal is one program, `sup`, with several roles.

| Role | Started with | Phase |
| -- | -- | -- |
| One-off commands | `sup trunk`, `next`, `why`, `incident`, `rehearse`, `doctor` | F1 |
| Agent server | `sup mcp` | F1 |
| Local service: sync, trunk monitor, notifications, then the web app | `sup serve` | F1, F3 |
| Runner | `sup runner` | F4 |
| Git server | `sup serve --git` | F6 |

Commands work without the service. When it is running they talk to it, so there is always one writer to the local store.

## 2. Technology and layout

| Part | Choice | Reason |
| -- | -- | -- |
| Program | Rust, one workspace | It is what Ordinality's maintainers and agents already build, test and debug. |
| Web app | TypeScript with Preact, built to static files inside the program | It is small and works offline. Node is needed to build it, not to run it. |
| Git | The installed `git` program | Supremal must agree with real Git, so it does not reimplement it. |
| Ordinality | `ord ... --json` (`ordinality.cli.v1`) | A documented boundary. Supremal never reads `.ord/` or links Ordinality's crates. |
| Local store | SQLite in write-ahead mode | One file, transactional, no service to run. |

```text
crates/forge-core      records, rules and decisions; no input or output
crates/forge-store     storage roles, SQLite and filesystem
crates/forge-git       mirrors, worktrees, rehearsal
crates/forge-connect   connector contract, GitHub, Mergify, then others
crates/forge-server    HTTP API, events, MCP
crates/forge-cli       the sup program
web/                   web app
fixtures/              recorded provider data
```

`forge-core` holds every decision as a pure function over records. That makes a decision replayable: the recorded window is a test, not a demonstration.

Dependencies are pinned to exact versions that have been public for at least 7 days, and checked for licence and advisories in CI.

## 3. Records

**The observation log is the source.** Every fact read from outside is appended with its provider, instance, account, native ID, time read, time it happened and a digest of the original payload. Views such as "open changes" are derived from the log and can be rebuilt. Two reads of an unchanged object add nothing.

**Actions are separate.** They record what Supremal intended, sent and confirmed, and are never replayed to rebuild a view.

| Record | Identity | Notes |
| -- | -- | -- |
| Repository | Supremal ID, plus provider, instance and native ID | Keeps old names, mirrors and which copy is authoritative. |
| Change | Supremal ID, plus `Change_ID` if Ordinality supplied one | Links proposals and revisions. |
| Revision | Commit ID | Also keeps tree ID, patch ID, what it replaced and why. |
| Proposal | Provider, instance, repository and number | A PR or MR. |
| Candidate | Trunk commit, ordered revisions and merge method | Gives a tree ID or a conflict. |
| Check | Repository and name | Has a class, inputs, and a command if Supremal can run it. |
| Verdict | Check and tree | Pass, fail or not evaluated, with its basis. |
| Attempt | Provider and batch ID | Candidate, members, start, end, outcome and signatures. |
| Incident | Supremal ID | Cause, first bad landing, repairing change, closing verdict. |
| Landing | Trunk commit | Which changes arrived, and through which attempt. |
| Grant, claim, action | Supremal ID | See sections 9 and 17. |

IDs from providers are kept exactly. An unfamiliar status is stored and shown as itself.

## 4. Trunk health

For each new commit on the trunk and each check that is required or configured:

1. **Observed.** A finished run by a trusted reporter on this commit or an identical tree gives pass or fail.
2. **Evaluated.** Otherwise, if Supremal has a command for the check, it runs it on this tree.
3. **Carried.** Otherwise a failure carries forward until something passes. A pass carries forward only if the check declares its inputs and none changed.
4. **Not evaluated.** Everything else, including skipped, neutral and cancelled runs.

The trunk is **broken** if any verdict is a fail, **unknown** if any is not evaluated, and **working** otherwise. The host's gate is shown beside this and never replaces it.

**Finding the landing.** Walk first-parent commits back to the last pass, evaluating as needed. Search by halves when more than 16 commits lie between. Then look up the batch that landed the first failing commit and record whether it ran the check.

**Finding the repair.** Take open changes that touch a file named in the failure, newest first, up to 20. Merge each into the trunk tip and run the check. A pass marks it as the repair. On December 30 this picks out [Ordinality-Labs/ordinality#5092](https://github.com/Ordinality-Labs/ordinality/pull/5092)'s 17:41 revision.

**Exposure report.** For each check, list path patterns that let a landing batch skip it while a trunk commit can still fail it. This is what would have warned about the ratchet beforehand.

### Running a check safely

A repository's `.supremal.json` configuration on trusted trunk names fast checks:

```json
{
  "$schema": "docs/schemas/supremal-config.schema.json",
  "schema_version": 1,
  "trunk_checks": [
    {
      "name": "file-size-ratchet",
      "run": ["python", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack", "--root", "{subject}"],
      "subject": "{tree}",
      "class": "whole-tree",
      "checker_paths": ["scripts/check-file-size-ratchet.py"],
      "timeout_secs": 30,
      "fast": true
    }
  ]
}
```

`{tool}` is a checkout of the last trusted trunk commit. `{tree}` is the tree being judged and is treated as data. When `subject` is set, `run` must place `{subject}` explicitly where the checker expects its target path (for example after `--root`), rather than relying on implicit positional appending. A change can therefore not rewrite the checker that judges it. If a check cannot separate the two, or a change edits the checker, it runs only in the sandbox of section 20 and says so.

## 5. Failure signatures and incidents

A **signature** is `(check, kind, subject)`, for example `(file-size-ratchet, over-baseline, docs/prototypes/app.js)`. Each known check has a small parser. The fallback is the job, step and first error line, with numbers, hashes, times and temporary paths removed.

Attribution runs in this order and stops at the first match:

1. **Infrastructure:** a known pattern such as a lost runner, a network failure or a quota.
2. **Trunk:** the trunk commit under the batch has the same signature.
3. **One change:** the failure appears when exactly one member is merged alone. If Supremal cannot run the check, it needs history: every finished batch with that change shows the signature and at least two without it do not.
4. **Combination:** the trunk and each member pass alone but fail together.
5. **Unknown.** This is an acceptable answer. Blaming a change wrongly is not.

An **incident** opens when the trunk is broken, or when one signature appears in 3 of the last 10 batches with no change common to them all. It closes only on a passing verdict for a later trunk commit. The thresholds are settings, tuned against the recorded window.

## 6. The next step for each change

Each open change gets the first answer that applies.

| Order | Situation | Step | What it says |
| -- | -- | -- | -- |
| 1 | Data is missing or too old, including the trunk's verdict for a check this change fails | Unknown | What could not be read, and since when. |
| 2 | Its own current revision fails a check that passes on the trunk | Repair | The job, the failure and how to reproduce it. |
| 3 | It conflicts with the trunk | Repair | The paths and the landing that caused it. |
| 4 | An incident is open and this change repairs it | Decide | Offer to move it to the front. |
| 5 | An incident is open | Wait | "Not caused by this change. Do not push." |
| 6 | It needs a review, a release from hold, a budget or a policy decision | Decide | Who can decide. |
| 7 | It will conflict with a change ahead of it | Wait | Which change, which paths, and when repair will be needed. |
| 8 | Checks are running or it is queued | Wait | Position and normal duration. |

Every answer includes a stable reason code, the evidence behind it and its age. The order is a table in `forge-core`, so changing it is a reviewed change with a replay.

## 7. Check classes and derived files

| Class | Meaning | Consequence |
| -- | -- | -- |
| Local | Depends only on the files the change touches | Can be judged on the change alone. |
| Composable | If two changes pass apart, they pass together | Can be reused when its declared inputs match. |
| Whole-tree | Depends on the repository as a whole | Must run on every candidate. Never skipped, never reused. |
| External | Depends on time, network or a service | Never reused. |

New checks start as whole-tree. A check is relaxed only by an owner's decision, and any "pass apart, fail together" result moves it back.

**Derived files** are produced from the rest of the tree, such as recorded line counts, manifests and generated indexes. A repository lists each one with a rule:

* **Regenerate:** run the generator on the merged tree.
* **Add the differences:** for a table of numbers, new value = trunk value + each change's difference from its own base. For recorded line counts this equals the real count whenever the text merges cleanly.

The check then runs on the result. If the result is looser than the changes themselves introduced, Supremal refuses and asks. Supremal applies a rule only inside a granted action or its own queue, because a connected host does its own merge.

Set the rules in `.supremal.json` on trusted trunk. For example, Ordinality's
line-count baseline uses:

```json
{
  "derived_files": [
    {
      "path": "scripts/file-size-ratchet-baseline.json",
      "rule": "add_differences",
      "format": "file_size_ratchet",
      "check": ["python", "{tool}/scripts/check-file-size-ratchet.py", "--root", "{tree}", "--check-slack"]
    }
  ]
}
```

Paths match exactly. Omit `format` for a flat JSON object of unsigned
integer caps. The `file_size_ratchet` format has a required `max_lines` cap
and separate numeric tables for `allowlist`, `test_allowlist`, and
`inline_test_allowlist`. For `regenerate`, add a `generate` argument array:
the generator writes the proposed table to stdout, not to the candidate.
The same budget applies to both rules, including regenerated caps.

Commands run without a shell, with the pinned trunk checkout as their
working directory. Start with `{tool}/path` for an executable, or a host
interpreter name followed by `{tool}/path` for a script. Pass `{tree}`
as the directory to inspect, not to execute from.
`{path}` is the repository-relative derived path and `{trunk}` is the
pinned trunk commit. A check must exit successfully and leave the
candidate unchanged.

`ManagedMirror::resolve_derived_files` returns a Git patch against the
pinned trunk, including the clean source edits and the checked derived
files. It returns no patch if there are no affected derived files, the
checked candidate is identical to trunk, or a resolution is refused.
It does not update a branch or the user's checkout.

## 8. Rehearsal

**Engine.** `git merge-tree --write-tree --stdin`, because GitHub and Mergify merge with Git. New objects go to a scratch directory that is deleted afterwards. Never use `--quiet`: it reported 23 of 96 real conflicts as clean. Repositories hosted natively by Ordinality use `ord rehearse`, and any disagreement between the two is shown.

**Stages.**

1. Each open head against the trunk. Heads that conflict stop here.
2. Each pair of remaining heads.
3. The next candidates in queue order, built up one change at a time.
4. Fast whole-tree checks on each of those candidates. This stage would have caught the three breakages.

**Keeping current.** A new head costs one comparison per open change. A trunk move costs one per open head, plus stages 3 and 4. A result is keyed by its commits, so it is never reused for different ones.

**Limits.** 200 heads and 60 seconds by default. A run that hits a limit reports what it covered and is never shown as clean. A clean text merge is described as exactly that, not as "compatible".

**Advice.** Changes that conflict only in a derived file point to its rule. Two small conflicting changes by the same agent may be worth combining. Otherwise suggest landing first the change that blocks fewest others.

## 9. Actions

| Class | Examples | Default |
| -- | -- | -- |
| A0 | Read, compute, rehearse | Allowed |
| A1 | Label, comment, pause or resume a queue, change priority, rerun a failed job | Needs a grant for the repository |
| A2 | Push a refresh or repair to a branch, open or edit a PR | Needs a grant and a preview |
| A3 | Merge, publish, spend, change policy, delete, switch authority | Needs a person's approval every time |

A **grant** names the actor, repository, class, kinds of action, expiry and a rate limit. An agent cannot create, widen or renew one. Text in a repository cannot either.

Each action moves through these states:

```text
drafted -> previewed -> approved -> sending -> confirmed
                 |          |           |----> unconfirmed -> read back -> confirmed or not sent
                 |          |--> superseded   (revision, permission or policy changed)
                 |--> refused
```

The intent and its idempotency key are stored before anything is sent. If the reply is lost, Supremal reads the host to find out what happened. It retries only after establishing that nothing did.

**Trunk repair, once granted:**

1. Use Mergify's `trunk-fix` priority rule with `allow_checks_interruption: true` to move a recognized repair to the front. An operator-configured scheduled freeze can exclude that label.
2. An optional hard pause saves queue work during a confirmed incident while there is no ready repair. Give the incident as the reason. A hard pause blocks even priority repairs, so label a ready repair before lifting Supremal's pause. Also lift Supremal's pause if the trunk passes without a repair.
3. Never lift a pause that cannot be attributed to Supremal. If a Supremal pause exceeds its time limit, ask the operator.

Mergify uses `PUT /v1/repos/{owner}/{repo}/merge-queue/pause` to pause and `DELETE` on the same endpoint to resume, with a separate application key scoped to `merge_queue_pause: write`. Pause ownership is checked with the read key before resuming; the API does not offer a conditional delete, so operators should not replace a Supremal pause concurrently with automatic recovery. Use priority alone where that coordination is not possible.

Use the same SQLite store for queue control, startup and `sup doctor` (set `SUP_STORE_PATH` to its path). The controller records the pause intent before sending it, so startup and doctor can warn about both active and unconfirmed pauses without contacting Mergify.

**Refreshing a branch** happens only when a rehearsal shows a conflict, the change is close to landing, and no incident is open.

## 10. Connectors and sync

A connector implements a fixed contract: identify, list changed, read one, capabilities, and act. It returns records in Supremal's terms together with the provider's originals. Every list says whether it is complete.

Today's `ord pr` adapters are the starting inventory:

| Capability | GitHub | GitLab | Azure DevOps | Gitea and Forgejo |
| -- | -- | -- | -- | -- |
| Checks | Yes | Yes | Yes | No |
| Reviews | Yes | Yes | Yes | Yes |
| Inline comments and threads | Yes | Yes | Yes | No |
| Diff and edit | Yes | Yes | Yes | No |
| Merge queue | Yes | Yes | No | No |

Supremal talks to provider APIs directly where that table says no or where it needs more than `ord pr` returns. GitHub starts with GraphQL through the user's `gh` login.

**Mergify** is a connector of its own. `GET /v1/repos/{owner}/{repo}/merge-queue/status` gives live batches with a `merge_queue: read` key, pinned with the `Mergify-Version` header. History comes from its draft PRs and check summaries on GitHub, as in the evidence.

**What is polled**

| Data | Every | Approximate GitHub cost an hour |
| -- | -- | -- |
| Trunk tip | 30 seconds | 120 points |
| Open changes and their latest checks, up to 200 | 60 seconds | 240 points |
| New queue batches | 60 seconds | 120 points |
| Closed history | On demand | Within what is left |

The cap is 1,000 of the 5,000 points a user gets each hour, because agents often share the same login. Supremal reads the remaining allowance, slows down before the limit and gives foreground requests priority.

**Webhooks** arrive with team mode. A delivery is checked, deduplicated by its ID and used only as a reason to read the source again.

## 11. Identity and credentials

An **account** is a provider, an instance and that provider's permanent user ID. Never an email address or a commit author. A **profile** is a hard boundary around accounts, cache, search and notifications.

| Provider | Reuse an existing login | Sign in directly |
| -- | -- | -- |
| GitHub | `gh`, with one `GH_CONFIG_DIR` per account | Device flow |
| GitLab | `glab` | Device flow |
| Forgejo | None | Authorization code with PKCE on a loopback address; it has no device flow |
| Azure DevOps | `az` | No separate flow; see [Azure DevOps authentication](azure-devops.md#authentication) |

Supremal imports an existing GitHub CLI credential at the operator's request,
verifies the permanent user ID, and stores its own copy in Windows Credential
Manager, the macOS Keychain or Secret Service on Linux. It passes the
credential to the isolated `gh` child and deletes its own copy on
disconnect without changing the original login. The profile database holds a
stable keyring reference per account, not the token. A profile move preserves
that reference. Profiles created with schema 9 must upgrade at their original
location before moving so the migration can retain their original keyring keys.

Every request resolves one account from the repository binding or an explicit choice. If two would fit, it stops and asks.

## 12. CI evidence

A result counts for a candidate only if all of these are known and match: tree, base commit, check and workflow digest, environment, and a trusted reporter. Each comparison gives **applies**, **stale because of X**, or **cannot tell**. Only the first can satisfy a rule.

Reusing a result for a different tree is off by default. It is possible only for composable checks whose declared inputs are identical in both trees. A cache speeds up a run. It is never a result.

Failures are sorted into code, flaky, infrastructure, quota and unknown, using the exit reason, the signature and reruns of the same tree. A flaky label needs both a pass and a fail on one tree.

## 13. Routing and runners

Routing answers three questions in order: which evidence is required, where the work *may* run, and where it *should* run.

1. **Filter.** Platform, architecture, tools, trust class, network, secrets, region and licence are hard limits.
2. **Rank.** First by the predicted change in landing time, then reliability, then cost after credits.
3. **Explain.** Show each rejected destination with its reason.

It starts as a simulation over recorded jobs. The first real dispatch uses the runner input that `check.yml` already accepts.

**Supremal's own runner** asks for work and receives a lease: a job, an expiry and a fence number that only increases. It renews the lease, streams logs and returns a result with its fence. If the lease expires the job is offered again with a higher fence, and anything carrying the old one is refused. A job that publishes is never retried automatically.

| Trust class | Runs | Isolation |
| -- | -- | -- |
| Untrusted | Forks and unreviewed changes | A new container or virtual machine, no secrets, limited network |
| Trusted | Reviewed branches | A new container, scoped short-lived credentials |
| Protected | Releases | Dedicated machine or environment, approval required |

The rules that choose checks, runners and budgets come from the trunk, never from the change being tested.

## 14. Storage

Each role has its own small interface with operations in Supremal's terms, such as "commit these records if the revision is still 41". There is no general query layer.

| Role | Must guarantee | Local default | Alternatives |
| -- | -- | -- | -- |
| Records (authoritative) | Atomic multi-record commit, compare-and-set, unique keys, read your own writes, ordered append | SQLite | MongoDB, PostgreSQL |
| Git data (authoritative for hosted repositories) | Objects durable before refs, atomic ref updates with expected values | Bare repositories on disk | S3-compatible storage, after a separate trial |
| Files | Content-addressed, write once, range reads, checksums | Filesystem | S3-compatible storage |
| Relationships (rebuildable) | Repeatable upsert, tagged with source revision | SQLite tables | CognoDB |
| Search (rebuildable) | Same | SQLite full-text | SpannerCG for code |
| Secrets | Protected by the operating system | System credential store | None |

Local backend names are `sqlite`, `bare-git`, `filesystem`, `sqlite-tables`,
`sqlite-fts`, and `system-credential-store`, respectively. To explicitly select a
backend, put a section such as `"records": { "backend": "sqlite" }` in
`storage.json` in the Supremal data directory, or set `SUPREMAL_STORAGE_CONFIG` to
the path of another configuration file. Omitted roles use their local defaults.
`sup doctor` reports the selected backends and whether each role is authoritative.

What the alternatives need:

* **MongoDB:** a replica set (Atlas has one), transactions with majority write concern, and unique indexes. Documents stop at 16 MiB and GridFS cannot replace a file atomically, so large content is written once under its hash and then pointed to.
* **S3-compatible storage:** `If-None-Match` to create and `If-Match` to replace. A provider without both can hold files but not refs.
* **CognoDB:** it speaks Bolt and Cypher, runs only as a managed service and lists no official Rust driver. A Bolt connection needs a short trial first. It never holds the only copy of anything.

A backend may be authoritative only after it passes the storage tests: races, killed writers, lost replies, clock changes, full disks and restores.

**Export bundle.** A directory holding `manifest.json` (format version, counts, SHA-256 of every part), Git bundles, records as JSON lines, files by hash, and a list of anything left out. Restoring needs only Supremal and Git. Moving between backends is an export, an import, a comparison and a switch. The old store stays readable until the user removes it.

## 15. Repository hosting

Supremal hosts bare repositories and runs Git's own `upload-pack` and `receive-pack`. HTTPS comes first, then SSH.

**A push, step by step**

1. Authenticate, and find the actor's rights on this repository.
2. Git receives the objects into its quarantine area. A push that fails here leaves nothing behind.
3. The policy step checks protected refs, sizes, secrets and required signatures.
4. Objects become durable, then all refs change in one transaction with their expected old values.
5. The push is recorded, and notifications and indexing are queued.

**Git's refs are the truth.** The record of a push is written in the same step where possible and repaired from Git at startup. A crash between steps 4 and 5 loses a notification, never a commit.

| Operation | Rule |
| -- | -- |
| Mirroring | One direction only. The default is an incoming, read-only copy. |
| Switching authority | Mirror, freeze the source, final sync and compare, switch, mirror back, then seal. Each step can be resumed. Until sealing, a rollback carries new writes back. |
| Forks | Separate object stores by default. Sharing only between repositories with the same owner and visibility. |
| Maintenance | Unreachable objects are kept at least 14 days, and longer if a review, queue, proof or backup holds them. |
| Large files | The Git LFS batch API over the file store. |
| Ordinality repositories | Git carries the code. `.ordb` history bundles are checked with `ord bundle verify` when they arrive and stored beside it. |

## 16. Native review and landing

**Review.** Each review is tied to the revision its author saw. After a rewrite, Supremal compares patches. An unchanged patch can keep its approval if policy allows. A changed patch, or any conflict resolution, asks for a new review and shows only the difference.

**Landing** runs one loop per trunk:

1. If the trunk is broken, hold everything except the chosen repair, which is tested alone.
2. Build the next candidate, using rehearsal results and derived-file rules.
3. Run required checks, always including every whole-tree check.
4. If it passes, recheck policy and approvals, then move the ref only if it still has the expected value.
5. If it fails, attribute the failure (section 5). Trunk: open an incident and do not split. One change: remove it and keep the others in place. Combination or unknown: split, within a limit.
6. Judge the trunk again after landing.

The queue refuses to start if another merger is active on the branch. Bounded representative shadow replay verifies its decisions without acting before production landing is enabled. No fixed-duration observation or minimum job count delays independent development or merging; production actions still require authorization and policy checks.

## 17. Agents

Agents use the same JSON as people, over the command line or MCP.

| MCP tool | Does | Class |
| -- | -- | -- |
| `forge_trunk` | Is the trunk working, and if not, why | A0 |
| `forge_next` | What to work on, or that nothing is needed | A0 |
| `forge_why` | Why one change has not landed | A0 |
| `forge_packet` | Everything needed for one repair | A0 |
| `forge_claim`, `forge_release` | Reserve or give up a piece of work | A0, local |
| `forge_request` | Ask for an action, returning a preview | Class of the action |

A **claim** has an owner, a scope, an expiry and a heartbeat. Claims on incidents are exclusive. Claims on ordinary changes are advice, because agents that do not use Supremal cannot see them.

A **packet** holds the exact revision and base, the signature and a bounded log excerpt, a command to reproduce it, the paths involved, the checks to run, limits on attempts and time, and a list of things not to do. It can include `ord`'s repair package (`pqvcs/repair-package/v1`). Text that came from a repository or a log is marked as untrusted.

Default limits: 3 repairs at once, 2 attempts per incident, then a person decides.

## 18. Interfaces

**JSON.** Every command prints `{schema, command, ok, data}` with schema `ordinality.forge.v1`, following `ord`'s envelope. Exit codes follow `ord rehearse`: 0 complete, 1 refused or failed, 2 incomplete, 64 usage, 74 unreadable input. A broken trunk is data, so it exits 0 unless `--fail-on broken` is given.

**HTTP.** `/api/v1` on a loopback address, described by OpenAPI, with cursor pages, idempotency keys and one event stream. The web app has no private access.

**Web app**

| View | Shows |
| -- | -- |
| Landing (first screen) | Trunk state, open incident, then changes by next step |
| Change | A timeline of revisions, checks, queue attempts and reviews, with the reason it has not landed |
| Trunk | Each check's verdict and history, breakages and exposure |
| Rehearsal | Conflicts between open changes, the next batch and derived files |
| Reviews | What needs an answer, with a diff view |
| Activity | Actions, grants and agents, with a stop button |
| Settings | Accounts, repositories, storage and limits |

It starts from the tokens in `docs/prototypes/tokens.css`. State is always written in words as well as color.

**Search and code relationships.** SpannerCG answers questions about code. Supremal stores relationships between changes, checks, incidents, people and releases, and joins the two by repository and commit.

## 19. Performance budgets

**Reference machine:** Daniel's workstation (Intel Core Ultra 9 288V, 8 cores, 32 GB, SSD, Windows). **Reference workload:** one repository with 12,000 commits and 360 MB of packs, 200 open changes, 500 queue batches and 350 landings a day. These are targets. Where a measurement exists it is given.

| Operation | Budget (p95) | Measured so far |
| -- | -- | -- |
| A landing to a verdict from a fast check | 60 seconds | The ratchet takes about 0.6 seconds |
| Trunk breaks to incident open | 2 minutes | None |
| `next --json` for 200 changes | 200 ms | None |
| Rehearse one new head against 200 others | 2 seconds | About 0.3 seconds at 666 pairs a second |
| Full rehearsal of 200 heads | 45 seconds | About 30 seconds at the same rate |
| Web app to first useful view | 1 second | None |
| Open a 10,000-line diff | 1 second, then smooth scrolling | None |
| Host change to visible in Supremal | 90 seconds | None |
| GitHub API use | 1,000 points an hour | About 480 estimated |
| Memory when idle, and at peak without Git | 150 MB, 1 GB | None |
| Store growth per 1,000 landed changes | 100 MB | None |
| Hosted clone, compared with plain Git on the same disk | No more than 10% slower | None |
| Push accepted, small pack, local network | 1 second | None |
| Full restore of the reference workload | 15 minutes | None |

F0 records the missing baselines it can. When a budget is missed, the output says so and the work continues or stops safely. It never reports success early.

## 20. Security

The [threat model](threat-model.md) is the canonical record of the protections, proving tests, accepted risks and approval gates for [ORD-25](https://linear.app/ordinality/issue/ORD-25) and [R18.1](requirements.md#r18-security-and-privacy).

**What we protect.** The local SQLite observations and action ledger; managed bare mirrors, disposable worktrees and the user's own checkout; GitHub and Mergify credentials and future GitLab, Gitea/Forgejo and Azure DevOps credentials; host repository, queue and PR state (F2); the local API (F3); hosted repositories and private forks (F6); and CI evidence and release provenance (F4/F8/F9).

**From whom.** Untrusted repository, PR, issue and log authors; compromised or misbehaving agents and MCP clients; untrusted or compromised runners; malicious web pages; network interceptors and forged webhook senders; and compromised dependencies or extensions.

| Zone | Contains | Rule |
| -- | -- | -- |
| Outside | Repository content, PR/issue text, logs, webhooks | Treat as data, not commands or authority. |
| Workers | Git, parsers, checks, previews | No host credentials; limit time, memory, disk and network. |
| Core | `forge-core` decisions | Pure, dependency-free `no_std`; accept typed records, with provenance checked separately. |
| Store | `forge-store` observations, views and action ledger | Single-writer SQLite WAL; rebuilding views cannot replay actions. |
| Connectors and credentials | `forge-connect` provider I/O, tokens and keys | Use the bound account and least scope; only the connector that needs a credential can use it. |
| Agents and runners | Other people's code and models | Grants authorize actions, claims coordinate work, and fenced leases limit runner authority. |

These are design boundaries; the [evidence table](threat-model.md#threats-and-proving-tests) distinguishes current coverage from future acceptance tests.

| Threat | Protection and owner | Evidence or acceptance test |
| -- | -- | -- |
| Instructions hidden in a repository, PR, issue or log | Read-only dispatch and bounded, labelled MCP data (ORD-17); complete packets preserve the split (ORD-29); text grants no authority (ORD-27). | Existing: `marks_planted_instructions_as_untrusted_and_isolated`. Planned: planted instructions never authorize a write. |
| A change edits its own checker | Trusted trunk checker and typed verdict rules (ORD-12); check code that needs isolation runs only in a sandbox (ORD-26). | Existing: `change_editing_checker_cannot_be_judged_by_its_own_version`. Planned: the candidate cannot choose its checker; no sandbox means not evaluated. |
| Git hooks, configuration and crafted options | Managed mirrors disable hooks, fsmonitor, external diff, LFS filter commands and submodule recursion; validate names and revisions and use option delimiters where supported (ORD-11). | Existing: `user_checkout_and_hooks_stay_byte_identical_and_hostile_hooks_never_run`, `rejects_option_injection_arguments`. Planned (ORD-11/26): worker cannot access credentials or network. |
| Stolen or leaked tokens | Delegated GitHub auth (ORD-9), selected CLI/packet redaction (ORD-16/17), CI secret scan (ORD-5), scoped profiles and OS credential storage (ORD-38/39). | Existing: `seeded_token_never_appears_in_output`, `packet_redacts_log_credentials_before_bounding`, Gitleaks. Planned: seed secrets across storage, logs, exports and packets. |
| Agent exceeds its grant or claim | Scoped grants, previews, rechecks and confirmation (ORD-27); claims and attempt limits (ORD-30); stop and revoke (ORD-32). | Planned: out-of-scope or stale authorization sends nothing; claim limits and stop fence new sends. |
| Duplicate or lost action after a crash or lost reply | WAL and unique ledger keys (ORD-8); persist intent before send, recheck, then read back an uncertain result before retrying (ORD-27). | Existing: `rebuild_views_is_deterministic_and_leaves_actions_untouched`. Planned: interrupted send is reconciled without a duplicate. |
| Web page attacks the local service | Loopback only, a session token, strict Host/Origin checks and no cross-origin access (ORD-35). | Planned: cross-origin, remote and rebound requests fail. |
| Forged or repeated webhooks | Signed outbound deliveries (ORD-93); inbound verification, deduplication by delivery ID and a fresh source read (ORD-98). | Planned: forged, repeated, delayed and reordered deliveries cannot change state incorrectly. |
| Compromised runner reports a false pass | Exact input binding (ORD-49); trust classes, fences, authenticated reporting and protected release runners (ORD-55/56). | Existing: `untrusted_reporter_is_not_accepted_as_pass` on typed inputs. Planned: wrong-tree, expired-fence and untrusted results do not pass. |
| Private data crosses a fork or profile | Separate profile stores and account selection (ORD-38); separate fork object stores by default and permission checks before disclosure (ORD-77). | Planned: another profile or fork cannot infer private objects. |
| Compromised dependency, extension or release | Locked dependencies and advisory/license checks (ORD-5); isolated, permission-scoped extensions (ORD-95); signed releases with provenance (ORD-102). | Existing: CI **Licenses and advisories**. Planned: extensions stay within permissions and releases verify offline. |

**Accepted risks.** A compromised workstation is outside the single-user F1 boundary; delegated `gh` authentication avoids storing another token until direct sign-in ships; agents with external shell or host access are outside `sup`'s enforcement. F1 has no host-write interface, so it has no runtime grant enforcement; that is not acceptable once a write path exists. If a fresh container or VM with no credentials, no network, a read-only tree and resource limits is unavailable, accept a not-evaluated verdict rather than running unsandboxed. See the [risk limits and rationale](threat-model.md#accepted-risks-and-rationale).

**Approval and re-review.** R18.1 is pending until someone other than the author reviews the model and Daniel approves it in an ORD-25 comment; before the first F2 host write, also require ORD-27 authorization and fault-test evidence. Before F6 accepts pushes, re-review private defaults and safe namespaces (ORD-68), HTTPS/SSH authentication and scopes (ORD-69/72), quarantine, atomic refs and crash recovery (ORD-70), unified write policy (ORD-71), single authority and reversible switching (ORD-73/75), private forks and maintenance safety (ORD-77), and the private-repository pilot and restores (ORD-80). Before F9 holds other people's data, require an independent review with no open high-severity findings (ORD-106). See the [review checklists](threat-model.md#review-and-release-gates).

## 21. Failure behavior

| Failure | What happens |
| -- | -- |
| Provider unreachable or rate limited | Dated information stays visible. Next steps that depend on it become unknown. |
| A sync stops halfway | The page is marked partial and nothing is treated as deleted. |
| A check times out | Not evaluated, with the reason. |
| Supremal is killed | It resumes from the log. Unconfirmed actions are read back first. |
| The disk fills | Writing stops cleanly and reading continues. |
| An index is lost | Search says so and rebuilds. |
| The record store is unavailable | No action is sent. |
| The clock jumps | Leases use elapsed time, and ordering uses sequence numbers. |
| An older version opens a newer store | It refuses, names the version it needs and changes nothing. |
| Supremal itself disappears | Connected hosts are unaffected. Hosted repositories are ordinary Git, and the export needs no server. |

## 22. Operations

* **Install:** one signed file and Git. No administrator rights, inbound ports or account.
* **Data:** one directory, with the store, mirrors, files and logs in separate folders. `sup doctor` shows what each uses.
* **Upgrade:** back up, migrate, verify. The backup stays until the next successful start.
* **Backup:** a consistent export at a chosen interval, with the last tested restore shown beside it.
* **Health:** `doctor` reports stalled syncs, unevaluated trunk checks, unconfirmed actions, expiring credentials, disk space and API allowance.
* **Diagnostics:** local, redacted and shared only by the user.
* **Team mode (F9)** adds PostgreSQL or MongoDB, a relay for webhooks, sign-in through an identity provider, availability targets and alerts.

## 23. Testing

| Kind | What it proves |
| -- | -- |
| Recorded window | The evidence data, replayed in order, gives the right breakages, incidents and next steps |
| Connector tests | One suite for every provider: pages, partial data, denial, renames, unknown values |
| Storage tests | One suite for every backend, including races and crashes |
| Action fault tests | A kill or lost reply at each step causes no duplicate and no silent loss |
| Security tests | Hostile repositories, planted instructions, seeded secrets, forged requests |
| Client tests | Stock Git, Git LFS and container clients on Windows, Linux and macOS |
| Live comparison | Read-only beside the real system before each new power is used |

A mock proves the logic. Only a real run proves support.

## 24. Options considered

| Option | Why not |
| -- | -- |
| Detect conflicts with `main` sooner | It gains a median of 18 seconds. |
| Start with faster runners or a CI router | CI was 14% of the time in the queue. |
| Fork Forgejo | It gives hosting early but does not address landing time. It is licensed under GPLv3 or later, which does not fit a split between open and commercial parts, and it supports SQLite, PostgreSQL, MySQL and MariaDB only. **It is still the quickest way to hold repositories before F6:** run it and connect it to Supremal. |
| Replace Mergify now | Mergify did what it was told. The trunk was broken. |
| Build inside the Ordinality repository | Supremal would wait in the queue it is meant to fix. |
| Start with a hosted service | It adds accounts, operations and other people's data before the idea is proven. |
| One interface for every database | It hides the guarantees that matter and fits none of them well. |
| Store repositories in MongoDB or CognoDB | Git already has durable storage and ref transactions. A document or graph database would have to imitate both. |
