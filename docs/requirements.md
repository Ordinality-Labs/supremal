# Requirements

**Status:** draft for Daniel Whitaker's review, December 30, 2026. Nothing is built yet.

Read this with the [Design](design.md) and [Evidence](evidence.md) documents. Tasks and their status live in this project's issues. The answers behind it are in the discovery workbook (`docs/forge-discovery.md` in the Ordinality checkout).

## 1. Purpose

Supremal gets finished changes onto a working trunk quickly, with as few interruptions to a person as possible. It works on top of the forges, version control systems and CI a team already uses. Later it can host repositories itself.

**Priorities follow one measure, time to verified landing:** from when a change is first published until it is on the trunk and the trunk passes its required checks. A change that lands on a broken trunk is not verified yet.

The first user is one maintainer directing many agents on Ordinality. The next is a small team working the same way.

| Term | Meaning |
| -- | -- |
| Trunk | The branch changes land on, such as `main`. |
| Change | One logical piece of work. It can have many revisions and appear on several hosts. |
| Candidate | The exact tree that landing one or more changes on a given trunk commit would produce. |
| Verdict | Pass, fail or not evaluated, for one check on one exact tree. |
| Whole-tree check | A check whose result depends on the whole repository, such as a line-count baseline or a lockfile check. |
| Incident | One cause that is failing several changes or batches. |

## 2. What the evidence says

* **A broken trunk was the largest delay.** For the newest 100 merged PRs, 75% of the time between passing their checks and merging went by while `main` was failing its own file-size ratchet.
* **Skipped checks hid it.** All three breakages landed through batches that skipped the ratchet while the required gate stayed green.
* **The queue blamed the wrong thing.** It split 659 failed batches looking for a culprit, although much of the failure was already on `main`.
* **Conflicts between open changes are visible early**, a median of 59 minutes before the queue reports them.
* **Runner speed matters less.** CI was 14% of the time in the queue where Mergify reports it.

## 3. Rules that apply everywhere

 1. **Missing evidence is never a pass.** A skipped, neutral, cancelled or absent check is "not evaluated".
 2. **Each fact has one authority.** The host owns its refs, review state and merges until a repository is deliberately moved to Supremal.
 3. **Reading comes before writing.** Every capability works read-only first. A write needs a grant, shows a preview and is confirmed afterwards.
 4. **Accounts stay separate.** Linking two accounts never combines their permissions.
 5. **Local first.** Everything through phase F3 runs on one machine with no hosted Supremal service.
 6. **Nothing is trapped.** Every record can be exported and restored elsewhere with ordinary tools.
 7. **Repository content is data.** Text in code, PRs, issues or logs cannot grant permission or start an action.
 8. **Every answer says why.** States and refusals name their reason, source and age.
 9. **Gates never get weaker.** Supremal does not land a change by skipping or relaxing a check.
10. **Ordinality's formats stay as they are.** Supremal adds no signed record and changes no frozen M8 format.

## 4. Requirements

**Phase** is when the requirement must hold (see section 5). "Recorded window" is the data in the [Evidence document](evidence.md).

### R1. Trunk health

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R1.1 | Give every new trunk commit a verdict for each required check and each configured trunk check. | F1 | Every `main` commit in the recorded window gets the same ratchet verdict as the replay. |
| R1.2 | Treat a skipped check as not evaluated, and show the host's own gate beside Supremal's verdict. | F1 | `main` shows as broken from 11:46 to 16:53 even though the host's gate was green. |
| R1.3 | Run configured fast checks on new trunk commits itself, with time, memory and network limits. | F1 | A verdict appears within 60 seconds of a landing, at p95. |
| R1.4 | Name the landing that broke the trunk, its batch, and whether that batch ran the check. | F1 | It names #4568, #4884 and #4851 and no others for the ratchet. |
| R1.5 | Open one incident per cause, find an open change that fixes it, and close it only on a passing verdict. | F1 | Three ratchet incidents in the recorded window, and a change that repairs the trunk is recognized by running the check on the merged tree. |
| R1.6 | List checks the trunk needs that landing batches can skip. | F1 | The file-size ratchet is on the list. |

### R2. Queue and landing diagnosis

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R2.1 | Import queue attempts, batches, members, outcomes and reasons. | F1 | The recorded window yields 941 batches, 659 failed. |
| R2.2 | Reduce each failure to a signature: check, kind and subject. | F1 | The same ratchet failure in two batches matches even when line numbers differ. |
| R2.3 | Attribute each failed batch to the trunk, one change, a combination, infrastructure or unknown. | F1 | On 60 hand-labelled batches, no change is blamed for a failure that reproduces on the trunk alone. |
| R2.4 | Give each open change one next step: wait, repair, decide or unknown. | F1 | Every open change has exactly one, with its reason, evidence and age. |
| R2.5 | Tell agents when not to push. | F1 | A queued change behind a broken trunk gets "wait", with a warning that pushing loses its place. |
| R2.6 | Measure time to verified landing and its parts, including changes that never merged. | F1 | A weekly report separates waiting on a broken trunk, queueing, CI, repair and review. |

### R3. Rehearsal and contention

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R3.1 | Rehearse open changes against the trunk and each other, and keep results current as either moves. | F2 | It finds all 96 recorded conflicts before the queue does. |
| R3.2 | Run whole-tree checks on the tree the next batch would produce. | F2 | It flags all three breaking batches before they land. |
| R3.3 | Classify each check as local, composable, whole-tree or external, and show the evidence. | F2 | Two changes that pass apart and fail together mark the check as whole-tree. |
| R3.4 | Rebuild derived files instead of picking a side, without loosening a limit further than the changes themselves did. | F2 | Two changes to one baseline land in either order with the same correct result. |
| R3.5 | Suggest an order, or combining two changes, with reasons. | F2 | Each suggestion names the paths or check it avoids. |
| R3.6 | State what a rehearsal covered. | F2 | A timed-out or partial run is never shown as clean. |

### R4. Actions

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R4.1 | Sort actions into four classes and require a grant for each class, repository and actor. | F2 | With no grant, no request that changes a host is ever sent. |
| R4.2 | Preview the account, target, expected revision, effect and cost. | F2 | The preview matches the request that is sent. |
| R4.3 | Produce at most one effect per intent, and read back an unclear outcome before any retry. | F2 | Killing Supremal at each step never causes a duplicate. |
| R4.4 | Recheck the revision, permission and policy immediately before sending. | F2 | A change of head between preview and send stops the action. |
| R4.5 | Pause and resume the queue with a reason, and move a trunk fix to the front. | F2 | In a test repository the fix lands first and the queue resumes. |
| R4.6 | Refresh a branch only when a rehearsal shows it is needed and it is close to landing. | F2 | A clean, waiting branch is never pushed to. |
| R4.7 | Stop all automation with one command. | F2 | Running work stops and every grant is revoked. |
| R4.8 | Keep an append-only log of actions, refusals and outcomes. | F2 | Each effect on a host traces to an actor, account and grant. |

### R5. Identity and access

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R5.1 | Work on local repositories without any account. | F1 | Trunk checks and rehearsal run offline on a plain clone. |
| R5.2 | Use several accounts at once, including two on the same host. | F3 | Two GitHub accounts and one GitLab account work side by side. |
| R5.3 | Keep personal, work and client profiles apart. | F3 | Cached data, search and notifications never cross profiles. |
| R5.4 | Show the acting account on every row, preview and log entry. | F3 | An ambiguous account stops the action. |
| R5.5 | Reuse provider CLI logins, or sign in directly and keep tokens only in the system credential store. | F3 | No token appears in the database, logs or exports. |
| R5.6 | Disconnect an account cleanly. | F3 | Its jobs stop, its credentials go and its private cache is hidden. |
| R5.7 | Record initiator, agent, executor, author and reviewer separately. | F2 | An agent's push shows who authorized it. |
| R5.8 | Support organizations, teams, roles and guests. | F9 | A denied user learns nothing about a private repository. |
| R5.9 | Support OIDC and SAML sign-in and SCIM offboarding. | F9 | Removing a user in the directory ends access within 5 minutes. |

### R6. Connectors and sync

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R6.1 | Declare each capability per host, account and repository as native, delegated, link-only or unsupported. | F3 | A missing permission is shown before the user prepares an action. |
| R6.2 | Connect GitHub and Mergify first, then GitLab and Forgejo or Gitea, then Azure DevOps. | F1, F3 | Each passes the same connector tests and one real end-to-end run. |
| R6.3 | Keep provider IDs, states and fields unchanged beside Supremal's summary. | F1 | An unfamiliar status is displayed as itself, not guessed. |
| R6.4 | Tell apart empty, partial, denied, deleted, rate-limited and stale results. | F1 | Each case has a recorded fixture. |
| R6.5 | Use at most 20% of an account's hourly API allowance by default. | F1 | With 200 open changes it stays under 1,000 of GitHub's 5,000 points an hour. |
| R6.6 | Treat webhooks as hints: verify them, then read the source again. | F9 | Forged, repeated and reordered events change nothing. |
| R6.7 | Disable one connector without affecting the rest. | F3 | A broken connector leaves other repositories working. |
| R6.8 | Work offline with dated information and never queue blind writes. | F1 | Offline output is labelled with its age. |

### R7. Changes and version control

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R7.1 | Record changes, revisions, proposals, stacks, candidates and landings separately. | F1 | One change with three revisions and two queue attempts keeps all of them. |
| R7.2 | Use Ordinality's `Change_ID` when present, and otherwise link only on evidence. | F3 | An uncertain match is a suggestion the user confirms. |
| R7.3 | Keep four claims apart: same intent, same content, same review, same tested candidate. | F4 | None of them is inferred from another. |
| R7.4 | Support Git, then colocated Ordinality, then Jujutsu, through one adapter contract. | F1, F2, F3 | The same change can be read, rehearsed and explained in each. |
| R7.5 | Leave the user's checkout, branch, hooks and Git configuration alone. | F1 | They are byte-identical after every command. |
| R7.6 | Keep history answerable after a force-push or a deleted branch. | F1 | A replaced revision still shows its checks and reason. |
| R7.7 | Land dependent changes across repositories in order. | F7 | A partial landing is visible and can be resumed. |

### R8. Review

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R8.1 | Offer one review inbox across accounts, grouped by next action. | F3 | It matches each host's own review requests. |
| R8.2 | Comment, reply, resolve, approve and request changes where the connector supports it. | F3 | Each action appears on the host once, under the right account. |
| R8.3 | Show only what changed since the last review, across rebases. | F3 | Unchanged files are hidden after a rebase. |
| R8.4 | Move comment anchors only when the match is certain. | F3 | Uncertain comments stay on their original revision, marked outdated. |
| R8.5 | Leave the host's approval rules in charge of connected repositories. | F3 | An approval from another host is shown as context only. |
| R8.6 | Carry an approval forward only when the patch is unchanged and policy allows it. | F7 | A conflict resolution always asks for a new review. |
| R8.7 | Stop a producer, or an agent it runs, from approving its own change. | F7 | Two accounts of one person count once. |

### R9. CI evidence

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R9.1 | Bind each result to its exact tree, base, workflow, environment and reporter. | F4 | A result with an unknown binding cannot satisfy a rule. |
| R9.2 | Explain whether a result applies to a candidate, and what changed if not. | F4 | Each stale result names the input that changed. |
| R9.3 | Separate code failures, flaky tests, infrastructure, quota and unknown. | F4 | A lost runner is never reported as a code failure. |
| R9.4 | Reuse a result only for checks with declared inputs, and only when switched on. | F4 | Whole-tree and external checks are never reused across trees. |
| R9.5 | Reproduce a failed job locally and list the differences. | F4 | It never needs production credentials. |

### R10. CI routing

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R10.1 | Simulate routing on recorded jobs before dispatching any. | F4 | The report compares predicted and actual wait, run time and cost. |
| R10.2 | Filter destinations on hard limits before ranking them. | F4 | No fallback relaxes trust, platform, network, region or licence. |
| R10.3 | Rank by expected effect on landing time, then cost. | F4 | A faster runner that changes no landing ranks no higher. |
| R10.4 | Enforce budgets, and ask when a price is unknown. | F4 | A job over budget waits for approval. |
| R10.5 | Dispatch to existing GitHub Actions runners first. | F4 | It uses the runner input that `check.yml` already has. |
| R10.6 | Run jobs on Supremal's own runners with leases, fencing and isolation. | F4 | A late result from a replaced runner is refused. |
| R10.7 | Stop an untrusted change from altering its checks, runner or budget. | F4 | A fork that edits the workflow gains nothing. |

### R11. Agents

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R11.1 | Give agents the next step, its reason and a work packet as JSON and over MCP. | F1 | An agent can act without reading a host page. |
| R11.2 | Let an agent claim work, with an expiry. | F2 | Only one agent holds an incident at a time. |
| R11.3 | Include the exact revision, failure, reproduction, limits and things not to do in a packet. | F2 | An agent repairs a seeded failure from the packet alone. |
| R11.4 | Record who delegated what, for how long and with what budget. | F2 | Expired or exceeded delegation stops work. |
| R11.5 | Mark untrusted text as untrusted. | F1 | Instructions planted in a log or PR body cause no action. |
| R11.6 | Keep every core function working with no model configured. | F1 | The full test suite passes without one. |
| R11.7 | Link to `ord agent` runs and explain what undo cannot reverse. | F2 | A published effect is listed as not undone. |

### R12. Storage and portability

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R12.1 | Run fully on local storage with no account. | F1 | A new machine needs only the Supremal binary and Git. |
| R12.2 | Give each storage role its own interface and stated guarantees. | F5 | No provider's IDs or query language reach the rest of the system. |
| R12.3 | Admit a backend for authoritative data only after it passes the storage tests. | F5 | A backend that loses a race or a crash test is refused. |
| R12.4 | Support MongoDB and PostgreSQL for records, S3-compatible storage for files, and CognoDB for relationships. | F5 | Each passes the tests for its role. |
| R12.5 | Treat indexes as disposable. | F5 | Deleting one loses no history and blocks no landing. |
| R12.6 | Export everything in a versioned bundle and restore it offline. | F5 | A clean machine restores it and the inventories match. |
| R12.7 | Move an installation between backends with a check and a way back. | F5 | SQLite to MongoDB and back gives an identical export. |
| R12.8 | Keep working when every credit-funded service is switched off. | F5 | The exit drill passes with those services blocked. |

### R13. Repository hosting

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R13.1 | Create, import, rename, archive, delete and restore repositories. | F6 | A deleted repository can be restored for 30 days. |
| R13.2 | Serve ordinary Git clients over HTTPS and SSH. | F6 | Stock Git clones, fetches and pushes with no Supremal software. |
| R13.3 | Accept a push only when its objects are durable, and update its refs together. | F6 | No crash or race leaves a ref pointing at missing data. |
| R13.4 | Apply ref protection to pushes, API calls and web edits alike. | F6 | No path around a protected branch exists. |
| R13.5 | Keep exactly one writable copy, with one-way mirrors. | F6 | Two copies never accept different writes. |
| R13.6 | Import from GitHub, GitLab and Forgejo with a loss report first. | F6 | The report lists everything that will not carry over. |
| R13.7 | Switch the authoritative host in steps that can be undone until sealed. | F6 | A rollback keeps writes made after the switch. |
| R13.8 | Keep private objects private across forks. | F6 | A guessed object ID returns nothing. |
| R13.9 | Support Git LFS, shallow clones and partial clones. | F6 | Each round-trips with stock clients. |
| R13.10 | Never collect an object that a review, queue, proof or backup needs. | F6 | Maintenance during a clone and a review loses nothing. |
| R13.11 | Host Ordinality repositories with their history bundles and change IDs intact. | F6 | `ord bundle verify` passes on what comes back. |
| R13.12 | Show files, history, blame and comparisons for the repositories it hosts. | F6 | Links stay valid after a rename, and unsafe content is never run. |

### R14. Native landing

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R14.1 | Offer a queue where the host has none, and refuse to run beside another. | F7 | It will not start while Mergify, a GitHub queue or a merge train is active. |
| R14.2 | Land nothing on a broken trunk except the chosen fix. | F7 | The recorded breakages stop the queue at once. |
| R14.3 | Run every whole-tree check on every batch. | F7 | No batch lands with one skipped. |
| R14.4 | Never split a batch to look for a cause that is already on the trunk. | F7 | A replay runs no split while an incident is open. |
| R14.5 | Isolate a failing change without blaming the others. | F7 | Innocent changes keep their place. |
| R14.6 | Avoid starving any change. | F7 | The oldest eligible change lands within a set number of rounds. |
| R14.7 | Verify shadow decisions before enabling landing. | F7 | Bounded representative replay compares its decisions with the current queue, including failures and recovery, without making production changes. |

### R15. Collaboration and delivery

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R15.1 | Link work items in Linear, GitHub Issues and Jira without copying them. | F8 | Landing a change updates its link, not its status, unless asked. |
| R15.2 | Offer simple native issues for repositories it hosts. | F8 | They export and restore with the repository. |
| R15.3 | Notify only on a new decision, a changed blocker or a confirmed failure. | F1, F8 | One incident produces one notification. |
| R15.4 | Search code, changes, incidents and releases within the user's access. | F8 | Results show their revision and age. |
| R15.5 | Publish immutable releases that trace back to source, review and build. | F8 | A withdrawn release stays traceable. |
| R15.6 | Host container images first, then other package types on demand. | F8 | Stock container clients push and pull. |
| R15.7 | Offer signed webhooks and a public API. | F8 | A failed delivery can be inspected and resent. |
| R15.8 | Promote releases between environments with approvals. | F8 | A failed promotion can be rolled back. |
| R15.9 | Isolate third-party extensions and limit their permissions. | F8 | A broken extension can be removed while repositories stay usable. |

### R16. Governance and proofs

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R16.1 | Work for plain Git repositories with no proof requirement. | F1 | No Ordinality file is needed or created. |
| R16.2 | Distinguish what a host says, what Supremal saw, what a proof verifies and what is allowed now. | F3 | The API uses four separate fields. |
| R16.3 | Check proofs and provenance through `ord`'s public commands. | F7 | Supremal contains no second verifier. |
| R16.4 | Let a repository require proofs before landing. | F7 | A missing or stale proof blocks with a reason. |
| R16.5 | Keep the single-tenant governance appliance separate. | All | Neither product needs the other. |

### R17. Interfaces

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R17.1 | Give every command versioned JSON output. | F1 | Each output validates against a published schema. |
| R17.2 | Provide a local web app that needs no internet. | F3 | It loads with the network blocked. |
| R17.3 | Provide an HTTP API and an event stream. | F3 | The web app uses nothing else. |
| R17.4 | Answer three questions on the first screen: is the trunk working, what is stuck and why, and what needs me. | F3 | A new user answers all three within a minute. |
| R17.5 | Work by keyboard and meet WCAG 2.2 AA. | F3 | Every workflow passes a keyboard and screen-reader run. |
| R17.6 | Stay usable on changes of 500 files or 10,000 lines. | F3 | It meets the diff budget in the design. |
| R17.7 | Show local time with UTC available, and handle Unicode names. | F3 | Interface text is kept apart from code for later translation. |

### R18. Security and privacy

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R18.1 | Have an approved threat model before its first write to a host. | F2 | Daniel has approved it. |
| R18.2 | Handle repository content, checks and previews without credentials. | F1 | A hostile repository cannot read a token or reach the network. |
| R18.3 | Restrict the local server to this machine and this user. | F3 | Requests from other origins, and DNS rebinding, fail. |
| R18.4 | Keep secrets out of storage, logs, exports and packets. | F1 | A seeded secret appears in none of them. |
| R18.5 | Ask before sending data to an external store, service or model, and list what is sent. | F5 | Nothing is sent without that choice. |
| R18.6 | Send no telemetry. | F1 | `doctor` lists every endpoint contacted. |
| R18.7 | Sign releases and publish their contents and provenance. | F9 | An installed binary verifies offline. |
| R18.8 | Pass an independent security review before holding other people's data. | F9 | No high-severity finding is open. |
| R18.9 | Support retention, deletion and legal hold. | F9 | Deleted data is gone from backups after the stated period. |

### R19. Performance

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R19.1 | Meet the budgets in section 19 of the Design on the reference machine and workload. | Each | Measured p95 is within budget. |
| R19.2 | Report overload and partial results as such. | F1 | It never reports success under pressure. |
| R19.3 | Catch regressions. | F1 | Three runs in a row more than 20% slower fail the build. |

### R20. Operations

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R20.1 | Ship as one program that needs no administrator rights, on Windows and Linux first and macOS by F9. | F1, F9 | It runs on a clean machine with only Git. |
| R20.2 | Survive sleep, disconnection, a full disk and being killed. | F1 | It resumes with no lost or repeated record. |
| R20.3 | Back up and restore, and prove it regularly. | F5 | A restore on another machine is tested for every release. |
| R20.4 | Upgrade with a way back. | F1 | An older version refuses a newer database instead of damaging it. |
| R20.5 | Explain problems through `doctor`. | F1 | Each finding names one next step. |
| R20.6 | Meet stated availability targets when shared. | F9 | Targets and alerts exist before other people depend on it. |

### R21. Distribution and quality

| ID | Supremal must | Phase | Accepted when |
| -- | -- | -- | -- |
| R21.1 | Live in its own repository and use only documented `ord` interfaces. | F0 | Ordinality's build does not change. |
| R21.2 | Keep recorded fixtures for every connector and make one real run before claiming support. | F1 | A mock alone never counts as support. |
| R21.3 | Settle its licence before anything is distributed. | F9 | Every dependency is compatible with it. |
| R21.4 | Document installing, first use, recovery and leaving. | F9 | A new user completes all four without help. |

## 5. Phases

Each phase is useful by itself. A task starts as soon as its own functional prerequisites are available; a whole phase need not finish first. Verification uses bounded, reproducible scenarios and reports its limits. Independent development continues while checks run.

**Owner decision, January 1, 2027:** the ORD-20 seven-day trial is cancelled. There are no fixed-duration trials, minimum activity counts, or user-feedback waits for development or merging. The checks below establish specific behavior; they do not impose calendar or volume gates. Unverified behavior stays unverified. Required current-head checks, repository rules, security review and explicit authorization for actual production actions still apply. Cancellation is not a passed live trial.

| Phase | What you get | Bounded verification | Functional prerequisites |
| -- | -- | -- | -- |
| **F0 Baseline** | Ordinality stops breaking its own trunk. The Supremal repository, test data and baseline exist. | A change that breaks the ratchet fails its own batch. The baseline report runs from one command. | Nothing |
| **F1 Trunk health** | A read-only tool that says whether the trunk works, what broke it, and what each change should do next. | Recorded-window and representative entry-point checks cover working, broken and unknown states, attribution and recovery. Record misses and false incidents; do not infer live accuracy from mocks. | F0 |
| **F2 Rehearsal and safe actions** | Conflicts and whole-tree failures are found before they land. Supremal can pause the queue, prioritise a fix and hand agents exact work. | No unauthorized, duplicate or wrong-account write in fault tests. Compare landing time with the baseline using available representative observations and publish the result and limits. | F1 |
| **F3 Workbench** | A local web app with several accounts, reviews, GitLab, Forgejo, Azure DevOps and Jujutsu. | Representative workflows with two accounts and two forges answer the first-screen questions correctly, prevent wrong-account actions and record remaining usability gaps. Collect feedback when available. | F1 |
| **F4 CI evidence and routing** | Results are tied to exactly what they tested. Jobs can go to the best available runner. | Bounded representative routing and fault scenarios verify placement, result identity, lost replies, retries and recovery, with no lost or wrongly accepted result. Record cost and landing-time comparisons and limits. | F1, F2 |
| **F5 Portable storage** | Choose your own databases and file storage, and leave whenever you like. | The exit drill passes: every credit-funded service off, everything restored on one machine. | F1 |
| **F6 Repository hosting** | Supremal can hold repositories itself. | Bounded private-repository exercises verify one writable authority, isolation, abrupt-stop recovery and two independent restores with matching inventories. | F3, F5 |
| **F7 Native review and landing** | Reviews and a merge queue that need no other forge. | Bounded shadow replay covers representative queue states, failure attribution, policy changes and recovery: no unsafe landing. Report landing-time comparison and limits before enabling production actions. | F2, F6 |
| **F8 Collaboration and delivery** | Issues, search, releases, packages, webhooks and extensions. | One Ordinality release is built, published and traced through Supremal from start to finish. | F6 |
| **F9 Team and release** | Other people can use it safely. | Independent security review passed, restore drill passed, licence settled. | F7, F8 |

F3, F4 and F5 can run at the same time.

## 6. Not building

* A hosted Supremal service. That would be a separate decision after F9.
* Social features, wikis, discussion boards, page hosting, a browser IDE or hosted development environments. Connected hosts already have them.
* Federation between Supremal servers.
* A new pipeline language, a code-writing model or an AI merge engine.
* A generic database layer that hides the differences between databases.
* Changes to Ordinality's frozen formats, or a replacement for its governance appliance.

## 7. Decisions

Work proceeds on the default. **The first five need Daniel**; the rest are adopted unless he changes them.

| ID | Question | Default in this spec | Needed before |
| -- | -- | -- | -- |
| D1 | Create a separate public repository, `Ordinality-Labs/supremal`? | **Decided December 30, 2026: yes, a separate public repository,** `Ordinality-Labs/supremal`**.** | F1 |
| D2 | What counts as success? | Target median under 60 minutes from first passing checks to merge at representative high volume (the original reference was 80 landings a day). It was 203 minutes in the recorded window. Compare available evidence and disclose volume limits; no minimum activity count delays development or merging. | F2 comparison |
| D3 | What may Supremal do on Ordinality's repository by itself? | Nothing until granted. Suggested first grant: pause and resume the queue, and prioritise a trunk fix. | F2 |
| D4 | Do Ordinality's existing Jira issues move to Linear too? | **Decided December 30, 2026: no.** Only Supremal is tracked in Linear for now. | Any time |
| D5 | Under what licence? | **Decided December 30, 2026: open-core model.** Apache-2.0 for the single-machine core; paid team/hosted features. | Distribution |
| D6 | Who controls merging on Ordinality? | Mergify. Any change needs bounded F7 shadow verification and explicit authorization for that production action. | F7 |
| D7 | Which forges come after GitHub? | GitLab, then Forgejo, then Azure DevOps. | F3 |
| D8 | Which database comes after SQLite? | MongoDB Atlas, then PostgreSQL. CognoDB holds relationships that can be rebuilt. | F5 |
| D9 | Which languages? | Rust for the program, TypeScript with Preact for the web app. Reopen if the diff view misses its budget. | F3 |

## 8. Where the workbook's questions went

| Workbook groups | Covered by |
| -- | -- |
| START, PROD | Sections 1, 3, 5, 6 and 7 |
| ID, ACL | R5 |
| CON, SYNC | R6 |
| CHG, VCS | R7 |
| HOST, MOVE, CODE | R13, R17.6 |
| PLAN, COM, REL | R15, section 6 |
| REV | R8 |
| LAND | R2, R3, R14 |
| CI, ROUTE, RUN | R9, R10 |
| AGENT | R4, R11 |
| GOV | R16 |
| DATA, FIND | R12, R15.4 |
| UX, API | R17, R15.7, R15.9 |
| LANG, ARCH | R21.1, D9, [Design sections 1](design.md#1-shape) and [2](design.md#2-technology-and-layout) |
| LOAD, PERF, SLO | R19, R20.6, [Design section 19](design.md#19-performance-budgets) |
| SEC, PRIV | R18 |
| OPS, REC | R20, R12.6 to R12.8 |
| BIZ, QA | D5, R21 |
| TEST | [Evidence document](evidence.md) and bounded verification in section 5 |
