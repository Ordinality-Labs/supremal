# F1 live trial (ORD-20)

Run Supremal read-only beside `Ordinality-Labs/ordinality` for seven consecutive
complete UTC days. Compare it with independently checked outcomes, retain the
evidence, and assess the ledger offline:

```sh
cp fixtures/f1-live-trial/ledger.template.json /path/to/private/trial.json
python scripts/f1_gate.py /path/to/private/trial.json --json
```

The template deliberately exits 2 (`incomplete`). Exit 0 means the recorded
assertions meet the gate; 1 means a known gate violation; 2 means evidence is
incomplete; 65 means malformed input; 74 means unreadable input. A known
violation takes precedence over missing evidence. This is an evidence checker,
not a collector or an attestation of the evidence's authenticity. It makes no
network calls, starts no processes and writes no files. Keep raw evidence in
private storage. Reports contain field locations and fixed reason codes,
without echoing ledger notes, evidence references or input paths.

## Selection and readiness

Selected on January 1, 2027 from main `1bd85d6` after inspecting AGENTS.md, the
Supremal Linear project and all 41 open PRs. ORD-20 was High priority, unassigned,
without a delegate, comments or active coding sessions. Its dependencies
ORD-2/17/18/19 were Done. ORD-34 is blocked by this trial; ORD-4 is a human
decision already assigned to Daniel. Medium-priority storage implementation
ORD-61/63 depends on ORD-60, which is still In Review in PR #103.

This change supplies the trial's evidence format, assessment rules, automated
tests and procedure. It does not complete ORD-20. The seven-day observation,
independent comparisons, agent feedback and Daniel's decision must actually
happen. Do not substitute the synthetic unit-test ledger for live evidence.

Main's `sup trunk --json` currently returns `unknown` with `no_observations`;
`sup next --json` and `forge_trunk`/`forge_next` in MCP also have no connected
observations. A successful process exit is not a correct live verdict. The
shared read-side integration is already owned by PR #29; this change does not
duplicate it. Start the live window only after the service actually reads and
refreshes the trial repository, its CLI/API/MCP answers agree, and outages and
unknown verdicts remain visible. Recheck this readiness against the revision
you will run. No background collector or seven-day service is installed here.

## Collect a week

1. Pin and record the full Supremal commit in `supremal_revision` and the target
   `repository`. Use one revision and one repository for the entire window.
   Restart the window after changing either. Null metadata remains incomplete;
   an all-zero revision is also unknown.
2. Run the documented loopback service, for example
   `sup serve --bind 127.0.0.1:0 --db /path/to/trial.db --json`, in an isolated
   installation. Keep its session token private. Use read-only host credentials
   and give agents only the read tools. Do not grant action/delegation authority
   or enable Git hosting for this trial. Record service uptime and API usage
   across restarts. A gap cannot count as a full observed day.
3. Each day, compare every observed trunk verdict, incident and next step
   against CI/check logs, revisions, queue history and eventual outcomes.
   Include unknown outputs and missed observations. Confirm the check really
   ran; skipped/neutral/cancelled checks are not passes. In particular, a
   broken trunk inherited by a change must not blame that change. A quiet day
   still needs comparisons confirming the absence of incidents and the status
   of the trunk and open changes.
4. Retain dated raw outputs and an independent comparison log with each miss,
   false alarm or disagreement, its cause and source references. Link this
   day's evidence in the ledger. Compare host audit history and checkout Git
   status/diffs (including untracked files) before and after to establish that
   Supremal made no host or checkout writes. Distinguish unrelated human work.
   Record facts; use null when a count or safety property is unknown.
5. Let at least one agent query the service through MCP. Record its name,
   feedback about where it helped or got in the way, and the transcript's
   private evidence reference. Merely listing MCP tools is not usage feedback.
6. If no real trunk breakage occurs, use an isolated local test repository to
   stage a passing trunk, a failing trunk commit and an unrelated change that
   inherits the failure. Feed these through the same ingestion and serving
   path as the trial. Check detection, attribution and repair resolution; retain
   revisions, actual check results and CLI/API/MCP outputs. Never break the
   production trunk. Record the result in `staged_breakage`; a missed staged
   breakage or wrong blame fails even if another real breakage occurred.
7. Ask Daniel to record whether he would keep it running and why. Either
   decision is valid evidence; the checker does not make that decision for him.
   Assess all seven days together, review the linked evidence and known
   limitations, and attach the report to ORD-20 for human gate review.

## Ledger format, version 1

The JSON object must have exactly the keys in the template. Unknown fields,
duplicate JSON keys, duplicate dates, negative/fractional counts and booleans
used as numbers are rejected. Dates use `YYYY-MM-DD`. Days may arrive in any
order, but all seven must be consecutive. More than seven records is invalid:
do not use this tool to silently select a better window from a longer trial.
The checker does not verify timestamps, references, identity, the checkout's
revision, or truthfulness; reviewers must check those against the raw evidence.

Append one object like this for each complete UTC day (values below illustrate
the format and are not trial results):

```json
{
  "date": "2027-01-01",
  "evidence": "private:daily-comparisons-and-audit-2027-01-01",
  "service_running_all_day": null,
  "comparison_complete": null,
  "trunk_comparisons": null,
  "incident_comparisons": null,
  "next_step_comparisons": null,
  "actual_breakages": null,
  "missed_breakages": null,
  "false_incidents": null,
  "wrongly_blamed_changes": null,
  "github_writes": null,
  "checkout_writes": null,
  "hourly_api_points": [null, null, null, null, null, null, null, null,
                        null, null, null, null, null, null, null, null,
                        null, null, null, null, null, null, null, null]
}
```

Counts are nonnegative integers or null. Comparisons must each be positive and
`comparison_complete` must be true, meaning the independent log reconciles all
observations for that day, not a chosen sample. `service_running_all_day` must
be true. False or null coverage stays incomplete. `actual_breakages` counts
distinct new trunk breakages, not failed checks or repeated queue failures.
Misses cannot exceed actual breakages. `false_incidents` counts newly opened
false incidents, once each; at most one is allowed over the whole week.
`missed_breakages`, `wrongly_blamed_changes`, `github_writes` and
`checkout_writes` must all be zero on every day.

`hourly_api_points` has 24 entries, indexed by UTC hour. Each is the maximum
trailing-60-minute API point usage observed during that hour, across all trial
requests and accounts, including retries and pagination. Include requests from
the preceding day when computing the first hour. Each must be below 1,000;
unknown usage is null, not zero. If a provider reports only a broader shared
credential budget, use that conservative total. Retain source usage records
and measurement method in the daily evidence; a single daily snapshot of a
rate-limit balance is insufficient.

`mcp` needs nonempty `agent`, `feedback` and `evidence` strings. `operator` needs
nonempty `name`, `reason` and `evidence` strings, plus boolean `keep_running`.
Unknown values are null. When required, `staged_breakage` is an object with
`detected: true`, `wrongly_blamed_changes: 0`, and a nonempty `evidence` string.
Otherwise it can be null. These records summarize the evidence; they do not
replace reviewing it.

## Verify the checker

```sh
python -m unittest scripts.test_f1_gate -v
```

Tests generate synthetic ledgers in memory and exercise the real script entry
point. They cover complete/incomplete weeks, gaps, unknown values, the API
boundary, false-incident accumulation, missed breakages, wrong blame, writes,
staging, feedback, invalid input and non-disclosure of private ledger text.
The normal Linux/macOS/Windows build workflow runs these tests.

See [implementation verification](f1-live-trial-evidence.md) for this branch's
test results and recorded CLI/API/MCP readiness responses.
