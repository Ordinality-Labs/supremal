# Supremal

Supremal is a local-first software forge that gets finished changes onto a working trunk quickly.
The single-machine core is open source under [Apache-2.0](LICENSE). Team and hosted features are paid offerings under Supremal's open-core model.

## Rehearse open changes

`sup rehearse --repo .` checks unmerged local branch heads that share history with
`main` (or `HEAD` if there is no local `main`), then compares heads that passed
that check. To choose
revisions, pass `--trunk <rev>` and repeat `--head <rev>`. Use `--db <path>` to
reuse comparisons for unchanged commits across runs. The default limits are 200
heads and 60 seconds; use `--max-heads` and `--timeout-secs` to override them.
An incomplete run exits 2; its pair coverage counts only heads known to pass the
trunk check. A complete run exits 0 and reports text merge results, not whether
the combined changes pass tests.

Pass `--landing-order` to compare direct conflicts against earlier heads with
conflicts found by merging onto an accumulated tree in the supplied order.
The measurement counts affected heads and skips conflicted merges. For local
queue guidance, pass the heads to `sup next --head <first> --head <second>`
in queue order.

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

## Claim work

Claims use `.supremal/supremal.db` in the current directory by default. Pass
`--store PATH` to share a specific local database. For example:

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
