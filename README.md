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

## Stop automation

Point `SUP_STORE_PATH` at the database used by the automation service, then run
`sup stop` (optionally `--reason <text>` or `--json`). The stop survives a
restart and does not depend on reaching the service or the host. The report
lists recorded sends, uncertain outcomes, and any pauses Supremal recorded.
Mergify read-back uses the optional `SUP_MERGIFY_READ_KEY` with queue read
access. With no key or no connection, unconfirmed Mergify outcomes stay unknown.
Check that a pause still belongs to Supremal before resuming that queue on the
host. Use interactive `sup resume` to reenable automation; revoked grants and
claims are not restored.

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
