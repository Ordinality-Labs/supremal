# Supremal

Supremal is a local-first software forge that gets finished changes onto a working trunk quickly.
The single-machine core is open source under [Apache-2.0](LICENSE). Team and hosted features are paid offerings under Supremal's open-core model.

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
