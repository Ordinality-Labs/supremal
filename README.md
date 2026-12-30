# Supremal

Supremal is a local-first software forge that gets finished changes onto a working trunk quickly.
The single-machine core is open source under [Apache-2.0](LICENSE). Team and hosted features are paid offerings under Supremal's open-core model.

## Build and test

Use a stable Rust toolchain with `rustfmt` and `clippy` installed.

```sh
cargo build --workspace
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p forge-cli -- --version --json
```
