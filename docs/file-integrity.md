# Local file integrity (ORD-63)

`FilesystemFileStore::get` and `read_range` return bytes only when the complete
object matches its content-addressed SHA-256 name. A damaged, truncated or
extended object produces a filesystem backend error containing its digest,
without returning its contents. Corruption outside a requested range is also
refused, including for zero-length and beyond-end requests. Missing files and
read failures remain errors; `verify_checksum` returns false for readable but
damaged objects.

Reading hashes and captures bytes in one pass over the same file handle. This
avoids verifying one read and serving a different read. The scan uses a 64 KiB
buffer plus the requested output and the incremental hash state. A range read
therefore scans the whole object: memory is bounded by the returned range,
but read latency remains proportional to object size. Full `get` still returns
a `Vec` containing the complete file. Integrity checks do not repair, overwrite
or delete damaged files.

The existing SHA-256 implementation now accepts chunks without copying the
whole input for padding. Independent reference digests cover empty input,
padding/block boundaries, different chunk sizes and the million-`a` vector.
No dependency, public digest format or content address changes. Export uses
the same checked read path, with a real `sup export` test confirming refusal
and non-disclosure of a damaged artifact.

## Verification

```sh
cargo test --locked -p forge-store
cargo test --locked -p forge-cli --test integration export_restore_cli::
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo build --locked --workspace
cargo test --locked --workspace
cargo nextest run --locked --workspace --no-tests fail
cargo run -p forge-cli -- --version --json
```

The integration tests cover valid ranges across scan-buffer boundaries,
overflowing requested endpoints, empty/missing objects, truncation, extension,
corruption before and after the requested range, and preserving damaged source
data. Hash tests check independent expected outputs rather than only comparing
the incremental implementation with itself.

Cloud Linux verification passed build, fmt, clippy, version JSON, all 605
enabled nextest tests and a full 605-test `cargo test` run; three provider tests
remain explicitly ignored. One unrelated worktree-cleanup test failed during
the first concurrent suite runs, then passed both its targeted rerun and the
complete sequential rerun. No Git worktree implementation was changed here.

This is the local read-integrity portion of ORD-63. S3 providers, encryption
before upload, resumable uploads and reference-aware deletion are not added or
qualified here. PR #103's write checkpoints and conformance suite remain
separate; this change does not certify a remote backend or complete ORD-63.
