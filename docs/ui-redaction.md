# Workbench snapshot redaction (ORD-48)

UI snapshots can include untrusted change descriptions, check history, diff
lines, comments and metadata. `sup ui --input FILE --json` and the authenticated
HTTP view routes now apply the existing shared credential-pattern redactor
before emitting that data. Landing, trunk, review/diff and aggregate responses
use the same sanitized payload. Session authentication itself is unchanged.

Redaction operates on decoded JSON strings and object keys, rather than on
serialized JSON. Numeric, boolean and null values keep their types. Ordinary
keys are reserved first; when several sensitive keys redact to the same
spelling, deterministic suffixes keep their values from overwriting each
other. Serializing an already-redacted payload produces the same result.
The input snapshot is not modified.

Regression tests exercise the actual CLI with JSON-escaped credential text,
all five authenticated HTTP snapshot routes, nested diff/comment text and
metadata keys, key collisions, type preservation and ordinary quoted Unicode
text. Existing authentication, CSP and snapshot round-trip tests still apply.

```sh
cargo test --locked -p forge-server web::
cargo test --locked -p forge-cli --test integration web::
```

This addresses a concrete privacy defect found during bounded ORD-48
inspection. It does not establish live two-account/two-forge workflow support
or human usability feedback. The shared redactor recognizes credential
patterns; it cannot identify every arbitrary secret or inspect image pixels.
Keep credential values out of snapshots at collection time as well.
