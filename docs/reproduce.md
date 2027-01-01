# Reproduce a failed job

Prepare the exact committed tree and inspect the command and environment first:

```sh
sup reproduce job-42 --input job.json --repo /path/to/repo --image local-ci-image --json
```

Add `--run` to execute in a fresh local Linux container. The image must already
exist on the machine, contain `/bin/sh`, `grep`, `uname`, and the required tools,
and declare no volumes. Supremal does not pull images. All execution uses the
existing sandbox: no network, no host credentials, a read-only checkout, 1 GiB
memory, 512 MiB executable scratch space, and 128 processes. Use `/tmp` for build output,
for example `cargo test --offline --target-dir /tmp/target`. Dependencies must
already be in the image. A container is used even for a job from a local repo.

Save a minimal failing command as an argument array, the original environment,
and the recorded failure's exit code and a distinctive single-line signature:

```json
{
  "schema": "supremal.reproduction.v1",
  "job": "job-42",
  "commit": "1111111111111111111111111111111111111111",
  "tree": "2222222222222222222222222222222222222222",
  "command": ["python3", "scripts/check-file-size-ratchet.py", "--check-slack"],
  "exit_code": 1,
  "signature": "File-size ratchet failed",
  "timeout_secs": 60,
  "environment": {
    "platform": "linux",
    "arch": "x86_64",
    "image": "ci-image@sha256:recorded-image-digest",
    "tools": [
      {"program": "python3", "version_args": ["--version"], "version": "Python 3.11.11"}
    ],
    "services": []
  },
  "secrets": ["ACCESS_TOKEN"]
}
```

Replace the example OIDs with the job's full commit and tree OIDs. The commit
must be available locally and Git must confirm that it has exactly the recorded
tree. Supremal creates a temporary mirror and detached checkout, then removes
them. Dirty files, the index, branches, and worktree registrations in the source
repository stay intact. Submodules and LFS contents are not downloaded.

The operator supplies the recording and selects the trusted local image.
Supremal runs tool-version probes inside that image and lists match, difference,
or unavailable before starting the job. It compares architecture against
`uname -m` (use `x86_64` or `aarch64`), and reports platform and image differences.
An image tag alone cannot prove environment identity. Services are listed as
missing, and a required service prevents execution. A secret name becomes a
placeholder such as `__SUPREMAL_SECRET_ACCESS_TOKEN__`. Put names only in
`secrets`; no credential values are read or retrieved. A job that needs working
credentials may fail differently and will be reported accordingly.

Output is one `ordinality.forge.v1` JSON envelope with `--json`; preflight details
also go to stderr before job execution. No raw candidate logs are returned.
The status and exit code are:

| Status | Exit | Meaning |
| -- | -- | -- |
| `prepared` | 0 | Exact checkout prepared; nothing executed |
| `reproduced` | 0 | Recorded nonzero exit and literal signature matched |
| `did_not_reproduce` | 1 | Command passed locally; no fix is established |
| `different_failure` | 1 | Exit or signature differs |
| `cannot_reproduce` | 2 | Missing runtime, image, tool, service, or resource limit |
| `cannot_reproduce` | 64 | Invalid input or unavailable source revision |
| `cannot_reproduce` | 74 | Unreadable recording file or local host/Git setup failure |

`fix_verified` is always false. A reproduction is evidence from this local
environment, not a replacement for CI evidence bound to the landing candidate.

Run the live acceptance cases with a local Docker daemon:

```sh
docker build -t supremal-reproduction-test -f scripts/reproduction/Dockerfile .
SUP_REPRODUCTION_TEST_IMAGE=supremal-reproduction-test cargo test -p forge-cli --test reproduce live_recorded_failures_and_a_local_pass -- --ignored --nocapture
```

The regular test suite also checks real synthetic ratchet, Python unittest, and
Rust test failures using only test-authored commands, plus exact tree validation,
checkout preservation, absent runtimes, placeholders, and literal signatures.
