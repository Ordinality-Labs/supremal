# Reproduce a failed job

Create a validated `supremal.reproduction.v1` recording from a local Git
repository and local container image with `sup reproduce record`:

```sh
sup reproduce record job-42 \
  --repo /path/to/repo --rev HEAD --image local-ci-image \
  --exit-code 1 --signature "File-size ratchet failed" \
  --tool python3 --secret ACCESS_TOKEN --output job.json \
  -- python3 scripts/check-file-size-ratchet.py --check-slack
```

`sup reproduce record` resolves full commit and tree OIDs from an isolated local
mirror, probes container architecture (`uname -m`) and each `--tool` version
inside the selected local image (never on the host), validates secret names and
command arguments, and writes a `supremal.reproduction.v1` file. Pass
`--tool "PROGRAM ARG..."` when a tool uses custom version arguments (default:
`--version`), `--timeout-secs SECS` (1–3600, default 60), `--service NAME` for
required external services, and `--json` for an `ordinality.forge.v1` envelope.

Prepare the exact committed tree and inspect the command and environment first:

```sh
sup reproduce job-42 --input job.json --repo /path/to/repo --image local-ci-image --json
```

Add `--run` to execute in a fresh local Linux container on Linux, macOS, or
Windows. Local Docker sockets are discovered from a validated local
`DOCKER_HOST` (`unix:///...` on Linux/macOS or `npipe:////./pipe/...` on
Windows) or standard local paths (Docker Desktop, rootless Linux Docker, and
Colima). Non-local endpoints such as `tcp://`, `ssh://`, `http://`, and
`https://` are rejected. The image must already exist on the machine, contain
`/bin/sh`, `grep`, `uname`, and the required tools, and declare no volumes.
Supremal does not pull images. All execution uses the existing sandbox: no
network, no host credentials, a read-only checkout, 1 GiB memory, 512 MiB
executable scratch space (and matching 512 MiB per-file limit), and 128
processes. Recorded command arguments are passed verbatim without `{tree}` or
`{tool}` placeholder substitution. Use `/tmp` for build output, for example
`cargo test --offline --target-dir /tmp/target`. Dependencies must already be in
the image. A container is used even for a job from a local repo.

A recording file (`supremal.reproduction.v1`) stores the minimal failing command
as an argument array, the original environment, and the recorded failure's exit
code and distinctive single-line signature:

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

Replace the example OIDs with the job's full commit and tree OIDs (or generate
the file with `sup reproduce record`). The commit must be available locally and
Git must confirm that it has exactly the recorded tree. Supremal creates a
temporary mirror and detached checkout, then removes them. Dirty files, the
index, branches, and worktree registrations in the source repository stay
intact. Submodules and LFS contents are not downloaded.

The operator supplies the recording and selects the trusted local image.
Supremal runs tool-version probes inside that image and reports
`local_version` alongside `recorded_version` and `status` (`matches`,
`different_version`, or `unavailable`) before starting the job. It probes local
architecture via `uname -m` into `differences[1].local` (such as `x86_64` or
`aarch64`), and reports platform and image differences. An image tag alone
cannot prove environment identity; recordings with a `sha256:` image ID are
compared directly against the resolved local image ID. Services are listed as
missing, and a required service prevents execution. A secret name becomes a
placeholder such as `__SUPREMAL_SECRET_ACCESS_TOKEN__`. Put names only in
`secrets`; no credential values are read or retrieved. A job that needs working
credentials may fail differently and will be reported accordingly.

Output is one `ordinality.forge.v1` JSON envelope with `--json`; preflight details
also go to stderr before job execution. Bounded structured probe and wrapper
status fields (`differences[1].local`, `tools[i].local_version`,
`actual_exit_code`, `mismatch_cause`, and `sandbox_error`) are reported without
ever returning raw candidate stdout or stderr logs. `mismatch_cause`
distinguishes `exit_code_mismatch`, `signature_mismatch`, and `resource_limit`.
When the runtime or image is unavailable, `sandbox_error` and `reason`
distinguish a missing binary (`runtime_binary_missing`), unreachable local
socket (`socket_unreachable`), rejected remote `DOCKER_HOST`
(`remote_endpoint_rejected`), missing cgroup limit controllers
(`resource_limits_unavailable`), or missing/invalid local image
(`image_unavailable`).

The status and exit code are:

| Status | Exit | Meaning |
| -- | -- | -- |
| `prepared` | 0 | Exact checkout prepared; nothing executed |
| `reproduced` | 0 | Recorded nonzero exit and literal signature matched |
| `did_not_reproduce` | 1 | Command passed locally; no fix is established |
| `different_failure` | 1 | Exit code (`exit_code_mismatch`) or signature (`signature_mismatch`) differs |
| `cannot_reproduce` | 2 | Missing runtime, socket, image, tool, service, or resource limit (`resource_limit`) |
| `cannot_reproduce` | 64 | Invalid input or unavailable source revision |

`fix_verified` is always false. A reproduction is evidence from this local
environment, not a replacement for CI evidence bound to the landing candidate.

Run the live acceptance cases with a local Docker daemon:

```sh
docker build -t supremal-reproduction-test -f scripts/reproduction/Dockerfile scripts/reproduction
SUP_REPRODUCTION_TEST_IMAGE=supremal-reproduction-test cargo test -p forge-cli --test reproduce live_recorded_failures_and_a_local_pass -- --ignored --nocapture
```

The regular test suite also checks real synthetic ratchet, Python unittest, and
Rust test failures using only test-authored commands, plus exact tree validation,
checkout preservation, absent runtimes, remote endpoint rejection, placeholders,
literal `{tree}`/`{tool}` arguments, >32 MiB scratch writes, structured mismatch
diagnostics, and `sup reproduce record` round-trips.
