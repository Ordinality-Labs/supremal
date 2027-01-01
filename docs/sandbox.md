# Sandboxed checks

A fast whole-tree check normally executes the trusted trunk checker (`{tool}`)
against the candidate (`{tree}`) as data. Set `CandidateCheckSpec::requires_sandbox`
for any checker that builds, imports, or runs candidate code. If a queued change
modifies a declared `checker_paths` entry, sandboxing is required for that candidate
and every following cumulative candidate. A path ending in `/` covers that directory.

Supply `TrunkCheckCommand::sandbox` with a `SandboxConfig`: a runtime, a locally
available, operator-trusted Linux image (prefer a pinned digest), and nonzero
memory bytes, disk bytes, and process count. The command's `timeout` limits
execution; container setup and cleanup also have bounded control timeouts.
Programs and arguments run inside the image, with `{tree}` resolving to `/tree`
and `{tool}` to `/tool`. A command that needs the candidate's checker must name it
using `{tree}`, not `{tool}`. Write build outputs and caches to `/tmp`.

Each check gets a new, unprivileged container. It has no external network,
host environment variables, credentials, or runtime sockets. Both checkouts
and the root filesystem are read-only. Writable scratch is a size-limited
`/tmp` tmpfs; memory, swap, and process limits are configured by the runtime.
Images declaring volumes are rejected so they cannot silently allocate
writable storage. The runtime does not pull images or retain check output in
container logs; instead, bounded stdout and stderr are captured directly from
the attached container process and redacted for failure diagnostics. It
force-removes the container when the check ends or times out.

Results expose `ran_in_sandbox`. Timeouts and runtime-reported OOM kills are
`NotEvaluated`. Disk or process growth beyond the configured limits fails in
the container; the command may handle the failed write or process creation.
The runtime does not infer which limit a command hit from its untrusted output.

| Host | Supported setup |
| --- | --- |
| Linux | Docker on its local default socket, or local Podman with cgroup v2 and memory/process controllers. The runner needs access to the runtime and its limits must be enforceable. |
| Windows | Docker in **Linux-container mode** on the local Docker engine pipe. The daemon must be able to bind-mount the checkout paths (for example, using Docker Desktop file sharing). Windows containers and remote Podman are not used. |

`Auto` probes Docker first, then Podman. Preload the image on the selected
runtime before rehearsing. If the runtime is disabled, missing, unreachable,
or cannot create the isolated container, the check stays `NotEvaluated` and is
**never** retried on the host. A machine with no runtime can still evaluate checks
that only use a trusted trunk checker and treat the candidate as data.
