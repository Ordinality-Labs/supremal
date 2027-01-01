# Local job reproduction (ORD-57)

R9.5 and design section 12 require exact source, explicit environment differences,
and no production credentials. This change fits one review: a saved-job input,
one CLI adapter using the existing Git and sandbox adapters, and acceptance tests.

`sup reproduce JOB --input FILE --repo PATH --image IMAGE` prepares a detached
worktree in a fresh managed mirror outside the user's repository. A full commit
OID and full tree OID are required and checked against Git. No remote is fetched.
Preparation prints an argument array for the recorded minimal failing command,
environment comparisons, missing services, and named secret placeholders.
The temporary mirror and checkout are removed after the command.

The input is a recording supplied by the operator, not executable instructions
from an untrusted log. Execution requires `--run` and always uses the existing
fresh, bounded, network-disabled Linux container. There is no host fallback.
The job gets executable scratch space for compiled tests; the existing check
API retains its data-only scratch default. Both keep the checkout read-only.
The selected image is resolved once to immutable local content so version
probes and the job cannot silently use different images after a tag moves.
The selected image must already exist locally. Version probes run in that image;
their match/difference/unavailable results are printed before the job starts.
Repository contents and raw logs never become host commands. Arguments are
passed separately; the fixed shell wrapper treats the signature literally.
The input contains secret names only. The wrapper supplies named placeholders,
and the container inherits no host credentials. Services are not provisioned;
required external services make the run unavailable with a reason.

The trusted wrapper distinguishes a matching exit code and literal signature,
a local pass, a different failure, and a missing command. Timeout, resource
failure, or failed cleanup makes the result unknown. A local pass is reported
as `did_not_reproduce`, with an explicit statement that this does not establish
a fix. Output contains no raw candidate logs. Preflight information uses stderr
in JSON mode so stdout remains a single `ordinality.forge.v1` response.

Limits: this does not recreate external services, download tools, fetch secrets,
or infer a minimal command from arbitrary CI logs. A recording must supply the
minimal argument vector and original environment. Linux container execution can
reproduce a job from another OS only as an explicitly different environment.
