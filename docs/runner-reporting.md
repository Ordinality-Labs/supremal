# Report runner results to hosts

Run the reporter on the trusted controller, never on a runner that executes
untrusted changes. The controller supplies an operator-owned target and a result
from its authenticated runner assignment. It must verify the assignment and
lease/fence before calling the reporter, and refresh the proposal's current ref
in its trusted Git mirror before each call or retry. The CLI is an operator
interface, not a runner submission endpoint. A result cannot choose its own
check, trust class, host, repository, or current revision.

```sh
sup runner report target.json result.json
```

Use `--store PATH` to override the target's store path and `--json` for a
machine-readable response.

Example target:

```json
{
  "host": "github",
  "origin": "https://api.github.com",
  "repository": "owner/repo",
  "installation_id": 123,
  "git_dir": "/path/to/trusted/mirror",
  "current_ref": "refs/remotes/origin/proposal",
  "store": "/path/to/profile/supremal.db",
  "trust_class": "trusted",
  "check": "build",
  "actor": "controller",
  "grant_id": "grant-runner-status"
}
```

Every execution requires an `actor` identity and a matching unexpired `A1`
grant (`grant_id`) permitting `report_runner_status` for that actor and
repository. Optional `agent`, `executor`, and `account` fields may also be
supplied in the target JSON. Before mutating the host, Supremal routes the
request through `ActionPipeline`: it validates the preview, grant, rate limit,
and automation-stop state, then verifies live host permissions and the live
target revision on GitHub, GitLab, or Forgejo.

The result provides the full tested `commit` and `tree` OIDs, a positive
`attempt` (increasing for re-executions), a `conclusion` of `success`,
`failure`, or `cancelled`, and an HTTP(S) `log_url`. Use a log URL suitable
for disclosure on the host, not a signed URL or one containing credentials.
If either OID differs from the target ref, Supremal refuses to send the result.
Every report explicitly targets the tested commit, never a moving ref.

## Credentials and host behavior

- **GitHub:** An organization or operator owns and installs a GitHub App only
  on the intended repositories, with **Checks: read and write**. Keep its
  private key in the operator's OS credential store or managed signer, never
  in source, Supremal's database, or on any runner. The signer issues a fresh
  short-lived App JWT as `SUP_GITHUB_APP_JWT` in the reporter's environment.
  Supremal exchanges it for a repository-scoped installation token, then uses
  the Check Runs API. No personal access token is used.
- **GitLab:** Use `host: "gitlab"`, the instance HTTPS origin, and a numeric
  project ID or full project path. Set `SUP_GITLAB_REPORT_TOKEN` to a token for
  the dedicated reporting identity with permission to read and set commit
  statuses on that project. Set `source_ref` to the proposal's source branch
  name (for example, `feature/build`) so GitLab selects its pipeline even
  if another branch points at the same commit. This is the branch on GitLab,
  not the mirror's `current_ref`.
- **Forgejo/Gitea:** Use `host: "forgejo"` or `"gitea"`, the instance HTTPS
  origin and `owner/repo`. Set `SUP_FORGEJO_REPORT_TOKEN` to a token for the
  dedicated reporting identity with permission to read and set commit statuses
  on that repository.

Checks are named `supremal/<trust_class>/<check>`. Only lowercase ASCII
letters, digits, periods, underscores and hyphens are allowed in the check
name, starting with a letter or digit. Class matching is exact:
`supremal/untrusted/build` cannot satisfy `supremal/trusted/build`. The
published status does not replace Supremal's full CI evidence for local rules. Each
report carries the tested tree, trust class, attempt and log link. Reserving the
name is not a host permission boundary: restrict status-writing credentials
to the reporting identity and select that identity when the host supports
binding required checks to their source. **A person decides whether to make a
result required on the host.** Supremal never modifies branch protection or
rulesets.

## Retry

Failures surface as a nonzero exit and are recorded in `actions` and
`action_log`, with `runner_report_deliveries` linking each stream attempt to
its `action_id` for monotonic attempt ordering. When a host send fails or is
interrupted, the action transitions to `Unconfirmed` and recovers via paginated
read-back on GitHub, GitLab, and Forgejo. If read-back confirms the status is
absent, `ActionPipeline` retries up to its bounded limit of two `Sending`
attempts. To retry after an unconfirmed outage, refresh the current ref, renew
credentials or grants if needed, and repeat the command with the same result
and store. Supremal skips identical confirmed results and attempts superseded
by newer ones or by live host revision changes. On GitHub it finds an existing
run belonging to the App by its stable external ID and updates that run. On
GitLab and Forgejo it reconciles against paginated existing statuses in the
same context on the same commit before writing. GitLab's source ref selects the
pipeline but does not reset the check's attempt history. Use one
controller/store per repository: hosts do not provide a cross-client
exactly-once create guarantee for status or check writes.
