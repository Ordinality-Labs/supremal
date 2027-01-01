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
  "check": "build"
}
```

The result provides the full tested `commit` and `tree` OIDs, a positive
`attempt` (increasing for re-executions), a `conclusion` of `success`,
`failure`, or `cancelled`, and an HTTP(S) `log_url`. Use a log URL suitable
for disclosure on the host, not a signed URL or one containing credentials.
If either OID differs from the target ref, Supremal refuses to send the result.
Every report explicitly targets the tested commit, never a moving ref.

## Credentials and host behavior

Supremal resolves reporting credentials from the operating system
`CredentialStore` first (keyed by provider, instance hostname, and target
`account`, defaulting to `"runner-reporter"`), and falls back to explicit
`SUP_*` environment variables for operator signers and short-lived tokens.
Every reporting call runs `CapabilityReport::preflight_action` and checks the
per-account `RateBudget` before making any network request over hardened HTTPS.

- **GitHub:** An organization or operator owns and installs a GitHub App only
  on the intended repositories, with **Checks: read and write**. Keep its
  private key in the operator's OS credential store or managed signer, never
  in source, Supremal's database, or on any runner. The signer issues a fresh
  short-lived App JWT as `SUP_GITHUB_APP_JWT` in the reporter's environment.
  Supremal exchanges it for a repository-scoped installation token, then uses
  the Check Runs API. No personal access token is used.
- **GitLab:** Use `host: "gitlab"`, the instance HTTPS origin, and a numeric
  project ID or full project path. Store the reporting token in the OS
  credential store or set `SUP_GITLAB_REPORT_TOKEN` for the dedicated reporting
  identity with permission to read and set commit statuses on that project. Set
  `source_ref` to the proposal's source branch name (for example,
  `feature/build`) so GitLab selects its pipeline even if another branch points
  at the same commit. This is the branch on GitLab, not the mirror's
  `current_ref`.
- **Forgejo/Gitea:** Use `host: "forgejo"` or `"gitea"`, the instance HTTPS
  origin and `owner/repo`. Store the reporting token in the OS credential store
  or set `SUP_FORGEJO_REPORT_TOKEN` for the dedicated reporting identity with
  permission to read and set commit statuses on that repository.
- **Azure DevOps:** Use `host: "azure-devops"` (or `"azure_devops"`), an HTTPS
  Azure DevOps Services origin (`https://dev.azure.com` or
  `https://<org>.visualstudio.com`), and `repository: "org/project/repo"`.
  Optionally set `"account"` to select a `CredentialStore` binding and
  `"auth_kind"` (`"bearer"` or `"pat"`) to choose Bearer vs. Personal Access
  Token authentication. When no entry is present in the OS credential store,
  Supremal falls back to `SUP_AZURE_DEVOPS_BEARER_TOKEN` (Bearer) or
  `SUP_AZURE_DEVOPS_PAT` (PAT) with `vso.code_status` permission. Supremal
  publishes Git commit statuses with `context.name` set to
  `supremal/<trust_class>/<check>` and `context.genre` set to `supremal`, and
  never modifies Azure DevOps branch policies.

Checks are named `supremal/<trust_class>/<check>`. Only lowercase ASCII
letters, digits, periods, underscores and hyphens are allowed in the check
name, starting with a letter or digit. Class matching is exact:
`supremal/untrusted/build` cannot satisfy `supremal/trusted/build`. The
published status does not replace Supremal's full CI evidence for local rules. Each
report carries the tested tree, trust class, attempt and log link. Reserving the
name is not a host permission boundary: restrict status-writing credentials
to the reporting identity and select that identity when the host supports
binding required checks to their source. **A person decides whether to make a
result required on the host.** Supremal never modifies branch protection,
rulesets, or Azure DevOps branch policies.

## Retry

Failures surface as a nonzero exit and are recorded in the local store with the
attempt and try count. To retry, refresh the current ref, renew credentials if
needed, and repeat the command with the same result and store. Supremal skips
identical delivered results and attempts superseded by newer ones. On GitHub
it finds an existing run belonging to the App by its stable external ID and
updates that run. On GitLab, Forgejo, and Azure DevOps it reconciles against
the existing commit status in the same context on the same commit before
writing. GitLab's source ref selects the pipeline but does not reset the
check's attempt history. Use one controller/store per repository: hosts do not
provide a cross-client exactly-once create guarantee for status or check writes.
