# Azure DevOps

Supremal's Azure DevOps Services connector reads projects and pull requests.
The PR evidence read also follows iterations (including replaced revisions),
threads and inline positions, reviewer votes, policy evaluations, builds
on the PR merge ref, and PR statuses. The repository locator is
`org/project/repo`. The host can be `dev.azure.com`, `dev.azure.com/org`
or the matching `org.visualstudio.com`; requests go to
`https://dev.azure.com/org`. Specify the organization in the host to list
projects without selecting a repository.
Azure DevOps Server is not supported.

The connector preserves the provider's IDs, statuses, vote integers, and raw
JSON, including unfamiliar values. Branch policy evaluations are marked
`origin: "host"` in Supremal's evidence. They are Azure DevOps rules, not
Supremal rules, and a passing policy does not establish that a local rule passed.
If an evidence endpoint fails, the PR and its other evidence stay visible as
partial. Offline reads can return a stale observation for the same scope;
permission failures and throttling do not become empty results.

## Authentication

By default the connector reuses the active `az login` through
`az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798`.
Azure CLI owns sign-in and refresh. There is no separate Supremal interactive
sign-in flow: use `az login` again if the existing login is unavailable or
expired. An application embedding the connector can supply a PAT or a bearer
token through `AzureTokenProvider`. Use credentials bound to the selected
account; if you change the active Azure CLI account, create a new connector.

The connector does not persist credentials or put them in curl's arguments.
It requires curl and uses HTTPS without following redirects. The auth choice
does not add a new `sup` command.

## Capabilities

| Capability | Support |
| --- | --- |
| Projects, pull requests, revisions | Native reads |
| Reviewer votes and inline threads | Native reads |
| Branch policies, builds and PR statuses | Native reads |
| Merge queue, pause, resume, change queue priority | Unsupported |

Azure DevOps does not have a native merge queue. Supremal can still rehearse
and judge the trunk locally. This connector does not write to the host.

## Verify with a disposable Azure DevOps PR

With a working Azure CLI login and curl, open a PR in a disposable Azure Repos
repository that has a build validation policy. Run the ignored lifecycle test,
pointing `AZURE_DEVOPS_TEST_REPOSITORY` at the locator and `AZURE_DEVOPS_TEST_PR`
at the open PR's number:

```sh
AZURE_DEVOPS_TEST_REPOSITORY='org/project/repo' AZURE_DEVOPS_TEST_PR=42 \
  cargo test --locked -p forge-connect --test integration \
  azure_devops_connector::live_azure_devops_pr_lifecycle -- --ignored --nocapture
```

After the test reports that it saw the active PR, push another revision. Add
an inline comment, cast a nonzero reviewer vote, and let the build validation
policy run. Then complete the PR in Azure DevOps. The test polls for up to
15 minutes and verifies it observed the transition and retrieved the evidence;
it does not write to the PR. The normal workspace run uses offline REST snapshots
for the same lifecycle and does not run this test.
