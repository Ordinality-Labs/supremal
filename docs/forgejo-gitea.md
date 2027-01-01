# Forgejo and Gitea

Supremal's shared REST connector reads repositories, trunk tips, pull requests,
commits, statuses, reviews, and comments. It accepts a personal access token
for authenticated requests. It does not create or discover tokens, implement
OAuth sign-in, or add a new `sup` command.

## Compatibility

| Detail | Forgejo | Gitea |
| --- | --- | --- |
| Version | `/api/v1/version` can return versions like `10.0.3+gitea-1.22.0` or a string containing `forgejo`. | It generally returns an unbranded version like `1.23.8`. An unbranded response does not override the configured provider. |
| REST API | The connector uses the common `/api/v1` routes, not Forgejo-only extensions. | Same routes; compatibility is tested against Gitea separately. |
| Reviews | The connector preserves the review state and reads `dismissed` and `stale` when present. | Same mapping. Older or customized responses can omit flags; missing is not the same as false. Inline comments come from each review's comments endpoint. |
| OAuth | The design calls for authorization code with PKCE on loopback, not device flow. | Authorization-code PKCE is available on supported Gitea versions; this connector does not run either provider's OAuth flow. |
| Actions | Forgejo Actions is a separate runner system and can be disabled. | Gitea Actions is also separate and can be disabled. The connector reads API commit statuses; it does not assume an Actions run maps to a status or fetch runner jobs. |
| Pagination | Reads use `page` and `limit`, use `X-Total-Count` where available, and do not follow provider-supplied `Link` URLs. | Same. Combined status responses can provide `total_count`; when a list has no count the connector can probe for an empty page. |

Pull request lists report whether the requested page covers the result set;
they do not fetch per-PR checks. The single-PR read fetches the head's checks
and reports `merged` when the provider returns `state: closed` with
`merged: true`. Unknown commit status strings are kept verbatim. A failed
secondary read (for example, denied or interrupted commit statuses on an
otherwise readable trunk) reports partial data rather than an unqualified pass.
Cached data can be displayed as stale on a network failure. Writes are not queued
or retried offline.

## Capabilities

`ForgejoConnector` implements `contract::Connector` with `id = "forgejo"` and
reports a scope-bound `CapabilityReport`. Read capabilities require a matching
host, account, and `owner/repository` scope; write capabilities additionally
require an authenticated token and are preflight-checked through
`CapabilityReport::preflight_action` before dispatch.

| Capability | Forgejo | Gitea |
| --- | --- | --- |
| Read changes (repositories, pull requests, revisions) | Native | Native |
| Checks (commit statuses), reviews, comments, inline comments | Native | Native |
| Diff viewing and PR editing (`DiffAndEdit`, `OpenOrEditPr`) | Link-only | Link-only |
| Comment, approve review, request changes, direct PR merge (when authenticated) | Native | Native |
| Labels (`AddLabel`) | Unsupported | Unsupported |
| Merge queue, pause, resume, change priority | Unsupported | Unsupported |

Both `LinkOnly` and `Unsupported` capabilities are denied by `Connector::act`
preflight before contacting the host. Write execution remains gated by the
durable action pipeline and automation-stop fence. Neither forge provides a
native merge queue; Supremal can still rehearse and judge the trunk locally.
Direct PR merge is independent of a queue.

## Disposable integration tests

With Bash, Docker using Linux containers, curl, and cargo-nextest installed:

```sh
bash scripts/forgejo_gitea_test_env.sh both -- \
  cargo nextest run --locked -p forge-connect --test forgejo_connector \
  --no-tests fail --run-ignored only
```

On Windows, run from Git Bash (not WSL unless Docker is integrated there).
To test one provider, replace `both` with `forgejo` or `gitea` and append
`-E 'test(live_forgejo)'` or `-E 'test(live_gitea)'`, respectively.

The script starts Forgejo 10 and/or Gitea 1.23 on dynamically allocated
loopback ports, creates a disposable admin and the private initialized repository
`integration/connector-lifecycle`, and passes the corresponding
`FORGEJO_TEST_URL`/`FORGEJO_TEST_TOKEN` and/or
`GITEA_TEST_URL`/`GITEA_TEST_TOKEN` to the test command. It removes the
containers and their data volumes on exit. The lifecycle tests write and merge
a PR and must only be pointed at a disposable repository. Normal workspace
test runs skip both live tests.
