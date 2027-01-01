# Merge gate setup

The CI workflow runs on pull requests, merge groups, and pushes to `main`. The
`merge-gate` check succeeds only after the Linux, macOS, Windows, core purity,
dependency, secret-scanning, Forgejo/Gitea integration, web tests (`web-tests`),
and web diff performance (`web-diff-perf`) jobs all succeed.
Each OS must run at least one test.

In the [repository's branch rulesets](https://github.com/Ordinality-Labs/supremal/settings/rules),
apply these settings to `main` after GitHub has registered the CI check:

1. Require pull requests, linear history, and the `merge-gate` status check
   from GitHub Actions. Do not allow routine bypasses.
2. Require the merge queue. Use squash merging to preserve linear history.
3. Set **Maximum pull requests to merge** to **3** and leave **Only merge
   non-failing pull requests** enabled.

These repository settings are managed in GitHub, not applied by the workflow.
