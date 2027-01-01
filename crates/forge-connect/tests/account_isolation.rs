use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::path::PathBuf;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

use forge_connect::{
    AccountIdentity, CredentialRef, CredentialStore, CredentialStoreError, CredentialToken,
    DEFAULT_GITHUB_HOST, FetchOutcome, ForgeProvider, GhCliAccountConfig, GhCliConfigTransport,
    GitHubConnector, GitHubViewerIdentity, GraphQlTransport, InMemoryCredentialStore, RateBudget,
    SCRUBBED_GH_ENV_VARS, TransportError,
};

struct MockTransport {
    responses: VecDeque<Result<String, TransportError>>,
    queries: Vec<String>,
}

impl MockTransport {
    fn from_responses(responses: impl IntoIterator<Item = Result<String, TransportError>>) -> Self {
        Self {
            responses: responses.into_iter().collect(),
            queries: Vec::new(),
        }
    }
}

impl GraphQlTransport for MockTransport {
    fn execute(&mut self, query: &str) -> Result<String, TransportError> {
        self.queries.push(query.to_owned());
        self.responses
            .pop_front()
            .unwrap_or_else(|| Err(TransportError::Failed("no mock response left".to_owned())))
    }
}

fn viewer_response(database_id: u64, node_id: &str, cost: u32, remaining: u32) -> String {
    serde_json::json!({
        "data": {
            "rateLimit": {
                "cost": cost,
                "remaining": remaining,
                "limit": 5000,
                "resetAt": "2026-12-31T04:00:00Z"
            },
            "viewer": {
                "databaseId": database_id,
                "id": node_id
            }
        }
    })
    .to_string()
}

fn trunk_response(oid: &str, cost: u32, remaining: u32) -> String {
    serde_json::json!({
        "data": {
            "rateLimit": {
                "cost": cost,
                "remaining": remaining,
                "limit": 5000,
                "resetAt": "2026-12-31T04:00:00Z"
            },
            "repository": {
                "ref": {
                    "target": {
                        "oid": oid,
                        "committedDate": "2026-12-31T00:00:00Z",
                        "statusCheckRollup": {
                            "contexts": {
                                "pageInfo": { "hasNextPage": false, "endCursor": null },
                                "nodes": []
                            }
                        }
                    }
                }
            }
        }
    })
    .to_string()
}

fn open_prs_response(pr_number: u64, cost: u32, remaining: u32) -> String {
    serde_json::json!({
        "data": {
            "rateLimit": {
                "cost": cost,
                "remaining": remaining,
                "limit": 5000,
                "resetAt": "2026-12-31T04:00:00Z"
            },
            "repository": {
                "pullRequests": {
                    "pageInfo": { "hasNextPage": false, "endCursor": null },
                    "nodes": [{
                        "id": format!("PR_{pr_number}"),
                        "number": pr_number,
                        "title": format!("PR #{pr_number}"),
                        "state": "OPEN",
                        "url": format!("https://github.com/o/r/pull/{pr_number}"),
                        "baseRefName": "main",
                        "updatedAt": "2026-12-31T00:00:00Z",
                        "commits": {
                            "nodes": [{
                                "commit": {
                                    "oid": format!("oid-{pr_number}"),
                                    "committedDate": "2026-12-31T00:00:00Z",
                                    "statusCheckRollup": {
                                        "contexts": {
                                            "pageInfo": { "hasNextPage": false, "endCursor": null },
                                            "nodes": []
                                        }
                                    }
                                }
                            }]
                        }
                    }]
                }
            }
        }
    })
    .to_string()
}

#[test]
fn gh_cli_transport_sets_config_dir_hostname_and_scrubs_ambient_tokens() {
    let config_dir = PathBuf::from("/tmp/supremal-account-work");
    let config = GhCliAccountConfig::new("  GHE.Corp.Example  ", &config_dir);
    assert_eq!(config.hostname(), "ghe.corp.example");
    assert_eq!(config.config_dir(), config_dir.as_path());

    let transport = GhCliConfigTransport::new(config);
    let cmd = transport.build_command();

    let args: Vec<&OsStr> = cmd.get_args().collect();
    assert_eq!(
        args,
        vec![
            OsStr::new("api"),
            OsStr::new("graphql"),
            OsStr::new("--hostname"),
            OsStr::new("ghe.corp.example"),
            OsStr::new("--input"),
            OsStr::new("-"),
        ]
    );

    let envs: BTreeMap<&OsStr, Option<&OsStr>> = cmd.get_envs().collect();
    assert_eq!(
        envs.get(OsStr::new("GH_CONFIG_DIR")).copied().flatten(),
        Some(config_dir.as_os_str())
    );
    for var in SCRUBBED_GH_ENV_VARS {
        assert_eq!(
            envs.get(OsStr::new(var)),
            Some(&None),
            "expected {var} to be explicitly removed from child environment"
        );
    }

    let default_config = GhCliAccountConfig::github_com("/tmp/supremal-account-personal");
    assert_eq!(default_config.hostname(), DEFAULT_GITHUB_HOST);
}

#[test]
fn gh_cli_transport_rejects_empty_hostname_or_config_dir() {
    let mut empty_host = GhCliConfigTransport::new(GhCliAccountConfig::new("   ", "/tmp/cfg"));
    let err = empty_host
        .execute("query{viewer{databaseId id}}")
        .unwrap_err();
    assert!(matches!(err, TransportError::Failed(_)));

    let mut empty_dir = GhCliConfigTransport::new(GhCliAccountConfig::github_com(""));
    let err = empty_dir
        .execute("query{viewer{databaseId id}}")
        .unwrap_err();
    assert!(matches!(err, TransportError::Failed(_)));
}

#[test]
fn github_connector_denies_sync_when_viewer_permanent_id_mismatches() {
    let expected = AccountIdentity::github_com("42001");

    // 1. fetch_open_changes denied before repository query runs.
    let mut connector = GitHubConnector::for_account(
        MockTransport::from_responses([
            Ok(viewer_response(99_999, "U_wrong", 1, 4999)),
            Ok(open_prs_response(7, 1, 4998)),
        ]),
        RateBudget::default_at(0),
        expected.clone(),
    );
    let outcome = connector.fetch_open_changes("o", "r", 1_000);
    let FetchOutcome::Denied { message, .. } = outcome else {
        panic!("expected Denied on viewer mismatch, got {outcome:?}");
    };
    assert!(message.contains("42001"));
    assert!(message.contains("99999"));
    assert!(connector.verified_viewer().is_none());
    let queries = connector.into_inner().queries;
    assert_eq!(
        queries.len(),
        1,
        "repository query must not run on mismatch"
    );
    assert!(queries[0].contains("viewer{databaseId id}"));

    // 2. fetch_trunk_tip denied before repository query runs.
    let mut connector = GitHubConnector::for_account(
        MockTransport::from_responses([
            Ok(viewer_response(99_999, "U_wrong", 1, 4999)),
            Ok(trunk_response("abc123", 1, 4998)),
        ]),
        RateBudget::default_at(0),
        expected.clone(),
    );
    let outcome = connector.fetch_trunk_tip("o", "r", "main", 1_000);
    assert!(matches!(outcome, FetchOutcome::Denied { .. }));
    assert_eq!(connector.into_inner().queries.len(), 1);

    // 3. fetch_closed_history denied before repository query runs.
    let mut connector = GitHubConnector::for_account(
        MockTransport::from_responses([Ok(viewer_response(99_999, "U_wrong", 1, 4999))]),
        RateBudget::default_at(0),
        expected,
    );
    let outcome = connector.fetch_closed_history("o", "r", 10, 1_000);
    assert!(matches!(outcome, FetchOutcome::Denied { .. }));
    assert_eq!(connector.into_inner().queries.len(), 1);
}

#[test]
fn github_connector_verifies_viewer_once_per_session_by_database_id_or_node_id() {
    // Match by numeric databaseId.
    let account = AccountIdentity::github_com("42001");
    let mut connector = GitHubConnector::for_account(
        MockTransport::from_responses([
            Ok(viewer_response(42_001, "U_kgDOA42001", 1, 4999)),
            Ok(open_prs_response(11, 1, 4998)),
            Ok(trunk_response("deadbeef", 1, 4997)),
        ]),
        RateBudget::default_at(0),
        account.clone(),
    );
    assert_eq!(connector.account(), Some(&account));

    let FetchOutcome::Complete { value: prs, .. } = connector.fetch_open_changes("o", "r", 1_000)
    else {
        panic!("expected Complete PR list");
    };
    assert_eq!(prs.len(), 1);
    assert_eq!(prs[0].number, 11);
    assert_eq!(
        connector.verified_viewer(),
        Some(&GitHubViewerIdentity {
            database_id: 42_001,
            node_id: "U_kgDOA42001".to_owned(),
            login: None,
        })
    );

    // Second sync call reuses session verification without repeating the viewer query.
    let FetchOutcome::Complete { value: tip, .. } =
        connector.fetch_trunk_tip("o", "r", "main", 2_000)
    else {
        panic!("expected Complete trunk tip");
    };
    assert_eq!(tip.oid, "deadbeef");
    assert_eq!(connector.budget.spent(), 3);
    let queries = connector.into_inner().queries;
    assert_eq!(queries.len(), 3);
    assert!(queries[0].contains("viewer{databaseId id}"));
    assert!(queries[1].contains("pullRequests"));
    assert!(queries[2].contains("refs/heads/main"));

    // Match by permanent GraphQL node id on GitHub Enterprise host.
    let ghe_account = AccountIdentity::github("ghe.corp.example", "U_kgDOA_GHE_7");
    let mut ghe_connector = GitHubConnector::new(
        MockTransport::from_responses([Ok(viewer_response(777, "U_kgDOA_GHE_7", 1, 4999))]),
        RateBudget::default_at(0),
    )
    .with_account(ghe_account);
    let FetchOutcome::Complete { value: viewer, .. } = ghe_connector.verify_viewer_identity(500)
    else {
        panic!("expected Complete viewer identity");
    };
    assert_eq!(viewer.database_id, 777);
    assert_eq!(viewer.node_id, "U_kgDOA_GHE_7");
}

#[test]
fn github_connector_denies_missing_viewer_fields_or_wrong_provider() {
    let missing_id = serde_json::json!({
        "data": {
            "viewer": {
                "databaseId": 42001
            }
        }
    })
    .to_string();
    let mut connector = GitHubConnector::for_account(
        MockTransport::from_responses([Ok(missing_id)]),
        RateBudget::default_at(0),
        AccountIdentity::github_com("42001"),
    );
    assert!(matches!(
        connector.verify_viewer_identity(0),
        FetchOutcome::Denied { .. }
    ));

    let gitlab_account = AccountIdentity::new(ForgeProvider::GitLab, "gitlab.com", "123");
    let mut wrong_provider = GitHubConnector::for_account(
        MockTransport::from_responses([]),
        RateBudget::default_at(0),
        gitlab_account,
    );
    assert!(matches!(
        wrong_provider.fetch_trunk_tip("o", "r", "main", 0),
        FetchOutcome::Denied { .. }
    ));
    assert!(wrong_provider.into_inner().queries.is_empty());
}

#[test]
fn concurrent_multi_account_connectors_isolate_state_and_rate_budgets() {
    let accounts = [
        (
            AccountIdentity::github_com("1001"),
            GhCliAccountConfig::github_com("/tmp/supremal-personal"),
            1001_u64,
            "U_1001",
            "sha-personal",
            2_u32,
        ),
        (
            AccountIdentity::github_com("2002"),
            GhCliAccountConfig::github_com("/tmp/supremal-work"),
            2002_u64,
            "U_2002",
            "sha-work",
            5_u32,
        ),
        (
            AccountIdentity::github("ghe.corp.example", "3003"),
            GhCliAccountConfig::new("ghe.corp.example", "/tmp/supremal-ghe"),
            3003_u64,
            "U_3003",
            "sha-ghe",
            9_u32,
        ),
    ];

    let results: Vec<(String, u64, u32, PathBuf, String)> = std::thread::scope(|scope| {
        let handles: Vec<_> = accounts
            .iter()
            .map(|(account, cli_cfg, db_id, node_id, sha, cost)| {
                scope.spawn(move || {
                    let transport = GhCliConfigTransport::new(cli_cfg.clone());
                    let cmd = transport.build_command();
                    let envs: BTreeMap<_, _> = cmd.get_envs().collect();
                    let actual_cfg_dir = envs
                        .get(OsStr::new("GH_CONFIG_DIR"))
                        .copied()
                        .flatten()
                        .unwrap()
                        .to_os_string();

                    let mock = MockTransport::from_responses([
                        Ok(viewer_response(*db_id, node_id, 1, 4999)),
                        Ok(trunk_response(sha, *cost, 4999 - *cost)),
                    ]);
                    let mut connector = GitHubConnector::for_account(
                        mock,
                        RateBudget::default_at(0),
                        account.clone(),
                    );
                    let FetchOutcome::Complete { value: tip, .. } =
                        connector.fetch_trunk_tip("org", "repo", "main", 1_000)
                    else {
                        panic!("expected Complete trunk tip for {account}");
                    };
                    (
                        tip.oid,
                        connector.verified_viewer().unwrap().database_id,
                        connector.budget.spent(),
                        PathBuf::from(actual_cfg_dir),
                        transport.config().hostname().to_owned(),
                    )
                })
            })
            .collect();

        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(results[0].0, "sha-personal");
    assert_eq!(results[0].1, 1001);
    assert_eq!(results[0].2, 3);
    assert_eq!(results[0].3, PathBuf::from("/tmp/supremal-personal"));
    assert_eq!(results[0].4, "github.com");

    assert_eq!(results[1].0, "sha-work");
    assert_eq!(results[1].1, 2002);
    assert_eq!(results[1].2, 6);
    assert_eq!(results[1].3, PathBuf::from("/tmp/supremal-work"));
    assert_eq!(results[1].4, "github.com");

    assert_eq!(results[2].0, "sha-ghe");
    assert_eq!(results[2].1, 3003);
    assert_eq!(results[2].2, 10);
    assert_eq!(results[2].3, PathBuf::from("/tmp/supremal-ghe"));
    assert_eq!(results[2].4, "ghe.corp.example");
}

#[test]
fn account_identity_and_in_memory_credential_store_isolate_and_redact_tokens() {
    let personal = AccountIdentity::github("GitHub.COM", "1001");
    let work = AccountIdentity::github_com("2002");
    let ghe = AccountIdentity::github("ghe.corp.example", "1001");

    assert_eq!(personal.provider, ForgeProvider::GitHub);
    assert_eq!(personal.instance, "github.com");
    assert_eq!(personal.to_string(), "github:github.com:1001");
    assert_ne!(personal, work);
    assert_ne!(personal, ghe);

    let personal_ref = personal.credential_ref();
    let work_ref = work.credential_ref();
    assert_eq!(personal_ref.service(), CredentialRef::DEFAULT_SERVICE);
    assert_ne!(personal_ref, work_ref);

    // Construct synthetic test values dynamically to avoid literal token patterns.
    let synthetic_val_a = format!("{}-alpha-{}", "device-flow-value", 1001);
    let synthetic_val_b = format!("{}-beta-{}", "device-flow-value", 2002);
    let tok_a = CredentialToken::new(synthetic_val_a.clone());
    let tok_b = CredentialToken::new(synthetic_val_b.clone());

    let store = InMemoryCredentialStore::new();
    assert!(store.is_empty());
    assert_eq!(store.load(&personal_ref).unwrap(), None);

    store.store(&personal_ref, &tok_a).unwrap();
    store.store(&work_ref, &tok_b).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.load(&personal_ref).unwrap().unwrap().expose(),
        synthetic_val_a
    );
    assert_eq!(
        store.load(&work_ref).unwrap().unwrap().expose(),
        synthetic_val_b
    );

    // Debug output must never reveal credential values.
    let debug_tok = format!("{tok_a:?}");
    let debug_store = format!("{store:?}");
    assert!(!debug_tok.contains(&synthetic_val_a));
    assert!(!debug_store.contains(&synthetic_val_a));
    assert!(!debug_store.contains(&synthetic_val_b));

    // Reject empty credentials or empty references.
    assert!(matches!(
        store.store(&personal_ref, &CredentialToken::new("   ")),
        Err(CredentialStoreError::InvalidCredential(_))
    ));
    assert!(matches!(
        store.store(&CredentialRef::new("", "k"), &tok_a),
        Err(CredentialStoreError::InvalidCredential(_))
    ));

    // Delete removes only the targeted account's credential and is idempotent.
    store.delete(&personal_ref).unwrap();
    store.delete(&personal_ref).unwrap();
    assert_eq!(store.load(&personal_ref).unwrap(), None);
    assert_eq!(
        store.load(&work_ref).unwrap().unwrap().expose(),
        synthetic_val_b
    );
}

#[cfg(unix)]
static TEST_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
fn unique_temp_dir(label: &str) -> PathBuf {
    let id = TEST_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-forge-connect-{label}-{}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[cfg(unix)]
#[test]
fn gh_cli_transport_runs_concurrent_isolated_subprocesses_across_hosts() {
    use std::os::unix::fs::PermissionsExt;

    let root = unique_temp_dir("gh-iso");
    let fake_gh = root.join("fake-gh");
    let script = r#"#!/bin/sh
set -eu

# Fail loudly if any ambient token variable leaked into the child process.
for var in GH_TOKEN GITHUB_TOKEN GH_ENTERPRISE_TOKEN GITHUB_ENTERPRISE_TOKEN; do
    eval "val=\${$var:-}"
    if [ -n "$val" ]; then
        echo "leaked ambient env var: $var" >&2
        exit 1
    fi
done

if [ -z "${GH_CONFIG_DIR:-}" ]; then
    echo "missing GH_CONFIG_DIR" >&2
    exit 1
fi

hostname=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "--hostname" ]; then
        hostname="$arg"
    fi
    prev="$arg"
done

if [ -z "$hostname" ]; then
    echo "missing --hostname flag" >&2
    exit 1
fi

expected_host="$(cat "$GH_CONFIG_DIR/expected_host")"
if [ "$hostname" != "$expected_host" ]; then
    echo "hostname mismatch: got $hostname expected $expected_host" >&2
    exit 1
fi

body="$(cat)"
case "$body" in
    *"viewer{databaseId id}"*)
        cat "$GH_CONFIG_DIR/viewer.json"
        ;;
    *"refs/heads/main"*)
        cat "$GH_CONFIG_DIR/trunk.json"
        ;;
    *)
        echo "unexpected query: $body" >&2
        exit 1
        ;;
esac
"#;
    std::fs::write(&fake_gh, script).unwrap();
    let mut perms = std::fs::metadata(&fake_gh).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&fake_gh, perms).unwrap();

    let specs = [
        ("personal", "github.com", 101_u64, "U_101", "oid-personal"),
        ("work", "github.com", 202_u64, "U_202", "oid-work"),
        ("ghe", "ghe.corp.example", 303_u64, "U_303", "oid-ghe"),
    ];

    for (name, host, db_id, node_id, oid) in &specs {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("expected_host"), host).unwrap();
        std::fs::write(
            dir.join("viewer.json"),
            viewer_response(*db_id, node_id, 1, 4999),
        )
        .unwrap();
        std::fs::write(dir.join("trunk.json"), trunk_response(oid, 1, 4998)).unwrap();
    }

    let outcomes: Vec<(String, u64, u32)> = std::thread::scope(|scope| {
        let handles: Vec<_> = specs
            .iter()
            .map(|(name, host, db_id, _, _)| {
                let dir = root.join(name);
                let gh_path = fake_gh.clone();
                scope.spawn(move || {
                    let transport = GhCliConfigTransport::new(GhCliAccountConfig::new(*host, dir))
                        .with_gh_bin(gh_path);
                    let account = AccountIdentity::github(*host, db_id.to_string());
                    let mut connector =
                        GitHubConnector::for_account(transport, RateBudget::default_at(0), account);
                    let FetchOutcome::Complete { value: tip, .. } =
                        connector.fetch_trunk_tip("org", "repo", "main", 1_000)
                    else {
                        panic!("expected Complete trunk tip for {name}");
                    };
                    (
                        tip.oid,
                        connector.verified_viewer().unwrap().database_id,
                        connector.budget.spent(),
                    )
                })
            })
            .collect();

        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });

    assert_eq!(outcomes[0], ("oid-personal".to_owned(), 101, 2));
    assert_eq!(outcomes[1], ("oid-work".to_owned(), 202, 2));
    assert_eq!(outcomes[2], ("oid-ghe".to_owned(), 303, 2));

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn forge_provider_maps_to_expected_pr_ref_layouts() {
    assert_eq!(
        ForgeProvider::GitHub.pr_ref_layout(),
        forge_git::PrRefLayout::GitHub
    );
    assert_eq!(
        ForgeProvider::Forgejo.pr_ref_layout(),
        forge_git::PrRefLayout::Forgejo
    );
    assert_eq!(
        ForgeProvider::GitLab.pr_ref_layout(),
        forge_git::PrRefLayout::GitLab
    );
    assert_eq!(
        ForgeProvider::AzureDevOps.pr_ref_layout(),
        forge_git::PrRefLayout::AzureDevOpsMerge
    );

    assert_eq!(
        forge_git::PrRefLayout::from(ForgeProvider::GitHub)
            .remote_ref(42)
            .unwrap(),
        "refs/pull/42/head"
    );
    assert_eq!(
        forge_git::PrRefLayout::from(ForgeProvider::Forgejo)
            .remote_ref(42)
            .unwrap(),
        "refs/pull/42/head"
    );
    assert_eq!(
        forge_git::PrRefLayout::from(ForgeProvider::GitLab)
            .remote_ref(42)
            .unwrap(),
        "refs/merge-requests/42/head"
    );
    assert_eq!(
        forge_git::PrRefLayout::from(ForgeProvider::AzureDevOps)
            .remote_ref(42)
            .unwrap(),
        "refs/pull/42/merge"
    );
}
