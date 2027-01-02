use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsStr;
use std::fmt;
use std::path::PathBuf;
use std::sync::Mutex;
#[cfg(unix)]
use std::sync::atomic::{AtomicU64, Ordering};

use forge_connect::{
    DEFAULT_GITHUB_HOST, FetchOutcome, GhCliAccountConfig, GhCliConfigTransport, GitHubConnector,
    GitHubViewerIdentity, GraphQlTransport, RateBudget, SCRUBBED_GH_ENV_VARS, TransportError,
};
use forge_core::account::AccountId;
use forge_store::StoreError;
use forge_store::roles::SecretStore;

/// Thread-safe in-memory [`SecretStore`] test double with redacted `Debug` output.
#[derive(Default)]
struct InMemorySecretStore {
    entries: Mutex<BTreeMap<String, String>>,
}

impl InMemorySecretStore {
    fn new() -> Self {
        Self::default()
    }

    fn len(&self) -> usize {
        self.entries.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for InMemorySecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.len();
        f.debug_struct("InMemorySecretStore")
            .field("entries", &count)
            .finish()
    }
}

impl SecretStore for InMemorySecretStore {
    fn store_secret(&self, key: &str, value: &str) -> Result<(), StoreError> {
        if key.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "credential key must be non-empty".to_owned(),
            ));
        }
        if value.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "credential value must be non-empty".to_owned(),
            ));
        }
        let mut guard = self.entries.lock().map_err(|_| StoreError::Backend {
            backend: "in-memory-test".to_owned(),
            message: "secret store lock poisoned".to_owned(),
        })?;
        guard.insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
        let guard = self.entries.lock().map_err(|_| StoreError::Backend {
            backend: "in-memory-test".to_owned(),
            message: "secret store lock poisoned".to_owned(),
        })?;
        Ok(guard.get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
        let mut guard = self.entries.lock().map_err(|_| StoreError::Backend {
            backend: "in-memory-test".to_owned(),
            message: "secret store lock poisoned".to_owned(),
        })?;
        guard.remove(key);
        Ok(())
    }
}

fn github_account(instance: &str, user_id: &str) -> AccountId {
    AccountId::new("github", instance, user_id).expect("valid GitHub AccountId")
}

fn github_com_account(user_id: &str) -> AccountId {
    github_account(DEFAULT_GITHUB_HOST, user_id)
}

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
    let expected = github_com_account("42001");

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
    let account = github_com_account("42001");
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
    let ghe_account = github_account("ghe.corp.example", "U_kgDOA_GHE_7");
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
        github_com_account("42001"),
    );
    assert!(matches!(
        connector.verify_viewer_identity(0),
        FetchOutcome::Denied { .. }
    ));

    let gitlab_account = AccountId::new("gitlab", "gitlab.com", "123").unwrap();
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
            github_com_account("1001"),
            GhCliAccountConfig::github_com("/tmp/supremal-personal"),
            1001_u64,
            "U_1001",
            "sha-personal",
            2_u32,
        ),
        (
            github_com_account("2002"),
            GhCliAccountConfig::github_com("/tmp/supremal-work"),
            2002_u64,
            "U_2002",
            "sha-work",
            5_u32,
        ),
        (
            github_account("ghe.corp.example", "3003"),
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
fn account_id_rejects_emails_invalid_hostnames_and_malformed_components() {
    // Email addresses and commit author strings must be rejected.
    assert!(AccountId::new("github", "github.com", "alice@example.com").is_none());
    assert!(AccountId::new("github", "github.com", "Alice Example <alice@example.com>").is_none());

    // Invalid DNS hostnames (empty labels, leading/trailing hyphens, spaces, paths) must be rejected.
    assert!(AccountId::new("github", "", "1001").is_none());
    assert!(AccountId::new("github", "github..com", "1001").is_none());
    assert!(AccountId::new("github", "-github.com", "1001").is_none());
    assert!(AccountId::new("github", "github-.com", "1001").is_none());
    assert!(AccountId::new("github", "github.com ", "1001").is_none());
    assert!(AccountId::new("github", "github.com/org", "1001").is_none());

    // Empty or whitespace user IDs must be rejected.
    assert!(AccountId::new("github", "github.com", "").is_none());
    assert!(AccountId::new("github", "github.com", "   ").is_none());
    assert!(AccountId::new("github", "github.com", "user 1").is_none());

    // Provider names use hyphens (e.g. `azure-devops`), not underscores.
    assert!(AccountId::new("azure_devops", "dev.azure.com", "1001").is_none());
    let ado = AccountId::new("azure-devops", "dev.azure.com", "1001").unwrap();
    assert_eq!(ado.to_string(), "azure-devops:dev.azure.com:1001");
}

#[test]
fn account_id_and_secret_store_isolate_and_redact_credentials() {
    let personal = AccountId::new("GitHub", "GitHub.COM", "1001").unwrap();
    let work = github_com_account("2002");
    let ghe = github_account("ghe.corp.example", "1001");

    assert_eq!(personal.provider(), "github");
    assert_eq!(personal.instance(), "github.com");
    assert_eq!(personal.to_string(), "github:github.com:1001");
    assert_ne!(personal, work);
    assert_ne!(personal, ghe);

    let personal_key = personal.to_string();
    let work_key = work.to_string();
    assert_ne!(personal_key, work_key);

    // Construct synthetic test values dynamically to avoid literal token patterns.
    let synthetic_val_a = format!("{}-alpha-{}", "device-flow-value", 1001);
    let synthetic_val_b = format!("{}-beta-{}", "device-flow-value", 2002);

    let store = InMemorySecretStore::new();
    assert!(store.is_empty());
    assert_eq!(store.load_secret(&personal_key).unwrap(), None);

    store.store_secret(&personal_key, &synthetic_val_a).unwrap();
    store.store_secret(&work_key, &synthetic_val_b).unwrap();
    assert_eq!(store.len(), 2);
    assert_eq!(
        store.load_secret(&personal_key).unwrap().as_deref(),
        Some(synthetic_val_a.as_str())
    );
    assert_eq!(
        store.load_secret(&work_key).unwrap().as_deref(),
        Some(synthetic_val_b.as_str())
    );

    // Debug output must never reveal stored credential values.
    let debug_store = format!("{store:?}");
    assert!(!debug_store.contains(&synthetic_val_a));
    assert!(!debug_store.contains(&synthetic_val_b));

    // Reject empty credentials or empty keys.
    assert!(matches!(
        store.store_secret(&personal_key, "   "),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        store.store_secret("   ", &synthetic_val_a),
        Err(StoreError::InvalidInput(_))
    ));

    // Delete removes only the targeted account's credential and is idempotent.
    store.delete_secret(&personal_key).unwrap();
    store.delete_secret(&personal_key).unwrap();
    assert_eq!(store.load_secret(&personal_key).unwrap(), None);
    assert_eq!(
        store.load_secret(&work_key).unwrap().as_deref(),
        Some(synthetic_val_b.as_str())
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
                    let account = github_account(host, &db_id.to_string());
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
