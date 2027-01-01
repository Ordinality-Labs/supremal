use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use forge_connect::auth::{
    AuthError, CredentialStore as OAuthCredentialStore, OAuthClock, OAuthConfig,
    OAuthHttpTransport, OAuthRequest, OAuthResponse, SecretString, sign_in,
};
use forge_connect::azure_devops::{
    AzCliTokenProvider, AzureDevOpsConnector, AzureHttpResponse, AzureHttpTransport,
};
use forge_connect::runner_report::{
    Authorization, Destination, Host, Outcome, Transport as RunnerTransport, publish,
};
use forge_connect::{
    Connector, ConnectorScope, CurlForgejoTransport, CurlGitLabTransport, FetchOutcome,
    ForgeFlavor, ForgejoConnector, ForgejoHttpResponse, ProfileCredentialBroker, TransportError,
};
use forge_core::account::AccountId;
use forge_core::auth::Provider;
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::profile::Profile;
use forge_store::roles::SecretStore;
use forge_store::{SqliteStore, StoreError};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-broker-test-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Clone, Default)]
struct SharedOAuthSecrets(Arc<Mutex<HashMap<String, String>>>);

impl OAuthCredentialStore for SharedOAuthSecrets {
    fn backend(&self) -> &'static str {
        "memory-test"
    }

    fn get(&self, id: &str) -> Result<SecretString, AuthError> {
        self.0
            .lock()
            .unwrap()
            .get(id)
            .cloned()
            .map(SecretString::new)
            .ok_or(AuthError::SecretMissing)
    }

    fn put(&mut self, id: &str, value: &SecretString) -> Result<(), AuthError> {
        self.0
            .lock()
            .unwrap()
            .insert(id.to_owned(), value.expose_secret().to_owned());
        Ok(())
    }

    fn delete(&mut self, id: &str) -> Result<(), AuthError> {
        self.0.lock().unwrap().remove(id);
        Ok(())
    }
}

#[derive(Clone, Default)]
struct SharedProfileSecrets(Arc<Mutex<HashMap<String, String>>>);

impl SecretStore for SharedProfileSecrets {
    fn store_secret(&self, key: &str, value: &str) -> Result<(), StoreError> {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_owned(), value.to_owned());
        Ok(())
    }

    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

struct FixedClock(i64);

impl OAuthClock for FixedClock {
    fn now_ms(&self) -> i64 {
        self.0
    }

    fn wait(&self, _duration: Duration) {}
}

struct MockGitLabOAuthHttp {
    access_token: String,
}

impl OAuthHttpTransport for MockGitLabOAuthHttp {
    fn request(&mut self, request: OAuthRequest) -> Result<OAuthResponse, AuthError> {
        if request.url.ends_with("/oauth/authorize_device") {
            Ok(OAuthResponse {
                status: 200,
                body: SecretString::new(
                    r#"{"device_code":"dev-code","user_code":"USER-CODE","verification_uri":"https://gitlab.example.com/device","expires_in":300,"interval":1}"#.into(),
                ),
            })
        } else if request.url.ends_with("/oauth/token") {
            Ok(OAuthResponse {
                status: 200,
                body: SecretString::new(format!(
                    r#"{{"access_token":"{}","token_type":"bearer","scope":"read_user","expires_in":7200}}"#,
                    self.access_token
                )),
            })
        } else if request.url.ends_with("/api/v4/user") {
            Ok(OAuthResponse {
                status: 200,
                body: SecretString::new(r#"{"id":42,"username":"alice"}"#.into()),
            })
        } else {
            panic!("unexpected OAuth request url: {}", request.url);
        }
    }
}

#[test]
fn two_profiles_same_oauth_identity_get_distinct_keyring_keys_and_disconnect_independently() {
    let root = temp_dir("two-profiles");
    let work = Profile::new(&root, "work").unwrap();
    let personal = Profile::new(&root, "personal").unwrap();

    let mut shared_oauth = SharedOAuthSecrets::default();
    let shared_profile = SharedProfileSecrets::default();
    let config =
        OAuthConfig::new(Provider::GitLab, "https://gitlab.example.com", "client-123").unwrap();
    let clock = FixedClock(1_700_000_000_000);

    let mut work_http = MockGitLabOAuthHttp {
        access_token: "test-oauth-token-work".into(),
    };
    let work_ref = sign_in(
        &config,
        &mut work_http,
        &mut shared_oauth,
        &clock,
        || SqliteStore::open(work.database()),
        |_| {},
    )
    .unwrap();

    let mut personal_http = MockGitLabOAuthHttp {
        access_token: "test-oauth-token-personal".into(),
    };
    let personal_ref = sign_in(
        &config,
        &mut personal_http,
        &mut shared_oauth,
        &clock,
        || SqliteStore::open(personal.database()),
        |_| {},
    )
    .unwrap();

    assert_ne!(
        work_ref.id, personal_ref.id,
        "distinct profiles must get distinct random keyring keys"
    );

    let account = AccountId::new("gitlab", "gitlab.example.com", "42").unwrap();
    let work_broker = ProfileCredentialBroker::with_stores(
        work.clone(),
        shared_oauth.clone(),
        shared_profile.clone(),
    );
    let personal_broker = ProfileCredentialBroker::with_stores(
        personal.clone(),
        shared_oauth.clone(),
        shared_profile,
    );

    assert_eq!(
        work_broker.resolve_token(&account).unwrap().expose_secret(),
        "test-oauth-token-work"
    );
    assert_eq!(
        personal_broker
            .resolve_token(&account)
            .unwrap()
            .expose_secret(),
        "test-oauth-token-personal"
    );

    // Disconnect work profile; personal profile must remain completely unaffected.
    let mut work_store = SqliteStore::open(work.database()).unwrap();
    work_broker
        .disconnect_account(&mut work_store, &account)
        .unwrap();

    assert!(work_broker.resolve_token(&account).is_err());
    assert_eq!(
        personal_broker
            .resolve_token(&account)
            .unwrap()
            .expose_secret(),
        "test-oauth-token-personal"
    );

    let _ = fs::remove_dir_all(&root);
}

#[derive(Default)]
struct RecordingRunnerTransport {
    auth_headers: Vec<String>,
}

impl RunnerTransport for RecordingRunnerTransport {
    fn request(
        &mut self,
        method: &str,
        _url: &str,
        auth_header: &str,
        _body: Option<&serde_json::Value>,
    ) -> Result<ForgejoHttpResponse, TransportError> {
        self.auth_headers.push(auth_header.to_owned());
        if method == "GET" {
            Ok(ForgejoHttpResponse {
                status: 200,
                body: "[]".into(),
                total_count: None,
            })
        } else {
            Ok(ForgejoHttpResponse {
                status: 201,
                body: r#"{"id":1}"#.into(),
                total_count: None,
            })
        }
    }
}

#[test]
fn broker_supplies_tokens_to_gitlab_forgejo_and_runner_report_and_rejects_ambiguous_hosts() {
    let root = temp_dir("broker-consumers");
    let profile = Profile::new(&root, "work").unwrap();
    let oauth_secrets = SharedOAuthSecrets::default();
    let profile_secrets = SharedProfileSecrets::default();
    let broker =
        ProfileCredentialBroker::with_stores(profile.clone(), oauth_secrets, profile_secrets);

    let gitlab_acct = AccountId::new("gitlab", "gitlab.example.com", "11").unwrap();
    let gitlab_acct_2 = AccountId::new("gitlab", "gitlab.example.com", "12").unwrap();
    let forgejo_acct = AccountId::new("forgejo", "codeberg.org", "22").unwrap();

    {
        let mut store = SqliteStore::open(profile.database()).unwrap();
        broker
            .store_token(
                &mut store,
                &gitlab_acct,
                &SecretString::new("test-gitlab-secret-11".into()),
            )
            .unwrap();
        broker
            .store_token(
                &mut store,
                &forgejo_acct,
                &SecretString::new("test-forgejo-secret-22".into()),
            )
            .unwrap();
    }

    // Transports & connectors bind cleanly to profile accounts.
    let _gl_transport =
        CurlGitLabTransport::for_account(broker.clone(), gitlab_acct.clone()).unwrap();
    let _fj_transport =
        CurlForgejoTransport::for_account(broker.clone(), forgejo_acct.clone()).unwrap();
    let fj_connector = ForgejoConnector::for_account(
        broker.clone(),
        forgejo_acct.clone(),
        "https://codeberg.org",
        ForgeFlavor::Forgejo,
    )
    .unwrap();
    assert_eq!(fj_connector.account(), Some(&forgejo_acct));

    // runner_report::publish resolves token through the broker.
    let destination =
        Destination::new(Host::GitLab, "https://gitlab.example.com", "team/service").unwrap();
    let report = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: "0123456789abcdef0123456789abcdef01234567",
                tree: "fedcba9876543210fedcba9876543210fedcba98",
            },
            check: "ci-unit",
            attempt: 1,
            conclusion: Conclusion::Success,
            log_url: "https://ci.example.com/logs/1",
        },
        Revision {
            commit: "0123456789abcdef0123456789abcdef01234567",
            tree: "fedcba9876543210fedcba9876543210fedcba98",
        },
        TrustClass::Trusted,
    )
    .unwrap();

    let mut runner_transport = RecordingRunnerTransport::default();
    let mut store = SqliteStore::open(profile.database()).unwrap();
    let outcome = publish(
        &mut store,
        &mut runner_transport,
        &destination,
        Authorization::ProfileAccount {
            broker: &broker,
            account: &gitlab_acct,
        },
        &report,
    )
    .unwrap();
    assert_eq!(outcome, Outcome::Delivered);
    assert!(
        runner_transport
            .auth_headers
            .iter()
            .any(|h| h == "Authorization: Bearer test-gitlab-secret-11"
                || h == "Bearer test-gitlab-secret-11"),
        "expected brokered Bearer token header, got {:?}",
        runner_transport.auth_headers
    );

    // Adding a second active GitLab account on the same host makes unbound repo lookup ambiguous.
    broker
        .store_token(
            &mut store,
            &gitlab_acct_2,
            &SecretString::new("test-gitlab-secret-12".into()),
        )
        .unwrap();
    assert!(
        broker
            .resolve_account_for_repository(Provider::GitLab, "gitlab.example.com", "team/unbound")
            .is_err()
    );
    store
        .bind_repository("team/unbound", &gitlab_acct_2)
        .unwrap();
    assert_eq!(
        broker
            .resolve_account_for_repository(Provider::GitLab, "gitlab.example.com", "team/unbound")
            .unwrap(),
        gitlab_acct_2
    );

    // Disconnecting immediately revokes runner_report delivery for a new attempt.
    broker.disconnect_account(&mut store, &gitlab_acct).unwrap();
    let report_attempt_2 = RunnerReport::new(
        RunnerResult {
            tested: Revision {
                commit: "0123456789abcdef0123456789abcdef01234567",
                tree: "fedcba9876543210fedcba9876543210fedcba98",
            },
            check: "ci-unit",
            attempt: 2,
            conclusion: Conclusion::Success,
            log_url: "https://ci.example.com/logs/2",
        },
        Revision {
            commit: "0123456789abcdef0123456789abcdef01234567",
            tree: "fedcba9876543210fedcba9876543210fedcba98",
        },
        TrustClass::Trusted,
    )
    .unwrap();
    assert!(
        publish(
            &mut store,
            &mut runner_transport,
            &destination,
            Authorization::ProfileAccount {
                broker: &broker,
                account: &gitlab_acct,
            },
            &report_attempt_2,
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&root);
}

struct StubAzureTransport {
    calls: usize,
}

impl AzureHttpTransport for StubAzureTransport {
    fn get(&mut self, _url: &str) -> Result<AzureHttpResponse, TransportError> {
        self.calls += 1;
        Ok(AzureHttpResponse {
            status: 200,
            body: r#"{"id":"repo-1","name":"myrepo"}"#.into(),
            continuation: None,
            retry_after_seconds: None,
        })
    }
}

#[test]
fn az_cli_token_provider_isolates_config_dir_and_connector_enforces_scope_account() {
    let root = temp_dir("azure-isolation");
    let profile = Profile::new(&root, "work").unwrap();
    let az_acct = AccountId::new("azure-devops", "dev.azure.com", "900").unwrap();
    let wrong_acct = AccountId::new("azure-devops", "dev.azure.com", "901").unwrap();

    // 1. AzCliTokenProvider::for_profile isolates AZURE_CONFIG_DIR and scrubs ambient token env vars.
    let provider = AzCliTokenProvider::for_profile(&profile, &az_acct).unwrap();
    assert_eq!(
        provider.config_dir(),
        Some(profile.az_config(&az_acct).as_path())
    );
    let cmd = provider.build_command(&["account", "get-access-token"]);
    let envs: Vec<_> = cmd.get_envs().collect();
    assert!(envs.iter().any(|(k, v)| {
        *k == "AZURE_CONFIG_DIR" && *v == Some(profile.az_config(&az_acct).as_os_str())
    }));
    assert!(
        envs.iter()
            .any(|(k, v)| *k == "AZURE_DEVOPS_EXT_PAT" && v.is_none())
    );
    assert!(
        envs.iter()
            .any(|(k, v)| *k == "SYSTEM_ACCESSTOKEN" && v.is_none())
    );

    // Non-azure account is rejected.
    let gh_acct = AccountId::new("github", "github.com", "1").unwrap();
    assert!(AzCliTokenProvider::for_profile(&profile, &gh_acct).is_err());

    // 2. AzureDevOpsConnector::for_account enforces scope.account.
    let mut connector =
        AzureDevOpsConnector::for_account(StubAzureTransport { calls: 0 }, &az_acct).unwrap();

    // Missing scope.account -> Denied without hitting transport.
    let missing_scope = ConnectorScope {
        host: "dev.azure.com".into(),
        account: None,
        repository: Some("myorg/myproj/myrepo".into()),
    };
    assert!(matches!(
        connector.read_repository(&missing_scope, 1000),
        FetchOutcome::Denied { .. }
    ));
    assert!(matches!(
        connector.identify(&missing_scope, 1000),
        FetchOutcome::Denied { .. }
    ));

    // Mismatched scope.account -> Denied without hitting transport.
    let wrong_scope = ConnectorScope {
        host: "dev.azure.com".into(),
        account: Some(wrong_acct.to_string()),
        repository: Some("myorg/myproj/myrepo".into()),
    };
    assert!(matches!(
        connector.read_repository(&wrong_scope, 1000),
        FetchOutcome::Denied { .. }
    ));

    // Matching scope.account -> Complete.
    let valid_scope = ConnectorScope {
        host: "dev.azure.com".into(),
        account: Some(az_acct.to_string()),
        repository: Some("myorg/myproj/myrepo".into()),
    };
    assert!(matches!(
        connector.read_repository(&valid_scope, 1000),
        FetchOutcome::Complete { .. }
    ));

    let _ = fs::remove_dir_all(&root);
}
