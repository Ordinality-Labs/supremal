//! Shared multi-forge [`ConnectorRegistry`] factory resolving profile credentials.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use forge_core::account::AccountId;
use forge_core::auth::Provider;
use forge_core::packet::redact_secrets;
use forge_store::profile::Profile;
use forge_store::{SqliteStore, StoreError};

use crate::auth::{
    AuthError, CredentialStore as OAuthCredentialStore, CurlOAuthTransport, OAuthClock,
    OAuthHttpTransport, OsCredentialStore, SecretString, ensure_valid_token,
};
use crate::azure_devops::{AzCliTokenProvider, AzureDevOpsConnector, CurlAzureTransport};
use crate::contract::{ConnectorError, ConnectorRegistry};
use crate::forgejo::{CurlForgejoTransport, ForgeFlavor, ForgejoConnector};
use crate::github::{GhCliTransport, GitHubConnector};
use crate::gitlab::{CurlGitLabTransport, GitLabConnector};
use crate::model::{RateBudget, TransportError};

/// Supported provider identifiers for [`build_connector_registry`].
pub const SUPPORTED_PROVIDERS: [&str; 4] = ["github", "gitlab", "forgejo", "azure-devops"];

/// Configuration options when constructing a [`ConnectorRegistry`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ConnectorFactoryOptions {
    /// Whether the GitHub connector should report `ActionKind::AddLabel` as natively
    /// available because the caller also wires `GhCliActionTransport` through `ActionPipeline`.
    pub enable_github_actions: bool,
}

#[derive(Debug)]
pub enum FactoryError {
    UnsupportedProvider(String),
    CredentialMissing { provider: String, account: String },
    CredentialUnavailable { provider: String, detail: String },
    Auth(AuthError),
    Store(StoreError),
    Transport(TransportError),
    Connector(ConnectorError),
}

impl fmt::Display for FactoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProvider(provider) => {
                write!(
                    f,
                    "unsupported forge provider '{}'; expected one of {}",
                    redact_secrets(provider),
                    SUPPORTED_PROVIDERS.join(", ")
                )
            }
            Self::CredentialMissing { provider, account } => {
                write!(
                    f,
                    "no OAuth credential reference for {} account {}; sign in with sup auth login --provider {} --scopes read-only",
                    redact_secrets(provider),
                    redact_secrets(account),
                    redact_secrets(provider),
                )
            }
            Self::CredentialUnavailable { provider, detail } => {
                write!(
                    f,
                    "{} credential is unavailable: {}",
                    redact_secrets(provider),
                    redact_secrets(detail),
                )
            }
            Self::Auth(err) => write!(f, "{}", redact_secrets(&err.to_string())),
            Self::Store(err) => write!(f, "{}", redact_secrets(&err.to_string())),
            Self::Transport(err) => write!(f, "{}", redact_secrets(&err.to_string())),
            Self::Connector(err) => write!(f, "{}", redact_secrets(&err.to_string())),
        }
    }
}

impl std::error::Error for FactoryError {}

impl From<AuthError> for FactoryError {
    fn from(err: AuthError) -> Self {
        Self::Auth(err)
    }
}

impl From<StoreError> for FactoryError {
    fn from(err: StoreError) -> Self {
        Self::Store(err)
    }
}

impl From<TransportError> for FactoryError {
    fn from(err: TransportError) -> Self {
        Self::Transport(err)
    }
}

impl From<ConnectorError> for FactoryError {
    fn from(err: ConnectorError) -> Self {
        Self::Connector(err)
    }
}

pub struct SystemOAuthClock;

impl OAuthClock for SystemOAuthClock {
    #[allow(clippy::disallowed_methods)]
    fn now_ms(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |duration| {
                duration.as_millis().try_into().unwrap_or(i64::MAX)
            })
    }

    #[allow(clippy::disallowed_methods)]
    fn wait(&self, duration: Duration) {
        std::thread::sleep(duration);
    }
}

pub fn is_supported_provider(provider: &str) -> bool {
    SUPPORTED_PROVIDERS.contains(&provider)
}

/// Build a [`ConnectorRegistry`] populated with the connector matching `account`,
/// resolving credentials from `store` and `OsCredentialStore` (for GitLab and Forgejo),
/// `GhCliTransport` (for GitHub), or `AzCliTokenProvider` (for Azure DevOps).
pub fn build_connector_registry(
    profile: &Profile,
    store: &mut SqliteStore,
    account: &AccountId,
) -> Result<ConnectorRegistry, FactoryError> {
    build_connector_registry_with_options(
        profile,
        store,
        account,
        ConnectorFactoryOptions::default(),
    )
}

/// Same as [`build_connector_registry`], with explicit [`ConnectorFactoryOptions`].
pub fn build_connector_registry_with_options(
    profile: &Profile,
    store: &mut SqliteStore,
    account: &AccountId,
    options: ConnectorFactoryOptions,
) -> Result<ConnectorRegistry, FactoryError> {
    let mut http = CurlOAuthTransport;
    let mut secrets = OsCredentialStore;
    build_connector_registry_with_deps(
        profile,
        store,
        account,
        options,
        &mut http,
        &mut secrets,
        &SystemOAuthClock,
    )
}

/// Testable entry point for [`build_connector_registry`] with injectable OAuth HTTP transport,
/// credential store, and clock.
pub fn build_connector_registry_with_deps(
    profile: &Profile,
    store: &mut SqliteStore,
    account: &AccountId,
    options: ConnectorFactoryOptions,
    http: &mut impl OAuthHttpTransport,
    secrets: &mut impl OAuthCredentialStore,
    clock: &impl OAuthClock,
) -> Result<ConnectorRegistry, FactoryError> {
    let mut registry = ConnectorRegistry::default();
    match account.provider() {
        "github" => {
            let transport = GhCliTransport::new(profile.clone(), account.clone())?;
            let connector = GitHubConnector::new(transport, RateBudget::default_at(clock.now_ms()))
                .with_action_support(options.enable_github_actions);
            registry.register(connector)?;
        }
        "gitlab" => {
            let base_url = format!("https://{}", account.instance());
            let token = resolve_oauth_token(
                store,
                Provider::GitLab,
                &base_url,
                account,
                http,
                secrets,
                clock,
            )?;
            let transport = CurlGitLabTransport::new(Some(token.expose_secret().to_owned()))?;
            let connector = GitLabConnector::new(transport, &base_url, Some(account.to_string()))?;
            registry.register(connector)?;
        }
        "forgejo" => {
            let base_url = format!("https://{}", account.instance());
            let token = resolve_oauth_token(
                store,
                Provider::Forgejo,
                &base_url,
                account,
                http,
                secrets,
                clock,
            )?;
            let transport = CurlForgejoTransport::oauth(token.expose_secret().to_owned())?;
            let connector =
                ForgejoConnector::new(transport, &base_url, ForgeFlavor::Forgejo, true)?
                    .with_account(Some(account.to_string()))?;
            registry.register(connector)?;
        }
        "azure-devops" => {
            let connector = AzureDevOpsConnector::new(CurlAzureTransport::new(AzCliTokenProvider));
            registry.register(connector)?;
        }
        other => return Err(FactoryError::UnsupportedProvider(other.to_owned())),
    }
    Ok(registry)
}

fn resolve_oauth_token(
    store: &mut SqliteStore,
    provider: Provider,
    base_url: &str,
    account: &AccountId,
    http: &mut impl OAuthHttpTransport,
    secrets: &mut impl OAuthCredentialStore,
    clock: &impl OAuthClock,
) -> Result<SecretString, FactoryError> {
    let mut row = store
        .credential_ref_for_account(provider, base_url, account.user_id())?
        .ok_or_else(|| FactoryError::CredentialMissing {
            provider: provider.as_str().to_owned(),
            account: account.to_string(),
        })?;
    let token = ensure_valid_token(&mut row, http, secrets, clock)?;
    store.update_credential_status(&row)?;
    token.ok_or_else(|| FactoryError::CredentialUnavailable {
        provider: provider.as_str().to_owned(),
        detail: row
            .status
            .message()
            .unwrap_or("credential is not active; sign in again with sup auth login")
            .to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use forge_core::action::ActionKind;
    use forge_core::auth::{CredentialRef, CredentialStatus, ScopeSet};
    use serde_json::{Value, json};

    use super::*;
    use crate::auth::{OAuthConfig, OAuthRequest, OAuthResponse};
    use crate::contract::{CapabilityKind, CapabilitySupport, ConnectorScope};

    #[derive(Default)]
    struct TestClock {
        now: Cell<i64>,
    }

    impl OAuthClock for TestClock {
        fn now_ms(&self) -> i64 {
            self.now.get()
        }

        fn wait(&self, duration: Duration) {
            self.now.set(self.now.get() + duration.as_millis() as i64);
        }
    }

    #[derive(Default)]
    struct MemorySecrets(HashMap<String, SecretString>);

    impl OAuthCredentialStore for MemorySecrets {
        fn backend(&self) -> &'static str {
            "test-memory"
        }

        fn put(&mut self, id: &str, data: &SecretString) -> Result<(), AuthError> {
            self.0.insert(id.to_owned(), data.clone());
            Ok(())
        }

        fn get(&self, id: &str) -> Result<SecretString, AuthError> {
            self.0.get(id).cloned().ok_or(AuthError::SecretMissing)
        }

        fn delete(&mut self, id: &str) -> Result<(), AuthError> {
            self.0
                .remove(id)
                .map(|_| ())
                .ok_or(AuthError::SecretMissing)
        }
    }

    #[derive(Default)]
    struct MockOAuthHttp {
        replies: VecDeque<(u16, Value)>,
    }

    impl OAuthHttpTransport for MockOAuthHttp {
        fn request(&mut self, _request: OAuthRequest) -> Result<OAuthResponse, AuthError> {
            let (status, body) = self
                .replies
                .pop_front()
                .expect("unexpected OAuth HTTP call");
            Ok(OAuthResponse {
                status,
                body: SecretString::new(body.to_string()),
            })
        }
    }

    fn temp_profile(label: &str) -> (std::path::PathBuf, Profile) {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-factory-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let profile = Profile::new(&root, "work").unwrap();
        (root, profile)
    }

    fn seed_oauth_account(
        store: &mut SqliteStore,
        secrets: &mut MemorySecrets,
        provider: Provider,
        instance: &str,
        user_id: &str,
        expires_at_ms: Option<i64>,
    ) {
        let cfg = OAuthConfig::new(provider, instance, "app-client")
            .unwrap()
            .with_scope_set(ScopeSet::ReadOnlyRepository);
        let encoded = SecretString::new(format!(
            "{}\n{}\napp-client\ninitial-access-secret\ninitial-refresh-secret\n{}\n{}",
            provider.as_str(),
            instance,
            expires_at_ms.map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
            ScopeSet::ReadOnlyRepository.as_str(),
        ));
        let row = CredentialRef {
            id: format!("cred-{}-{user_id}", provider.as_str()),
            provider,
            instance: instance.to_owned(),
            provider_user_id: user_id.to_owned(),
            login: "alice".to_owned(),
            scopes: cfg.scopes(),
            store_backend: secrets.backend().to_owned(),
            status: CredentialStatus::Active,
            expires_at_ms,
            created_at_ms: 100,
            updated_at_ms: 100,
        };
        secrets.put(&row.id, &encoded).unwrap();
        store.save_credential_ref(&row).unwrap();
    }

    #[test]
    fn factory_resolves_and_refreshes_oauth_credentials_for_gitlab_and_forgejo() {
        let (root, profile) = temp_profile("oauth-refresh");
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let mut secrets = MemorySecrets::default();
        let clock = TestClock {
            now: Cell::new(50_000),
        };

        for (provider, host, scope_str, user_body) in [
            (
                Provider::GitLab,
                "gitlab.example",
                "read_api",
                json!({"id": 77, "username": "alice"}),
            ),
            (
                Provider::Forgejo,
                "forge.example",
                "read:user read:repository read:issue",
                json!({"id": 88, "login": "alice"}),
            ),
        ] {
            let user_id = user_body["id"].as_u64().unwrap().to_string();
            let instance = format!("https://{host}");
            seed_oauth_account(
                &mut store,
                &mut secrets,
                provider,
                &instance,
                &user_id,
                Some(10_000), // already expired at now=50_000 -> forces refresh
            );
            let mut http = MockOAuthHttp::default();
            http.replies.push_back((
                200,
                json!({
                    "access_token": "rotated-access-secret",
                    "refresh_token": "rotated-refresh-secret",
                    "token_type": "Bearer",
                    "expires_in": 3600,
                    "scope": scope_str,
                }),
            ));
            http.replies.push_back((200, user_body));

            let account = AccountId::new(provider.as_str(), host, &user_id).unwrap();
            let mut registry = build_connector_registry_with_deps(
                &profile,
                &mut store,
                &account,
                ConnectorFactoryOptions::default(),
                &mut http,
                &mut secrets,
                &clock,
            )
            .unwrap();
            assert!(registry.is_enabled(provider.as_str()));

            // Verify credential expiry was updated in SQLite and raw tokens never leaked.
            let stored = store
                .credential_ref_for_account(provider, &instance, &user_id)
                .unwrap()
                .unwrap();
            assert_eq!(stored.status, CredentialStatus::Active);
            assert!(stored.expires_at_ms.unwrap() > 50_000);
            let debug_str = format!("{stored:?}");
            assert!(!debug_str.contains("rotated-access-secret"));
            assert!(!debug_str.contains("rotated-refresh-secret"));

            // Verify Forgejo capability report works without network calls.
            if provider == Provider::Forgejo {
                let scope = ConnectorScope {
                    host: host.to_owned(),
                    account: Some(account.to_string()),
                    repository: Some("org/repo".to_owned()),
                };
                let report = registry.capabilities("forgejo", &scope).unwrap();
                let queue = report
                    .entries
                    .iter()
                    .find(|entry| entry.capability == CapabilityKind::MergeQueue)
                    .unwrap();
                assert_eq!(queue.support, CapabilitySupport::Unsupported);
            }
        }

        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn factory_registers_azure_devops_and_github_and_reports_capabilities() {
        let (root, profile) = temp_profile("az-gh");
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let mut secrets = MemorySecrets::default();
        let mut http = MockOAuthHttp::default();
        let clock = TestClock::default();

        let az_account = AccountId::new("azure-devops", "dev.azure.com", "user-1").unwrap();
        let mut az_registry = build_connector_registry_with_deps(
            &profile,
            &mut store,
            &az_account,
            ConnectorFactoryOptions::default(),
            &mut http,
            &mut secrets,
            &clock,
        )
        .unwrap();
        assert!(az_registry.is_enabled("azure-devops"));
        let az_scope = ConnectorScope {
            host: "dev.azure.com".to_owned(),
            account: Some(az_account.to_string()),
            repository: Some("org/project/repo".to_owned()),
        };
        let az_report = az_registry.capabilities("azure-devops", &az_scope).unwrap();
        let az_queue = az_report
            .entries
            .iter()
            .find(|entry| entry.capability == CapabilityKind::MergeQueue)
            .unwrap();
        assert_eq!(az_queue.support, CapabilitySupport::Unsupported);
        assert!(az_queue.reason.contains("no native merge queue"));

        let gh_account = AccountId::new("github", "github.com", "42").unwrap();
        let mut gh_registry = build_connector_registry_with_deps(
            &profile,
            &mut store,
            &gh_account,
            ConnectorFactoryOptions {
                enable_github_actions: true,
            },
            &mut http,
            &mut secrets,
            &clock,
        )
        .unwrap();
        assert!(gh_registry.is_enabled("github"));
        let gh_scope = ConnectorScope {
            host: "github.com".to_owned(),
            account: Some(gh_account.to_string()),
            repository: Some("org/repo".to_owned()),
        };
        let gh_report = gh_registry.capabilities("github", &gh_scope).unwrap();
        let add_label = gh_report
            .entries
            .iter()
            .find(|entry| entry.capability == CapabilityKind::Act(ActionKind::AddLabel))
            .unwrap();
        assert_eq!(add_label.support, CapabilitySupport::Native);

        let unknown = AccountId::new("bitbucket", "bitbucket.org", "1").unwrap();
        let err = build_connector_registry_with_deps(
            &profile,
            &mut store,
            &unknown,
            ConnectorFactoryOptions::default(),
            &mut http,
            &mut secrets,
            &clock,
        )
        .err()
        .unwrap();
        assert!(matches!(err, FactoryError::UnsupportedProvider(_)));

        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn factory_rejects_missing_oauth_credentials_cleanly() {
        let (root, profile) = temp_profile("missing-cred");
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let mut secrets = MemorySecrets::default();
        let mut http = MockOAuthHttp::default();
        let clock = TestClock::default();

        let account = AccountId::new("gitlab", "gitlab.example", "99").unwrap();
        let err = build_connector_registry_with_deps(
            &profile,
            &mut store,
            &account,
            ConnectorFactoryOptions::default(),
            &mut http,
            &mut secrets,
            &clock,
        )
        .err()
        .unwrap();
        assert!(matches!(err, FactoryError::CredentialMissing { .. }));
        assert!(err.to_string().contains("sup auth login"));

        drop(store);
        std::fs::remove_dir_all(root).unwrap();
    }
}
