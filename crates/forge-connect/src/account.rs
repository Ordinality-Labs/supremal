//! Account identity model and pluggable OS credential store interface.
//!
//! Accounts are identified strictly by provider, instance hostname, and the
//! provider's permanent user ID—never by email address or commit author.
//! Direct OAuth device-flow tokens live in the OS credential store behind
//! [`CredentialStore`], while Supremal's database persists only an opaque
//! [`CredentialRef`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

/// Supported external forge providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ForgeProvider {
    GitHub,
    GitLab,
    Forgejo,
    AzureDevOps,
}

impl ForgeProvider {
    /// Stable lowercase identifier for serialization and credential keys.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Forgejo => "forgejo",
            Self::AzureDevOps => "azure_devops",
        }
    }

    /// Return the remote pull/merge request ref layout used by this forge provider.
    pub const fn pr_ref_layout(&self) -> forge_git::PrRefLayout {
        match self {
            Self::GitHub => forge_git::PrRefLayout::GitHub,
            Self::GitLab => forge_git::PrRefLayout::GitLab,
            Self::Forgejo => forge_git::PrRefLayout::Forgejo,
            Self::AzureDevOps => forge_git::PrRefLayout::AzureDevOpsMerge,
        }
    }
}

impl From<ForgeProvider> for forge_git::PrRefLayout {
    fn from(provider: ForgeProvider) -> Self {
        provider.pr_ref_layout()
    }
}

impl fmt::Display for ForgeProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permanent forge account identity.
///
/// Defined by `(provider, instance, permanent_user_id)` and never by mutable
/// handles, email addresses, or Git commit authors.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccountIdentity {
    pub provider: ForgeProvider,
    pub instance: String,
    pub permanent_user_id: String,
}

impl AccountIdentity {
    /// Construct a normalized account identity.
    pub fn new(
        provider: ForgeProvider,
        instance: impl Into<String>,
        permanent_user_id: impl Into<String>,
    ) -> Self {
        Self {
            provider,
            instance: normalize_instance(&instance.into()),
            permanent_user_id: permanent_user_id.into().trim().to_owned(),
        }
    }

    /// Construct a GitHub account identity for a specific instance hostname
    /// (for example `github.com` or a GitHub Enterprise Server host).
    pub fn github(instance: impl Into<String>, permanent_user_id: impl Into<String>) -> Self {
        Self::new(ForgeProvider::GitHub, instance, permanent_user_id)
    }

    /// Construct a GitHub account identity bound to `github.com`.
    pub fn github_com(permanent_user_id: impl Into<String>) -> Self {
        Self::github("github.com", permanent_user_id)
    }

    /// Derive the default opaque [`CredentialRef`] for direct sign-in tokens
    /// belonging to this account.
    pub fn credential_ref(&self) -> CredentialRef {
        CredentialRef::for_account(self)
    }
}

impl fmt::Display for AccountIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.provider, self.instance, self.permanent_user_id
        )
    }
}

fn normalize_instance(instance: &str) -> String {
    instance.trim().to_ascii_lowercase()
}

/// Opaque reference to a credential entry stored in the OS credential store.
///
/// Only this reference is persisted in Supremal's database; the credential
/// value itself never leaves the OS credential store or in-memory transport.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CredentialRef {
    service: String,
    account_key: String,
}

impl CredentialRef {
    /// Default OS credential store service namespace for Supremal.
    pub const DEFAULT_SERVICE: &str = "supremal";

    /// Construct an explicit credential reference.
    pub fn new(service: impl Into<String>, account_key: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account_key: account_key.into(),
        }
    }

    /// Derive a deterministic credential reference for an [`AccountIdentity`].
    pub fn for_account(account: &AccountIdentity) -> Self {
        Self::new(Self::DEFAULT_SERVICE, account.to_string())
    }

    pub fn service(&self) -> &str {
        &self.service
    }

    pub fn account_key(&self) -> &str {
        &self.account_key
    }
}

impl fmt::Display for CredentialRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.service, self.account_key)
    }
}

/// Direct-auth credential value held transiently in memory.
///
/// `Debug` is always redacted and `Display` is intentionally not implemented
/// so credentials cannot leak into logs or error messages.
#[derive(Clone, PartialEq, Eq)]
pub struct CredentialToken(String);

impl CredentialToken {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Expose the raw token value for an authenticated transport request.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for CredentialToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CredentialToken([REDACTED])")
    }
}

/// Error returned by a [`CredentialStore`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialStoreError {
    /// The OS credential store backend is unavailable or locked.
    Unavailable(String),
    /// The caller lacks permission to access the credential entry.
    AccessDenied(String),
    /// The supplied credential reference or token value is invalid.
    InvalidCredential(String),
}

impl fmt::Display for CredentialStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "credential store unavailable: {msg}"),
            Self::AccessDenied(msg) => write!(f, "credential store access denied: {msg}"),
            Self::InvalidCredential(msg) => write!(f, "invalid credential: {msg}"),
        }
    }
}

impl std::error::Error for CredentialStoreError {}

/// Pluggable OS credential store for direct OAuth device-flow tokens
/// (Windows Credential Manager, macOS Keychain, Linux Secret Service).
///
/// When Supremal reuses an existing provider CLI login such as `gh`, tokens
/// are never read from or written to this store.
pub trait CredentialStore {
    /// Store or replace the credential value for `reference`.
    fn store(
        &self,
        reference: &CredentialRef,
        token: &CredentialToken,
    ) -> Result<(), CredentialStoreError>;

    /// Load the credential value for `reference`, returning `Ok(None)` when absent.
    fn load(
        &self,
        reference: &CredentialRef,
    ) -> Result<Option<CredentialToken>, CredentialStoreError>;

    /// Remove any credential stored under `reference`. Deleting an absent entry is a no-op.
    fn delete(&self, reference: &CredentialRef) -> Result<(), CredentialStoreError>;
}

/// Thread-safe in-memory [`CredentialStore`] test double.
///
/// `Debug` output never reveals stored token values.
#[derive(Default)]
pub struct InMemoryCredentialStore {
    entries: Mutex<BTreeMap<CredentialRef, CredentialToken>>,
}

impl InMemoryCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of stored credential entries.
    pub fn len(&self) -> usize {
        self.entries.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Debug for InMemoryCredentialStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.len();
        f.debug_struct("InMemoryCredentialStore")
            .field("entries", &count)
            .finish()
    }
}

impl CredentialStore for InMemoryCredentialStore {
    fn store(
        &self,
        reference: &CredentialRef,
        token: &CredentialToken,
    ) -> Result<(), CredentialStoreError> {
        if reference.service().trim().is_empty() || reference.account_key().trim().is_empty() {
            return Err(CredentialStoreError::InvalidCredential(
                "credential reference service and account key must be non-empty".to_owned(),
            ));
        }
        if token.expose().trim().is_empty() {
            return Err(CredentialStoreError::InvalidCredential(
                "credential token must be non-empty".to_owned(),
            ));
        }
        let mut guard = self.entries.lock().map_err(|_| {
            CredentialStoreError::Unavailable("credential store lock poisoned".to_owned())
        })?;
        guard.insert(reference.clone(), token.clone());
        Ok(())
    }

    fn load(
        &self,
        reference: &CredentialRef,
    ) -> Result<Option<CredentialToken>, CredentialStoreError> {
        let guard = self.entries.lock().map_err(|_| {
            CredentialStoreError::Unavailable("credential store lock poisoned".to_owned())
        })?;
        Ok(guard.get(reference).cloned())
    }

    fn delete(&self, reference: &CredentialRef) -> Result<(), CredentialStoreError> {
        let mut guard = self.entries.lock().map_err(|_| {
            CredentialStoreError::Unavailable("credential store lock poisoned".to_owned())
        })?;
        guard.remove(reference);
        Ok(())
    }
}
