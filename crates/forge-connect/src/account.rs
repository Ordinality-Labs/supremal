//! Account identity model, explicit account handles, cooperative cancellation
//! tokens, and pluggable OS credential store interfaces (Design §11,
//! Requirement R5.5 & R5.6).
//!
//! Accounts are identified strictly by provider, instance hostname, and the
//! provider's permanent user ID—never by email address or commit author.
//! Direct OAuth device-flow tokens live in the OS credential store behind
//! [`CredentialStore`] / [`AccountCredentialStore`], while Supremal's database
//! persists only an opaque [`CredentialRef`] / reference string.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::model::TransportError;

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

/// Cooperative cancellation token shared between background jobs and connectors
/// for a single account.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Signal all jobs and connectors holding this token to stop.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Returns `true` once [`Self::cancel`] has been called.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

/// How a connector authenticates requests for a bound account.
///
/// Raw tokens are never stored here; direct tokens live only in the OS
/// credential store and are referenced by `credential_ref`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthBinding {
    /// Reuses an existing provider CLI login inside an isolated config
    /// directory (e.g. per-account `GH_CONFIG_DIR`).
    ReusedCli { config_dir: PathBuf },
    /// Direct sign-in backed by a credential-store reference.
    DirectCredential { credential_ref: String },
}

/// Explicit handle binding a connector to a single account identity and auth
/// mode. Detaching the handle immediately prevents further transport resolution
/// without touching any other account or the user's global CLI config.
#[derive(Debug, Clone)]
pub struct AccountHandle {
    provider: String,
    instance: String,
    user_id: String,
    profile_id: String,
    auth: AuthBinding,
    detached: Arc<AtomicBool>,
}

impl AccountHandle {
    pub fn new(
        provider: impl Into<String>,
        instance: impl Into<String>,
        user_id: impl Into<String>,
        profile_id: impl Into<String>,
        auth: AuthBinding,
    ) -> Self {
        Self {
            provider: provider.into(),
            instance: instance.into(),
            user_id: user_id.into(),
            profile_id: profile_id.into(),
            auth,
            detached: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn provider(&self) -> &str {
        &self.provider
    }

    pub fn instance(&self) -> &str {
        &self.instance
    }

    pub fn user_id(&self) -> &str {
        &self.user_id
    }

    pub fn profile_id(&self) -> &str {
        &self.profile_id
    }

    pub fn canonical_id(&self) -> String {
        format!("{}:{}:{}", self.provider, self.instance, self.user_id)
    }

    pub fn auth(&self) -> &AuthBinding {
        &self.auth
    }

    /// Detach this account handle so subsequent transport calls fail cleanly.
    /// Does not modify any files on disk or any other account's handle.
    pub fn detach(&self) {
        self.detached.store(true, Ordering::Release);
    }

    pub fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire)
    }

    /// Resolve the isolated `GH_CONFIG_DIR` for a reused `gh` CLI login.
    pub fn resolve_gh_config_dir(&self) -> Result<&Path, TransportError> {
        if self.is_detached() {
            return Err(TransportError::Disconnected(format!(
                "account {} is disconnected",
                self.canonical_id()
            )));
        }
        match &self.auth {
            AuthBinding::ReusedCli { config_dir } => Ok(config_dir.as_path()),
            AuthBinding::DirectCredential { .. } => Err(TransportError::Failed(format!(
                "account {} uses direct credentials, not a reused gh CLI login",
                self.canonical_id()
            ))),
        }
    }

    /// Resolve the OS credential-store reference for a direct-token account.
    pub fn resolve_credential_ref(&self) -> Result<&str, TransportError> {
        if self.is_detached() {
            return Err(TransportError::Disconnected(format!(
                "account {} is disconnected",
                self.canonical_id()
            )));
        }
        match &self.auth {
            AuthBinding::DirectCredential { credential_ref } => Ok(credential_ref.as_str()),
            AuthBinding::ReusedCli { .. } => Err(TransportError::Failed(format!(
                "account {} reuses a CLI login and has no direct credential reference",
                self.canonical_id()
            ))),
        }
    }
}

/// Errors returned by an [`AccountCredentialStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialError {
    Unavailable(String),
    Backend(String),
}

impl fmt::Display for CredentialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(msg) => write!(f, "credential store unavailable: {msg}"),
            Self::Backend(msg) => write!(f, "credential store error: {msg}"),
        }
    }
}

impl std::error::Error for CredentialError {}

/// Abstraction over the operating system credential store (macOS Keychain,
/// Linux Secret Service, Windows Credential Manager) keyed by opaque string
/// references for soft-disconnect account lifecycle operations.
pub trait AccountCredentialStore: Send + Sync {
    fn get_token(&self, credential_ref: &str) -> Result<Option<String>, CredentialError>;
    fn set_token(&self, credential_ref: &str, token: &str) -> Result<(), CredentialError>;
    /// Delete a direct credential by reference. Returns `Ok(true)` if an entry
    /// existed and was deleted, or `Ok(false)` if it was already absent.
    fn delete_token(&self, credential_ref: &str) -> Result<bool, CredentialError>;
}

/// Deterministic in-memory [`AccountCredentialStore`] for tests and isolated sandboxes.
#[derive(Debug, Default)]
pub struct InMemoryAccountCredentialStore {
    entries: Mutex<BTreeMap<String, String>>,
}

impl InMemoryAccountCredentialStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|guard| guard.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl AccountCredentialStore for InMemoryAccountCredentialStore {
    fn get_token(&self, credential_ref: &str) -> Result<Option<String>, CredentialError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| CredentialError::Backend("credential store lock poisoned".to_owned()))?;
        Ok(guard.get(credential_ref).cloned())
    }

    fn set_token(&self, credential_ref: &str, token: &str) -> Result<(), CredentialError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CredentialError::Backend("credential store lock poisoned".to_owned()))?;
        guard.insert(credential_ref.to_owned(), token.to_owned());
        Ok(())
    }

    fn delete_token(&self, credential_ref: &str) -> Result<bool, CredentialError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| CredentialError::Backend("credential store lock poisoned".to_owned()))?;
        Ok(guard.remove(credential_ref).is_some())
    }
}

/// Operating system credential store adapter using platform-native CLI tools
/// (`security` on macOS, `secret-tool` on Linux, `cmdkey` on Windows).
///
/// Never writes raw tokens to SQLite, logs, or exports.
#[derive(Debug, Clone)]
pub struct SystemCredentialStore {
    service_name: String,
}

impl Default for SystemCredentialStore {
    fn default() -> Self {
        Self::new("supremal")
    }
}

impl SystemCredentialStore {
    pub fn new(service_name: impl Into<String>) -> Self {
        Self {
            service_name: service_name.into(),
        }
    }

    pub fn service_name(&self) -> &str {
        &self.service_name
    }
}

impl AccountCredentialStore for SystemCredentialStore {
    fn get_token(&self, credential_ref: &str) -> Result<Option<String>, CredentialError> {
        #[cfg(target_os = "macos")]
        let output = Command::new("security")
            .args([
                "find-generic-password",
                "-s",
                &self.service_name,
                "-a",
                credential_ref,
                "-w",
            ])
            .output();

        #[cfg(target_os = "linux")]
        let output = Command::new("secret-tool")
            .args([
                "lookup",
                "service",
                &self.service_name,
                "account",
                credential_ref,
            ])
            .output();

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let output: Result<std::process::Output, std::io::Error> = Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            format!("direct lookup unsupported for {credential_ref}"),
        ));

        match output {
            Ok(out) if out.status.success() => {
                let value = String::from_utf8_lossy(&out.stdout).trim().to_owned();
                if value.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(value))
                }
            }
            Ok(_) => Ok(None),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(CredentialError::Unavailable(err.to_string())),
        }
    }

    fn set_token(&self, credential_ref: &str, token: &str) -> Result<(), CredentialError> {
        #[cfg(target_os = "macos")]
        let status = Command::new("security")
            .args([
                "add-generic-password",
                "-U",
                "-s",
                &self.service_name,
                "-a",
                credential_ref,
                "-w",
                token,
            ])
            .status();

        #[cfg(target_os = "linux")]
        let status = {
            use std::io::Write;
            use std::process::Stdio;
            Command::new("secret-tool")
                .args([
                    "store",
                    "--label",
                    &self.service_name,
                    "service",
                    &self.service_name,
                    "account",
                    credential_ref,
                ])
                .stdin(Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    if let Some(mut stdin) = child.stdin.take() {
                        stdin.write_all(token.as_bytes())?;
                    }
                    child.wait()
                })
        };

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        let status: Result<std::process::ExitStatus, std::io::Error> = {
            let _ = (credential_ref, token);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "OS credential store write unsupported on this platform",
            ))
        };

        match status {
            Ok(st) if st.success() => Ok(()),
            Ok(st) => Err(CredentialError::Backend(format!(
                "credential helper exited with {st}"
            ))),
            Err(err) => Err(CredentialError::Unavailable(err.to_string())),
        }
    }

    fn delete_token(&self, credential_ref: &str) -> Result<bool, CredentialError> {
        #[cfg(target_os = "macos")]
        let output = Command::new("security")
            .args([
                "delete-generic-password",
                "-s",
                &self.service_name,
                "-a",
                credential_ref,
            ])
            .output();

        #[cfg(target_os = "linux")]
        let output = Command::new("secret-tool")
            .args([
                "clear",
                "service",
                &self.service_name,
                "account",
                credential_ref,
            ])
            .output();

        #[cfg(target_os = "windows")]
        let output = Command::new("cmdkey")
            .args([&format!("/delete:{}:{credential_ref}", self.service_name)])
            .output();

        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let output: Result<std::process::Output, std::io::Error> = {
            let _ = credential_ref;
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no OS credential helper",
            ))
        };

        match output {
            Ok(out) if out.status.success() => Ok(true),
            // Entry already absent or helper not running in headless environment.
            Ok(_) => Ok(false),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(CredentialError::Unavailable(err.to_string())),
        }
    }
}
