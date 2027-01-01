use forge_store::StoreError;
use forge_store::roles::SecretStore;

use crate::SystemSecretStore;

use super::{AuthError, CredentialStore, SecretString};

pub struct OsCredentialStore {
    store: SystemSecretStore,
}

impl OsCredentialStore {
    pub fn new() -> Result<Self, AuthError> {
        SystemSecretStore::oauth()
            .map(|store| Self { store })
            .map_err(map_store_error)
    }

    #[cfg(test)]
    pub(crate) fn with_store(store: SystemSecretStore) -> Self {
        Self { store }
    }
}

impl CredentialStore for OsCredentialStore {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    fn put(&mut self, id: &str, data: &SecretString) -> Result<(), AuthError> {
        validate(id)?;
        self.store
            .store_secret(id, data.expose_secret())
            .map_err(map_store_error)
    }

    fn get(&self, id: &str) -> Result<SecretString, AuthError> {
        validate(id)?;
        match self.store.load_secret(id).map_err(map_store_error)? {
            Some(secret) if !secret.is_empty() => Ok(SecretString::new(secret)),
            Some(_) => Err(AuthError::StoreFailure),
            None => Err(AuthError::SecretMissing),
        }
    }

    fn delete(&mut self, id: &str) -> Result<(), AuthError> {
        validate(id)?;
        self.store.delete_secret(id).map_err(map_store_error)
    }
}

fn validate(id: &str) -> Result<(), AuthError> {
    let id = id.strip_prefix("cred_").unwrap_or(id);
    if id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        Ok(())
    } else {
        Err(AuthError::StoreFailure)
    }
}

fn map_store_error(error: StoreError) -> AuthError {
    match error {
        StoreError::Backend { .. }
        | StoreError::MissingGuarantee { .. }
        | StoreError::UnknownBackend { .. } => AuthError::StoreUnavailable,
        _ => AuthError::StoreFailure,
    }
}

pub(super) fn random(bytes: &mut [u8]) -> Result<(), AuthError> {
    getrandom::fill(bytes).map_err(|_| AuthError::Randomness)
}

#[cfg(target_os = "windows")]
const BACKEND: &str = "windows-credential-manager";
#[cfg(target_os = "macos")]
const BACKEND: &str = "macos-keychain";
#[cfg(target_os = "linux")]
const BACKEND: &str = "secret-service";
#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
const BACKEND: &str = "unavailable";
