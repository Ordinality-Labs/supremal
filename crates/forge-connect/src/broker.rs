//! Profile-scoped credential broker unifying direct OAuth and CLI-imported credentials.

use std::sync::{Arc, Mutex};

use forge_core::account::AccountId;
use forge_core::auth::{CredentialStatus, Provider};
use forge_store::profile::Profile;
use forge_store::roles::SecretStore;
use forge_store::{SqliteStore, StoreError};

use crate::TransportError;
use crate::auth::{
    AuthError, CredentialStore as OAuthCredentialStore, OsCredentialStore, SecretString,
    decode_oauth_access_token,
};
use crate::credentials::{
    CredentialStore as ProfileSecretStore, SystemSecretStore, transport_error,
};

/// Authorization header scheme associated with a brokered credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenScheme {
    Bearer,
    ForgejoToken,
}

/// A credential resolved from an active profile's OS keyring.
#[derive(Clone)]
pub struct BrokeredToken {
    secret: SecretString,
    scheme: TokenScheme,
}

impl BrokeredToken {
    pub fn secret(&self) -> &SecretString {
        &self.secret
    }

    pub fn expose_secret(&self) -> &str {
        self.secret.expose_secret()
    }

    pub fn scheme(&self) -> TokenScheme {
        self.scheme
    }

    pub fn authorization_header(&self) -> String {
        match self.scheme {
            TokenScheme::Bearer => format!("Bearer {}", self.secret.expose_secret()),
            TokenScheme::ForgejoToken => format!("token {}", self.secret.expose_secret()),
        }
    }
}

struct SecretStoreAdapter<S>(S);

impl<S: SecretStore + Send + Sync> ProfileSecretStore for SecretStoreAdapter<S> {
    fn get(&self, key: &str) -> Result<String, TransportError> {
        self.0
            .load_secret(key)
            .map_err(transport_error)?
            .ok_or_else(|| {
                TransportError::Failed(
                    "no Supremal credential for this account; connect it first".into(),
                )
            })
    }

    fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
        self.0.store_secret(key, token).map_err(transport_error)
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        self.0.delete_secret(key).map_err(transport_error)
    }
}

/// Resolves credentials strictly within a single [`Profile`] boundary.
#[derive(Clone)]
pub struct ProfileCredentialBroker {
    profile: Profile,
    oauth_secrets: Arc<Mutex<Box<dyn OAuthCredentialStore + Send>>>,
    profile_secrets: Arc<dyn ProfileSecretStore>,
}

impl ProfileCredentialBroker {
    pub fn new(profile: Profile) -> Result<Self, TransportError> {
        let profile_secrets = Arc::new(SystemSecretStore::new().map_err(transport_error)?);
        Ok(Self {
            profile,
            oauth_secrets: Arc::new(Mutex::new(Box::new(OsCredentialStore))),
            profile_secrets,
        })
    }

    pub fn with_stores<O, P>(profile: Profile, oauth_secrets: O, profile_secrets: P) -> Self
    where
        O: OAuthCredentialStore + Send + 'static,
        P: SecretStore + Send + Sync + 'static,
    {
        Self {
            profile,
            oauth_secrets: Arc::new(Mutex::new(Box::new(oauth_secrets))),
            profile_secrets: Arc::new(SecretStoreAdapter(profile_secrets)),
        }
    }

    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    fn open_readonly(&self) -> Result<SqliteStore, TransportError> {
        SqliteStore::open_readonly(self.profile.database())
            .map_err(|_| TransportError::Failed("could not read account profile".into()))
    }

    fn require_store(&self, store: &SqliteStore) -> Result<(), TransportError> {
        if std::path::absolute(store.path())
            .ok()
            .is_none_or(|path| path != self.profile.database())
        {
            return Err(TransportError::Failed(
                "store is outside the selected profile".into(),
            ));
        }
        Ok(())
    }

    pub fn resolve_account_for_repository(
        &self,
        provider: Provider,
        instance: &str,
        repository: &str,
    ) -> Result<AccountId, TransportError> {
        let host = AccountId::new(provider.as_str(), instance, "0")
            .ok_or_else(|| TransportError::Failed("invalid provider host".into()))?;
        self.open_readonly()?
            .resolve_repository_account(&host, repository)
            .map_err(|err| TransportError::Failed(err.to_string()))
    }

    pub fn resolve_token(&self, account: &AccountId) -> Result<BrokeredToken, TransportError> {
        let store = self.open_readonly()?;
        if !store
            .is_account_active(account)
            .map_err(store_transport_error)?
        {
            return Err(TransportError::Failed("account is disconnected".into()));
        }

        if let Some(cred_ref) = store
            .credential_ref_for_account_id(account)
            .map_err(store_transport_error)?
        {
            if cred_ref.status != CredentialStatus::Active {
                return Err(TransportError::Failed(
                    "credential is not active; sign in again".into(),
                ));
            }
            let encoded = {
                let guard = self
                    .oauth_secrets
                    .lock()
                    .map_err(|_| TransportError::Failed("credential store lock poisoned".into()))?;
                guard
                    .get(&cred_ref.id)
                    .map_err(|err| TransportError::Failed(err.to_string()))?
            };
            let (provider, instance, access) = decode_oauth_access_token(encoded)
                .map_err(|err| TransportError::Failed(err.to_string()))?;
            if provider != cred_ref.provider || instance != cred_ref.instance {
                return Err(TransportError::Failed(
                    "stored OAuth credential does not match account metadata".into(),
                ));
            }
            validate_token(access.expose_secret())?;
            return Ok(BrokeredToken {
                secret: access,
                scheme: TokenScheme::Bearer,
            });
        }

        let key = store
            .account_credential_key(account)
            .map_err(store_transport_error)?
            .ok_or_else(|| {
                TransportError::Failed(
                    "no Supremal credential for this account; connect or sign in first".into(),
                )
            })?;
        let token = self.profile_secrets.get(&key)?;
        validate_token(&token)?;
        let scheme = if account.provider() == "forgejo" {
            TokenScheme::ForgejoToken
        } else {
            TokenScheme::Bearer
        };
        Ok(BrokeredToken {
            secret: SecretString::new(token),
            scheme,
        })
    }

    pub fn resolve_token_for_repository(
        &self,
        provider: Provider,
        instance: &str,
        repository: &str,
    ) -> Result<(AccountId, BrokeredToken), TransportError> {
        let account = self.resolve_account_for_repository(provider, instance, repository)?;
        let token = self.resolve_token(&account)?;
        Ok((account, token))
    }

    pub fn store_token(
        &self,
        store: &mut SqliteStore,
        account: &AccountId,
        token: &SecretString,
    ) -> Result<(), TransportError> {
        self.require_store(store)?;
        validate_token(token.expose_secret())?;
        let key = store
            .prepare_account_credential(account)
            .map_err(store_transport_error)?;
        self.profile_secrets.set(&key, token.expose_secret())?;
        store
            .activate_account(account)
            .map_err(store_transport_error)
    }

    pub fn disconnect_account(
        &self,
        store: &mut SqliteStore,
        account: &AccountId,
    ) -> Result<(), TransportError> {
        self.require_store(store)?;
        let cred_ref = store
            .credential_ref_for_account_id(account)
            .map_err(store_transport_error)?;
        let cred_key = store
            .account_credential_key(account)
            .map_err(store_transport_error)?;

        store
            .disconnect_account(account)
            .map_err(store_transport_error)?;

        if let Some(ref row) = cred_ref {
            let mut guard = self
                .oauth_secrets
                .lock()
                .map_err(|_| TransportError::Failed("credential store lock poisoned".into()))?;
            match guard.delete(&row.id) {
                Ok(()) | Err(AuthError::SecretMissing) => {}
                Err(err) => return Err(TransportError::Failed(err.to_string())),
            }
        }
        if let Some(key) = cred_key {
            if cred_ref.as_ref().is_none_or(|row| row.id != key) {
                self.profile_secrets.delete(&key)?;
            }
            store
                .clear_account_credential(account)
                .map_err(store_transport_error)?;
        }
        Ok(())
    }
}

fn validate_token(token: &str) -> Result<(), TransportError> {
    if token.is_empty()
        || !token
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'"'))
    {
        return Err(TransportError::Failed(
            "invalid credential token in profile store".into(),
        ));
    }
    Ok(())
}

fn store_transport_error(err: StoreError) -> TransportError {
    TransportError::Failed(err.to_string())
}
