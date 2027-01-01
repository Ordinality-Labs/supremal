use forge_store::StoreError;
use forge_store::roles::{BackendDescriptor, Guarantee, SYSTEM_SECRET_BACKEND, SecretStore};

use crate::TransportError;
use crate::account::{
    CredentialRef, CredentialStore as AccountCredentialStore, CredentialStoreError, CredentialToken,
};

pub(crate) trait CredentialStore: Send + Sync {
    fn get(&self, key: &str) -> Result<String, TransportError>;
    fn set(&self, key: &str, token: &str) -> Result<(), TransportError>;
    fn delete(&self, key: &str) -> Result<(), TransportError>;
}

pub struct SystemSecretStore {
    _private: (),
}

impl SystemSecretStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        SYSTEM_SECRET_BACKEND.guarantees
    }

    pub const fn descriptor() -> BackendDescriptor {
        SYSTEM_SECRET_BACKEND
    }

    pub fn new() -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        if !cfg!(any(
            target_os = "windows",
            target_os = "macos",
            target_os = "linux"
        )) {
            return Err(unavailable());
        }
        Ok(Self { _private: () })
    }
}

impl CredentialStore for SystemSecretStore {
    fn get(&self, key: &str) -> Result<String, TransportError> {
        self.load_secret(key)
            .map_err(transport_error)?
            .ok_or_else(|| {
                TransportError::Failed(
                    "no Supremal credential for this account; connect it first".into(),
                )
            })
    }

    fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
        self.store_secret(key, token).map_err(transport_error)
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        self.delete_secret(key).map_err(transport_error)
    }
}

impl AccountCredentialStore for SystemSecretStore {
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
        let key = reference.to_string();
        self.store_secret(&key, token.expose())
            .map_err(|error| CredentialStoreError::Unavailable(error.to_string()))
    }

    fn load(
        &self,
        reference: &CredentialRef,
    ) -> Result<Option<CredentialToken>, CredentialStoreError> {
        let key = reference.to_string();
        self.load_secret(&key)
            .map(|value| value.map(CredentialToken::new))
            .map_err(|error| CredentialStoreError::Unavailable(error.to_string()))
    }

    fn delete(&self, reference: &CredentialRef) -> Result<(), CredentialStoreError> {
        let key = reference.to_string();
        self.delete_secret(&key)
            .map_err(|error| CredentialStoreError::Unavailable(error.to_string()))
    }
}

pub(crate) fn transport_error(error: StoreError) -> TransportError {
    if let StoreError::Backend { message, .. } = error {
        TransportError::Failed(message)
    } else {
        TransportError::Failed(error.to_string())
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
impl SecretStore for SystemSecretStore {
    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
        match entry(key)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(unavailable()),
        }
    }

    fn store_secret(&self, key: &str, token: &str) -> Result<(), StoreError> {
        entry(key)?.set_password(token).map_err(|_| unavailable())
    }

    fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
        match entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err(unavailable()),
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn entry(key: &str) -> Result<keyring::Entry, StoreError> {
    keyring::Entry::new("supremal.profile.github", key).map_err(|_| unavailable())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::process::{Command, Output, Stdio};

    use super::*;

    impl SecretStore for SystemSecretStore {
        fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
            let output = secret_tool("lookup", key)
                .output()
                .map_err(|_| unavailable())?;
            if absent(&output) {
                return Ok(None);
            }
            if !output.status.success() {
                return Err(unavailable());
            }
            String::from_utf8(output.stdout)
                .map(Some)
                .map_err(|_| unavailable())
        }

        fn store_secret(&self, key: &str, token: &str) -> Result<(), StoreError> {
            let mut child = secret_tool("store", key)
                .arg("--label=Supremal GitHub profile")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| unavailable())?;
            let write = child
                .stdin
                .take()
                .ok_or_else(unavailable)
                .and_then(|mut pipe| pipe.write_all(token.as_bytes()).map_err(|_| unavailable()));
            let status = child.wait().map_err(|_| unavailable())?;
            write?;
            if status.success() {
                Ok(())
            } else {
                Err(unavailable())
            }
        }

        fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
            let output = secret_tool("clear", key)
                .output()
                .map_err(|_| unavailable())?;
            if !output.status.success() && !absent(&output) {
                return Err(unavailable());
            }
            let remaining = secret_tool("search", key)
                .arg("--all")
                .output()
                .map_err(|_| unavailable())?;
            if remaining.status.success()
                && remaining.stdout.is_empty()
                && remaining.stderr.is_empty()
            {
                return Ok(());
            }
            Err(unavailable())
        }
    }

    fn secret_tool(action: &str, key: &str) -> Command {
        let mut command = Command::new("secret-tool");
        command
            .args([action, "service", "supremal.profile.github", "account", key])
            .stdin(Stdio::null());
        command
    }

    fn absent(output: &Output) -> bool {
        output.status.code() == Some(1) && output.stderr.is_empty()
    }
}

fn unavailable() -> StoreError {
    StoreError::Backend {
        backend: SYSTEM_SECRET_BACKEND.name.into(),
        message: "could not access the operating system credential store".into(),
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
impl SecretStore for SystemSecretStore {
    fn load_secret(&self, _: &str) -> Result<Option<String>, StoreError> {
        Err(unavailable())
    }

    fn store_secret(&self, _: &str, _: &str) -> Result<(), StoreError> {
        Err(unavailable())
    }

    fn delete_secret(&self, _: &str) -> Result<(), StoreError> {
        Err(unavailable())
    }
}
