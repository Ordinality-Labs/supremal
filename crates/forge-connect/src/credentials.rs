use crate::TransportError;

pub(crate) trait CredentialStore: Send + Sync {
    fn get(&self, key: &str) -> Result<String, TransportError>;
    fn set(&self, key: &str, token: &str) -> Result<(), TransportError>;
    fn delete(&self, key: &str) -> Result<(), TransportError>;
}

pub(crate) struct SystemCredentials;

#[cfg(any(target_os = "windows", target_os = "macos"))]
impl CredentialStore for SystemCredentials {
    fn get(&self, key: &str) -> Result<String, TransportError> {
        entry(key)?.get_password().map_err(credential_error)
    }

    fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
        entry(key)?.set_password(token).map_err(credential_error)
    }

    fn delete(&self, key: &str) -> Result<(), TransportError> {
        match entry(key)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(credential_error(err)),
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn entry(key: &str) -> Result<keyring::Entry, TransportError> {
    keyring::Entry::new("supremal.profile.github", key).map_err(credential_error)
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn credential_error(error: keyring::Error) -> TransportError {
    match error {
        keyring::Error::NoEntry => missing(),
        _ => unavailable(),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::process::{Command, Output, Stdio};

    use super::*;

    impl CredentialStore for SystemCredentials {
        fn get(&self, key: &str) -> Result<String, TransportError> {
            let output = secret_tool("lookup", key)
                .output()
                .map_err(|_| unavailable())?;
            if absent(&output) {
                return Err(missing());
            }
            if !output.status.success() {
                return Err(unavailable());
            }
            String::from_utf8(output.stdout).map_err(|_| unavailable())
        }

        fn set(&self, key: &str, token: &str) -> Result<(), TransportError> {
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

        fn delete(&self, key: &str) -> Result<(), TransportError> {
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

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn missing() -> TransportError {
    TransportError::Failed("no Supremal credential for this account; connect it first".into())
}

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn unavailable() -> TransportError {
    TransportError::Failed("could not access the operating system credential store".into())
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
impl CredentialStore for SystemCredentials {
    fn get(&self, _: &str) -> Result<String, TransportError> {
        Err(unsupported())
    }

    fn set(&self, _: &str, _: &str) -> Result<(), TransportError> {
        Err(unsupported())
    }

    fn delete(&self, _: &str) -> Result<(), TransportError> {
        Err(unsupported())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn unsupported() -> TransportError {
    TransportError::Failed("no credential store is supported on this operating system".into())
}
