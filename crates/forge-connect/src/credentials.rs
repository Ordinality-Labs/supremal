use std::sync::Arc;

use forge_store::StoreError;
use forge_store::roles::{BackendDescriptor, Guarantee, SYSTEM_SECRET_BACKEND, SecretStore};

use crate::TransportError;

pub const GITHUB_PROFILE_SERVICE: &str = "supremal.profile.github";
const GITHUB_PROFILE_LABEL: &str = "Supremal GitHub profile";
pub const OAUTH_SERVICE: &str = "supremal.oauth";
const OAUTH_LABEL: &str = "Supremal OAuth";

pub(crate) trait CredentialStore: Send + Sync {
    fn get(&self, key: &str) -> Result<String, TransportError>;
    fn set(&self, key: &str, token: &str) -> Result<(), TransportError>;
    fn delete(&self, key: &str) -> Result<(), TransportError>;
}

pub(crate) trait SecretBackend: Send + Sync {
    fn load_secret(&self, service: &str, key: &str) -> Result<Option<String>, StoreError>;
    fn store_secret(
        &self,
        service: &str,
        label: &str,
        key: &str,
        token: &str,
    ) -> Result<(), StoreError>;
    fn delete_secret(&self, service: &str, key: &str) -> Result<(), StoreError>;
}

pub struct SystemSecretStore {
    service: &'static str,
    label: &'static str,
    backend: Arc<dyn SecretBackend>,
}

impl SystemSecretStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        SYSTEM_SECRET_BACKEND.guarantees
    }

    pub const fn descriptor() -> BackendDescriptor {
        SYSTEM_SECRET_BACKEND
    }

    pub fn new() -> Result<Self, StoreError> {
        Self::with_namespace(GITHUB_PROFILE_SERVICE, GITHUB_PROFILE_LABEL)
    }

    pub fn oauth() -> Result<Self, StoreError> {
        Self::with_namespace(OAUTH_SERVICE, OAUTH_LABEL)
    }

    pub const fn service(&self) -> &'static str {
        self.service
    }

    pub const fn label(&self) -> &'static str {
        self.label
    }

    fn with_namespace(service: &'static str, label: &'static str) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let backend = platform_backend()?;
        Ok(Self {
            service,
            label,
            backend,
        })
    }

    #[cfg(test)]
    pub(crate) fn with_backend(
        service: &'static str,
        label: &'static str,
        backend: Arc<dyn SecretBackend>,
    ) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        Ok(Self {
            service,
            label,
            backend,
        })
    }
}

impl SecretStore for SystemSecretStore {
    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
        self.backend.load_secret(self.service, key)
    }

    fn store_secret(&self, key: &str, token: &str) -> Result<(), StoreError> {
        self.backend
            .store_secret(self.service, self.label, key, token)
    }

    fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
        self.backend.delete_secret(self.service, key)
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

pub(crate) fn transport_error(error: StoreError) -> TransportError {
    if let StoreError::Backend { message, .. } = error {
        TransportError::Failed(message)
    } else {
        TransportError::Failed(error.to_string())
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
fn platform_backend() -> Result<Arc<dyn SecretBackend>, StoreError> {
    Ok(Arc::new(keyring_backend::KeyringBackend))
}

#[cfg(target_os = "linux")]
fn platform_backend() -> Result<Arc<dyn SecretBackend>, StoreError> {
    Ok(Arc::new(secret_tool::SecretToolBackend::system()))
}

#[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
fn platform_backend() -> Result<Arc<dyn SecretBackend>, StoreError> {
    Err(unavailable())
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
mod keyring_backend {
    use super::{SecretBackend, StoreError, unavailable};

    pub(super) struct KeyringBackend;

    impl SecretBackend for KeyringBackend {
        fn load_secret(&self, service: &str, key: &str) -> Result<Option<String>, StoreError> {
            match entry(service, key)?.get_password() {
                Ok(secret) => Ok(Some(secret)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(_) => Err(unavailable()),
            }
        }

        fn store_secret(
            &self,
            service: &str,
            _label: &str,
            key: &str,
            token: &str,
        ) -> Result<(), StoreError> {
            entry(service, key)?
                .set_password(token)
                .map_err(|_| unavailable())
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<(), StoreError> {
            match entry(service, key)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(_) => Err(unavailable()),
            }
        }
    }

    fn entry(service: &str, key: &str) -> Result<keyring::Entry, StoreError> {
        keyring::Entry::new(service, key).map_err(|_| unavailable())
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) mod secret_tool {
    use std::sync::Arc;

    use super::{SecretBackend, StoreError, invalid_secret, unavailable};

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct CommandOutput {
        pub(crate) code: Option<i32>,
        pub(crate) stdout: Vec<u8>,
        pub(crate) stderr: Vec<u8>,
    }

    pub(crate) trait SecretToolRunner: Send + Sync {
        fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<CommandOutput, StoreError>;
    }

    pub(crate) struct SecretToolBackend {
        runner: Arc<dyn SecretToolRunner>,
    }

    impl SecretToolBackend {
        #[cfg(target_os = "linux")]
        pub(super) fn system() -> Self {
            Self {
                runner: Arc::new(ProcessSecretToolRunner),
            }
        }

        #[cfg(test)]
        pub(crate) fn new(runner: Arc<dyn SecretToolRunner>) -> Self {
            Self { runner }
        }
    }

    impl SecretBackend for SecretToolBackend {
        fn load_secret(&self, service: &str, key: &str) -> Result<Option<String>, StoreError> {
            let output = self
                .runner
                .run(&["lookup", "service", service, "account", key], None)?;
            if absent(&output) {
                return Ok(None);
            }
            if output.code != Some(0) {
                return Err(unavailable());
            }
            String::from_utf8(output.stdout)
                .map_err(|_| invalid_secret())
                .map(|value| Some(value.trim_end_matches(['\r', '\n']).to_owned()))
        }

        fn store_secret(
            &self,
            service: &str,
            label: &str,
            key: &str,
            token: &str,
        ) -> Result<(), StoreError> {
            let label_arg = format!("--label={label}");
            let output = self.runner.run(
                &["store", &label_arg, "service", service, "account", key],
                Some(token.as_bytes()),
            )?;
            if output.code == Some(0) {
                Ok(())
            } else {
                Err(unavailable())
            }
        }

        fn delete_secret(&self, service: &str, key: &str) -> Result<(), StoreError> {
            let output = self
                .runner
                .run(&["clear", "service", service, "account", key], None)?;
            if output.code != Some(0) && !absent(&output) {
                return Err(unavailable());
            }
            let remaining = self.runner.run(
                &["search", "--all", "service", service, "account", key],
                None,
            )?;
            if remaining.code == Some(0)
                && remaining.stdout.is_empty()
                && remaining.stderr.is_empty()
            {
                return Ok(());
            }
            Err(unavailable())
        }
    }

    fn absent(output: &CommandOutput) -> bool {
        output.code == Some(1) && output.stderr.is_empty()
    }

    #[cfg(target_os = "linux")]
    struct ProcessSecretToolRunner;

    #[cfg(target_os = "linux")]
    impl SecretToolRunner for ProcessSecretToolRunner {
        fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<CommandOutput, StoreError> {
            use std::io::Write;
            use std::process::{Command, Stdio};

            let mut child = Command::new("secret-tool")
                .args(args)
                .stdin(if stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|_| unavailable())?;
            let write = if let Some(input) = stdin {
                child
                    .stdin
                    .take()
                    .ok_or_else(unavailable)
                    .and_then(|mut pipe| pipe.write_all(input).map_err(|_| unavailable()))
            } else {
                Ok(())
            };
            let output = child.wait_with_output().map_err(|_| unavailable())?;
            write?;
            Ok(CommandOutput {
                code: output.status.code(),
                stdout: output.stdout,
                stderr: output.stderr,
            })
        }
    }
}

pub(crate) fn unavailable() -> StoreError {
    StoreError::Backend {
        backend: SYSTEM_SECRET_BACKEND.name.into(),
        message: "could not access the operating system credential store".into(),
    }
}

#[cfg(any(target_os = "linux", test))]
fn invalid_secret() -> StoreError {
    StoreError::InvalidInput("stored credential is not valid UTF-8".into())
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::{Arc, Mutex};

    use forge_store::StoreError;
    use forge_store::roles::{Guarantee, SYSTEM_SECRET_BACKEND, SecretStore};

    use super::secret_tool::{CommandOutput, SecretToolBackend, SecretToolRunner};
    use super::{
        CredentialStore, GITHUB_PROFILE_SERVICE, OAUTH_SERVICE, SystemSecretStore, unavailable,
    };

    type RecordedCall = (Vec<String>, Option<Vec<u8>>);

    #[derive(Default)]
    struct FakeSecretTool {
        entries: Mutex<BTreeMap<(String, String), Vec<u8>>>,
        calls: Mutex<Vec<RecordedCall>>,
        responses: Mutex<VecDeque<Result<CommandOutput, StoreError>>>,
        append_newline: bool,
    }

    impl FakeSecretTool {
        fn with_newline() -> Self {
            Self {
                append_newline: true,
                ..Self::default()
            }
        }

        fn push_response(&self, response: Result<CommandOutput, StoreError>) {
            self.responses.lock().unwrap().push_back(response);
        }

        fn recorded_calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl SecretToolRunner for FakeSecretTool {
        fn run(&self, args: &[&str], stdin: Option<&[u8]>) -> Result<CommandOutput, StoreError> {
            self.calls.lock().unwrap().push((
                args.iter().map(|arg| (*arg).to_owned()).collect(),
                stdin.map(<[u8]>::to_vec),
            ));
            if let Some(response) = self.responses.lock().unwrap().pop_front() {
                return response;
            }
            let mut entries = self.entries.lock().unwrap();
            match args {
                ["store", label, "service", service, "account", account]
                    if label.starts_with("--label=") =>
                {
                    let mut payload = stdin.unwrap_or_default().to_vec();
                    if self.append_newline {
                        payload.push(b'\n');
                    }
                    entries.insert(((*service).to_owned(), (*account).to_owned()), payload);
                    Ok(CommandOutput {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }
                ["lookup", "service", service, "account", account] => {
                    if let Some(value) =
                        entries.get(&((*service).to_owned(), (*account).to_owned()))
                    {
                        Ok(CommandOutput {
                            code: Some(0),
                            stdout: value.clone(),
                            stderr: Vec::new(),
                        })
                    } else {
                        Ok(CommandOutput {
                            code: Some(1),
                            stdout: Vec::new(),
                            stderr: Vec::new(),
                        })
                    }
                }
                ["clear", "service", service, "account", account] => {
                    entries.remove(&((*service).to_owned(), (*account).to_owned()));
                    Ok(CommandOutput {
                        code: Some(0),
                        stdout: Vec::new(),
                        stderr: Vec::new(),
                    })
                }
                ["search", "--all", "service", service, "account", account] => {
                    let stdout =
                        if entries.contains_key(&((*service).to_owned(), (*account).to_owned())) {
                            b"[/org/freedesktop/secrets/item/1]\n".to_vec()
                        } else {
                            Vec::new()
                        };
                    Ok(CommandOutput {
                        code: Some(0),
                        stdout,
                        stderr: Vec::new(),
                    })
                }
                _ => Err(unavailable()),
            }
        }
    }

    #[test]
    fn constructors_validate_backend_and_set_distinct_namespaces() {
        assert_eq!(SystemSecretStore::descriptor(), SYSTEM_SECRET_BACKEND);
        assert_eq!(
            SystemSecretStore::declared_guarantees(),
            &[Guarantee::OsProtected]
        );
        let github = SystemSecretStore::new().unwrap();
        assert_eq!(github.service(), GITHUB_PROFILE_SERVICE);
        assert_eq!(github.label(), "Supremal GitHub profile");

        let oauth = SystemSecretStore::oauth().unwrap();
        assert_eq!(oauth.service(), OAUTH_SERVICE);
        assert_eq!(oauth.label(), "Supremal OAuth");
    }

    #[test]
    fn secret_tool_round_trip_trims_trailing_newline_and_verifies_deletion() {
        let runner = Arc::new(FakeSecretTool::with_newline());
        let backend = Arc::new(SecretToolBackend::new(Arc::clone(&runner) as _));
        let store =
            SystemSecretStore::with_backend(OAUTH_SERVICE, "Supremal OAuth", backend).unwrap();
        let payload = format!("line-one\nline-two-{}", 42);
        let key = "cred_sample_key";

        assert_eq!(store.load_secret(key).unwrap(), None);
        store.store_secret(key, &payload).unwrap();
        assert_eq!(store.load_secret(key).unwrap(), Some(payload.clone()));
        store.delete_secret(key).unwrap();
        assert_eq!(store.load_secret(key).unwrap(), None);

        let calls = runner.recorded_calls();
        assert_eq!(
            calls[1].0,
            vec![
                "store",
                "--label=Supremal OAuth",
                "service",
                OAUTH_SERVICE,
                "account",
                key
            ]
        );
        assert_eq!(calls[1].1.as_deref(), Some(payload.as_bytes()));
        assert_eq!(
            calls[3].0,
            vec!["clear", "service", OAUTH_SERVICE, "account", key]
        );
        assert_eq!(
            calls[4].0,
            vec!["search", "--all", "service", OAUTH_SERVICE, "account", key]
        );
    }

    #[test]
    fn secret_tool_delete_fails_when_search_still_finds_item_or_fails() {
        let runner = Arc::new(FakeSecretTool::default());
        runner.push_response(Ok(CommandOutput {
            code: Some(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }));
        runner.push_response(Ok(CommandOutput {
            code: Some(0),
            stdout: b"[/org/freedesktop/secrets/item/still-there]\n".to_vec(),
            stderr: Vec::new(),
        }));
        let store = SystemSecretStore::with_backend(
            GITHUB_PROFILE_SERVICE,
            "Supremal GitHub profile",
            Arc::new(SecretToolBackend::new(Arc::clone(&runner) as _)),
        )
        .unwrap();
        assert!(matches!(
            store.delete_secret("acct-1"),
            Err(StoreError::Backend { .. })
        ));

        runner.push_response(Ok(CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }));
        runner.push_response(Ok(CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"dbus unavailable".to_vec(),
        }));
        assert!(matches!(
            store.delete_secret("acct-1"),
            Err(StoreError::Backend { .. })
        ));
    }

    #[test]
    fn secret_tool_maps_unavailable_and_non_utf8_errors() {
        let runner = Arc::new(FakeSecretTool::default());
        let store = SystemSecretStore::with_backend(
            GITHUB_PROFILE_SERVICE,
            "Supremal GitHub profile",
            Arc::new(SecretToolBackend::new(Arc::clone(&runner) as _)),
        )
        .unwrap();

        runner.push_response(Err(unavailable()));
        assert!(matches!(
            store.load_secret("acct-1"),
            Err(StoreError::Backend { .. })
        ));

        runner.push_response(Ok(CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: b"keyring locked".to_vec(),
        }));
        assert!(matches!(
            store.load_secret("acct-1"),
            Err(StoreError::Backend { .. })
        ));

        runner.push_response(Ok(CommandOutput {
            code: Some(0),
            stdout: vec![0xff, 0xfe],
            stderr: Vec::new(),
        }));
        assert!(matches!(
            store.load_secret("acct-1"),
            Err(StoreError::InvalidInput(_))
        ));

        runner.push_response(Ok(CommandOutput {
            code: Some(1),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }));
        let err = store.get("acct-missing").unwrap_err();
        assert!(err.to_string().contains("no Supremal credential"));
    }
}
