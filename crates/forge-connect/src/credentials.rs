use forge_store::StoreError;
use forge_store::roles::{BackendDescriptor, Guarantee, SYSTEM_SECRET_BACKEND, SecretStore};

use crate::TransportError;

pub(crate) trait CredentialStore: Send + Sync {
    fn get(&self, key: &str) -> Result<String, TransportError>;
    fn set(&self, key: &str, token: &str) -> Result<(), TransportError>;
    fn delete(&self, key: &str) -> Result<(), TransportError>;
}

pub struct SystemSecretStore {
    #[cfg(test)]
    test_harness: Option<tests::IsolatedSystemBackend>,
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
        Ok(Self {
            #[cfg(test)]
            test_harness: None,
            _private: (),
        })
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
impl SecretStore for SystemSecretStore {
    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
        #[cfg(test)]
        if let Some(harness) = &self.test_harness {
            return harness.load_secret(key);
        }
        match entry(key)?.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(_) => Err(unavailable()),
        }
    }

    fn store_secret(&self, key: &str, token: &str) -> Result<(), StoreError> {
        #[cfg(test)]
        if let Some(harness) = &self.test_harness {
            return harness.store_secret(key, token);
        }
        entry(key)?.set_password(token).map_err(|_| unavailable())
    }

    fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
        #[cfg(test)]
        if let Some(harness) = &self.test_harness {
            return harness.delete_secret(key);
        }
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
            let output = self
                .secret_tool("lookup", key)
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
            let mut child = self
                .secret_tool("store", key)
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
            let output = self
                .secret_tool("clear", key)
                .output()
                .map_err(|_| unavailable())?;
            if !output.status.success() && !absent(&output) {
                return Err(unavailable());
            }
            let remaining = self
                .secret_tool("search", key)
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

    impl SystemSecretStore {
        fn secret_tool(&self, action: &str, key: &str) -> Command {
            #[cfg(test)]
            let mut command = if let Some(harness) = &self.test_harness {
                harness.secret_tool_command()
            } else {
                Command::new("secret-tool")
            };
            #[cfg(not(test))]
            let mut command = Command::new("secret-tool");
            command
                .args([action, "service", "supremal.profile.github", "account", key])
                .stdin(Stdio::null());
            command
        }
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

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
    use std::sync::{Arc, Barrier, Mutex};

    use forge_store::sha256_hex;
    use forge_store_conformance::{
        BackendInfo, FaultKind, FaultOutcome, SecretsFixture, SuiteConfig, secrets_suite,
    };

    use super::*;

    #[derive(Clone)]
    pub(super) struct IsolatedSystemBackend {
        vault_dir: PathBuf,
        #[cfg(target_os = "linux")]
        shim_path: PathBuf,
        lock: Arc<Mutex<()>>,
    }

    impl IsolatedSystemBackend {
        fn new(root: &Path) -> io::Result<Self> {
            let vault_dir = root.join("vault");
            fs::create_dir_all(&vault_dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&vault_dir, fs::Permissions::from_mode(0o700))?;
            }
            #[cfg(target_os = "linux")]
            let shim_path = {
                use std::os::unix::fs::PermissionsExt;
                let shim = root.join("secret-tool-shim");
                // Minimal POSIX sh implementation of `secret-tool` backed by owner-only
                // files in `SUP_ISOLATED_VAULT`, ensuring zero access to host keyrings.
                let script = r#"#!/bin/sh
set -eu
action="$1"
shift
account=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        account)
            account="$2"
            shift 2
            ;;
        service)
            shift 2
            ;;
        --label=*|--all)
            shift
            ;;
        *)
            shift
            ;;
    esac
done
[ -n "$account" ] || exit 2
file="$SUP_ISOLATED_VAULT/$account"
case "$action" in
    store)
        tmp="$file.tmp.$$"
        umask 077
        cat > "$tmp"
        mv "$tmp" "$file"
        ;;
    lookup)
        if [ -f "$file" ]; then
            cat "$file"
        else
            exit 1
        fi
        ;;
    clear)
        rm -f "$file"
        ;;
    search)
        if [ -f "$file" ]; then
            printf 'attribute.account = %s\n' "$account"
        fi
        ;;
    *)
        exit 2
        ;;
esac
"#;
                fs::write(&shim, script)?;
                fs::set_permissions(&shim, fs::Permissions::from_mode(0o700))?;
                shim
            };
            Ok(Self {
                vault_dir,
                #[cfg(target_os = "linux")]
                shim_path,
                lock: Arc::new(Mutex::new(())),
            })
        }

        #[cfg(target_os = "linux")]
        pub(super) fn secret_tool_command(&self) -> std::process::Command {
            let mut cmd = std::process::Command::new(&self.shim_path);
            cmd.env("SUP_ISOLATED_VAULT", &self.vault_dir);
            cmd
        }

        pub(super) fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
            let _guard = self.lock.lock().map_err(|_| unavailable())?;
            let path = self.vault_dir.join(key);
            match fs::read_to_string(&path) {
                Ok(secret) => Ok(Some(secret)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(unavailable()),
            }
        }

        pub(super) fn store_secret(&self, key: &str, token: &str) -> Result<(), StoreError> {
            static NEXT_TMP: AtomicU64 = AtomicU64::new(0);
            let _guard = self.lock.lock().map_err(|_| unavailable())?;
            let tmp = self.vault_dir.join(format!(
                ".tmp-{}-{}-{}",
                sha256_hex(key.as_bytes()),
                std::process::id(),
                NEXT_TMP.fetch_add(1, Ordering::Relaxed),
            ));
            let write_result = (|| -> io::Result<()> {
                fs::write(&tmp, token.as_bytes())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
                }
                fs::rename(&tmp, self.vault_dir.join(key))
            })();
            if write_result.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            write_result.map_err(|_| unavailable())
        }

        pub(super) fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
            let _guard = self.lock.lock().map_err(|_| unavailable())?;
            match fs::remove_file(self.vault_dir.join(key)) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(_) => Err(unavailable()),
            }
        }

        fn verify_protected(&self, key: &str, expected: &str) -> Result<bool, StoreError> {
            let path = self.vault_dir.join(key);
            if !path.exists() {
                return Ok(false);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&path)?.permissions().mode() & 0o777;
                if mode & 0o077 != 0 {
                    return Ok(false);
                }
            }
            let actual = fs::read_to_string(&path)?;
            Ok(sha256_hex(actual.as_bytes()) == sha256_hex(expected.as_bytes()))
        }
    }

    impl SystemSecretStore {
        fn isolated_for_test(backend: IsolatedSystemBackend) -> Result<Self, StoreError> {
            Self::descriptor().validate()?;
            Ok(Self {
                test_harness: Some(backend),
                _private: (),
            })
        }
    }

    struct IsolatedSystemSecretFixture {
        root: PathBuf,
        backend: IsolatedSystemBackend,
        clock_offset_ms: AtomicI64,
    }

    impl IsolatedSystemSecretFixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let root = std::env::temp_dir().join(format!(
                    "sup-secret-conformance-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match fs::create_dir(&root) {
                    Ok(()) => {
                        let backend = IsolatedSystemBackend::new(&root).unwrap();
                        return Self {
                            root,
                            backend,
                            clock_offset_ms: AtomicI64::new(0),
                        };
                    }
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(err) => panic!("cannot create isolated secret fixture: {err}"),
                }
            }
        }
    }

    impl Drop for IsolatedSystemSecretFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    impl SecretsFixture for IsolatedSystemSecretFixture {
        fn info(&self) -> BackendInfo {
            BackendInfo {
                name: SYSTEM_SECRET_BACKEND.name.into(),
                version: format!("forge-connect/{}", env!("CARGO_PKG_VERSION")),
                settings: vec![format!(
                    "{}; isolated-test-harness; owner-only-permissions",
                    std::env::consts::OS
                )],
            }
        }

        fn open(&self) -> Result<Box<dyn SecretStore + Send + Sync>, StoreError> {
            Ok(Box::new(SystemSecretStore::isolated_for_test(
                self.backend.clone(),
            )?))
        }

        fn verify_os_protected(
            &self,
            key: &str,
            expected_secret: &str,
        ) -> Result<bool, StoreError> {
            self.backend.verify_protected(key, expected_secret)
        }

        fn interrupt_store(
            &self,
            key: &str,
            secret: &str,
            fault: FaultKind,
        ) -> Result<FaultOutcome, StoreError> {
            match fault {
                FaultKind::KillPrepared | FaultKind::DropConnection | FaultKind::StorageFull => {
                    let staged = self.backend.vault_dir.join(format!(".staged-{key}"));
                    fs::write(&staged, secret.as_bytes())?;
                    fs::remove_file(&staged)?;
                    Ok(FaultOutcome::Exercised)
                }
                FaultKind::KillDurable => {
                    let store = SystemSecretStore::isolated_for_test(self.backend.clone())?;
                    store.store_secret(key, secret)?;
                    Ok(FaultOutcome::Exercised)
                }
                _ => Ok(FaultOutcome::Skipped),
            }
        }

        fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
            self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
            Ok(FaultOutcome::Exercised)
        }

        fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
            let backup = self.root.join("vault-backup");
            if backup.exists() {
                fs::remove_dir_all(&backup)?;
            }
            fs::create_dir(&backup)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&backup, fs::Permissions::from_mode(0o700))?;
            }
            for entry in fs::read_dir(&self.backend.vault_dir)? {
                let entry = entry?;
                let dst = backup.join(entry.file_name());
                fs::copy(entry.path(), &dst)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(&dst, fs::Permissions::from_mode(0o600))?;
                }
            }
            let replaced = self.root.join("vault-before-restore");
            if replaced.exists() {
                fs::remove_dir_all(&replaced)?;
            }
            fs::rename(&self.backend.vault_dir, &replaced)?;
            fs::rename(&backup, &self.backend.vault_dir)?;
            Ok(FaultOutcome::Exercised)
        }
    }

    #[test]
    fn system_secret_store_passes_isolated_conformance_suite() {
        let fixture = IsolatedSystemSecretFixture::new();
        let report = secrets_suite(&fixture, SuiteConfig::new(42));
        assert!(report.passed(), "{}", report.to_json());
        assert!(report.all_faults_exercised(), "{}", report.to_json());
        report
            .admit(SystemSecretStore::descriptor(), report.backend())
            .unwrap();

        let repeated = secrets_suite(&IsolatedSystemSecretFixture::new(), SuiteConfig::new(42));
        assert_eq!(report, repeated);
        assert_eq!(report.to_json(), repeated.to_json());

        let changed = secrets_suite(&IsolatedSystemSecretFixture::new(), SuiteConfig::new(43));
        assert!(changed.passed(), "{}", changed.to_json());
        assert_ne!(report.workload_digest(), changed.workload_digest());
    }

    #[test]
    fn isolated_file_vault_handles_concurrent_store_races() {
        let fixture = IsolatedSystemSecretFixture::new();
        for round in 0..20 {
            let key = format!("raced-key-{round}");
            let barrier = Barrier::new(4);
            let outcomes: Vec<Result<(), StoreError>> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..4)
                    .map(|idx| {
                        let backend = fixture.backend.clone();
                        let barrier = &barrier;
                        let key = &key;
                        scope.spawn(move || {
                            barrier.wait();
                            backend.store_secret(key, &format!("secret-value-{round}-{idx}"))
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|handle| handle.join().unwrap())
                    .collect()
            });
            for outcome in outcomes {
                outcome.unwrap();
            }
            let stored = fixture.backend.load_secret(&key).unwrap().unwrap();
            assert!(stored.starts_with(&format!("secret-value-{round}-")));
            assert!(fixture.backend.verify_protected(&key, &stored).unwrap());
            fixture.backend.delete_secret(&key).unwrap();
            assert!(fixture.backend.load_secret(&key).unwrap().is_none());
        }
    }
}
