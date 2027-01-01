use std::env;
use std::ffi::OsStr;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::roles::{BackendDescriptor, Guarantee, SYSTEM_SECRET_BACKEND, StorageRole};
use crate::{
    BareGitDataStore, FilesystemFileStore, SqliteRelationshipStore, SqliteSearchStore, SqliteStore,
    StoreError,
};

const BACKENDS: [BackendDescriptor; 6] = [
    SqliteStore::descriptor(),
    BareGitDataStore::descriptor(),
    FilesystemFileStore::descriptor(),
    SqliteRelationshipStore::descriptor(),
    SqliteSearchStore::descriptor(),
    SYSTEM_SECRET_BACKEND,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageConfig {
    pub records: String,
    pub git_data: String,
    pub files: String,
    pub relationships: String,
    pub search: String,
    pub secrets: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleStatus {
    pub role: StorageRole,
    pub backend: String,
    pub authoritative: bool,
    pub guarantees: &'static [Guarantee],
}

impl StorageConfig {
    pub fn local_defaults() -> Self {
        let [records, git_data, files, relationships, search, secrets] =
            BACKENDS.map(|b| b.name.to_owned());
        Self {
            records,
            git_data,
            files,
            relationships,
            search,
            secrets,
        }
    }

    /// Resolve the canonical Supremal data root from `SUP_DATA_DIR` or the OS user data directory.
    ///
    /// Returns an explicit configuration error if neither `SUP_DATA_DIR` nor the platform's
    /// user data/home environment variables are set.
    pub fn default_data_root() -> Result<PathBuf, StoreError> {
        let sup_data_dir = env::var_os("SUP_DATA_DIR");
        let xdg_data_home = env::var_os("XDG_DATA_HOME");
        let home = env::var_os("HOME");
        let local_app_data = env::var_os("LOCALAPPDATA");
        resolve_data_root_for_os(
            Platform::CURRENT,
            sup_data_dir.as_deref(),
            xdg_data_home.as_deref(),
            home.as_deref(),
            local_app_data.as_deref(),
        )
    }

    /// Resolve the standard CLI data root, or the directory of an explicit database.
    pub fn data_root(database: Option<&Path>) -> Result<PathBuf, StoreError> {
        if let Some(dir) = non_empty_env("SUP_DATA_DIR") {
            return Ok(PathBuf::from(dir));
        }
        if let Some(parent) = database.and_then(Path::parent) {
            return Ok(parent.to_path_buf());
        }
        Self::default_data_root()
    }

    /// Load a JSON file named by SUPREMAL_STORAGE_CONFIG, or storage.json in the data root.
    pub fn load(data_root: &Path) -> Result<Self, StoreError> {
        if let Some(path) = env::var_os("SUPREMAL_STORAGE_CONFIG") {
            return Self::from_json_str(&fs::read_to_string(path)?);
        }
        Self::load_default_file(data_root)
    }

    fn load_default_file(data_root: &Path) -> Result<Self, StoreError> {
        match fs::read_to_string(data_root.join("storage.json")) {
            Ok(contents) => Self::from_json_str(&contents),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let config = Self::local_defaults();
                config.validate()?;
                Ok(config)
            }
            Err(err) => Err(err.into()),
        }
    }

    pub fn from_json_str(contents: &str) -> Result<Self, StoreError> {
        let json: Value = serde_json::from_str(contents).map_err(|err| {
            StoreError::InvalidInput(format!("invalid storage configuration JSON: {err}"))
        })?;
        let object = json.as_object().ok_or_else(|| {
            StoreError::InvalidInput("storage configuration must be a JSON object".into())
        })?;
        let mut config = Self::local_defaults();
        for (role, section) in object {
            let field = match role.as_str() {
                "records" => &mut config.records,
                "git_data" => &mut config.git_data,
                "files" => &mut config.files,
                "relationships" => &mut config.relationships,
                "search" => &mut config.search,
                "secrets" => &mut config.secrets,
                _ => {
                    return Err(StoreError::InvalidInput(format!(
                        "unknown storage role {role}"
                    )));
                }
            };
            let backend = section
                .as_object()
                .filter(|fields| fields.len() == 1)
                .and_then(|fields| fields.get("backend"))
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    StoreError::InvalidInput(format!("storage role {role} must name a backend"))
                })?;
            *field = backend.into();
        }
        config.validate()?;
        Ok(config)
    }

    pub fn to_json_value(&self) -> Value {
        Value::Object(
            StorageRole::ALL
                .into_iter()
                .map(|role| {
                    (
                        role.as_str().into(),
                        json!({ "backend": self.backend(role) }),
                    )
                })
                .collect::<Map<_, _>>(),
        )
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        self.validate_against(&BACKENDS)
    }

    fn validate_against(&self, backends: &[BackendDescriptor]) -> Result<(), StoreError> {
        for role in StorageRole::ALL {
            let backend = self.backend(role);
            descriptor(backends, role, backend)
                .ok_or_else(|| StoreError::UnknownBackend {
                    role,
                    backend: backend.into(),
                })?
                .validate()?;
        }
        Ok(())
    }

    pub fn role_statuses(&self) -> Vec<RoleStatus> {
        StorageRole::ALL
            .into_iter()
            .map(|role| {
                let backend = self.backend(role);
                RoleStatus {
                    role,
                    backend: backend.into(),
                    authoritative: role.authoritative(),
                    guarantees: descriptor(&BACKENDS, role, backend)
                        .map_or(&[], |backend| backend.guarantees),
                }
            })
            .collect()
    }

    fn backend(&self, role: StorageRole) -> &str {
        match role {
            StorageRole::Records => &self.records,
            StorageRole::GitData => &self.git_data,
            StorageRole::Files => &self.files,
            StorageRole::Relationships => &self.relationships,
            StorageRole::Search => &self.search,
            StorageRole::Secrets => &self.secrets,
        }
    }
}

impl SqliteStore {
    /// Resolve the SQLite store path using the canonical precedence order:
    /// 1. explicit CLI flag (`--store` or `--db`),
    /// 2. non-empty `SUP_STORE_PATH`,
    /// 3. `<resolved_data_root>/supremal.db`.
    pub fn resolve_path(explicit: Option<&Path>) -> Result<PathBuf, StoreError> {
        if let Some(path) = explicit {
            return Ok(path.to_path_buf());
        }
        if let Some(path) = Self::configured_path() {
            return Ok(path);
        }
        Ok(StorageConfig::default_data_root()?.join("supremal.db"))
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Platform {
    Linux,
    MacOs,
    Windows,
}

impl Platform {
    #[cfg(target_os = "windows")]
    const CURRENT: Self = Self::Windows;
    #[cfg(target_os = "macos")]
    const CURRENT: Self = Self::MacOs;
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    const CURRENT: Self = Self::Linux;
}

fn non_empty_env(name: &str) -> Option<std::ffi::OsString> {
    env::var_os(name).filter(|value| !value.is_empty())
}

fn non_empty(value: Option<&OsStr>) -> Option<&OsStr> {
    value.filter(|v| !v.is_empty())
}

fn resolve_data_root_for_os(
    platform: Platform,
    sup_data_dir: Option<&OsStr>,
    xdg_data_home: Option<&OsStr>,
    home: Option<&OsStr>,
    local_app_data: Option<&OsStr>,
) -> Result<PathBuf, StoreError> {
    if let Some(dir) = non_empty(sup_data_dir) {
        return Ok(PathBuf::from(dir));
    }
    match platform {
        Platform::Windows => {
            if let Some(dir) = non_empty(local_app_data) {
                return Ok(PathBuf::from(dir).join("supremal"));
            }
            Err(StoreError::InvalidInput(
                "cannot determine Supremal data directory: set SUP_DATA_DIR or LOCALAPPDATA".into(),
            ))
        }
        Platform::MacOs => {
            if let Some(home) = non_empty(home) {
                return Ok(PathBuf::from(home)
                    .join("Library")
                    .join("Application Support")
                    .join("supremal"));
            }
            Err(StoreError::InvalidInput(
                "cannot determine Supremal data directory: set SUP_DATA_DIR or HOME".into(),
            ))
        }
        Platform::Linux => {
            if let Some(xdg) = non_empty(xdg_data_home) {
                return Ok(PathBuf::from(xdg).join("supremal"));
            }
            if let Some(home) = non_empty(home) {
                return Ok(PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("supremal"));
            }
            Err(StoreError::InvalidInput(
                "cannot determine Supremal data directory: set SUP_DATA_DIR, XDG_DATA_HOME, or HOME"
                    .into(),
            ))
        }
    }
}

fn descriptor(
    backends: &[BackendDescriptor],
    role: StorageRole,
    name: &str,
) -> Option<BackendDescriptor> {
    backends
        .iter()
        .copied()
        .find(|backend| backend.role == role && backend.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configuration_checks_backend_declarations_not_role_requirements() {
        let mut config = StorageConfig::local_defaults();
        config.files = "candidate".into();
        let mut backends = BACKENDS;
        backends[2] = BackendDescriptor {
            role: StorageRole::Files,
            name: "candidate",
            guarantees: &[
                Guarantee::ContentAddressed,
                Guarantee::WriteOnce,
                Guarantee::RangeReads,
            ],
        };
        let error = config.validate_against(&backends).unwrap_err();
        assert!(
            matches!(&error, StoreError::MissingGuarantee { role: StorageRole::Files, backend, guarantee: Guarantee::Checksums } if backend == "candidate")
        );
        assert!(error.to_string().contains("Checksums"));
    }

    #[test]
    fn data_root_prefers_non_empty_sup_data_dir_across_platforms() {
        for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
            let root = resolve_data_root_for_os(
                platform,
                Some(OsStr::new("/custom/data")),
                Some(OsStr::new("/xdg")),
                Some(OsStr::new("/home/dev")),
                Some(OsStr::new("C:\\Users\\dev\\AppData\\Local")),
            )
            .unwrap();
            assert_eq!(root, PathBuf::from("/custom/data"));
        }
    }

    #[test]
    fn data_root_resolves_os_user_data_directories_and_ignores_empty_vars() {
        assert_eq!(
            resolve_data_root_for_os(
                Platform::Linux,
                Some(OsStr::new("")),
                Some(OsStr::new("/xdg/data")),
                Some(OsStr::new("/home/dev")),
                None,
            )
            .unwrap(),
            PathBuf::from("/xdg/data").join("supremal")
        );
        assert_eq!(
            resolve_data_root_for_os(
                Platform::Linux,
                None,
                Some(OsStr::new("")),
                Some(OsStr::new("/home/dev")),
                None,
            )
            .unwrap(),
            PathBuf::from("/home/dev")
                .join(".local")
                .join("share")
                .join("supremal")
        );
        assert_eq!(
            resolve_data_root_for_os(
                Platform::MacOs,
                None,
                Some(OsStr::new("/xdg/data")),
                Some(OsStr::new("/Users/dev")),
                None,
            )
            .unwrap(),
            PathBuf::from("/Users/dev")
                .join("Library")
                .join("Application Support")
                .join("supremal")
        );
        assert_eq!(
            resolve_data_root_for_os(
                Platform::Windows,
                None,
                None,
                Some(OsStr::new("/home/dev")),
                Some(OsStr::new("C:\\Users\\dev\\AppData\\Local")),
            )
            .unwrap(),
            PathBuf::from("C:\\Users\\dev\\AppData\\Local").join("supremal")
        );
    }

    #[test]
    fn data_root_returns_error_when_no_home_or_override_is_set() {
        for platform in [Platform::Linux, Platform::MacOs, Platform::Windows] {
            let err = resolve_data_root_for_os(platform, None, None, None, None).unwrap_err();
            assert!(matches!(err, StoreError::InvalidInput(_)), "{err:?}");
            assert!(
                err.to_string().contains("SUP_DATA_DIR"),
                "expected actionable error message, got: {err}"
            );
        }
    }
}
