use std::env;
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

    /// Resolve the standard CLI data root, or the directory of an explicit database.
    pub fn data_root(database: Option<&Path>) -> PathBuf {
        env::var_os("SUP_DATA_DIR")
            .filter(|dir| !dir.is_empty())
            .map_or_else(
                || {
                    database
                        .and_then(Path::parent)
                        .map_or_else(|| PathBuf::from(".supremal"), Path::to_path_buf)
                },
                PathBuf::from,
            )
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
}
