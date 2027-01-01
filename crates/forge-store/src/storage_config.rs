use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};

use crate::roles::{BackendDescriptor, Guarantee, SYSTEM_SECRET_BACKEND, StorageRole};
use crate::{
    BareGitDataStore, FilesystemFileStore, SqliteRelationshipStore, SqliteSearchStore, SqliteStore,
    StoreError,
};

const LOCAL_BACKENDS: [BackendDescriptor; 6] = [
    SqliteStore::descriptor(),
    BareGitDataStore::descriptor(),
    FilesystemFileStore::descriptor(),
    SqliteRelationshipStore::descriptor(),
    SqliteSearchStore::descriptor(),
    SYSTEM_SECRET_BACKEND,
];

#[cfg(feature = "mongodb")]
pub const MONGODB_RECORDS_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::Records,
    name: "mongodb",
    guarantees: &[
        Guarantee::AtomicMultiRecordCommit,
        Guarantee::CompareAndSet,
        Guarantee::UniqueKeys,
        Guarantee::ReadYourOwnWrites,
        Guarantee::OrderedAppend,
    ],
};

#[cfg(feature = "postgres")]
pub const POSTGRES_RECORDS_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::Records,
    name: "postgres",
    guarantees: &[
        Guarantee::AtomicMultiRecordCommit,
        Guarantee::CompareAndSet,
        Guarantee::UniqueKeys,
        Guarantee::ReadYourOwnWrites,
        Guarantee::OrderedAppend,
    ],
};

#[cfg(feature = "s3")]
pub const S3_FILES_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::Files,
    name: "s3",
    guarantees: &[
        Guarantee::ContentAddressed,
        Guarantee::WriteOnce,
        Guarantee::RangeReads,
        Guarantee::Checksums,
    ],
};

#[cfg(feature = "s3")]
pub const S3_GIT_DATA_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::GitData,
    name: "s3",
    guarantees: &[
        Guarantee::ObjectsDurableBeforeRefs,
        Guarantee::AtomicRefUpdatesWithExpectedValues,
    ],
};

#[cfg(feature = "cognodb")]
pub const COGNODB_RELATIONSHIPS_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::Relationships,
    name: "cognodb",
    guarantees: &[
        Guarantee::RepeatableUpsert,
        Guarantee::TaggedWithSourceRevision,
    ],
};

/// Return all storage backend descriptors enabled by the active Cargo features.
pub fn registered_backends() -> Vec<BackendDescriptor> {
    #[allow(unused_mut)]
    let mut backends = LOCAL_BACKENDS.to_vec();
    #[cfg(feature = "mongodb")]
    backends.push(MONGODB_RECORDS_BACKEND);
    #[cfg(feature = "postgres")]
    backends.push(POSTGRES_RECORDS_BACKEND);
    #[cfg(feature = "s3")]
    {
        backends.push(S3_FILES_BACKEND);
        backends.push(S3_GIT_DATA_BACKEND);
    }
    #[cfg(feature = "cognodb")]
    backends.push(COGNODB_RELATIONSHIPS_BACKEND);
    backends
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageConfig {
    pub records: String,
    pub git_data: String,
    pub files: String,
    pub relationships: String,
    pub search: String,
    pub secrets: String,
    pub connection_params: BTreeMap<StorageRole, Map<String, Value>>,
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
            LOCAL_BACKENDS.map(|b| b.name.to_owned());
        Self {
            records,
            git_data,
            files,
            relationships,
            search,
            secrets,
            connection_params: BTreeMap::new(),
        }
    }

    /// Resolve the standard CLI data root, or the directory of an explicit database.
    pub fn data_root(database: Option<&Path>) -> PathBuf {
        env::var_os("SUP_DATA_DIR").map_or_else(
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
        let backends = registered_backends();
        Self::from_json_str_with_backends(contents, &backends)
    }

    /// Parse storage configuration JSON and validate against an explicit backend list.
    pub fn from_json_str_with_backends(
        contents: &str,
        backends: &[BackendDescriptor],
    ) -> Result<Self, StoreError> {
        let json: Value = serde_json::from_str(contents).map_err(|err| {
            StoreError::InvalidInput(format!("invalid storage configuration JSON: {err}"))
        })?;
        let object = json.as_object().ok_or_else(|| {
            StoreError::InvalidInput("storage configuration must be a JSON object".into())
        })?;
        let mut config = Self::local_defaults();
        for (role_name, section) in object {
            let role = parse_role_name(role_name)?;
            let fields = section.as_object().ok_or_else(|| {
                StoreError::InvalidInput(format!("storage role {role_name} must be a JSON object"))
            })?;
            let backend = fields
                .get("backend")
                .and_then(Value::as_str)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    StoreError::InvalidInput(format!(
                        "storage role {role_name} must name a backend"
                    ))
                })?;
            config.set_backend(role, backend.into());
            let mut params = Map::new();
            for (key, value) in fields {
                if key != "backend" {
                    params.insert(key.clone(), value.clone());
                }
            }
            if !params.is_empty() {
                config.connection_params.insert(role, params);
            }
        }
        config.validate_with_backends(backends)?;
        Ok(config)
    }

    pub fn to_json_value(&self) -> Value {
        Value::Object(
            StorageRole::ALL
                .into_iter()
                .map(|role| {
                    let mut section = Map::new();
                    section.insert("backend".into(), Value::String(self.backend(role).into()));
                    if let Some(params) = self.connection_params.get(&role) {
                        for (key, value) in params {
                            if key != "backend" {
                                section.insert(key.clone(), value.clone());
                            }
                        }
                    }
                    (role.as_str().into(), Value::Object(section))
                })
                .collect::<Map<_, _>>(),
        )
    }

    /// Persist `storage.json` atomically via a temporary sibling file and rename.
    pub fn save_atomic(&self, path: &Path) -> Result<(), StoreError> {
        self.validate()?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let serialized = serde_json::to_string_pretty(&self.to_json_value()).map_err(|err| {
            StoreError::InvalidInput(format!("failed to serialize storage config: {err}"))
        })?;
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("storage.json");
        let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
        {
            let mut file = File::create(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
        }
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        let backends = registered_backends();
        self.validate_with_backends(&backends)
    }

    pub fn validate_with_backends(&self, backends: &[BackendDescriptor]) -> Result<(), StoreError> {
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
        let backends = registered_backends();
        StorageRole::ALL
            .into_iter()
            .map(|role| {
                let backend = self.backend(role);
                RoleStatus {
                    role,
                    backend: backend.into(),
                    authoritative: role.authoritative(),
                    guarantees: descriptor(&backends, role, backend)
                        .map_or(&[], |backend| backend.guarantees),
                }
            })
            .collect()
    }

    pub fn backend_for(&self, role: StorageRole) -> &str {
        self.backend(role)
    }

    pub fn set_backend(&mut self, role: StorageRole, backend: String) {
        match role {
            StorageRole::Records => self.records = backend,
            StorageRole::GitData => self.git_data = backend,
            StorageRole::Files => self.files = backend,
            StorageRole::Relationships => self.relationships = backend,
            StorageRole::Search => self.search = backend,
            StorageRole::Secrets => self.secrets = backend,
        }
    }

    pub fn role_params(&self, role: StorageRole) -> Option<&Map<String, Value>> {
        self.connection_params.get(&role)
    }

    pub fn set_role_params(&mut self, role: StorageRole, params: Map<String, Value>) {
        if params.is_empty() {
            self.connection_params.remove(&role);
        } else {
            self.connection_params.insert(role, params);
        }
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

fn parse_role_name(name: &str) -> Result<StorageRole, StoreError> {
    match name {
        "records" => Ok(StorageRole::Records),
        "git_data" => Ok(StorageRole::GitData),
        "files" => Ok(StorageRole::Files),
        "relationships" => Ok(StorageRole::Relationships),
        "search" => Ok(StorageRole::Search),
        "secrets" => Ok(StorageRole::Secrets),
        _ => Err(StoreError::InvalidInput(format!(
            "unknown storage role {name}"
        ))),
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
        let mut backends = LOCAL_BACKENDS;
        backends[2] = BackendDescriptor {
            role: StorageRole::Files,
            name: "candidate",
            guarantees: &[
                Guarantee::ContentAddressed,
                Guarantee::WriteOnce,
                Guarantee::RangeReads,
            ],
        };
        let error = config.validate_with_backends(&backends).unwrap_err();
        assert!(
            matches!(&error, StoreError::MissingGuarantee { role: StorageRole::Files, backend, guarantee: Guarantee::Checksums } if backend == "candidate")
        );
        assert!(error.to_string().contains("Checksums"));
    }

    #[test]
    fn configuration_parses_backend_connection_parameters() {
        let custom = vec![
            LOCAL_BACKENDS[0],
            LOCAL_BACKENDS[1],
            LOCAL_BACKENDS[2],
            LOCAL_BACKENDS[3],
            LOCAL_BACKENDS[4],
            LOCAL_BACKENDS[5],
            BackendDescriptor {
                role: StorageRole::Records,
                name: "mongodb",
                guarantees: StorageRole::Records.required_guarantees(),
            },
        ];
        let raw = r#"{
            "records": {
                "backend": "mongodb",
                "uri": "mongodb://localhost:27017/?replicaSet=rs0",
                "database": "supremal",
                "tls": true
            }
        }"#;
        let config = StorageConfig::from_json_str_with_backends(raw, &custom).unwrap();
        assert_eq!(config.records, "mongodb");
        let params = config.role_params(StorageRole::Records).unwrap();
        assert_eq!(params["database"], "supremal");
        assert_eq!(params["tls"], true);
        let round_trip = StorageConfig::from_json_str_with_backends(
            &config.to_json_value().to_string(),
            &custom,
        )
        .unwrap();
        assert_eq!(round_trip, config);
    }
}
