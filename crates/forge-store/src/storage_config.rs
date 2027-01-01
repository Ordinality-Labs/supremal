use std::env;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::roles::{
    BackendDescriptor, FileStore, GitDataStore, Guarantee, RecordsStore, RelationshipStore,
    SYSTEM_SECRET_BACKEND, SearchStore, SecretStore, StorageRole,
};
use crate::{
    BareGitDataStore, FilesystemFileStore, SqliteRelationshipStore, SqliteSearchStore, SqliteStore,
    StoreError,
};

/// Whether a registered backend operates locally or sends data to a remote service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackendLocality {
    Local,
    Remote,
}

/// Typed TLS configuration for a storage backend connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsSettings {
    pub enabled: Option<bool>,
    pub ca_cert_path: Option<String>,
    pub client_cert_path: Option<String>,
    pub client_key_path: Option<String>,
    pub server_name: Option<String>,
    pub verify_certificates: Option<bool>,
}

impl TlsSettings {
    fn from_json_object(
        role: StorageRole,
        object: &Map<String, Value>,
    ) -> Result<Self, StoreError> {
        let mut settings = Self::default();
        for (key, value) in object {
            match key.as_str() {
                "enabled" => {
                    settings.enabled = Some(parse_bool(role, "tls.enabled", value)?);
                }
                "ca_cert_path" => {
                    settings.ca_cert_path =
                        Some(parse_non_empty_string(role, "tls.ca_cert_path", value)?);
                }
                "client_cert_path" => {
                    settings.client_cert_path =
                        Some(parse_non_empty_string(role, "tls.client_cert_path", value)?);
                }
                "client_key_path" => {
                    settings.client_key_path =
                        Some(parse_non_empty_string(role, "tls.client_key_path", value)?);
                }
                "server_name" => {
                    settings.server_name =
                        Some(parse_non_empty_string(role, "tls.server_name", value)?);
                }
                "verify_certificates" => {
                    settings.verify_certificates =
                        Some(parse_bool(role, "tls.verify_certificates", value)?);
                }
                _ => {
                    return Err(StoreError::InvalidInput(format!(
                        "unknown tls parameter '{key}' for storage role {role}"
                    )));
                }
            }
        }
        settings.validate(role)?;
        Ok(settings)
    }

    fn validate(&self, role: StorageRole) -> Result<(), StoreError> {
        if self.client_cert_path.is_some() != self.client_key_path.is_some() {
            return Err(StoreError::InvalidInput(format!(
                "storage role {role} must set both tls.client_cert_path and tls.client_key_path together"
            )));
        }
        for (field, value) in [
            ("tls.ca_cert_path", &self.ca_cert_path),
            ("tls.client_cert_path", &self.client_cert_path),
            ("tls.client_key_path", &self.client_key_path),
            ("tls.server_name", &self.server_name),
        ] {
            if let Some(v) = value
                && v.trim().is_empty()
            {
                return Err(StoreError::InvalidInput(format!(
                    "storage role {role} field {field} must not be empty"
                )));
            }
        }
        Ok(())
    }

    fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        if let Some(enabled) = self.enabled {
            map.insert("enabled".into(), Value::Bool(enabled));
        }
        if let Some(path) = &self.ca_cert_path {
            map.insert("ca_cert_path".into(), Value::String(path.clone()));
        }
        if let Some(path) = &self.client_cert_path {
            map.insert("client_cert_path".into(), Value::String(path.clone()));
        }
        if let Some(path) = &self.client_key_path {
            map.insert("client_key_path".into(), Value::String(path.clone()));
        }
        if let Some(name) = &self.server_name {
            map.insert("server_name".into(), Value::String(name.clone()));
        }
        if let Some(verify) = self.verify_certificates {
            map.insert("verify_certificates".into(), Value::Bool(verify));
        }
        Value::Object(map)
    }
}

/// Typed per-role backend parameters.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct BackendParams {
    pub path: Option<PathBuf>,
    pub uri: Option<String>,
    pub bucket: Option<String>,
    pub endpoint: Option<String>,
    pub region: Option<String>,
    pub prefix: Option<String>,
    pub force_path_style: Option<bool>,
    pub tls: Option<TlsSettings>,
    pub credential_ref: Option<String>,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub password: Option<String>,
    pub token: Option<String>,
}

impl fmt::Debug for BackendParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendParams")
            .field("path", &self.path)
            .field("uri", &self.uri.as_deref().map(redact_uri_credentials))
            .field("bucket", &self.bucket)
            .field(
                "endpoint",
                &self.endpoint.as_deref().map(redact_uri_credentials),
            )
            .field("region", &self.region)
            .field("prefix", &self.prefix)
            .field("force_path_style", &self.force_path_style)
            .field("tls", &self.tls)
            .field("credential_ref", &self.credential_ref)
            .field(
                "access_key_id",
                &self.access_key_id.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "secret_access_key",
                &self.secret_access_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

impl BackendParams {
    /// Returns true if any remote connection or object-storage parameter is configured.
    pub fn has_remote_settings(&self) -> bool {
        self.uri.is_some()
            || self.bucket.is_some()
            || self.endpoint.is_some()
            || self.region.is_some()
            || self.prefix.is_some()
            || self.force_path_style.is_some()
            || self.tls.is_some()
    }

    fn validate(&self, role: StorageRole) -> Result<(), StoreError> {
        if let Some(path) = &self.path
            && path.as_os_str().is_empty()
        {
            return Err(StoreError::InvalidInput(format!(
                "storage role {role} field path must not be empty"
            )));
        }
        for (field, value) in [
            ("uri", &self.uri),
            ("bucket", &self.bucket),
            ("endpoint", &self.endpoint),
            ("region", &self.region),
            ("prefix", &self.prefix),
            ("credential_ref", &self.credential_ref),
            ("access_key_id", &self.access_key_id),
            ("secret_access_key", &self.secret_access_key),
            ("password", &self.password),
            ("token", &self.token),
        ] {
            if let Some(v) = value
                && v.trim().is_empty()
            {
                return Err(StoreError::InvalidInput(format!(
                    "storage role {role} field {field} must not be empty"
                )));
            }
        }
        if let Some(tls) = &self.tls {
            tls.validate(role)?;
        }
        Ok(())
    }
}

/// Typed configuration for a single storage role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoleBackendConfig {
    pub backend: String,
    pub params: BackendParams,
    pub remote_consent: bool,
}

impl RoleBackendConfig {
    /// Create a local role configuration with default parameters and no remote consent.
    pub fn local(backend: impl Into<String>) -> Self {
        Self {
            backend: backend.into(),
            params: BackendParams::default(),
            remote_consent: false,
        }
    }

    fn from_json_value(role: StorageRole, section: &Value) -> Result<Self, StoreError> {
        let fields = section.as_object().ok_or_else(|| {
            StoreError::InvalidInput(format!("storage role {role} must be a JSON object"))
        })?;
        let backend = fields
            .get("backend")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                StoreError::InvalidInput(format!("storage role {role} must name a backend"))
            })?;
        let mut config = Self::local(backend);
        for (key, value) in fields {
            match key.as_str() {
                "backend" => {}
                "path" => {
                    config.params.path =
                        Some(PathBuf::from(parse_non_empty_string(role, "path", value)?));
                }
                "uri" => {
                    config.params.uri = Some(parse_non_empty_string(role, "uri", value)?);
                }
                "bucket" => {
                    config.params.bucket = Some(parse_non_empty_string(role, "bucket", value)?);
                }
                "endpoint" => {
                    config.params.endpoint = Some(parse_non_empty_string(role, "endpoint", value)?);
                }
                "region" => {
                    config.params.region = Some(parse_non_empty_string(role, "region", value)?);
                }
                "prefix" => {
                    config.params.prefix = Some(parse_non_empty_string(role, "prefix", value)?);
                }
                "force_path_style" => {
                    config.params.force_path_style =
                        Some(parse_bool(role, "force_path_style", value)?);
                }
                "tls" => {
                    let tls_obj = value.as_object().ok_or_else(|| {
                        StoreError::InvalidInput(format!(
                            "storage role {role} field tls must be a JSON object"
                        ))
                    })?;
                    config.params.tls = Some(TlsSettings::from_json_object(role, tls_obj)?);
                }
                "credential_ref" => {
                    config.params.credential_ref =
                        Some(parse_non_empty_string(role, "credential_ref", value)?);
                }
                "access_key_id" => {
                    config.params.access_key_id =
                        Some(parse_non_empty_string(role, "access_key_id", value)?);
                }
                "secret_access_key" => {
                    config.params.secret_access_key =
                        Some(parse_non_empty_string(role, "secret_access_key", value)?);
                }
                "password" => {
                    config.params.password = Some(parse_non_empty_string(role, "password", value)?);
                }
                "token" => {
                    config.params.token = Some(parse_non_empty_string(role, "token", value)?);
                }
                "remote_consent" => {
                    config.remote_consent = parse_bool(role, "remote_consent", value)?;
                }
                _ => {
                    return Err(StoreError::InvalidInput(format!(
                        "unknown parameter '{key}' for storage role {role}"
                    )));
                }
            }
        }
        config.validate_fields(role)?;
        Ok(config)
    }

    fn validate_fields(&self, role: StorageRole) -> Result<(), StoreError> {
        if self.backend.trim().is_empty() {
            return Err(StoreError::InvalidInput(format!(
                "storage role {role} must name a backend"
            )));
        }
        self.params.validate(role)?;
        if self.params.has_remote_settings() && !self.remote_consent {
            return Err(StoreError::InvalidInput(format!(
                "storage role {role} backend {} configures remote settings without explicit R18.5 remote_consent = true",
                self.backend
            )));
        }
        Ok(())
    }

    fn validate_locality(
        &self,
        role: StorageRole,
        locality: BackendLocality,
    ) -> Result<(), StoreError> {
        self.validate_fields(role)?;
        if locality == BackendLocality::Remote && !self.remote_consent {
            return Err(StoreError::InvalidInput(format!(
                "storage role {role} backend {} is a remote backend and requires explicit R18.5 remote_consent = true",
                self.backend
            )));
        }
        Ok(())
    }

    /// Serialize the backend name and configured non-secret parameters, redacting
    /// embedded URI credentials and excluding raw credential fields.
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("backend".into(), Value::String(self.backend.clone()));
        if let Some(path) = &self.params.path {
            map.insert(
                "path".into(),
                Value::String(path.to_string_lossy().into_owned()),
            );
        }
        if let Some(uri) = &self.params.uri {
            map.insert("uri".into(), Value::String(redact_uri_credentials(uri)));
        }
        if let Some(bucket) = &self.params.bucket {
            map.insert("bucket".into(), Value::String(bucket.clone()));
        }
        if let Some(endpoint) = &self.params.endpoint {
            map.insert(
                "endpoint".into(),
                Value::String(redact_uri_credentials(endpoint)),
            );
        }
        if let Some(region) = &self.params.region {
            map.insert("region".into(), Value::String(region.clone()));
        }
        if let Some(prefix) = &self.params.prefix {
            map.insert("prefix".into(), Value::String(prefix.clone()));
        }
        if let Some(force_path_style) = self.params.force_path_style {
            map.insert("force_path_style".into(), Value::Bool(force_path_style));
        }
        if let Some(tls) = &self.params.tls {
            map.insert("tls".into(), tls.to_json_value());
        }
        if let Some(credential_ref) = &self.params.credential_ref {
            map.insert(
                "credential_ref".into(),
                Value::String(credential_ref.clone()),
            );
        }
        if self.remote_consent {
            map.insert("remote_consent".into(), Value::Bool(true));
        }
        Value::Object(map)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageConfig {
    pub records: RoleBackendConfig,
    pub git_data: RoleBackendConfig,
    pub files: RoleBackendConfig,
    pub relationships: RoleBackendConfig,
    pub search: RoleBackendConfig,
    pub secrets: RoleBackendConfig,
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
        Self {
            records: RoleBackendConfig::local(SqliteStore::descriptor().name),
            git_data: RoleBackendConfig::local(BareGitDataStore::descriptor().name),
            files: RoleBackendConfig::local(FilesystemFileStore::descriptor().name),
            relationships: RoleBackendConfig::local(SqliteRelationshipStore::descriptor().name),
            search: RoleBackendConfig::local(SqliteSearchStore::descriptor().name),
            secrets: RoleBackendConfig::local(SYSTEM_SECRET_BACKEND.name),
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
        Self::load_with_registry(data_root, &BackendRegistry::local_defaults())
    }

    /// Load and validate storage configuration against the provided backend registry.
    pub fn load_with_registry(
        data_root: &Path,
        registry: &BackendRegistry,
    ) -> Result<Self, StoreError> {
        if let Some(path) = env::var_os("SUPREMAL_STORAGE_CONFIG") {
            return Self::from_json_str_with_registry(&fs::read_to_string(path)?, registry);
        }
        Self::load_default_file(data_root, registry)
    }

    fn load_default_file(data_root: &Path, registry: &BackendRegistry) -> Result<Self, StoreError> {
        match fs::read_to_string(data_root.join("storage.json")) {
            Ok(contents) => Self::from_json_str_with_registry(&contents, registry),
            Err(err) if err.kind() == ErrorKind::NotFound => {
                let config = Self::local_defaults();
                config.validate_with_registry(registry)?;
                Ok(config)
            }
            Err(err) => Err(err.into()),
        }
    }

    /// Parse storage configuration JSON and validate against the default local registry.
    pub fn from_json_str(contents: &str) -> Result<Self, StoreError> {
        Self::from_json_str_with_registry(contents, &BackendRegistry::local_defaults())
    }

    /// Parse storage configuration JSON and validate against a specific backend registry.
    pub fn from_json_str_with_registry(
        contents: &str,
        registry: &BackendRegistry,
    ) -> Result<Self, StoreError> {
        let config = Self::parse_json_str(contents)?;
        config.validate_with_registry(registry)?;
        Ok(config)
    }

    fn parse_json_str(contents: &str) -> Result<Self, StoreError> {
        let json: Value = serde_json::from_str(contents).map_err(|err| {
            StoreError::InvalidInput(format!("invalid storage configuration JSON: {err}"))
        })?;
        let object = json.as_object().ok_or_else(|| {
            StoreError::InvalidInput("storage configuration must be a JSON object".into())
        })?;
        let mut config = Self::local_defaults();
        for (role_name, section) in object {
            let role = match role_name.as_str() {
                "records" => StorageRole::Records,
                "git_data" => StorageRole::GitData,
                "files" => StorageRole::Files,
                "relationships" => StorageRole::Relationships,
                "search" => StorageRole::Search,
                "secrets" => StorageRole::Secrets,
                _ => {
                    return Err(StoreError::InvalidInput(format!(
                        "unknown storage role {role_name}"
                    )));
                }
            };
            *config.role_config_mut(role) = RoleBackendConfig::from_json_value(role, section)?;
        }
        Ok(config)
    }

    pub fn to_json_value(&self) -> Value {
        Value::Object(
            StorageRole::ALL
                .into_iter()
                .map(|role| (role.as_str().into(), self.role_config(role).to_json_value()))
                .collect::<Map<_, _>>(),
        )
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        self.validate_with_registry(&BackendRegistry::local_defaults())
    }

    pub fn validate_with_registry(&self, registry: &BackendRegistry) -> Result<(), StoreError> {
        registry.validate_config(self)
    }

    pub fn role_statuses(&self) -> Vec<RoleStatus> {
        self.role_statuses_with_registry(&BackendRegistry::local_defaults())
    }

    pub fn role_statuses_with_registry(&self, registry: &BackendRegistry) -> Vec<RoleStatus> {
        registry.role_statuses(self)
    }

    pub fn role_config(&self, role: StorageRole) -> &RoleBackendConfig {
        match role {
            StorageRole::Records => &self.records,
            StorageRole::GitData => &self.git_data,
            StorageRole::Files => &self.files,
            StorageRole::Relationships => &self.relationships,
            StorageRole::Search => &self.search,
            StorageRole::Secrets => &self.secrets,
        }
    }

    pub fn role_config_mut(&mut self, role: StorageRole) -> &mut RoleBackendConfig {
        match role {
            StorageRole::Records => &mut self.records,
            StorageRole::GitData => &mut self.git_data,
            StorageRole::Files => &mut self.files,
            StorageRole::Relationships => &mut self.relationships,
            StorageRole::Search => &mut self.search,
            StorageRole::Secrets => &mut self.secrets,
        }
    }
}

/// Runtime paths provided to backend constructors when opening role adapters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StorageOpenContext {
    pub data_root: PathBuf,
    pub database_path: PathBuf,
}

impl StorageOpenContext {
    pub fn from_data_root(data_root: impl AsRef<Path>) -> Self {
        let data_root = data_root.as_ref().to_path_buf();
        let database_path = data_root.join("supremal.db");
        Self {
            data_root,
            database_path,
        }
    }

    pub fn from_database_path(database_path: impl AsRef<Path>) -> Self {
        let database_path = database_path.as_ref().to_path_buf();
        let data_root = StorageConfig::data_root(Some(&database_path));
        Self {
            data_root,
            database_path,
        }
    }
}

pub type RecordsConstructor = Arc<
    dyn Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn RecordsStore>, StoreError>
        + Send
        + Sync,
>;
pub type GitDataConstructor = Arc<
    dyn Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn GitDataStore>, StoreError>
        + Send
        + Sync,
>;
pub type FileConstructor = Arc<
    dyn Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn FileStore>, StoreError>
        + Send
        + Sync,
>;
pub type RelationshipConstructor = Arc<
    dyn Fn(
            &RoleBackendConfig,
            &StorageOpenContext,
        ) -> Result<Box<dyn RelationshipStore>, StoreError>
        + Send
        + Sync,
>;
pub type SearchConstructor = Arc<
    dyn Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn SearchStore>, StoreError>
        + Send
        + Sync,
>;
pub type SecretConstructor = Arc<
    dyn Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn SecretStore>, StoreError>
        + Send
        + Sync,
>;

#[derive(Clone)]
enum BackendConstructor {
    Records(RecordsConstructor),
    GitData(GitDataConstructor),
    Files(FileConstructor),
    Relationships(RelationshipConstructor),
    Search(SearchConstructor),
    Secrets(SecretConstructor),
}

#[derive(Clone)]
struct RegisteredBackend {
    descriptor: BackendDescriptor,
    locality: BackendLocality,
    constructor: Option<BackendConstructor>,
}

/// Runtime registry of storage backend descriptors and adapter constructors.
#[derive(Clone)]
pub struct BackendRegistry {
    entries: Vec<RegisteredBackend>,
}

impl Default for BackendRegistry {
    fn default() -> Self {
        Self::local_defaults()
    }
}

impl BackendRegistry {
    /// Create an empty registry with no backends registered.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Create a registry pre-populated with the six built-in local backends and constructors.
    pub fn local_defaults() -> Self {
        let mut registry = Self::new();
        registry
            .register_records(
                SqliteStore::descriptor(),
                BackendLocality::Local,
                |cfg, ctx| {
                    let path = cfg.params.path.as_deref().unwrap_or(&ctx.database_path);
                    Ok(Box::new(SqliteStore::open(path)?))
                },
            )
            .expect("built-in records descriptor matches role");
        registry
            .register_git_data(
                BareGitDataStore::descriptor(),
                BackendLocality::Local,
                |cfg, ctx| {
                    let path = cfg
                        .params
                        .path
                        .clone()
                        .unwrap_or_else(|| ctx.data_root.join("git"));
                    Ok(Box::new(BareGitDataStore::open(path)?))
                },
            )
            .expect("built-in git_data descriptor matches role");
        registry
            .register_files(
                FilesystemFileStore::descriptor(),
                BackendLocality::Local,
                |cfg, ctx| {
                    let path = cfg
                        .params
                        .path
                        .clone()
                        .unwrap_or_else(|| ctx.data_root.join("files"));
                    Ok(Box::new(FilesystemFileStore::open(path)?))
                },
            )
            .expect("built-in files descriptor matches role");
        registry
            .register_relationships(
                SqliteRelationshipStore::descriptor(),
                BackendLocality::Local,
                |cfg, ctx| {
                    let path = cfg
                        .params
                        .path
                        .clone()
                        .unwrap_or_else(|| ctx.data_root.join("indexes.db"));
                    Ok(Box::new(SqliteRelationshipStore::open(path)?))
                },
            )
            .expect("built-in relationships descriptor matches role");
        registry
            .register_search(
                SqliteSearchStore::descriptor(),
                BackendLocality::Local,
                |cfg, ctx| {
                    let path = cfg
                        .params
                        .path
                        .clone()
                        .unwrap_or_else(|| ctx.data_root.join("indexes.db"));
                    Ok(Box::new(SqliteSearchStore::open(path)?))
                },
            )
            .expect("built-in search descriptor matches role");
        registry
            .register_secrets(
                SYSTEM_SECRET_BACKEND,
                BackendLocality::Local,
                |_cfg, _ctx| Ok(Box::new(SystemCredentialStore::open()?)),
            )
            .expect("built-in secrets descriptor matches role");
        registry
    }

    fn upsert(&mut self, entry: RegisteredBackend) {
        if let Some(existing) = self.entries.iter_mut().find(|item| {
            item.descriptor.role == entry.descriptor.role
                && item.descriptor.name == entry.descriptor.name
        }) {
            *existing = entry;
        } else {
            self.entries.push(entry);
        }
    }

    fn find(&self, role: StorageRole, name: &str) -> Option<&RegisteredBackend> {
        self.entries
            .iter()
            .find(|item| item.descriptor.role == role && item.descriptor.name == name)
    }

    /// Register a backend descriptor without a runtime constructor.
    pub fn register_descriptor(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
    ) -> &mut Self {
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: None,
        });
        self
    }

    pub fn register_records<F>(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
        constructor: F,
    ) -> Result<&mut Self, StoreError>
    where
        F: Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn RecordsStore>, StoreError>
            + Send
            + Sync
            + 'static,
    {
        require_role(descriptor, StorageRole::Records)?;
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: Some(BackendConstructor::Records(Arc::new(constructor))),
        });
        Ok(self)
    }

    pub fn register_git_data<F>(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
        constructor: F,
    ) -> Result<&mut Self, StoreError>
    where
        F: Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn GitDataStore>, StoreError>
            + Send
            + Sync
            + 'static,
    {
        require_role(descriptor, StorageRole::GitData)?;
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: Some(BackendConstructor::GitData(Arc::new(constructor))),
        });
        Ok(self)
    }

    pub fn register_files<F>(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
        constructor: F,
    ) -> Result<&mut Self, StoreError>
    where
        F: Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn FileStore>, StoreError>
            + Send
            + Sync
            + 'static,
    {
        require_role(descriptor, StorageRole::Files)?;
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: Some(BackendConstructor::Files(Arc::new(constructor))),
        });
        Ok(self)
    }

    pub fn register_relationships<F>(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
        constructor: F,
    ) -> Result<&mut Self, StoreError>
    where
        F: Fn(
                &RoleBackendConfig,
                &StorageOpenContext,
            ) -> Result<Box<dyn RelationshipStore>, StoreError>
            + Send
            + Sync
            + 'static,
    {
        require_role(descriptor, StorageRole::Relationships)?;
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: Some(BackendConstructor::Relationships(Arc::new(constructor))),
        });
        Ok(self)
    }

    pub fn register_search<F>(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
        constructor: F,
    ) -> Result<&mut Self, StoreError>
    where
        F: Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn SearchStore>, StoreError>
            + Send
            + Sync
            + 'static,
    {
        require_role(descriptor, StorageRole::Search)?;
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: Some(BackendConstructor::Search(Arc::new(constructor))),
        });
        Ok(self)
    }

    pub fn register_secrets<F>(
        &mut self,
        descriptor: BackendDescriptor,
        locality: BackendLocality,
        constructor: F,
    ) -> Result<&mut Self, StoreError>
    where
        F: Fn(&RoleBackendConfig, &StorageOpenContext) -> Result<Box<dyn SecretStore>, StoreError>
            + Send
            + Sync
            + 'static,
    {
        require_role(descriptor, StorageRole::Secrets)?;
        self.upsert(RegisteredBackend {
            descriptor,
            locality,
            constructor: Some(BackendConstructor::Secrets(Arc::new(constructor))),
        });
        Ok(self)
    }

    pub fn descriptor(&self, role: StorageRole, name: &str) -> Option<BackendDescriptor> {
        self.find(role, name).map(|entry| entry.descriptor)
    }

    pub fn locality(&self, role: StorageRole, name: &str) -> Option<BackendLocality> {
        self.find(role, name).map(|entry| entry.locality)
    }

    pub fn descriptors(&self) -> Vec<BackendDescriptor> {
        self.entries.iter().map(|entry| entry.descriptor).collect()
    }

    /// Validate every role in `config` against registered descriptors, required guarantees,
    /// parameter constraints, and R18.5 remote-backend consent.
    pub fn validate_config(&self, config: &StorageConfig) -> Result<(), StoreError> {
        for role in StorageRole::ALL {
            self.validate_role(role, config.role_config(role))?;
        }
        Ok(())
    }

    fn validate_role(
        &self,
        role: StorageRole,
        role_cfg: &RoleBackendConfig,
    ) -> Result<&RegisteredBackend, StoreError> {
        role_cfg.validate_fields(role)?;
        let entry =
            self.find(role, &role_cfg.backend)
                .ok_or_else(|| StoreError::UnknownBackend {
                    role,
                    backend: role_cfg.backend.clone(),
                })?;
        entry.descriptor.validate()?;
        role_cfg.validate_locality(role, entry.locality)?;
        Ok(entry)
    }

    pub fn role_statuses(&self, config: &StorageConfig) -> Vec<RoleStatus> {
        StorageRole::ALL
            .into_iter()
            .map(|role| {
                let backend = &config.role_config(role).backend;
                RoleStatus {
                    role,
                    backend: backend.clone(),
                    authoritative: role.authoritative(),
                    guarantees: self
                        .descriptor(role, backend)
                        .map_or(&[], |descriptor| descriptor.guarantees),
                }
            })
            .collect()
    }
}

/// Constructed set of all six storage role adapters.
pub struct StorageAdapters {
    pub records: Box<dyn RecordsStore>,
    pub git_data: Box<dyn GitDataStore>,
    pub files: Box<dyn FileStore>,
    pub relationships: Box<dyn RelationshipStore>,
    pub search: Box<dyn SearchStore>,
    pub secrets: Box<dyn SecretStore>,
}

/// Validates [`StorageConfig`] against a [`BackendRegistry`] and constructs role adapters.
#[derive(Clone)]
pub struct StorageFactory {
    registry: BackendRegistry,
}

impl Default for StorageFactory {
    fn default() -> Self {
        Self::local_defaults()
    }
}

impl StorageFactory {
    pub fn new(registry: BackendRegistry) -> Self {
        Self { registry }
    }

    pub fn local_defaults() -> Self {
        Self::new(BackendRegistry::local_defaults())
    }

    pub fn registry(&self) -> &BackendRegistry {
        &self.registry
    }

    pub fn registry_mut(&mut self) -> &mut BackendRegistry {
        &mut self.registry
    }

    pub fn validate(&self, config: &StorageConfig) -> Result<(), StoreError> {
        self.registry.validate_config(config)
    }

    pub fn role_statuses(&self, config: &StorageConfig) -> Vec<RoleStatus> {
        self.registry.role_statuses(config)
    }

    pub fn open_records(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<Box<dyn RecordsStore>, StoreError> {
        let role_cfg = config.role_config(StorageRole::Records);
        let entry = self
            .registry
            .validate_role(StorageRole::Records, role_cfg)?;
        match &entry.constructor {
            Some(BackendConstructor::Records(ctor)) => ctor(role_cfg, ctx),
            _ => Err(missing_constructor(StorageRole::Records, &role_cfg.backend)),
        }
    }

    pub fn open_git_data(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<Box<dyn GitDataStore>, StoreError> {
        let role_cfg = config.role_config(StorageRole::GitData);
        let entry = self
            .registry
            .validate_role(StorageRole::GitData, role_cfg)?;
        match &entry.constructor {
            Some(BackendConstructor::GitData(ctor)) => ctor(role_cfg, ctx),
            _ => Err(missing_constructor(StorageRole::GitData, &role_cfg.backend)),
        }
    }

    pub fn open_files(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<Box<dyn FileStore>, StoreError> {
        let role_cfg = config.role_config(StorageRole::Files);
        let entry = self.registry.validate_role(StorageRole::Files, role_cfg)?;
        match &entry.constructor {
            Some(BackendConstructor::Files(ctor)) => ctor(role_cfg, ctx),
            _ => Err(missing_constructor(StorageRole::Files, &role_cfg.backend)),
        }
    }

    pub fn open_relationships(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<Box<dyn RelationshipStore>, StoreError> {
        let role_cfg = config.role_config(StorageRole::Relationships);
        let entry = self
            .registry
            .validate_role(StorageRole::Relationships, role_cfg)?;
        match &entry.constructor {
            Some(BackendConstructor::Relationships(ctor)) => ctor(role_cfg, ctx),
            _ => Err(missing_constructor(
                StorageRole::Relationships,
                &role_cfg.backend,
            )),
        }
    }

    pub fn open_search(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<Box<dyn SearchStore>, StoreError> {
        let role_cfg = config.role_config(StorageRole::Search);
        let entry = self.registry.validate_role(StorageRole::Search, role_cfg)?;
        match &entry.constructor {
            Some(BackendConstructor::Search(ctor)) => ctor(role_cfg, ctx),
            _ => Err(missing_constructor(StorageRole::Search, &role_cfg.backend)),
        }
    }

    pub fn open_secrets(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<Box<dyn SecretStore>, StoreError> {
        let role_cfg = config.role_config(StorageRole::Secrets);
        let entry = self
            .registry
            .validate_role(StorageRole::Secrets, role_cfg)?;
        match &entry.constructor {
            Some(BackendConstructor::Secrets(ctor)) => ctor(role_cfg, ctx),
            _ => Err(missing_constructor(StorageRole::Secrets, &role_cfg.backend)),
        }
    }

    /// Validate the full configuration and construct all six role adapters.
    pub fn open_all(
        &self,
        config: &StorageConfig,
        ctx: &StorageOpenContext,
    ) -> Result<StorageAdapters, StoreError> {
        self.validate(config)?;
        Ok(StorageAdapters {
            records: self.open_records(config, ctx)?,
            git_data: self.open_git_data(config, ctx)?,
            files: self.open_files(config, ctx)?,
            relationships: self.open_relationships(config, ctx)?,
            search: self.open_search(config, ctx)?,
            secrets: self.open_secrets(config, ctx)?,
        })
    }
}

struct SystemCredentialStore;

impl SystemCredentialStore {
    fn open() -> Result<Self, StoreError> {
        SYSTEM_SECRET_BACKEND.validate()?;
        Ok(Self)
    }
}

impl SecretStore for SystemCredentialStore {
    fn store_secret(&self, _key: &str, _secret: &str) -> Result<(), StoreError> {
        Err(StoreError::Backend {
            backend: SYSTEM_SECRET_BACKEND.name.into(),
            message: "system credential store requires a platform secret adapter".into(),
        })
    }

    fn load_secret(&self, _key: &str) -> Result<Option<String>, StoreError> {
        Err(StoreError::Backend {
            backend: SYSTEM_SECRET_BACKEND.name.into(),
            message: "system credential store requires a platform secret adapter".into(),
        })
    }

    fn delete_secret(&self, _key: &str) -> Result<(), StoreError> {
        Err(StoreError::Backend {
            backend: SYSTEM_SECRET_BACKEND.name.into(),
            message: "system credential store requires a platform secret adapter".into(),
        })
    }
}

fn require_role(descriptor: BackendDescriptor, expected: StorageRole) -> Result<(), StoreError> {
    if descriptor.role != expected {
        return Err(StoreError::InvalidInput(format!(
            "backend descriptor {} has role {}, expected {expected}",
            descriptor.name, descriptor.role
        )));
    }
    Ok(())
}

fn missing_constructor(role: StorageRole, backend: &str) -> StoreError {
    StoreError::Backend {
        backend: backend.into(),
        message: format!("no runtime constructor registered for storage role {role}"),
    }
}

fn parse_non_empty_string(
    role: StorageRole,
    field: &str,
    value: &Value,
) -> Result<String, StoreError> {
    let text = value.as_str().ok_or_else(|| {
        StoreError::InvalidInput(format!(
            "storage role {role} field {field} must be a string"
        ))
    })?;
    if text.trim().is_empty() {
        return Err(StoreError::InvalidInput(format!(
            "storage role {role} field {field} must not be empty"
        )));
    }
    Ok(text.to_owned())
}

fn parse_bool(role: StorageRole, field: &str, value: &Value) -> Result<bool, StoreError> {
    value.as_bool().ok_or_else(|| {
        StoreError::InvalidInput(format!(
            "storage role {role} field {field} must be a boolean"
        ))
    })
}

fn redact_uri_credentials(uri: &str) -> String {
    let Some(scheme_end) = uri.find("://") else {
        return forge_core::packet::redact_secrets(uri);
    };
    let after_scheme = scheme_end + 3;
    let rest = &uri[after_scheme..];
    let authority_end = rest
        .find(['/', '?', '#'])
        .map_or(uri.len(), |offset| after_scheme + offset);
    let authority = &uri[after_scheme..authority_end];
    let Some(at_pos) = authority.rfind('@') else {
        return forge_core::packet::redact_secrets(uri);
    };
    let userinfo = &authority[..at_pos];
    let host_part = &authority[at_pos + 1..];
    let redacted_userinfo = match userinfo.split_once(':') {
        Some((user, _)) => format!("{user}:[REDACTED]"),
        None => "[REDACTED]".to_owned(),
    };
    let rebuilt = format!(
        "{}{}{}{}{}",
        &uri[..after_scheme],
        redacted_userinfo,
        "@",
        host_part,
        &uri[authority_end..]
    );
    forge_core::packet::redact_secrets(&rebuilt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::roles::FileDigest;
    use std::sync::Mutex;

    #[test]
    fn configuration_checks_backend_declarations_not_role_requirements() {
        let mut config = StorageConfig::local_defaults();
        config.files = RoleBackendConfig::local("candidate");
        let mut registry = BackendRegistry::local_defaults();
        registry.register_descriptor(
            BackendDescriptor {
                role: StorageRole::Files,
                name: "candidate",
                guarantees: &[
                    Guarantee::ContentAddressed,
                    Guarantee::WriteOnce,
                    Guarantee::RangeReads,
                ],
            },
            BackendLocality::Local,
        );
        let error = config.validate_with_registry(&registry).unwrap_err();
        assert!(
            matches!(&error, StoreError::MissingGuarantee { role: StorageRole::Files, backend, guarantee: Guarantee::Checksums } if backend == "candidate")
        );
        assert!(error.to_string().contains("Checksums"));
    }

    #[test]
    fn parses_legacy_single_key_and_typed_parameterized_configs() {
        let legacy = StorageConfig::from_json_str(
            r#"{"records":{"backend":"sqlite"},"files":{"backend":"filesystem"}}"#,
        )
        .unwrap();
        assert_eq!(legacy, StorageConfig::local_defaults());

        let parameterized = StorageConfig::from_json_str(
            r#"{
                "records": {
                    "backend": "sqlite",
                    "uri": "https://records.example.internal/db",
                    "tls": {
                        "enabled": true,
                        "ca_cert_path": "/etc/ssl/ca.pem",
                        "verify_certificates": true
                    },
                    "remote_consent": true
                },
                "files": {
                    "backend": "filesystem",
                    "bucket": "supremal-artifacts",
                    "endpoint": "https://s3.example.internal",
                    "region": "us-west-2",
                    "prefix": "prod/",
                    "force_path_style": true,
                    "credential_ref": "obj-store-prod",
                    "remote_consent": true
                }
            }"#,
        )
        .unwrap();
        assert_eq!(
            parameterized.records.params.uri.as_deref(),
            Some("https://records.example.internal/db")
        );
        assert!(parameterized.records.remote_consent);
        let tls = parameterized.records.params.tls.as_ref().unwrap();
        assert_eq!(tls.enabled, Some(true));
        assert_eq!(tls.ca_cert_path.as_deref(), Some("/etc/ssl/ca.pem"));
        assert_eq!(tls.verify_certificates, Some(true));
        assert_eq!(
            parameterized.files.params.bucket.as_deref(),
            Some("supremal-artifacts")
        );
        assert_eq!(
            parameterized.files.params.region.as_deref(),
            Some("us-west-2")
        );
        assert_eq!(parameterized.files.params.force_path_style, Some(true));
        assert_eq!(
            parameterized.files.params.credential_ref.as_deref(),
            Some("obj-store-prod")
        );
        assert!(parameterized.files.remote_consent);

        let serialized = parameterized.to_json_value().to_string();
        assert_eq!(
            StorageConfig::from_json_str(&serialized).unwrap(),
            parameterized
        );
    }

    #[test]
    fn rejects_unknown_keys_invalid_types_and_missing_remote_consent() {
        let unknown_key = StorageConfig::from_json_str(
            r#"{"files":{"backend":"filesystem","unknown_opt":"value"}}"#,
        )
        .unwrap_err();
        assert!(matches!(unknown_key, StoreError::InvalidInput(_)));
        assert!(unknown_key.to_string().contains("files"));
        assert!(unknown_key.to_string().contains("unknown_opt"));

        let unknown_tls_key = StorageConfig::from_json_str(
            r#"{"files":{"backend":"filesystem","tls":{"typo_flag":true},"remote_consent":true}}"#,
        )
        .unwrap_err();
        assert!(matches!(unknown_tls_key, StoreError::InvalidInput(_)));
        assert!(unknown_tls_key.to_string().contains("typo_flag"));

        let bad_type = StorageConfig::from_json_str(
            r#"{"files":{"backend":"filesystem","force_path_style":"yes","remote_consent":true}}"#,
        )
        .unwrap_err();
        assert!(matches!(bad_type, StoreError::InvalidInput(_)));
        assert!(bad_type.to_string().contains("force_path_style"));

        let missing_consent = StorageConfig::from_json_str(
            r#"{"files":{"backend":"filesystem","bucket":"supremal-artifacts"}}"#,
        )
        .unwrap_err();
        assert!(matches!(missing_consent, StoreError::InvalidInput(_)));
        assert!(missing_consent.to_string().contains("R18.5"));
        assert!(missing_consent.to_string().contains("remote_consent"));
    }

    #[test]
    fn to_json_value_and_debug_redact_credentials() {
        let pass = format!("{}-{}", "pass", "918273");
        let tok = format!("{}-{}", "tok", "445566");
        let key_id = format!("{}-{}", "keyid", "102030");
        let key_val = format!("{}-{}", "key", "778899");
        let json_input = format!(
            r#"{{
                "records": {{
                    "backend": "sqlite",
                    "uri": "postgres://operator:{pass}@db.example.internal:5432/supremal",
                    "password": "{pass}",
                    "token": "{tok}",
                    "access_key_id": "{key_id}",
                    "secret_access_key": "{key_val}",
                    "credential_ref": "db-primary",
                    "remote_consent": true
                }}
            }}"#
        );
        let config = StorageConfig::from_json_str(&json_input).unwrap();
        let rendered = config.to_json_value().to_string();
        assert!(!rendered.contains(&pass));
        assert!(!rendered.contains(&tok));
        assert!(!rendered.contains(&key_val));
        assert!(!rendered.contains(&key_id));
        assert!(
            rendered.contains("postgres://operator:[REDACTED]@db.example.internal:5432/supremal")
        );
        assert!(rendered.contains("db-primary"));

        let debug = format!("{config:?}");
        assert!(!debug.contains(&pass));
        assert!(!debug.contains(&tok));
        assert!(!debug.contains(&key_val));
    }

    struct MemoryFileStore(Mutex<Vec<(String, Vec<u8>)>>);

    impl FileStore for MemoryFileStore {
        fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError> {
            let digest: FileDigest = crate::sha256_hex(bytes).parse()?;
            let mut guard = self.0.lock().unwrap();
            if !guard.iter().any(|(d, _)| d == digest.as_str()) {
                guard.push((digest.as_str().to_owned(), bytes.to_vec()));
            }
            Ok(digest)
        }

        fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError> {
            let guard = self.0.lock().unwrap();
            guard
                .iter()
                .find(|(d, _)| d == digest.as_str())
                .map(|(_, b)| b.clone())
                .ok_or_else(|| StoreError::InvalidInput("missing digest".into()))
        }

        fn read_range(
            &self,
            digest: &FileDigest,
            offset: u64,
            len: u64,
        ) -> Result<Vec<u8>, StoreError> {
            let data = self.get(digest)?;
            let start = (offset as usize).min(data.len());
            let end = start.saturating_add(len as usize).min(data.len());
            Ok(data[start..end].to_vec())
        }

        fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError> {
            self.exists(digest)
        }

        fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError> {
            let guard = self.0.lock().unwrap();
            Ok(guard.iter().any(|(d, _)| d == digest.as_str()))
        }
    }

    #[test]
    fn registry_and_factory_enforce_remote_consent_and_build_custom_adapter() {
        let mut registry = BackendRegistry::local_defaults();
        let remote_desc = BackendDescriptor {
            role: StorageRole::Files,
            name: "s3-test",
            guarantees: FilesystemFileStore::declared_guarantees(),
        };
        registry
            .register_files(remote_desc, BackendLocality::Remote, |_cfg, _ctx| {
                Ok(Box::new(MemoryFileStore(Mutex::new(Vec::new()))))
            })
            .unwrap();

        let without_consent = StorageConfig::from_json_str_with_registry(
            r#"{"files":{"backend":"s3-test"}}"#,
            &registry,
        )
        .unwrap_err();
        assert!(matches!(without_consent, StoreError::InvalidInput(_)));
        assert!(without_consent.to_string().contains("R18.5"));

        let with_consent = StorageConfig::from_json_str_with_registry(
            r#"{"files":{"backend":"s3-test","bucket":"test-bucket","remote_consent":true}}"#,
            &registry,
        )
        .unwrap();
        let statuses = with_consent.role_statuses_with_registry(&registry);
        let files_status = statuses
            .iter()
            .find(|s| s.role == StorageRole::Files)
            .unwrap();
        assert_eq!(files_status.backend, "s3-test");
        assert_eq!(
            files_status.guarantees,
            StorageRole::Files.required_guarantees()
        );

        let factory = StorageFactory::new(registry);
        let root = std::env::temp_dir().join(format!("sup-factory-unit-{}", std::process::id()));
        let ctx = StorageOpenContext::from_data_root(&root);
        let files = factory.open_files(&with_consent, &ctx).unwrap();
        let digest = files.put_once(b"hello-factory").unwrap();
        assert_eq!(files.get(&digest).unwrap(), b"hello-factory");

        // Mutating consent to false after parsing must still be rejected at construction time.
        let mut revoked = with_consent;
        revoked.files.remote_consent = false;
        assert!(matches!(
            factory.open_files(&revoked, &ctx),
            Err(StoreError::InvalidInput(_))
        ));
    }
}
