use std::fmt;

use crate::{
    DerivedRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, RecordKind,
    StoreError, ViewMeta,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRole {
    Records,
    GitData,
    Files,
    Relationships,
    Search,
    Secrets,
}

impl StorageRole {
    pub const ALL: [Self; 6] = [
        Self::Records,
        Self::GitData,
        Self::Files,
        Self::Relationships,
        Self::Search,
        Self::Secrets,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Records => "records",
            Self::GitData => "git_data",
            Self::Files => "files",
            Self::Relationships => "relationships",
            Self::Search => "search",
            Self::Secrets => "secrets",
        }
    }

    pub const fn authoritative(self) -> bool {
        !matches!(self, Self::Relationships | Self::Search)
    }

    pub const fn required_guarantees(self) -> &'static [Guarantee] {
        use Guarantee::*;
        match self {
            Self::Records => &[
                AtomicMultiRecordCommit,
                CompareAndSet,
                UniqueKeys,
                ReadYourOwnWrites,
                OrderedAppend,
            ],
            Self::GitData => &[ObjectsDurableBeforeRefs, AtomicRefUpdatesWithExpectedValues],
            Self::Files => &[ContentAddressed, WriteOnce, RangeReads, Checksums],
            Self::Relationships | Self::Search => &[RepeatableUpsert, TaggedWithSourceRevision],
            Self::Secrets => &[OsProtected],
        }
    }
}

impl fmt::Display for StorageRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guarantee {
    AtomicMultiRecordCommit,
    CompareAndSet,
    UniqueKeys,
    ReadYourOwnWrites,
    OrderedAppend,
    ObjectsDurableBeforeRefs,
    AtomicRefUpdatesWithExpectedValues,
    ContentAddressed,
    WriteOnce,
    RangeReads,
    Checksums,
    RepeatableUpsert,
    TaggedWithSourceRevision,
    OsProtected,
}

impl fmt::Display for Guarantee {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendDescriptor {
    pub role: StorageRole,
    pub name: &'static str,
    pub guarantees: &'static [Guarantee],
}

impl BackendDescriptor {
    pub fn validate(self) -> Result<(), StoreError> {
        validate_backend(self.role, self.name, self.guarantees)
    }
}

pub fn validate_backend(
    role: StorageRole,
    backend_name: &str,
    declared_guarantees: &[Guarantee],
) -> Result<(), StoreError> {
    for &guarantee in role.required_guarantees() {
        if !declared_guarantees.contains(&guarantee) {
            return Err(StoreError::MissingGuarantee {
                role,
                backend: backend_name.into(),
                guarantee,
            });
        }
    }
    Ok(())
}

pub trait RecordsStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError>;
    fn append_observations(
        &mut self,
        inputs: &[ObservationInput],
    ) -> Result<Vec<Option<i64>>, StoreError> {
        inputs
            .iter()
            .map(|input| self.append_observation(input))
            .collect()
    }
    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError>;
    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError>;
    fn upsert_views(&mut self, records: &[DerivedRecord]) -> Result<(), StoreError> {
        for record in records {
            self.upsert_view(record)?;
        }
        Ok(())
    }
    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError>;
    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError>;
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError>;
    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError>;
    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitObjectKind {
    Blob,
    Tree,
    Commit,
    Tag,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitObject {
    pub kind: GitObjectKind,
    pub bytes: Vec<u8>,
}

pub trait GitDataStore {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError>;
    fn read_object(&self, id: &str) -> Result<GitObject, StoreError>;
    fn read_ref(&self, name: &str) -> Result<Option<String>, StoreError>;
    fn update_ref_if_expected(
        &self,
        name: &str,
        expected: Option<&str>,
        id: &str,
    ) -> Result<(), StoreError>;
    fn list_refs(&self) -> Result<Vec<(String, String)>, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDigest(String);

impl FileDigest {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::str::FromStr for FileDigest {
    type Err = StoreError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            Ok(Self(value.into()))
        } else {
            Err(StoreError::InvalidInput(
                "expected a lowercase SHA-256 digest".into(),
            ))
        }
    }
}

pub trait FileStore {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError>;
    /// Return content only after its checksum matches the requested digest.
    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError>;
    /// Verify the whole object before returning any bytes from the requested range.
    fn read_range(&self, digest: &FileDigest, offset: u64, len: u64)
    -> Result<Vec<u8>, StoreError>;
    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError>;
    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelationshipEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
    pub source_revision: u64,
}

pub trait RelationshipStore {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError>;
    fn upsert_edges(&mut self, edges: &[RelationshipEdge]) -> Result<(), StoreError> {
        for edge in edges {
            self.upsert_edge(edge)?;
        }
        Ok(())
    }
    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError>;
    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError>;
    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError>;
    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchDocument {
    pub id: String,
    pub text: String,
    pub source_revision: u64,
}

pub trait SearchStore {
    fn upsert_document(&mut self, doc: &SearchDocument) -> Result<(), StoreError>;
    fn upsert_documents(&mut self, docs: &[SearchDocument]) -> Result<(), StoreError> {
        for doc in docs {
            self.upsert_document(doc)?;
        }
        Ok(())
    }
    fn search_terms(&self, terms: &[&str], limit: u32) -> Result<Vec<SearchDocument>, StoreError>;
    fn delete_document(&mut self, id: &str) -> Result<(), StoreError>;
    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError>;
}

pub const SYSTEM_SECRET_BACKEND: BackendDescriptor = BackendDescriptor {
    role: StorageRole::Secrets,
    name: "system-credential-store",
    guarantees: &[Guarantee::OsProtected],
};

pub trait SecretStore {
    fn store_secret(&self, key: &str, secret: &str) -> Result<(), StoreError>;
    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError>;
    fn delete_secret(&self, key: &str) -> Result<(), StoreError>;
}
