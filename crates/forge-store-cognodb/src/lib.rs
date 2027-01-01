//! Optional CognoDB `RelationshipStore` adapter for Supremal.
//!
//! CognoDB is strictly a disposable, rebuildable relationship index (R12.5):
//! it never holds authoritative data and can be dropped and rebuilt from the
//! authoritative records store at any time. Encapsulates `tokio` and `rustls`
//! Bolt connectivity behind the synchronous
//! [`forge_store::roles::RelationshipStore`] trait.

mod bolt;
mod bridge;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};

use forge_store::StoreError;
use forge_store::roles::{
    BackendDescriptor, Guarantee, RelationshipEdge, RelationshipStore, StorageRole,
};
use serde_json::{Map, Value, json};

use crate::bridge::SyncBridge;

const BACKEND_NAME: &str = "cognodb";

/// Configuration for [`CognoDbRelationshipStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CognoDbConfig {
    pub uri: String,
    pub database: String,
    pub connect_timeout_ms: u64,
    /// Optional local disposable index path for deterministic offline conformance tests.
    pub local_index_path: Option<PathBuf>,
}

impl CognoDbConfig {
    pub fn remote(uri: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            database: database.into(),
            connect_timeout_ms: 5_000,
            local_index_path: None,
        }
    }

    pub fn local_disposable(path: impl AsRef<Path>) -> Self {
        Self {
            uri: "bolt://127.0.0.1:7687".into(),
            database: "supremal".into(),
            connect_timeout_ms: 5_000,
            local_index_path: Some(path.as_ref().to_path_buf()),
        }
    }

    pub fn from_storage_params(params: &Map<String, Value>) -> Result<Self, StoreError> {
        let local_index_path = params
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .unwrap_or(if local_index_path.is_some() {
                "bolt://127.0.0.1:7687"
            } else {
                ""
            })
            .to_owned();
        let database = params
            .get("database")
            .and_then(Value::as_str)
            .unwrap_or("supremal")
            .to_owned();
        let connect_timeout_ms = params
            .get("connect_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(5_000);
        let config = Self {
            uri,
            database,
            connect_timeout_ms,
            local_index_path,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.database.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "cognodb database must not be empty".into(),
            ));
        }
        bolt::parse_bolt_uri(&self.uri)?;
        Ok(())
    }
}

type EdgeKey = (String, String, String);

/// CognoDB implementation of [`RelationshipStore`] (strictly rebuildable, never authoritative).
pub struct CognoDbRelationshipStore {
    bridge: SyncBridge,
    local_path: Option<PathBuf>,
    negotiated_bolt_version: Option<(u8, u8)>,
    edges: BTreeMap<EdgeKey, u64>,
}

impl CognoDbRelationshipStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::RepeatableUpsert,
            Guarantee::TaggedWithSourceRevision,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Relationships,
            name: BACKEND_NAME,
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(config: CognoDbConfig) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        assert!(
            !Self::descriptor().role.authoritative(),
            "CognoDB must never be admitted as an authoritative role"
        );
        config.validate()?;
        let bridge = SyncBridge::new(BACKEND_NAME)?;

        if let Some(path) = config.local_index_path {
            let edges = bridge.block_on(async { load_local_edges(&path) })?;
            return Ok(Self {
                bridge,
                local_path: Some(path),
                negotiated_bolt_version: None,
                edges,
            });
        }

        let endpoint = bolt::parse_bolt_uri(&config.uri)?;
        let version = bridge.block_on(bolt::handshake(&endpoint, config.connect_timeout_ms))?;
        Ok(Self {
            bridge,
            local_path: None,
            negotiated_bolt_version: Some(version),
            edges: BTreeMap::new(),
        })
    }

    pub const fn negotiated_bolt_version(&self) -> Option<(u8, u8)> {
        self.negotiated_bolt_version
    }

    /// Drop the entire disposable relationship index (R12.5) without affecting
    /// authoritative records, ready to be rebuilt from source revisions.
    pub fn drop_disposable_index(&mut self) -> Result<(), StoreError> {
        self.edges.clear();
        if let Some(path) = &self.local_path
            && path.exists()
        {
            fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Rebuild the disposable index from an authoritative stream of edges.
    pub fn rebuild_from_edges(&mut self, edges: &[RelationshipEdge]) -> Result<(), StoreError> {
        self.drop_disposable_index()?;
        for edge in edges {
            self.upsert_edge(edge)?;
        }
        Ok(())
    }

    fn persist_local(&self) -> Result<(), StoreError> {
        let Some(path) = &self.local_path else {
            return Ok(());
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let rows: Vec<Value> = self
            .edges
            .iter()
            .map(|((from, to, kind), rev)| {
                json!({
                    "from": from,
                    "to": to,
                    "kind": kind,
                    "source_revision": rev.to_string(),
                })
            })
            .collect();
        let tmp = path.with_file_name(format!(".cognodb.tmp.{}", std::process::id()));
        {
            let mut file = File::create(&tmp)?;
            serde_json::to_writer(&mut file, &Value::Array(rows)).map_err(cogno_err)?;
            file.sync_all()?;
        }
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

impl RelationshipStore for CognoDbRelationshipStore {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError> {
        let key = (edge.from.clone(), edge.to.clone(), edge.kind.clone());
        let rev = edge.source_revision;
        self.edges.insert(key, rev);
        self.bridge.block_on(async { self.persist_local() })
    }

    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.bridge.block_on(async {
            Ok(self
                .edges
                .iter()
                .filter(|((from, _, _), _)| from == id)
                .map(|((from, to, kind), &source_revision)| RelationshipEdge {
                    from: from.clone(),
                    to: to.clone(),
                    kind: kind.clone(),
                    source_revision,
                })
                .collect())
        })
    }

    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.bridge.block_on(async {
            Ok(self
                .edges
                .iter()
                .filter(|((_, to, _), _)| to == id)
                .map(|((from, to, kind), &source_revision)| RelationshipEdge {
                    from: from.clone(),
                    to: to.clone(),
                    kind: kind.clone(),
                    source_revision,
                })
                .collect())
        })
    }

    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError> {
        self.edges.retain(|_, &mut rev| rev != revision);
        self.bridge.block_on(async { self.persist_local() })
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        self.bridge
            .block_on(async { Ok(self.edges.values().copied().max()) })
    }
}

fn load_local_edges(path: &Path) -> Result<BTreeMap<EdgeKey, u64>, StoreError> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    let raw = fs::read_to_string(path)?;
    let arr: Vec<Value> = serde_json::from_str(&raw).map_err(cogno_err)?;
    let mut map = BTreeMap::new();
    for item in arr {
        let from = item["from"].as_str().unwrap_or_default().to_owned();
        let to = item["to"].as_str().unwrap_or_default().to_owned();
        let kind = item["kind"].as_str().unwrap_or_default().to_owned();
        let rev = item["source_revision"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or_default();
        map.insert((from, to, kind), rev);
    }
    Ok(map)
}

fn cogno_err(err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend {
        backend: BACKEND_NAME.into(),
        message: err.to_string(),
    }
}
