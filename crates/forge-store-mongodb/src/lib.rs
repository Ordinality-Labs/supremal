//! Optional MongoDB `RecordsStore` adapter for Supremal.
//!
//! Encapsulates `tokio` and the `mongodb` driver (with `rustls-tls`) behind the
//! synchronous [`forge_store::roles::RecordsStore`] trait. Enforces replica-set
//! topology, majority write concern, multi-document transactions, unique keys,
//! and content-addressed blob offloading for payloads exceeding 16 MiB.

mod bridge;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use forge_store::roles::{BackendDescriptor, Guarantee, RecordsStore, StorageRole};
use forge_store::{
    DerivedRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, RecordKind,
    StoreError, ViewMeta, sha256_hex,
};
use mongodb::bson::{Document, doc};
use mongodb::options::{
    ClientOptions, IndexOptions, ReadConcern, TransactionOptions, WriteConcern,
};
use mongodb::{Client, Database, IndexModel};
use serde_json::{Map, Value, json};

use crate::bridge::SyncBridge;

/// MongoDB BSON document size limit (16 MiB). Payloads larger than this
/// threshold are written once under their SHA-256 digest and referenced by hash.
pub const MAX_INLINE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

const BACKEND_NAME: &str = "mongodb";
const BLOB_REF_PREFIX: &str = "__supremal_blob_sha256__:";

/// Write lifecycle checkpoint used by conformance fault-injection fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteBoundary {
    Prepared,
    Durable,
}

/// Configuration for [`MongoRecordsStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MongoConfig {
    pub uri: String,
    pub database: String,
    pub collection_prefix: String,
    pub replica_set: Option<String>,
    pub max_inline_bytes: usize,
    /// Optional local durable replica-set store path for deterministic offline
    /// conformance and migration tests without an external MongoDB daemon.
    pub local_store_path: Option<PathBuf>,
}

impl MongoConfig {
    pub fn remote(uri: impl Into<String>, database: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            database: database.into(),
            collection_prefix: "supremal_".into(),
            replica_set: None,
            max_inline_bytes: MAX_INLINE_PAYLOAD_BYTES,
            local_store_path: None,
        }
    }

    pub fn local_replica_set(path: impl AsRef<Path>) -> Self {
        Self {
            uri: "mongodb://127.0.0.1:27017/?replicaSet=supremal-local".into(),
            database: "supremal".into(),
            collection_prefix: "supremal_".into(),
            replica_set: Some("supremal-local".into()),
            max_inline_bytes: MAX_INLINE_PAYLOAD_BYTES,
            local_store_path: Some(path.as_ref().to_path_buf()),
        }
    }

    pub fn from_storage_params(params: &Map<String, Value>) -> Result<Self, StoreError> {
        let local_store_path = params
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                if local_store_path.is_some() {
                    "mongodb://127.0.0.1:27017/?replicaSet=supremal-local".into()
                } else {
                    String::new()
                }
            });
        let database = params
            .get("database")
            .and_then(Value::as_str)
            .unwrap_or("supremal")
            .to_owned();
        let collection_prefix = params
            .get("collection_prefix")
            .and_then(Value::as_str)
            .unwrap_or("supremal_")
            .to_owned();
        let replica_set = params
            .get("replica_set")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let max_inline_bytes = params
            .get("max_inline_bytes")
            .and_then(Value::as_u64)
            .map(|n| usize::try_from(n).unwrap_or(MAX_INLINE_PAYLOAD_BYTES))
            .unwrap_or(MAX_INLINE_PAYLOAD_BYTES);

        let config = Self {
            uri,
            database,
            collection_prefix,
            replica_set,
            max_inline_bytes,
            local_store_path,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.database.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "mongodb database name must not be empty".into(),
            ));
        }
        if self.max_inline_bytes == 0 {
            return Err(StoreError::InvalidInput(
                "mongodb max_inline_bytes must be greater than zero".into(),
            ));
        }
        if self.local_store_path.is_none() {
            if self.uri.trim().is_empty() {
                return Err(StoreError::InvalidInput(
                    "mongodb configuration requires either uri or local path".into(),
                ));
            }
            let has_replica_set = self
                .replica_set
                .as_deref()
                .is_some_and(|rs| !rs.trim().is_empty())
                || self.uri.contains("replicaSet=")
                || self.uri.starts_with("mongodb+srv://");
            if !has_replica_set {
                return Err(StoreError::MissingGuarantee {
                    role: StorageRole::Records,
                    backend: BACKEND_NAME.into(),
                    guarantee: Guarantee::AtomicMultiRecordCommit,
                });
            }
        }
        Ok(())
    }
}

enum MongoBackend {
    Live(LiveMongo),
    Local(LocalMongo),
}

struct LiveMongo {
    client: Client,
    db: Database,
    prefix: String,
    max_inline_bytes: usize,
}

struct LocalMongo {
    root: PathBuf,
    max_inline_bytes: usize,
    storage_full: AtomicBool,
}

/// MongoDB implementation of [`RecordsStore`].
pub struct MongoRecordsStore {
    bridge: SyncBridge,
    backend: MongoBackend,
}

impl MongoRecordsStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        use Guarantee::*;
        &[
            AtomicMultiRecordCommit,
            CompareAndSet,
            UniqueKeys,
            ReadYourOwnWrites,
            OrderedAppend,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Records,
            name: BACKEND_NAME,
            guarantees: Self::declared_guarantees(),
        }
    }

    /// Open a MongoDB records store, validating replica-set topology and majority
    /// write concern before returning.
    pub fn open(config: MongoConfig) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        config.validate()?;
        let bridge = SyncBridge::new(BACKEND_NAME)?;

        if let Some(path) = config.local_store_path {
            let local =
                bridge.block_on(async { LocalMongo::open(path, config.max_inline_bytes) })?;
            return Ok(Self {
                bridge,
                backend: MongoBackend::Local(local),
            });
        }

        let live = bridge.block_on(LiveMongo::connect(&config))?;
        Ok(Self {
            bridge,
            backend: MongoBackend::Live(live),
        })
    }

    /// Force subsequent writes on a local test store to fail with `StoreError::DiskFull`.
    pub fn set_storage_full(&self, full: bool) {
        if let MongoBackend::Local(local) = &self.backend {
            local.storage_full.store(full, Ordering::SeqCst);
        }
    }

    /// Append an observation while invoking `checkpoint` at Prepared/Durable boundaries.
    pub fn append_traced(
        &mut self,
        input: &ObservationInput,
        mut checkpoint: impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<Option<i64>, StoreError> {
        validate_observation_input(input)?;
        match &self.backend {
            MongoBackend::Local(local) => self
                .bridge
                .block_on(async { local.append_observation(input, &mut checkpoint) }),
            MongoBackend::Live(live) => {
                let seq = self.bridge.block_on(live.append_observation(input))?;
                if seq.is_some() {
                    checkpoint(WriteBoundary::Prepared)?;
                    checkpoint(WriteBoundary::Durable)?;
                }
                Ok(seq)
            }
        }
    }

    /// Atomically commit derived records if `view_meta` matches `expected`, invoking
    /// `checkpoint` at Prepared/Durable boundaries.
    pub fn commit_traced(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
        mut checkpoint: impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        if expected == Some(next) {
            return Err(StoreError::InvalidInput(
                "a derived commit must change the view revision".into(),
            ));
        }
        match &self.backend {
            MongoBackend::Local(local) => self.bridge.block_on(async {
                local.commit_derived_if_revision(expected, next, records, &mut checkpoint)
            }),
            MongoBackend::Live(live) => {
                let ok = self
                    .bridge
                    .block_on(live.commit_derived_if_revision(expected, next, records))?;
                if ok {
                    checkpoint(WriteBoundary::Prepared)?;
                    checkpoint(WriteBoundary::Durable)?;
                }
                Ok(ok)
            }
        }
    }

    /// Return the count of stored offloaded content-addressed blobs (for payloads > max_inline_bytes).
    pub fn offloaded_blob_count(&self) -> Result<usize, StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => local.offloaded_blob_count(),
            MongoBackend::Live(live) => self.bridge.block_on(live.offloaded_blob_count()),
        }
    }

    /// Import all `records/*.jsonl` tables from a versioned `supremal.export.v1` bundle.
    pub fn import_bundle_records(
        &mut self,
        bundle_dir: &Path,
    ) -> Result<BTreeMap<String, usize>, StoreError> {
        let records_dir = bundle_dir.join("records");
        if !records_dir.is_dir() {
            return Err(StoreError::InvalidInput(format!(
                "export bundle missing records directory: {}",
                records_dir.display()
            )));
        }
        let mut tables: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for entry in fs::read_dir(&records_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let file = File::open(&path)?;
            let mut rows = Vec::new();
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let value: Value = serde_json::from_str(&line).map_err(|err| {
                    StoreError::InvalidInput(format!(
                        "invalid JSON line in {}: {err}",
                        path.display()
                    ))
                })?;
                rows.push(value);
            }
            tables.insert(stem.to_owned(), rows);
        }

        match &self.backend {
            MongoBackend::Local(local) => {
                self.bridge.block_on(async { local.import_tables(&tables) })
            }
            MongoBackend::Live(live) => self.bridge.block_on(live.import_tables(&tables)),
        }
    }

    /// Export all stored tables to `records/<table>.jsonl` in deterministic order.
    pub fn export_bundle_records(
        &self,
        records_dir: &Path,
    ) -> Result<BTreeMap<String, usize>, StoreError> {
        fs::create_dir_all(records_dir)?;
        let tables = match &self.backend {
            MongoBackend::Local(local) => self.bridge.block_on(async { local.export_tables() })?,
            MongoBackend::Live(live) => self.bridge.block_on(live.export_tables())?,
        };
        let mut counts = BTreeMap::new();
        for (name, rows) in tables {
            let path = records_dir.join(format!("{name}.jsonl"));
            let mut file = File::create(&path)?;
            for row in &rows {
                serde_json::to_writer(&mut file, row).map_err(|err| StoreError::Backend {
                    backend: BACKEND_NAME.into(),
                    message: format!("failed to encode {name}.jsonl: {err}"),
                })?;
                file.write_all(b"\n")?;
            }
            file.sync_all()?;
            counts.insert(name, rows.len());
        }
        Ok(counts)
    }

    /// Return exact per-table row counts for inventory comparison during `sup storage move`.
    pub fn table_inventory(&self) -> Result<BTreeMap<String, usize>, StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => self.bridge.block_on(async { local.table_inventory() }),
            MongoBackend::Live(live) => self.bridge.block_on(live.table_inventory()),
        }
    }

    /// Snapshot the local replica-set store into `dest` for conformance restore tests.
    pub fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => local.snapshot_to(dest),
            MongoBackend::Live(_) => Err(StoreError::InvalidInput(
                "snapshot_to is only supported for local replica-set fixtures".into(),
            )),
        }
    }

    /// Restore a local replica-set store from `src` for conformance restore tests.
    pub fn restore_from(&self, src: &Path) -> Result<(), StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => local.restore_from(src),
            MongoBackend::Live(_) => Err(StoreError::InvalidInput(
                "restore_from is only supported for local replica-set fixtures".into(),
            )),
        }
    }
}

impl RecordsStore for MongoRecordsStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        self.append_traced(input, |_| Ok(()))
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => self
                .bridge
                .block_on(async { local.observations_after(after) }),
            MongoBackend::Live(live) => self.bridge.block_on(live.observations_after(after)),
        }
    }

    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => self.bridge.block_on(async { local.upsert_view(record) }),
            MongoBackend::Live(live) => self.bridge.block_on(live.upsert_view(record)),
        }
    }

    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => self.bridge.block_on(async { local.view_meta() }),
            MongoBackend::Live(live) => self.bridge.block_on(live.view_meta()),
        }
    }

    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => {
                self.bridge.block_on(async { local.get_derived(kind, id) })
            }
            MongoBackend::Live(live) => self.bridge.block_on(live.get_derived(kind, id)),
        }
    }

    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        if action.id.is_empty() || action.idempotency_key.is_empty() {
            return Err(StoreError::InvalidInput(
                "action id and idempotency_key must not be empty".into(),
            ));
        }
        match &self.backend {
            MongoBackend::Local(local) => {
                self.bridge.block_on(async { local.record_action(action) })
            }
            MongoBackend::Live(live) => self.bridge.block_on(live.record_action(action)),
        }
    }

    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        match &self.backend {
            MongoBackend::Local(local) => self
                .bridge
                .block_on(async { local.append_action_log(entry) }),
            MongoBackend::Live(live) => self.bridge.block_on(live.append_action_log(entry)),
        }
    }

    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        self.commit_traced(expected, next, records, |_| Ok(()))
    }
}

fn validate_observation_input(obs: &ObservationInput) -> Result<(), StoreError> {
    if obs.provider.is_empty()
        || obs.instance.is_empty()
        || obs.account.is_empty()
        || obs.native_id.is_empty()
        || obs.payload_digest.is_empty()
    {
        return Err(StoreError::InvalidInput(
            "observation identity fields and payload_digest must not be empty".into(),
        ));
    }
    Ok(())
}

fn mongo_err(err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend {
        backend: BACKEND_NAME.into(),
        message: err.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Live MongoDB driver implementation (rustls + replica set + majority WC)
// ---------------------------------------------------------------------------

impl LiveMongo {
    async fn connect(config: &MongoConfig) -> Result<Self, StoreError> {
        let mut options = ClientOptions::parse(&config.uri).await.map_err(mongo_err)?;
        options.write_concern = Some(WriteConcern::majority());
        options.read_concern = Some(ReadConcern::majority());
        if let Some(rs) = &config.replica_set {
            options.repl_set_name = Some(rs.clone());
        }
        let client = Client::with_options(options).map_err(mongo_err)?;
        let db = client.database(&config.database);

        // Verify replica-set topology before admitting any writes.
        let hello = db
            .run_command(doc! { "hello": 1 })
            .await
            .map_err(mongo_err)?;
        if hello.get_str("setName").is_err() {
            return Err(StoreError::MissingGuarantee {
                role: StorageRole::Records,
                backend: BACKEND_NAME.into(),
                guarantee: Guarantee::AtomicMultiRecordCommit,
            });
        }

        let live = Self {
            client,
            db,
            prefix: config.collection_prefix.clone(),
            max_inline_bytes: config.max_inline_bytes,
        };
        live.ensure_indexes().await?;
        Ok(live)
    }

    fn coll(&self, name: &str) -> mongodb::Collection<Document> {
        self.db
            .collection::<Document>(&format!("{}{name}", self.prefix))
    }

    async fn ensure_indexes(&self) -> Result<(), StoreError> {
        let unique = IndexOptions::builder().unique(true).build();
        self.coll("observations")
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "seq": 1 })
                    .options(unique.clone())
                    .build(),
            )
            .await
            .map_err(mongo_err)?;
        self.coll("observations")
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "provider": 1, "instance": 1, "account": 1, "native_id": 1, "seq": -1 })
                    .build(),
            )
            .await
            .map_err(mongo_err)?;
        self.coll("actions")
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "idempotency_key": 1 })
                    .options(unique.clone())
                    .build(),
            )
            .await
            .map_err(mongo_err)?;
        self.coll("blobs")
            .create_index(
                IndexModel::builder()
                    .keys(doc! { "sha256": 1 })
                    .options(unique)
                    .build(),
            )
            .await
            .map_err(mongo_err)?;
        Ok(())
    }

    async fn store_payload(&self, payload: &str) -> Result<String, StoreError> {
        if payload.len() <= self.max_inline_bytes {
            return Ok(payload.to_owned());
        }
        let digest = sha256_hex(payload.as_bytes());
        let blobs = self.coll("blobs");
        let existing = blobs
            .find_one(doc! { "sha256": &digest })
            .await
            .map_err(mongo_err)?;
        if existing.is_none() {
            blobs
                .insert_one(doc! { "sha256": &digest, "payload": payload })
                .await
                .map_err(mongo_err)?;
        }
        Ok(format!("{BLOB_REF_PREFIX}{digest}"))
    }

    async fn load_payload(&self, stored: &str) -> Result<String, StoreError> {
        let Some(digest) = stored.strip_prefix(BLOB_REF_PREFIX) else {
            return Ok(stored.to_owned());
        };
        let doc = self
            .coll("blobs")
            .find_one(doc! { "sha256": digest })
            .await
            .map_err(mongo_err)?
            .ok_or_else(|| mongo_err(format!("missing offloaded blob {digest}")))?;
        let payload = doc.get_str("payload").map_err(mongo_err)?.to_owned();
        if sha256_hex(payload.as_bytes()) != digest {
            return Err(mongo_err(format!("corrupted offloaded blob {digest}")));
        }
        Ok(payload)
    }

    async fn append_observation(&self, obs: &ObservationInput) -> Result<Option<i64>, StoreError> {
        let stored_payload = self.store_payload(&obs.payload).await?;
        let mut session = self.client.start_session().await.map_err(mongo_err)?;
        let tx_opts = TransactionOptions::builder()
            .write_concern(WriteConcern::majority())
            .read_concern(ReadConcern::majority())
            .build();
        session
            .start_transaction()
            .with_options(tx_opts)
            .await
            .map_err(mongo_err)?;

        let observations = self.coll("observations");
        let latest = observations
            .find_one(doc! {
                "provider": &obs.provider,
                "instance": &obs.instance,
                "account": &obs.account,
                "native_id": &obs.native_id,
            })
            .sort(doc! { "seq": -1 })
            .session(&mut session)
            .await
            .map_err(mongo_err)?;

        if let Some(doc) = latest
            && doc.get_str("payload_digest").ok() == Some(obs.payload_digest.as_str())
        {
            session.abort_transaction().await.map_err(mongo_err)?;
            return Ok(None);
        }

        let counters = self.coll("counters");
        let counter_doc = counters
            .find_one_and_update(
                doc! { "_id": "observations_seq" },
                doc! { "$inc": { "seq": 1_i64 } },
            )
            .upsert(true)
            .return_document(mongodb::options::ReturnDocument::After)
            .session(&mut session)
            .await
            .map_err(mongo_err)?
            .ok_or_else(|| mongo_err("failed to allocate observation sequence"))?;
        let seq = counter_doc.get_i64("seq").map_err(mongo_err)?;

        observations
            .insert_one(doc! {
                "seq": seq,
                "provider": &obs.provider,
                "instance": &obs.instance,
                "account": &obs.account,
                "native_id": &obs.native_id,
                "observed_at_ms": obs.observed_at_ms,
                "occurred_at_ms": obs.occurred_at_ms,
                "payload_digest": &obs.payload_digest,
                "payload": stored_payload,
            })
            .session(&mut session)
            .await
            .map_err(mongo_err)?;

        session.commit_transaction().await.map_err(mongo_err)?;
        Ok(Some(seq))
    }

    async fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        let mut cursor = self
            .coll("observations")
            .find(doc! { "seq": { "$gt": after } })
            .sort(doc! { "seq": 1 })
            .await
            .map_err(mongo_err)?;
        let mut rows = Vec::new();
        while cursor.advance().await.map_err(mongo_err)? {
            let doc = cursor.deserialize_current().map_err(mongo_err)?;
            let stored_payload = doc.get_str("payload").map_err(mongo_err)?;
            let payload = self.load_payload(stored_payload).await?;
            rows.push(Observation {
                seq: doc.get_i64("seq").map_err(mongo_err)?,
                provider: doc.get_str("provider").map_err(mongo_err)?.to_owned(),
                instance: doc.get_str("instance").map_err(mongo_err)?.to_owned(),
                account: doc.get_str("account").map_err(mongo_err)?.to_owned(),
                native_id: doc.get_str("native_id").map_err(mongo_err)?.to_owned(),
                observed_at_ms: doc.get_i64("observed_at_ms").map_err(mongo_err)?,
                occurred_at_ms: doc.get_i64("occurred_at_ms").map_err(mongo_err)?,
                payload_digest: doc.get_str("payload_digest").map_err(mongo_err)?.to_owned(),
                payload,
            });
        }
        Ok(rows)
    }

    async fn upsert_view(&self, record: &DerivedRecord) -> Result<(), StoreError> {
        let stored_payload = self.store_payload(&record.payload).await?;
        let coll = self.coll(&format!("view_{}", record.kind.as_str()));
        coll.replace_one(
            doc! { "_id": &record.id },
            doc! {
                "_id": &record.id,
                "source_seq": record.source_seq,
                "payload": stored_payload,
            },
        )
        .upsert(true)
        .await
        .map_err(mongo_err)?;
        Ok(())
    }

    async fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        let Some(doc) = self
            .coll("view_meta")
            .find_one(doc! { "_id": 1_i32 })
            .await
            .map_err(mongo_err)?
        else {
            return Ok(None);
        };
        let view_version = u32::try_from(doc.get_i64("view_version").map_err(mongo_err)?)
            .map_err(|_| mongo_err("invalid view_version"))?;
        let last_observation_seq = doc.get_i64("last_observation_seq").map_err(mongo_err)?;
        Ok(Some(ViewMeta {
            view_version,
            last_observation_seq,
        }))
    }

    async fn get_derived(
        &self,
        kind: RecordKind,
        id: &str,
    ) -> Result<Option<DerivedRecord>, StoreError> {
        let coll = self.coll(&format!("view_{}", kind.as_str()));
        let Some(doc) = coll.find_one(doc! { "_id": id }).await.map_err(mongo_err)? else {
            return Ok(None);
        };
        let stored_payload = doc.get_str("payload").map_err(mongo_err)?;
        let payload = self.load_payload(stored_payload).await?;
        Ok(Some(DerivedRecord {
            kind,
            id: id.to_owned(),
            source_seq: doc.get_i64("source_seq").map_err(mongo_err)?,
            payload,
        }))
    }

    async fn record_action(&self, action: &NewAction) -> Result<(), StoreError> {
        let stored_payload = self.store_payload(&action.payload).await?;
        self.coll("actions")
            .insert_one(doc! {
                "_id": &action.id,
                "idempotency_key": &action.idempotency_key,
                "action_class": &action.action_class,
                "state": &action.state,
                "actor": &action.actor,
                "account": &action.account,
                "grant_id": &action.grant_id,
                "payload": stored_payload,
                "outcome": &action.outcome,
                "created_at_ms": action.created_at_ms,
                "updated_at_ms": action.updated_at_ms,
            })
            .await
            .map_err(mongo_err)?;
        Ok(())
    }

    async fn append_action_log(&self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        let counter_doc = self
            .coll("counters")
            .find_one_and_update(
                doc! { "_id": "action_log_seq" },
                doc! { "$inc": { "seq": 1_i64 } },
            )
            .upsert(true)
            .return_document(mongodb::options::ReturnDocument::After)
            .await
            .map_err(mongo_err)?
            .ok_or_else(|| mongo_err("failed to allocate action_log sequence"))?;
        let seq = counter_doc.get_i64("seq").map_err(mongo_err)?;
        self.coll("action_log")
            .insert_one(doc! {
                "seq": seq,
                "action_id": &entry.action_id,
                "idempotency_key": &entry.idempotency_key,
                "event_kind": &entry.event_kind,
                "state": &entry.state,
                "initiator": &entry.initiator,
                "agent": &entry.agent,
                "executor": &entry.executor,
                "account": &entry.account,
                "grant_id": &entry.grant_id,
                "detail": &entry.detail,
                "created_at_ms": entry.created_at_ms,
            })
            .await
            .map_err(mongo_err)?;
        Ok(())
    }

    async fn commit_derived_if_revision(
        &self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        let mut prepared = Vec::with_capacity(records.len());
        for rec in records {
            prepared.push((
                rec.kind,
                rec.id.clone(),
                rec.source_seq,
                self.store_payload(&rec.payload).await?,
            ));
        }

        let mut session = self.client.start_session().await.map_err(mongo_err)?;
        let tx_opts = TransactionOptions::builder()
            .write_concern(WriteConcern::majority())
            .read_concern(ReadConcern::majority())
            .build();
        session
            .start_transaction()
            .with_options(tx_opts)
            .await
            .map_err(mongo_err)?;

        let meta_coll = self.coll("view_meta");
        let current = meta_coll
            .find_one(doc! { "_id": 1_i32 })
            .session(&mut session)
            .await
            .map_err(mongo_err)?;
        let current_meta = match current {
            Some(doc) => Some(ViewMeta {
                view_version: u32::try_from(doc.get_i64("view_version").map_err(mongo_err)?)
                    .map_err(|_| mongo_err("invalid view_version"))?,
                last_observation_seq: doc.get_i64("last_observation_seq").map_err(mongo_err)?,
            }),
            None => None,
        };
        if current_meta.as_ref() != expected {
            session.abort_transaction().await.map_err(mongo_err)?;
            return Ok(false);
        }

        for (kind, id, source_seq, payload) in prepared {
            let coll = self.coll(&format!("view_{}", kind.as_str()));
            coll.replace_one(
                doc! { "_id": &id },
                doc! { "_id": &id, "source_seq": source_seq, "payload": payload },
            )
            .upsert(true)
            .session(&mut session)
            .await
            .map_err(mongo_err)?;
        }

        meta_coll
            .replace_one(
                doc! { "_id": 1_i32 },
                doc! {
                    "_id": 1_i32,
                    "view_version": i64::from(next.view_version),
                    "last_observation_seq": next.last_observation_seq,
                },
            )
            .upsert(true)
            .session(&mut session)
            .await
            .map_err(mongo_err)?;

        session.commit_transaction().await.map_err(mongo_err)?;
        Ok(true)
    }

    async fn offloaded_blob_count(&self) -> Result<usize, StoreError> {
        let count = self
            .coll("blobs")
            .count_documents(doc! {})
            .await
            .map_err(mongo_err)?;
        usize::try_from(count).map_err(|_| mongo_err("blob count overflow"))
    }

    async fn import_tables(
        &self,
        tables: &BTreeMap<String, Vec<Value>>,
    ) -> Result<BTreeMap<String, usize>, StoreError> {
        let mut counts = BTreeMap::new();
        for (name, rows) in tables {
            let coll = self.coll(&format!("portable_{name}"));
            coll.delete_many(doc! {}).await.map_err(mongo_err)?;
            for (idx, row) in rows.iter().enumerate() {
                let encoded = serde_json::to_string(row).map_err(mongo_err)?;
                let stored = self.store_payload(&encoded).await?;
                coll.insert_one(doc! {
                    "row_index": i64::try_from(idx).unwrap_or(i64::MAX),
                    "row_json": stored,
                })
                .await
                .map_err(mongo_err)?;
            }
            counts.insert(name.clone(), rows.len());
        }
        Ok(counts)
    }

    async fn export_tables(&self) -> Result<BTreeMap<String, Vec<Value>>, StoreError> {
        let prefix = format!("{}portable_", self.prefix);
        let names = self.db.list_collection_names().await.map_err(mongo_err)?;
        let mut result = BTreeMap::new();
        for full_name in names {
            let Some(table) = full_name.strip_prefix(&prefix) else {
                continue;
            };
            let mut cursor = self
                .db
                .collection::<Document>(&full_name)
                .find(doc! {})
                .sort(doc! { "row_index": 1 })
                .await
                .map_err(mongo_err)?;
            let mut rows = Vec::new();
            while cursor.advance().await.map_err(mongo_err)? {
                let doc = cursor.deserialize_current().map_err(mongo_err)?;
                let stored = doc.get_str("row_json").map_err(mongo_err)?;
                let raw = self.load_payload(stored).await?;
                let val: Value = serde_json::from_str(&raw).map_err(mongo_err)?;
                rows.push(val);
            }
            result.insert(table.to_owned(), rows);
        }
        Ok(result)
    }

    async fn table_inventory(&self) -> Result<BTreeMap<String, usize>, StoreError> {
        let prefix = format!("{}portable_", self.prefix);
        let names = self.db.list_collection_names().await.map_err(mongo_err)?;
        let mut counts = BTreeMap::new();
        for full_name in names {
            let Some(table) = full_name.strip_prefix(&prefix) else {
                continue;
            };
            let count = self
                .db
                .collection::<Document>(&full_name)
                .count_documents(doc! {})
                .await
                .map_err(mongo_err)?;
            counts.insert(
                table.to_owned(),
                usize::try_from(count).map_err(|_| mongo_err("count overflow"))?,
            );
        }
        Ok(counts)
    }
}

// ---------------------------------------------------------------------------
// Local durable replica-set store (for deterministic offline conformance & move)
// ---------------------------------------------------------------------------

struct LocalState {
    next_obs_seq: i64,
    next_action_log_seq: i64,
    observations: Vec<Observation>,
    view_meta: Option<ViewMeta>,
    views: BTreeMap<String, BTreeMap<String, (i64, String)>>,
    actions: BTreeMap<String, Value>,
    action_idempotency_keys: BTreeSet<String>,
    action_log: Vec<Value>,
    portable_tables: BTreeMap<String, Vec<Value>>,
}

impl Default for LocalState {
    fn default() -> Self {
        Self {
            next_obs_seq: 1,
            next_action_log_seq: 1,
            observations: Vec::new(),
            view_meta: None,
            views: BTreeMap::new(),
            actions: BTreeMap::new(),
            action_idempotency_keys: BTreeSet::new(),
            action_log: Vec::new(),
            portable_tables: BTreeMap::new(),
        }
    }
}

impl LocalMongo {
    fn open(root: PathBuf, max_inline_bytes: usize) -> Result<Self, StoreError> {
        fs::create_dir_all(&root)?;
        fs::create_dir_all(root.join("blobs"))?;
        let store = Self {
            root,
            max_inline_bytes,
            storage_full: AtomicBool::new(false),
        };
        if !store.state_path().exists() {
            let _lock = store.acquire_lock()?;
            if !store.state_path().exists() {
                store.write_state_atomic(&LocalState::default())?;
            }
        }
        Ok(store)
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("replica_state.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("replica.lock")
    }

    fn blobs_dir(&self) -> PathBuf {
        self.root.join("blobs")
    }

    fn acquire_lock(&self) -> Result<File, StoreError> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(self.lock_path())?;
        file.lock()?;
        Ok(file)
    }

    fn check_storage_full(&self) -> Result<(), StoreError> {
        if self.storage_full.load(Ordering::SeqCst) {
            return Err(StoreError::DiskFull {
                message: "mongodb replica-set storage quota exceeded".into(),
            });
        }
        Ok(())
    }

    fn store_payload(&self, payload: &str) -> Result<String, StoreError> {
        if payload.len() <= self.max_inline_bytes {
            return Ok(payload.to_owned());
        }
        self.check_storage_full()?;
        let digest = sha256_hex(payload.as_bytes());
        let blob_path = self.blobs_dir().join(&digest);
        if !blob_path.exists() {
            let tmp = self
                .blobs_dir()
                .join(format!(".tmp-{digest}-{}", std::process::id()));
            {
                let mut file = File::create(&tmp)?;
                file.write_all(payload.as_bytes())?;
                file.sync_all()?;
            }
            #[cfg(windows)]
            if blob_path.exists() {
                let _ = fs::remove_file(&blob_path);
            }
            fs::rename(&tmp, &blob_path)?;
        }
        Ok(format!("{BLOB_REF_PREFIX}{digest}"))
    }

    fn load_payload(&self, stored: &str) -> Result<String, StoreError> {
        let Some(digest) = stored.strip_prefix(BLOB_REF_PREFIX) else {
            return Ok(stored.to_owned());
        };
        let bytes = fs::read(self.blobs_dir().join(digest))?;
        if sha256_hex(&bytes) != digest {
            return Err(mongo_err(format!("corrupted offloaded blob {digest}")));
        }
        String::from_utf8(bytes).map_err(mongo_err)
    }

    fn offloaded_blob_count(&self) -> Result<usize, StoreError> {
        let mut count = 0;
        for entry in fs::read_dir(self.blobs_dir())? {
            let entry = entry?;
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with('.') {
                count += 1;
            }
        }
        Ok(count)
    }

    fn read_state(&self) -> Result<LocalState, StoreError> {
        let raw = fs::read_to_string(self.state_path())?;
        let json: Value = serde_json::from_str(&raw).map_err(mongo_err)?;
        let next_obs_seq = json["next_obs_seq"].as_i64().unwrap_or(1);
        let next_action_log_seq = json["next_action_log_seq"].as_i64().unwrap_or(1);
        let mut observations = Vec::new();
        if let Some(arr) = json["observations"].as_array() {
            for item in arr {
                observations.push(Observation {
                    seq: item["seq"].as_i64().unwrap_or_default(),
                    provider: item["provider"].as_str().unwrap_or_default().to_owned(),
                    instance: item["instance"].as_str().unwrap_or_default().to_owned(),
                    account: item["account"].as_str().unwrap_or_default().to_owned(),
                    native_id: item["native_id"].as_str().unwrap_or_default().to_owned(),
                    observed_at_ms: item["observed_at_ms"].as_i64().unwrap_or_default(),
                    occurred_at_ms: item["occurred_at_ms"].as_i64().unwrap_or_default(),
                    payload_digest: item["payload_digest"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    payload: item["payload"].as_str().unwrap_or_default().to_owned(),
                });
            }
        }
        let view_meta = json["view_meta"].as_object().map(|obj| ViewMeta {
            view_version: obj["view_version"].as_u64().unwrap_or_default() as u32,
            last_observation_seq: obj["last_observation_seq"].as_i64().unwrap_or_default(),
        });
        let mut views = BTreeMap::new();
        if let Some(views_obj) = json["views"].as_object() {
            for (kind, entries) in views_obj {
                let mut map = BTreeMap::new();
                if let Some(entries_obj) = entries.as_object() {
                    for (id, val) in entries_obj {
                        let source_seq = val["source_seq"].as_i64().unwrap_or_default();
                        let payload = val["payload"].as_str().unwrap_or_default().to_owned();
                        map.insert(id.clone(), (source_seq, payload));
                    }
                }
                views.insert(kind.clone(), map);
            }
        }
        let mut actions = BTreeMap::new();
        let mut action_idempotency_keys = BTreeSet::new();
        if let Some(actions_obj) = json["actions"].as_object() {
            for (id, val) in actions_obj {
                if let Some(key) = val["idempotency_key"].as_str() {
                    action_idempotency_keys.insert(key.to_owned());
                }
                actions.insert(id.clone(), val.clone());
            }
        }
        let action_log = json["action_log"].as_array().cloned().unwrap_or_default();
        let mut portable_tables = BTreeMap::new();
        if let Some(pt_obj) = json["portable_tables"].as_object() {
            for (table, arr) in pt_obj {
                if let Some(rows) = arr.as_array() {
                    portable_tables.insert(table.clone(), rows.clone());
                }
            }
        }
        Ok(LocalState {
            next_obs_seq,
            next_action_log_seq,
            observations,
            view_meta,
            views,
            actions,
            action_idempotency_keys,
            action_log,
            portable_tables,
        })
    }

    fn write_state_atomic(&self, state: &LocalState) -> Result<(), StoreError> {
        self.check_storage_full()?;
        let obs_json: Vec<Value> = state
            .observations
            .iter()
            .map(|o| {
                json!({
                    "seq": o.seq,
                    "provider": o.provider,
                    "instance": o.instance,
                    "account": o.account,
                    "native_id": o.native_id,
                    "observed_at_ms": o.observed_at_ms,
                    "occurred_at_ms": o.occurred_at_ms,
                    "payload_digest": o.payload_digest,
                    "payload": o.payload,
                })
            })
            .collect();
        let meta_json = state.view_meta.as_ref().map(|m| {
            json!({
                "view_version": m.view_version,
                "last_observation_seq": m.last_observation_seq,
            })
        });
        let mut views_json = Map::new();
        for (kind, entries) in &state.views {
            let mut entries_map = Map::new();
            for (id, (source_seq, payload)) in entries {
                entries_map.insert(
                    id.clone(),
                    json!({ "source_seq": source_seq, "payload": payload }),
                );
            }
            views_json.insert(kind.clone(), Value::Object(entries_map));
        }
        let actions_json: Map<String, Value> = state
            .actions
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let pt_json: Map<String, Value> = state
            .portable_tables
            .iter()
            .map(|(k, v)| (k.clone(), Value::Array(v.clone())))
            .collect();
        let root = json!({
            "next_obs_seq": state.next_obs_seq,
            "next_action_log_seq": state.next_action_log_seq,
            "observations": obs_json,
            "view_meta": meta_json,
            "views": Value::Object(views_json),
            "actions": Value::Object(actions_json),
            "action_log": state.action_log,
            "portable_tables": Value::Object(pt_json),
        });
        let tmp = self
            .root
            .join(format!(".replica_state.tmp.{}", std::process::id()));
        {
            let mut file = File::create(&tmp)?;
            serde_json::to_writer(&mut file, &root).map_err(mongo_err)?;
            file.sync_all()?;
        }
        let target = self.state_path();
        #[cfg(windows)]
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        fs::rename(&tmp, &target)?;
        Ok(())
    }

    fn append_observation(
        &self,
        obs: &ObservationInput,
        checkpoint: &mut impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<Option<i64>, StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        let latest = state.observations.iter().rev().find(|row| {
            row.provider == obs.provider
                && row.instance == obs.instance
                && row.account == obs.account
                && row.native_id == obs.native_id
        });
        if let Some(row) = latest
            && row.payload_digest == obs.payload_digest
        {
            return Ok(None);
        }
        let stored_payload = self.store_payload(&obs.payload)?;
        let seq = state.next_obs_seq;
        state.next_obs_seq += 1;
        state.observations.push(Observation {
            seq,
            provider: obs.provider.clone(),
            instance: obs.instance.clone(),
            account: obs.account.clone(),
            native_id: obs.native_id.clone(),
            observed_at_ms: obs.observed_at_ms,
            occurred_at_ms: obs.occurred_at_ms,
            payload_digest: obs.payload_digest.clone(),
            payload: stored_payload,
        });
        checkpoint(WriteBoundary::Prepared)?;
        self.write_state_atomic(&state)?;
        checkpoint(WriteBoundary::Durable)?;
        Ok(Some(seq))
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        let _lock = self.acquire_lock()?;
        let state = self.read_state()?;
        let mut out = Vec::new();
        for mut row in state.observations.into_iter().filter(|r| r.seq > after) {
            row.payload = self.load_payload(&row.payload)?;
            out.push(row);
        }
        Ok(out)
    }

    fn upsert_view(&self, record: &DerivedRecord) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        let stored_payload = self.store_payload(&record.payload)?;
        state
            .views
            .entry(record.kind.as_str().to_owned())
            .or_default()
            .insert(record.id.clone(), (record.source_seq, stored_payload));
        self.write_state_atomic(&state)
    }

    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        let _lock = self.acquire_lock()?;
        Ok(self.read_state()?.view_meta)
    }

    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        let _lock = self.acquire_lock()?;
        let state = self.read_state()?;
        let Some((source_seq, stored_payload)) =
            state.views.get(kind.as_str()).and_then(|map| map.get(id))
        else {
            return Ok(None);
        };
        let payload = self.load_payload(stored_payload)?;
        Ok(Some(DerivedRecord {
            kind,
            id: id.to_owned(),
            source_seq: *source_seq,
            payload,
        }))
    }

    fn record_action(&self, action: &NewAction) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        if state.actions.contains_key(&action.id)
            || state
                .action_idempotency_keys
                .contains(&action.idempotency_key)
        {
            return Err(mongo_err("duplicate action id or idempotency_key"));
        }
        let stored_payload = self.store_payload(&action.payload)?;
        state
            .action_idempotency_keys
            .insert(action.idempotency_key.clone());
        state.actions.insert(
            action.id.clone(),
            json!({
                "id": action.id,
                "idempotency_key": action.idempotency_key,
                "action_class": action.action_class,
                "state": action.state,
                "actor": action.actor,
                "account": action.account,
                "grant_id": action.grant_id,
                "payload": stored_payload,
                "outcome": action.outcome,
                "created_at_ms": action.created_at_ms,
                "updated_at_ms": action.updated_at_ms,
            }),
        );
        self.write_state_atomic(&state)
    }

    fn append_action_log(&self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        let seq = state.next_action_log_seq;
        state.next_action_log_seq += 1;
        state.action_log.push(json!({
            "seq": seq,
            "action_id": entry.action_id,
            "idempotency_key": entry.idempotency_key,
            "event_kind": entry.event_kind,
            "state": entry.state,
            "initiator": entry.initiator,
            "agent": entry.agent,
            "executor": entry.executor,
            "account": entry.account,
            "grant_id": entry.grant_id,
            "detail": entry.detail,
            "created_at_ms": entry.created_at_ms,
        }));
        self.write_state_atomic(&state)
    }

    fn commit_derived_if_revision(
        &self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
        checkpoint: &mut impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        if state.view_meta.as_ref() != expected {
            return Ok(false);
        }
        for record in records {
            let stored_payload = self.store_payload(&record.payload)?;
            state
                .views
                .entry(record.kind.as_str().to_owned())
                .or_default()
                .insert(record.id.clone(), (record.source_seq, stored_payload));
        }
        state.view_meta = Some(next.clone());
        checkpoint(WriteBoundary::Prepared)?;
        self.write_state_atomic(&state)?;
        checkpoint(WriteBoundary::Durable)?;
        Ok(true)
    }

    fn import_tables(
        &self,
        tables: &BTreeMap<String, Vec<Value>>,
    ) -> Result<BTreeMap<String, usize>, StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        state.portable_tables = tables.clone();

        // Also synchronize core RecordsStore collections so native reads work seamlessly.
        if let Some(obs_rows) = tables.get("observations") {
            state.observations.clear();
            let mut max_seq = 0_i64;
            for row in obs_rows {
                let seq = row["seq"].as_i64().unwrap_or_default();
                max_seq = max_seq.max(seq);
                let payload = row["payload"].as_str().unwrap_or_default();
                let stored_payload = self.store_payload(payload)?;
                state.observations.push(Observation {
                    seq,
                    provider: row["provider"].as_str().unwrap_or_default().to_owned(),
                    instance: row["instance"].as_str().unwrap_or_default().to_owned(),
                    account: row["account"].as_str().unwrap_or_default().to_owned(),
                    native_id: row["native_id"].as_str().unwrap_or_default().to_owned(),
                    observed_at_ms: row["observed_at_ms"].as_i64().unwrap_or_default(),
                    occurred_at_ms: row["occurred_at_ms"].as_i64().unwrap_or_default(),
                    payload_digest: row["payload_digest"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    payload: stored_payload,
                });
            }
            state.next_obs_seq = max_seq + 1;
        }
        if let Some(meta_rows) = tables.get("view_meta") {
            state.view_meta = meta_rows.first().map(|row| ViewMeta {
                view_version: row["view_version"].as_u64().unwrap_or_default() as u32,
                last_observation_seq: row["last_observation_seq"].as_i64().unwrap_or_default(),
            });
        }
        self.write_state_atomic(&state)?;
        Ok(tables.iter().map(|(k, v)| (k.clone(), v.len())).collect())
    }

    fn export_tables(&self) -> Result<BTreeMap<String, Vec<Value>>, StoreError> {
        let _lock = self.acquire_lock()?;
        let state = self.read_state()?;
        Ok(state.portable_tables)
    }

    fn table_inventory(&self) -> Result<BTreeMap<String, usize>, StoreError> {
        let _lock = self.acquire_lock()?;
        let state = self.read_state()?;
        Ok(state
            .portable_tables
            .iter()
            .map(|(k, v)| (k.clone(), v.len()))
            .collect())
    }

    fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        if dest.exists() {
            fs::remove_dir_all(dest)?;
        }
        fs::create_dir_all(dest.join("blobs"))?;
        fs::copy(self.state_path(), dest.join("replica_state.json"))?;
        for entry in fs::read_dir(self.blobs_dir())? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file() {
                fs::copy(&path, dest.join("blobs").join(entry.file_name()))?;
            }
        }
        Ok(())
    }

    fn restore_from(&self, src: &Path) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        fs::copy(src.join("replica_state.json"), self.state_path())?;
        for entry in fs::read_dir(self.blobs_dir())? {
            let entry = entry?;
            if entry.path().is_file() {
                let _ = fs::remove_file(entry.path());
            }
        }
        for entry in fs::read_dir(src.join("blobs"))? {
            let entry = entry?;
            if entry.path().is_file() {
                fs::copy(entry.path(), self.blobs_dir().join(entry.file_name()))?;
            }
        }
        Ok(())
    }
}
