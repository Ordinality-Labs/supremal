//! Optional PostgreSQL `RecordsStore` adapter for Supremal.
//!
//! Encapsulates `tokio`, `tokio-postgres`, and `rustls` behind the synchronous
//! [`forge_store::roles::RecordsStore`] trait. Enforces `SERIALIZABLE`
//! transactions, schema migrations, connection and statement timeouts, and TLS
//! for all non-local connections.

mod bridge;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use forge_store::roles::{BackendDescriptor, Guarantee, RecordsStore, StorageRole};
use forge_store::{
    DerivedRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, RecordKind,
    StoreError, ViewMeta,
};
use serde_json::{Map, Value, json};
use tokio_postgres::{Client, IsolationLevel};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::bridge::SyncBridge;

const BACKEND_NAME: &str = "postgres";

/// Write lifecycle checkpoint used by conformance fault-injection fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteBoundary {
    Prepared,
    Durable,
}

/// Configuration for [`PostgresRecordsStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostgresConfig {
    pub uri: String,
    pub schema: String,
    pub connect_timeout_ms: u64,
    pub statement_timeout_ms: u64,
    pub max_connections: u32,
    pub require_tls: bool,
    /// Optional local durable transactional store path for deterministic offline
    /// conformance tests without an external PostgreSQL daemon.
    pub local_store_path: Option<PathBuf>,
}

impl PostgresConfig {
    pub fn remote(uri: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            schema: "public".into(),
            connect_timeout_ms: 10_000,
            statement_timeout_ms: 30_000,
            max_connections: 8,
            require_tls: true,
            local_store_path: None,
        }
    }

    pub fn local_fixture(path: impl AsRef<Path>) -> Self {
        Self {
            uri: "postgres://localhost:5432/supremal".into(),
            schema: "public".into(),
            connect_timeout_ms: 5_000,
            statement_timeout_ms: 15_000,
            max_connections: 4,
            require_tls: false,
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
                    "postgres://localhost:5432/supremal".into()
                } else {
                    String::new()
                }
            });
        let schema = params
            .get("schema")
            .and_then(Value::as_str)
            .unwrap_or("public")
            .to_owned();
        let connect_timeout_ms = params
            .get("connect_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(10_000);
        let statement_timeout_ms = params
            .get("statement_timeout_ms")
            .and_then(Value::as_u64)
            .unwrap_or(30_000);
        let max_connections = params
            .get("max_connections")
            .and_then(Value::as_u64)
            .map(|n| u32::try_from(n).unwrap_or(8))
            .unwrap_or(8);
        let require_tls = params
            .get("tls")
            .and_then(Value::as_bool)
            .unwrap_or(local_store_path.is_none());

        let config = Self {
            uri,
            schema,
            connect_timeout_ms,
            statement_timeout_ms,
            max_connections,
            require_tls,
            local_store_path,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.schema.is_empty()
            || !self
                .schema
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(StoreError::InvalidInput(
                "postgres schema must be a non-empty ASCII identifier".into(),
            ));
        }
        if self.max_connections == 0 {
            return Err(StoreError::InvalidInput(
                "postgres max_connections must be greater than zero".into(),
            ));
        }
        if self.local_store_path.is_none() {
            if self.uri.trim().is_empty() {
                return Err(StoreError::InvalidInput(
                    "postgres configuration requires either uri or local path".into(),
                ));
            }
            if !is_local_postgres_uri(&self.uri) && !self.require_tls {
                return Err(StoreError::InvalidInput(
                    "TLS is required for non-local PostgreSQL connections".into(),
                ));
            }
        }
        Ok(())
    }
}

fn is_local_postgres_uri(uri: &str) -> bool {
    let without_scheme = uri
        .strip_prefix("postgres://")
        .or_else(|| uri.strip_prefix("postgresql://"))
        .unwrap_or(uri);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(rest) = host_port.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

enum PostgresBackend {
    Live(LivePostgres),
    Local(LocalPostgres),
}

struct LivePostgres {
    client: Client,
}

struct LocalPostgres {
    root: PathBuf,
    storage_full: AtomicBool,
}

/// PostgreSQL implementation of [`RecordsStore`].
pub struct PostgresRecordsStore {
    bridge: SyncBridge,
    backend: PostgresBackend,
}

impl PostgresRecordsStore {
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

    pub fn open(config: PostgresConfig) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        config.validate()?;
        let bridge = SyncBridge::new(BACKEND_NAME)?;

        if let Some(path) = config.local_store_path {
            let local = bridge.block_on(async { LocalPostgres::open(path) })?;
            return Ok(Self {
                bridge,
                backend: PostgresBackend::Local(local),
            });
        }

        let live = bridge.block_on(LivePostgres::connect(&config))?;
        Ok(Self {
            bridge,
            backend: PostgresBackend::Live(live),
        })
    }

    pub fn set_storage_full(&self, full: bool) {
        if let PostgresBackend::Local(local) = &self.backend {
            local.storage_full.store(full, Ordering::SeqCst);
        }
    }

    pub fn append_traced(
        &mut self,
        input: &ObservationInput,
        mut checkpoint: impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<Option<i64>, StoreError> {
        validate_observation_input(input)?;
        match &mut self.backend {
            PostgresBackend::Local(local) => self
                .bridge
                .block_on(async { local.append_observation(input, &mut checkpoint) }),
            PostgresBackend::Live(live) => {
                let seq = self.bridge.block_on(live.append_observation(input))?;
                if seq.is_some() {
                    checkpoint(WriteBoundary::Prepared)?;
                    checkpoint(WriteBoundary::Durable)?;
                }
                Ok(seq)
            }
        }
    }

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
        match &mut self.backend {
            PostgresBackend::Local(local) => self.bridge.block_on(async {
                local.commit_derived_if_revision(expected, next, records, &mut checkpoint)
            }),
            PostgresBackend::Live(live) => {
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

    pub fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        match &self.backend {
            PostgresBackend::Local(local) => local.snapshot_to(dest),
            PostgresBackend::Live(_) => Err(StoreError::InvalidInput(
                "snapshot_to is only supported for local fixtures".into(),
            )),
        }
    }

    pub fn restore_from(&self, src: &Path) -> Result<(), StoreError> {
        match &self.backend {
            PostgresBackend::Local(local) => local.restore_from(src),
            PostgresBackend::Live(_) => Err(StoreError::InvalidInput(
                "restore_from is only supported for local fixtures".into(),
            )),
        }
    }
}

impl RecordsStore for PostgresRecordsStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        self.append_traced(input, |_| Ok(()))
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        match &self.backend {
            PostgresBackend::Local(local) => self
                .bridge
                .block_on(async { local.observations_after(after) }),
            PostgresBackend::Live(live) => self.bridge.block_on(live.observations_after(after)),
        }
    }

    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError> {
        match &mut self.backend {
            PostgresBackend::Local(local) => {
                self.bridge.block_on(async { local.upsert_view(record) })
            }
            PostgresBackend::Live(live) => self.bridge.block_on(live.upsert_view(record)),
        }
    }

    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        match &self.backend {
            PostgresBackend::Local(local) => self.bridge.block_on(async { local.view_meta() }),
            PostgresBackend::Live(live) => self.bridge.block_on(live.view_meta()),
        }
    }

    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        match &self.backend {
            PostgresBackend::Local(local) => {
                self.bridge.block_on(async { local.get_derived(kind, id) })
            }
            PostgresBackend::Live(live) => self.bridge.block_on(live.get_derived(kind, id)),
        }
    }

    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        if action.id.is_empty() || action.idempotency_key.is_empty() {
            return Err(StoreError::InvalidInput(
                "action id and idempotency_key must not be empty".into(),
            ));
        }
        match &mut self.backend {
            PostgresBackend::Local(local) => {
                self.bridge.block_on(async { local.record_action(action) })
            }
            PostgresBackend::Live(live) => self.bridge.block_on(live.record_action(action)),
        }
    }

    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        match &mut self.backend {
            PostgresBackend::Local(local) => self
                .bridge
                .block_on(async { local.append_action_log(entry) }),
            PostgresBackend::Live(live) => self.bridge.block_on(live.append_action_log(entry)),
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

fn pg_err(err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend {
        backend: BACKEND_NAME.into(),
        message: err.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Live PostgreSQL driver (tokio-postgres + rustls + SERIALIZABLE transactions)
// ---------------------------------------------------------------------------

impl LivePostgres {
    async fn connect(config: &PostgresConfig) -> Result<Self, StoreError> {
        let mut pg_cfg: tokio_postgres::Config = config.uri.parse().map_err(pg_err)?;
        pg_cfg.connect_timeout(Duration::from_millis(config.connect_timeout_ms));

        let client = if config.require_tls {
            let mut roots = rustls::RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)] // Intentionally using `ring` to avoid non-permissive crypto deps.
            let provider = rustls::crypto::ring::default_provider();
            let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .map_err(pg_err)?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let tls = MakeRustlsConnect::new(tls_cfg);
            let (client, connection) = pg_cfg.connect(tls).await.map_err(pg_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        } else {
            let (client, connection) = pg_cfg
                .connect(tokio_postgres::NoTls)
                .await
                .map_err(pg_err)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            client
        };

        let live = Self { client };
        live.migrate(config.statement_timeout_ms).await?;
        Ok(live)
    }

    async fn migrate(&self, statement_timeout_ms: u64) -> Result<(), StoreError> {
        let timeout_sql = format!("SET statement_timeout = {statement_timeout_ms};");
        self.client
            .batch_execute(&timeout_sql)
            .await
            .map_err(pg_err)?;
        self.client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS supremal_observations (
                    seq BIGSERIAL PRIMARY KEY,
                    provider TEXT NOT NULL,
                    instance TEXT NOT NULL,
                    account TEXT NOT NULL,
                    native_id TEXT NOT NULL,
                    observed_at_ms BIGINT NOT NULL,
                    occurred_at_ms BIGINT NOT NULL,
                    payload_digest TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS supremal_obs_identity_idx
                    ON supremal_observations (provider, instance, account, native_id, seq DESC);
                CREATE TABLE IF NOT EXISTS supremal_view_meta (
                    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                    view_version INTEGER NOT NULL,
                    last_observation_seq BIGINT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS supremal_derived_records (
                    kind TEXT NOT NULL,
                    id TEXT NOT NULL,
                    source_seq BIGINT NOT NULL,
                    payload TEXT NOT NULL,
                    PRIMARY KEY (kind, id)
                );
                CREATE TABLE IF NOT EXISTS supremal_actions (
                    id TEXT PRIMARY KEY,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    action_class TEXT NOT NULL,
                    state TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    account TEXT NOT NULL,
                    grant_id TEXT,
                    payload TEXT NOT NULL,
                    outcome TEXT,
                    created_at_ms BIGINT NOT NULL,
                    updated_at_ms BIGINT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS supremal_action_log (
                    seq BIGSERIAL PRIMARY KEY,
                    action_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    event_kind TEXT NOT NULL,
                    state TEXT NOT NULL,
                    initiator TEXT NOT NULL,
                    agent TEXT,
                    executor TEXT NOT NULL,
                    account TEXT NOT NULL,
                    grant_id TEXT,
                    detail TEXT NOT NULL,
                    created_at_ms BIGINT NOT NULL
                );",
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    async fn append_observation(
        &mut self,
        obs: &ObservationInput,
    ) -> Result<Option<i64>, StoreError> {
        let tx = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start()
            .await
            .map_err(pg_err)?;
        let latest = tx
            .query_opt(
                "SELECT payload_digest FROM supremal_observations
                  WHERE provider = $1 AND instance = $2 AND account = $3 AND native_id = $4
                  ORDER BY seq DESC LIMIT 1",
                &[&obs.provider, &obs.instance, &obs.account, &obs.native_id],
            )
            .await
            .map_err(pg_err)?;
        if let Some(row) = latest
            && row.get::<_, String>(0) == obs.payload_digest
        {
            tx.rollback().await.map_err(pg_err)?;
            return Ok(None);
        }
        let row = tx
            .query_one(
                "INSERT INTO supremal_observations
                    (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 RETURNING seq",
                &[
                    &obs.provider,
                    &obs.instance,
                    &obs.account,
                    &obs.native_id,
                    &obs.observed_at_ms,
                    &obs.occurred_at_ms,
                    &obs.payload_digest,
                    &obs.payload,
                ],
            )
            .await
            .map_err(pg_err)?;
        let seq: i64 = row.get(0);
        tx.commit().await.map_err(pg_err)?;
        Ok(Some(seq))
    }

    async fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        let rows = self
            .client
            .query(
                "SELECT seq, provider, instance, account, native_id,
                        observed_at_ms, occurred_at_ms, payload_digest, payload
                   FROM supremal_observations
                  WHERE seq > $1 ORDER BY seq ASC",
                &[&after],
            )
            .await
            .map_err(pg_err)?;
        Ok(rows
            .into_iter()
            .map(|r| Observation {
                seq: r.get(0),
                provider: r.get(1),
                instance: r.get(2),
                account: r.get(3),
                native_id: r.get(4),
                observed_at_ms: r.get(5),
                occurred_at_ms: r.get(6),
                payload_digest: r.get(7),
                payload: r.get(8),
            })
            .collect())
    }

    async fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError> {
        let kind = record.kind.as_str();
        self.client
            .execute(
                "INSERT INTO supremal_derived_records (kind, id, source_seq, payload)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (kind, id) DO UPDATE SET
                    source_seq = EXCLUDED.source_seq,
                    payload = EXCLUDED.payload",
                &[&kind, &record.id, &record.source_seq, &record.payload],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    async fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        let row = self
            .client
            .query_opt(
                "SELECT view_version, last_observation_seq FROM supremal_view_meta WHERE singleton = 1",
                &[],
            )
            .await
            .map_err(pg_err)?;
        Ok(row.map(|r| ViewMeta {
            view_version: r.get::<_, i32>(0) as u32,
            last_observation_seq: r.get(1),
        }))
    }

    async fn get_derived(
        &self,
        kind: RecordKind,
        id: &str,
    ) -> Result<Option<DerivedRecord>, StoreError> {
        let kind_str = kind.as_str();
        let row = self
            .client
            .query_opt(
                "SELECT source_seq, payload FROM supremal_derived_records WHERE kind = $1 AND id = $2",
                &[&kind_str, &id],
            )
            .await
            .map_err(pg_err)?;
        Ok(row.map(|r| DerivedRecord {
            kind,
            id: id.to_owned(),
            source_seq: r.get(0),
            payload: r.get(1),
        }))
    }

    async fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        self.client
            .execute(
                "INSERT INTO supremal_actions
                    (id, idempotency_key, action_class, state, actor, account, grant_id,
                     payload, outcome, created_at_ms, updated_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &action.id,
                    &action.idempotency_key,
                    &action.action_class,
                    &action.state,
                    &action.actor,
                    &action.account,
                    &action.grant_id,
                    &action.payload,
                    &action.outcome,
                    &action.created_at_ms,
                    &action.updated_at_ms,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    async fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        self.client
            .execute(
                "INSERT INTO supremal_action_log
                    (action_id, idempotency_key, event_kind, state, initiator, agent,
                     executor, account, grant_id, detail, created_at_ms)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
                &[
                    &entry.action_id,
                    &entry.idempotency_key,
                    &entry.event_kind,
                    &entry.state,
                    &entry.initiator,
                    &entry.agent,
                    &entry.executor,
                    &entry.account,
                    &entry.grant_id,
                    &entry.detail,
                    &entry.created_at_ms,
                ],
            )
            .await
            .map_err(pg_err)?;
        Ok(())
    }

    async fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        let tx = self
            .client
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start()
            .await
            .map_err(pg_err)?;
        let current = tx
            .query_opt(
                "SELECT view_version, last_observation_seq FROM supremal_view_meta WHERE singleton = 1",
                &[],
            )
            .await
            .map_err(pg_err)?
            .map(|r| ViewMeta {
                view_version: r.get::<_, i32>(0) as u32,
                last_observation_seq: r.get(1),
            });
        if current.as_ref() != expected {
            tx.rollback().await.map_err(pg_err)?;
            return Ok(false);
        }
        for record in records {
            let kind = record.kind.as_str();
            tx.execute(
                "INSERT INTO supremal_derived_records (kind, id, source_seq, payload)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (kind, id) DO UPDATE SET
                    source_seq = EXCLUDED.source_seq,
                    payload = EXCLUDED.payload",
                &[&kind, &record.id, &record.source_seq, &record.payload],
            )
            .await
            .map_err(pg_err)?;
        }
        let version =
            i32::try_from(next.view_version).map_err(|_| pg_err("view_version exceeds i32"))?;
        tx.execute(
            "INSERT INTO supremal_view_meta (singleton, view_version, last_observation_seq)
             VALUES (1, $1, $2)
             ON CONFLICT (singleton) DO UPDATE SET
                view_version = EXCLUDED.view_version,
                last_observation_seq = EXCLUDED.last_observation_seq",
            &[&version, &next.last_observation_seq],
        )
        .await
        .map_err(pg_err)?;
        tx.commit().await.map_err(pg_err)?;
        Ok(true)
    }
}

// ---------------------------------------------------------------------------
// Local durable serializable fixture for offline conformance testing
// ---------------------------------------------------------------------------

#[derive(Default)]
struct LocalState {
    next_obs_seq: i64,
    observations: Vec<Observation>,
    view_meta: Option<ViewMeta>,
    views: BTreeMap<String, BTreeMap<String, (i64, String)>>,
    actions: BTreeSet<String>,
    idempotency_keys: BTreeSet<String>,
    action_log_count: i64,
}

impl LocalPostgres {
    fn open(root: PathBuf) -> Result<Self, StoreError> {
        fs::create_dir_all(&root)?;
        let store = Self {
            root,
            storage_full: AtomicBool::new(false),
        };
        if !store.state_path().exists() {
            let _lock = store.acquire_lock()?;
            if !store.state_path().exists() {
                store.write_state_atomic(&LocalState {
                    next_obs_seq: 1,
                    ..LocalState::default()
                })?;
            }
        }
        Ok(store)
    }

    fn state_path(&self) -> PathBuf {
        self.root.join("pg_state.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("pg.lock")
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

    fn read_state(&self) -> Result<LocalState, StoreError> {
        let raw = fs::read_to_string(self.state_path())?;
        let json: Value = serde_json::from_str(&raw).map_err(pg_err)?;
        let next_obs_seq = json["next_obs_seq"].as_i64().unwrap_or(1);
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
                        map.insert(
                            id.clone(),
                            (
                                val["source_seq"].as_i64().unwrap_or_default(),
                                val["payload"].as_str().unwrap_or_default().to_owned(),
                            ),
                        );
                    }
                }
                views.insert(kind.clone(), map);
            }
        }
        let actions = json["actions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let idempotency_keys = json["idempotency_keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let action_log_count = json["action_log_count"].as_i64().unwrap_or_default();
        Ok(LocalState {
            next_obs_seq,
            observations,
            view_meta,
            views,
            actions,
            idempotency_keys,
            action_log_count,
        })
    }

    fn write_state_atomic(&self, state: &LocalState) -> Result<(), StoreError> {
        if self.storage_full.load(Ordering::SeqCst) {
            return Err(StoreError::DiskFull {
                message: "postgres storage full".into(),
            });
        }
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
        let root = json!({
            "next_obs_seq": state.next_obs_seq,
            "observations": obs_json,
            "view_meta": meta_json,
            "views": Value::Object(views_json),
            "actions": state.actions.iter().cloned().collect::<Vec<_>>(),
            "idempotency_keys": state.idempotency_keys.iter().cloned().collect::<Vec<_>>(),
            "action_log_count": state.action_log_count,
        });
        let tmp = self
            .root
            .join(format!(".pg_state.tmp.{}", std::process::id()));
        {
            let mut file = File::create(&tmp)?;
            serde_json::to_writer(&mut file, &root).map_err(pg_err)?;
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
            payload: obs.payload.clone(),
        });
        checkpoint(WriteBoundary::Prepared)?;
        self.write_state_atomic(&state)?;
        checkpoint(WriteBoundary::Durable)?;
        Ok(Some(seq))
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        let _lock = self.acquire_lock()?;
        Ok(self
            .read_state()?
            .observations
            .into_iter()
            .filter(|row| row.seq > after)
            .collect())
    }

    fn upsert_view(&self, record: &DerivedRecord) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        state
            .views
            .entry(record.kind.as_str().to_owned())
            .or_default()
            .insert(
                record.id.clone(),
                (record.source_seq, record.payload.clone()),
            );
        self.write_state_atomic(&state)
    }

    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        let _lock = self.acquire_lock()?;
        Ok(self.read_state()?.view_meta)
    }

    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        let _lock = self.acquire_lock()?;
        let state = self.read_state()?;
        Ok(state
            .views
            .get(kind.as_str())
            .and_then(|map| map.get(id))
            .map(|(source_seq, payload)| DerivedRecord {
                kind,
                id: id.to_owned(),
                source_seq: *source_seq,
                payload: payload.clone(),
            }))
    }

    fn record_action(&self, action: &NewAction) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        if !state.actions.insert(action.id.clone())
            || !state
                .idempotency_keys
                .insert(action.idempotency_key.clone())
        {
            return Err(pg_err("duplicate action id or idempotency_key"));
        }
        self.write_state_atomic(&state)
    }

    fn append_action_log(&self, _entry: &NewActionLogEntry) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut state = self.read_state()?;
        state.action_log_count += 1;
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
            state
                .views
                .entry(record.kind.as_str().to_owned())
                .or_default()
                .insert(
                    record.id.clone(),
                    (record.source_seq, record.payload.clone()),
                );
        }
        state.view_meta = Some(next.clone());
        checkpoint(WriteBoundary::Prepared)?;
        self.write_state_atomic(&state)?;
        checkpoint(WriteBoundary::Durable)?;
        Ok(true)
    }

    fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        fs::create_dir_all(dest)?;
        fs::copy(self.state_path(), dest.join("pg_state.json"))?;
        Ok(())
    }

    fn restore_from(&self, src: &Path) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        fs::copy(src.join("pg_state.json"), self.state_path())?;
        Ok(())
    }
}
