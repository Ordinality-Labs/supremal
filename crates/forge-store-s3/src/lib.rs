//! Optional S3-compatible `FileStore` and conditional `GitDataStore` adapter.
//!
//! Encapsulates `tokio` and `reqwest` (with `rustls`) behind Supremal's
//! synchronous role traits. Verifies full-object SHA-256 checksums on every
//! read and probes `If-None-Match` and `If-Match` support before admitting
//! [`S3GitDataStore`] for Git refs.

mod bridge;
mod sigv4;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use forge_store::roles::{
    BackendDescriptor, FileDigest, FileStore, GitDataStore, GitObject, GitObjectKind, Guarantee,
    StorageRole,
};
use forge_store::{StoreError, sha256_hex};
use reqwest::header::{ETAG, IF_MATCH, IF_NONE_MATCH};
use reqwest::{Client, StatusCode};
use serde_json::{Map, Value, json};

use crate::bridge::SyncBridge;
use crate::sigv4::{SigV4Request, sign_s3_request};

const BACKEND_NAME: &str = "s3";
const DEFAULT_AMZ_DATE: &str = "20270101T000000Z";

/// Write lifecycle checkpoint used by conformance fault-injection fixtures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteBoundary {
    Prepared,
    Durable,
}

/// Capabilities observed when probing an S3-compatible provider at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S3Capabilities {
    pub if_none_match: bool,
    pub if_match: bool,
}

impl S3Capabilities {
    pub const fn supports_conditional_refs(self) -> bool {
        self.if_none_match && self.if_match
    }
}

/// Configuration for [`S3FileStore`] and [`S3GitDataStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub prefix: String,
    pub access_key_id: Option<String>,
    pub secret_access_key: Option<String>,
    pub path_style: bool,
    /// Optional local S3-semantics directory for deterministic offline
    /// conformance testing without an external object storage server.
    pub local_store_path: Option<PathBuf>,
    /// Controls whether the local fixture honors `If-None-Match` and `If-Match`.
    pub local_conditional_writes: bool,
}

impl S3Config {
    pub fn remote(
        endpoint: impl Into<String>,
        bucket: impl Into<String>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            bucket: bucket.into(),
            region: region.into(),
            prefix: String::new(),
            access_key_id: None,
            secret_access_key: None,
            path_style: true,
            local_store_path: None,
            local_conditional_writes: true,
        }
    }

    pub fn local_fixture(path: impl AsRef<Path>) -> Self {
        Self {
            endpoint: "http://127.0.0.1:9000".into(),
            bucket: "supremal-local".into(),
            region: "us-east-1".into(),
            prefix: String::new(),
            access_key_id: None,
            secret_access_key: None,
            path_style: true,
            local_store_path: Some(path.as_ref().to_path_buf()),
            local_conditional_writes: true,
        }
    }

    pub fn from_storage_params(params: &Map<String, Value>) -> Result<Self, StoreError> {
        let local_store_path = params
            .get("path")
            .and_then(Value::as_str)
            .map(PathBuf::from);
        let endpoint = params
            .get("endpoint")
            .and_then(Value::as_str)
            .unwrap_or(if local_store_path.is_some() {
                "http://127.0.0.1:9000"
            } else {
                ""
            })
            .to_owned();
        let bucket = params
            .get("bucket")
            .and_then(Value::as_str)
            .unwrap_or(if local_store_path.is_some() {
                "supremal-local"
            } else {
                ""
            })
            .to_owned();
        let region = params
            .get("region")
            .and_then(Value::as_str)
            .unwrap_or("us-east-1")
            .to_owned();
        let prefix = params
            .get("prefix")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let path_style = params
            .get("path_style")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let local_conditional_writes = params
            .get("conditional_writes")
            .and_then(Value::as_bool)
            .unwrap_or(true);

        let config = Self {
            endpoint,
            bucket,
            region,
            prefix,
            access_key_id: None,
            secret_access_key: None,
            path_style,
            local_store_path,
            local_conditional_writes,
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if self.bucket.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "s3 bucket name must not be empty".into(),
            ));
        }
        if self.local_store_path.is_none() && self.endpoint.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "s3 configuration requires either endpoint or local path".into(),
            ));
        }
        Ok(())
    }
}

enum PutCondition<'a> {
    IfNoneMatch,
    IfMatch(&'a str),
}

enum PutOutcome {
    Stored { etag: String },
    PreconditionFailed,
}

enum S3Backend {
    Remote(RemoteS3),
    Local(LocalS3),
}

struct RemoteS3 {
    client: Client,
    config: S3Config,
}

struct LocalS3 {
    root: PathBuf,
    conditional_writes: bool,
    storage_full: AtomicBool,
}

/// S3-compatible implementation of [`FileStore`].
pub struct S3FileStore {
    bridge: SyncBridge,
    backend: S3Backend,
}

impl S3FileStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        use Guarantee::*;
        &[ContentAddressed, WriteOnce, RangeReads, Checksums]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Files,
            name: BACKEND_NAME,
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(config: S3Config) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        config.validate()?;
        let bridge = SyncBridge::new(BACKEND_NAME)?;

        if let Some(path) = config.local_store_path {
            let local =
                bridge.block_on(async { LocalS3::open(path, config.local_conditional_writes) })?;
            return Ok(Self {
                bridge,
                backend: S3Backend::Local(local),
            });
        }

        let client = Client::builder().build().map_err(s3_err)?;
        Ok(Self {
            bridge,
            backend: S3Backend::Remote(RemoteS3 { client, config }),
        })
    }

    pub fn set_storage_full(&self, full: bool) {
        if let S3Backend::Local(local) = &self.backend {
            local.storage_full.store(full, Ordering::SeqCst);
        }
    }

    /// Probe whether the S3-compatible provider honors both `If-None-Match` (create)
    /// and `If-Match` (conditional replace).
    pub fn probe_conditional_writes(&self) -> Result<S3Capabilities, StoreError> {
        let probe_key = format!("_supremal_probe/conditional-{}", std::process::id());
        let _ = self.delete_object(&probe_key);

        let first = self.put_object(&probe_key, b"probe-v1", PutCondition::IfNoneMatch)?;
        let etag = match first {
            PutOutcome::Stored { etag } => etag,
            PutOutcome::PreconditionFailed => {
                return Ok(S3Capabilities {
                    if_none_match: false,
                    if_match: false,
                });
            }
        };

        // Second create with If-None-Match must be rejected with precondition failure.
        let duplicate = self.put_object(&probe_key, b"probe-dup", PutCondition::IfNoneMatch)?;
        let if_none_match = matches!(duplicate, PutOutcome::PreconditionFailed);

        // Replace with a stale ETag must be rejected, and replace with current ETag must succeed.
        let stale = self.put_object(
            &probe_key,
            b"probe-stale",
            PutCondition::IfMatch("\"stale-etag\""),
        )?;
        let matched = self.put_object(&probe_key, b"probe-v2", PutCondition::IfMatch(&etag))?;
        let if_match = matches!(stale, PutOutcome::PreconditionFailed)
            && matches!(matched, PutOutcome::Stored { .. });

        let _ = self.delete_object(&probe_key);
        Ok(S3Capabilities {
            if_none_match,
            if_match,
        })
    }

    /// Publish content with fault-injection checkpoints for conformance tests.
    pub fn put_traced(
        &self,
        bytes: &[u8],
        mut checkpoint: impl FnMut(WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<FileDigest, StoreError> {
        let digest: FileDigest = sha256_hex(bytes).parse()?;
        let key = format!("files/{}", digest.as_str());

        checkpoint(WriteBoundary::Prepared)?;
        match self.put_object(&key, bytes, PutCondition::IfNoneMatch)? {
            PutOutcome::Stored { .. } => {}
            PutOutcome::PreconditionFailed => {
                let (existing, _) = self.get_object(&key)?;
                if existing != bytes {
                    return Err(s3_err(format!(
                        "existing contents do not match digest {}",
                        digest.as_str()
                    )));
                }
            }
        }
        checkpoint(WriteBoundary::Durable)?;
        Ok(digest)
    }

    /// Deliberately corrupt a stored file object in local fixture mode to verify checksum detection.
    pub fn corrupt_local_file(&self, digest: &FileDigest) -> Result<(), StoreError> {
        match &self.backend {
            S3Backend::Local(local) => local.corrupt_key(&format!("files/{}", digest.as_str())),
            S3Backend::Remote(_) => Err(StoreError::InvalidInput(
                "corrupt_local_file is only supported for local fixtures".into(),
            )),
        }
    }

    pub fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        match &self.backend {
            S3Backend::Local(local) => local.snapshot_to(dest),
            S3Backend::Remote(_) => Err(StoreError::InvalidInput(
                "snapshot_to is only supported for local fixtures".into(),
            )),
        }
    }

    pub fn restore_from(&self, src: &Path) -> Result<(), StoreError> {
        match &self.backend {
            S3Backend::Local(local) => local.restore_from(src),
            S3Backend::Remote(_) => Err(StoreError::InvalidInput(
                "restore_from is only supported for local fixtures".into(),
            )),
        }
    }

    fn put_object(
        &self,
        key: &str,
        bytes: &[u8],
        condition: PutCondition<'_>,
    ) -> Result<PutOutcome, StoreError> {
        match &self.backend {
            S3Backend::Local(local) => self
                .bridge
                .block_on(async { local.put_object(key, bytes, condition) }),
            S3Backend::Remote(remote) => self
                .bridge
                .block_on(remote.put_object(key, bytes, condition)),
        }
    }

    fn get_object(&self, key: &str) -> Result<(Vec<u8>, String), StoreError> {
        match &self.backend {
            S3Backend::Local(local) => self.bridge.block_on(async { local.get_object(key) }),
            S3Backend::Remote(remote) => self.bridge.block_on(remote.get_object(key)),
        }
    }

    fn head_object(&self, key: &str) -> Result<bool, StoreError> {
        match &self.backend {
            S3Backend::Local(local) => self.bridge.block_on(async { local.head_object(key) }),
            S3Backend::Remote(remote) => self.bridge.block_on(remote.head_object(key)),
        }
    }

    fn delete_object(&self, key: &str) -> Result<(), StoreError> {
        match &self.backend {
            S3Backend::Local(local) => self.bridge.block_on(async { local.delete_object(key) }),
            S3Backend::Remote(remote) => self.bridge.block_on(remote.delete_object(key)),
        }
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        match &self.backend {
            S3Backend::Local(local) => self.bridge.block_on(async { local.list_prefix(prefix) }),
            S3Backend::Remote(remote) => self.bridge.block_on(remote.list_prefix(prefix)),
        }
    }
}

impl FileStore for S3FileStore {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError> {
        self.put_traced(bytes, |_| Ok(()))
    }

    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError> {
        let key = format!("files/{}", digest.as_str());
        let (bytes, _) = self.get_object(&key)?;
        if sha256_hex(&bytes) != digest.as_str() {
            return Err(s3_err(format!(
                "file checksum mismatch for {}",
                digest.as_str()
            )));
        }
        Ok(bytes)
    }

    fn read_range(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        // Verify full object checksum before serving any slice of bytes.
        let bytes = self.get(digest)?;
        let start = usize::try_from(offset)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        let end = start
            .saturating_add(usize::try_from(len).unwrap_or(usize::MAX))
            .min(bytes.len());
        Ok(bytes[start..end].to_vec())
    }

    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        let key = format!("files/{}", digest.as_str());
        let (bytes, _) = self.get_object(&key)?;
        Ok(sha256_hex(&bytes) == digest.as_str())
    }

    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        let key = format!("files/{}", digest.as_str());
        self.head_object(&key)
    }
}

/// Conditional S3-compatible implementation of [`GitDataStore`].
///
/// Only admitted if startup probing confirms both `If-None-Match` and `If-Match`.
pub struct S3GitDataStore {
    store: S3FileStore,
    capabilities: S3Capabilities,
}

impl S3GitDataStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::ObjectsDurableBeforeRefs,
            Guarantee::AtomicRefUpdatesWithExpectedValues,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::GitData,
            name: BACKEND_NAME,
            guarantees: Self::declared_guarantees(),
        }
    }

    /// Open a GitDataStore over `S3FileStore` only after verifying `If-None-Match`
    /// and `If-Match` support. Refuses providers that lack conditional writes with
    /// [`StoreError::MissingGuarantee`].
    pub fn open_checked(store: S3FileStore) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let capabilities = store.probe_conditional_writes()?;
        if !capabilities.supports_conditional_refs() {
            return Err(StoreError::MissingGuarantee {
                role: StorageRole::GitData,
                backend: BACKEND_NAME.into(),
                guarantee: Guarantee::AtomicRefUpdatesWithExpectedValues,
            });
        }
        Ok(Self {
            store,
            capabilities,
        })
    }

    pub const fn capabilities(&self) -> S3Capabilities {
        self.capabilities
    }
}

impl GitDataStore for S3GitDataStore {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError> {
        let kind_str = git_kind_name(kind);
        let mut envelope = format!("{kind_str} {}\0", bytes.len()).into_bytes();
        envelope.extend_from_slice(bytes);
        let id = sha256_hex(&envelope);
        let key = format!("git/objects/{id}");
        match self
            .store
            .put_object(&key, &envelope, PutCondition::IfNoneMatch)?
        {
            PutOutcome::Stored { .. } | PutOutcome::PreconditionFailed => Ok(id),
        }
    }

    fn read_object(&self, id: &str) -> Result<GitObject, StoreError> {
        check_git_id(id)?;
        let key = format!("git/objects/{id}");
        let (envelope, _) = self.store.get_object(&key)?;
        if sha256_hex(&envelope) != id {
            return Err(s3_err(format!("corrupted git object {id}")));
        }
        let nul = envelope
            .iter()
            .position(|&b| b == 0)
            .ok_or_else(|| s3_err("malformed git object header"))?;
        let header = std::str::from_utf8(&envelope[..nul]).map_err(s3_err)?;
        let (kind_str, _) = header
            .split_once(' ')
            .ok_or_else(|| s3_err("malformed git object header"))?;
        let kind = parse_git_kind(kind_str)?;
        Ok(GitObject {
            kind,
            bytes: envelope[nul + 1..].to_vec(),
        })
    }

    fn read_ref(&self, name: &str) -> Result<Option<String>, StoreError> {
        check_git_ref(name)?;
        let key = format!("git/refs/{name}");
        match self.store.get_object(&key) {
            Ok((bytes, _)) => {
                let id = String::from_utf8(bytes).map_err(s3_err)?.trim().to_owned();
                Ok(Some(id))
            }
            Err(StoreError::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn update_ref_if_expected(
        &self,
        name: &str,
        expected: Option<&str>,
        id: &str,
    ) -> Result<(), StoreError> {
        check_git_ref(name)?;
        check_git_id(id)?;
        if let Some(exp) = expected {
            check_git_id(exp)?;
        }
        // Guarantee: ObjectsDurableBeforeRefs
        let obj_key = format!("git/objects/{id}");
        if !self.store.head_object(&obj_key)? {
            return Err(s3_err(format!(
                "refusing to point {name} at missing object {id}"
            )));
        }

        let ref_key = format!("git/refs/{name}");
        match expected {
            None => {
                match self
                    .store
                    .put_object(&ref_key, id.as_bytes(), PutCondition::IfNoneMatch)?
                {
                    PutOutcome::Stored { .. } => Ok(()),
                    PutOutcome::PreconditionFailed => Err(s3_err(format!(
                        "ref {name} already exists (expected absent)"
                    ))),
                }
            }
            Some(exp) => {
                let (current_bytes, etag) = self
                    .store
                    .get_object(&ref_key)
                    .map_err(|_| s3_err(format!("ref {name} does not exist (expected {exp})")))?;
                let current = String::from_utf8(current_bytes)
                    .map_err(s3_err)?
                    .trim()
                    .to_owned();
                if current != exp {
                    return Err(s3_err(format!(
                        "ref {name} changed: expected {exp}, found {current}"
                    )));
                }
                match self.store.put_object(
                    &ref_key,
                    id.as_bytes(),
                    PutCondition::IfMatch(&etag),
                )? {
                    PutOutcome::Stored { .. } => Ok(()),
                    PutOutcome::PreconditionFailed => {
                        Err(s3_err(format!("concurrent update lost CAS for ref {name}")))
                    }
                }
            }
        }
    }

    fn list_refs(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut keys = self.store.list_prefix("git/refs/")?;
        keys.sort();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let name = key.trim_start_matches("git/refs/").to_owned();
            let (bytes, _) = self.store.get_object(&key)?;
            let id = String::from_utf8(bytes).map_err(s3_err)?.trim().to_owned();
            out.push((name, id));
        }
        Ok(out)
    }
}

fn s3_err(err: impl std::fmt::Display) -> StoreError {
    StoreError::Backend {
        backend: BACKEND_NAME.into(),
        message: err.to_string(),
    }
}

fn git_kind_name(kind: GitObjectKind) -> &'static str {
    match kind {
        GitObjectKind::Blob => "blob",
        GitObjectKind::Tree => "tree",
        GitObjectKind::Commit => "commit",
        GitObjectKind::Tag => "tag",
    }
}

fn parse_git_kind(name: &str) -> Result<GitObjectKind, StoreError> {
    match name {
        "blob" => Ok(GitObjectKind::Blob),
        "tree" => Ok(GitObjectKind::Tree),
        "commit" => Ok(GitObjectKind::Commit),
        "tag" => Ok(GitObjectKind::Tag),
        _ => Err(s3_err(format!("unrecognized git object kind {name}"))),
    }
}

fn check_git_ref(name: &str) -> Result<(), StoreError> {
    if !name.starts_with("refs/") || name.contains("..") || name.ends_with('/') {
        return Err(StoreError::InvalidInput(
            "expected a full Git ref name under refs/".into(),
        ));
    }
    Ok(())
}

fn check_git_id(id: &str) -> Result<(), StoreError> {
    if matches!(id.len(), 40 | 64)
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && id.bytes().any(|b| b != b'0')
    {
        Ok(())
    } else {
        Err(StoreError::InvalidInput(
            "expected a full, nonzero Git object ID".into(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Remote S3 HTTP implementation (reqwest + rustls + SigV4 + conditional headers)
// ---------------------------------------------------------------------------

impl RemoteS3 {
    fn object_url(&self, key: &str) -> (String, String, String) {
        let base = self.config.endpoint.trim_end_matches('/');
        let full_key = if self.config.prefix.is_empty() {
            key.to_owned()
        } else {
            format!("{}/{}", self.config.prefix.trim_end_matches('/'), key)
        };
        let canonical_uri = format!("/{}/{}", self.config.bucket, full_key);
        let url = format!("{base}{canonical_uri}");
        let host = base
            .strip_prefix("https://")
            .or_else(|| base.strip_prefix("http://"))
            .unwrap_or(base)
            .split('/')
            .next()
            .unwrap_or("localhost")
            .to_owned();
        (url, host, canonical_uri)
    }

    fn apply_sigv4(
        &self,
        mut req: reqwest::RequestBuilder,
        method: &str,
        host: &str,
        canonical_uri: &str,
        payload: &[u8],
    ) -> reqwest::RequestBuilder {
        if let (Some(ak), Some(sk)) = (
            self.config.access_key_id.as_deref(),
            self.config.secret_access_key.as_deref(),
        ) {
            let signed = sign_s3_request(&SigV4Request {
                method,
                host,
                canonical_uri,
                region: &self.config.region,
                access_key: ak,
                secret_key: sk,
                amz_date: DEFAULT_AMZ_DATE,
                payload,
            });
            req = req
                .header("Authorization", signed.authorization)
                .header("x-amz-date", signed.x_amz_date)
                .header("x-amz-content-sha256", signed.x_amz_content_sha256);
        }
        req
    }

    async fn put_object(
        &self,
        key: &str,
        bytes: &[u8],
        condition: PutCondition<'_>,
    ) -> Result<PutOutcome, StoreError> {
        let (url, host, canonical_uri) = self.object_url(key);
        let mut req = self.client.put(&url).body(bytes.to_vec());
        req = match condition {
            PutCondition::IfNoneMatch => req.header(IF_NONE_MATCH, "*"),
            PutCondition::IfMatch(etag) => req.header(IF_MATCH, etag),
        };
        req = self.apply_sigv4(req, "PUT", &host, &canonical_uri, bytes);
        let resp = req.send().await.map_err(s3_err)?;
        match resp.status() {
            StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => {
                Ok(PutOutcome::PreconditionFailed)
            }
            status if status.is_success() => {
                let etag = resp
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned)
                    .unwrap_or_else(|| format!("\"{}\"", sha256_hex(bytes)));
                Ok(PutOutcome::Stored { etag })
            }
            status => Err(s3_err(format!("S3 PUT {key} failed with HTTP {status}"))),
        }
    }

    async fn get_object(&self, key: &str) -> Result<(Vec<u8>, String), StoreError> {
        let (url, host, canonical_uri) = self.object_url(key);
        let req = self.apply_sigv4(self.client.get(&url), "GET", &host, &canonical_uri, b"");
        let resp = req.send().await.map_err(s3_err)?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("S3 object not found: {key}"),
            )));
        }
        if !resp.status().is_success() {
            return Err(s3_err(format!(
                "S3 GET {key} failed with HTTP {}",
                resp.status()
            )));
        }
        let etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .unwrap_or_default();
        let bytes = resp.bytes().await.map_err(s3_err)?.to_vec();
        Ok((bytes, etag))
    }

    async fn head_object(&self, key: &str) -> Result<bool, StoreError> {
        let (url, host, canonical_uri) = self.object_url(key);
        let req = self.apply_sigv4(self.client.head(&url), "HEAD", &host, &canonical_uri, b"");
        let resp = req.send().await.map_err(s3_err)?;
        match resp.status() {
            StatusCode::NOT_FOUND => Ok(false),
            status if status.is_success() => Ok(true),
            status => Err(s3_err(format!("S3 HEAD {key} failed with HTTP {status}"))),
        }
    }

    async fn delete_object(&self, key: &str) -> Result<(), StoreError> {
        let (url, host, canonical_uri) = self.object_url(key);
        let req = self.apply_sigv4(
            self.client.delete(&url),
            "DELETE",
            &host,
            &canonical_uri,
            b"",
        );
        let resp = req.send().await.map_err(s3_err)?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(s3_err(format!(
                "S3 DELETE {key} failed with HTTP {}",
                resp.status()
            )))
        }
    }

    async fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let base = self.config.endpoint.trim_end_matches('/');
        let full_prefix = if self.config.prefix.is_empty() {
            prefix.to_owned()
        } else {
            format!("{}/{}", self.config.prefix.trim_end_matches('/'), prefix)
        };
        let url = format!(
            "{base}/{}?list-type=2&prefix={full_prefix}",
            self.config.bucket
        );
        let resp = self.client.get(&url).send().await.map_err(s3_err)?;
        if !resp.status().is_success() {
            return Err(s3_err(format!(
                "S3 LIST {prefix} failed with HTTP {}",
                resp.status()
            )));
        }
        let body = resp.text().await.map_err(s3_err)?;
        let mut keys = Vec::new();
        let mut rest = body.as_str();
        while let Some(start) = rest.find("<Key>") {
            rest = &rest[start + 5..];
            if let Some(end) = rest.find("</Key>") {
                keys.push(rest[..end].to_owned());
                rest = &rest[end + 6..];
            } else {
                break;
            }
        }
        Ok(keys)
    }
}

// ---------------------------------------------------------------------------
// Local durable S3-semantics store (for deterministic offline conformance)
// ---------------------------------------------------------------------------

impl LocalS3 {
    fn open(root: PathBuf, conditional_writes: bool) -> Result<Self, StoreError> {
        fs::create_dir_all(root.join("objects"))?;
        let store = Self {
            root,
            conditional_writes,
            storage_full: AtomicBool::new(false),
        };
        if !store.meta_path().exists() {
            let _lock = store.acquire_lock()?;
            if !store.meta_path().exists() {
                store.write_meta(&BTreeMap::new())?;
            }
        }
        Ok(store)
    }

    fn meta_path(&self) -> PathBuf {
        self.root.join("etags.json")
    }

    fn lock_path(&self) -> PathBuf {
        self.root.join("s3.lock")
    }

    fn object_path(&self, key: &str) -> PathBuf {
        self.root.join("objects").join(sha256_hex(key.as_bytes()))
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

    fn read_meta(&self) -> Result<BTreeMap<String, String>, StoreError> {
        let raw = fs::read_to_string(self.meta_path())?;
        let map: BTreeMap<String, String> = serde_json::from_str(&raw).map_err(s3_err)?;
        Ok(map)
    }

    fn write_meta(&self, meta: &BTreeMap<String, String>) -> Result<(), StoreError> {
        let tmp = self.root.join(format!(".etags.tmp.{}", std::process::id()));
        {
            let mut file = File::create(&tmp)?;
            serde_json::to_writer(&mut file, &json!(meta)).map_err(s3_err)?;
            file.sync_all()?;
        }
        let target = self.meta_path();
        #[cfg(windows)]
        if target.exists() {
            let _ = fs::remove_file(&target);
        }
        fs::rename(&tmp, &target)?;
        Ok(())
    }

    fn put_object(
        &self,
        key: &str,
        bytes: &[u8],
        condition: PutCondition<'_>,
    ) -> Result<PutOutcome, StoreError> {
        let _lock = self.acquire_lock()?;
        if self.storage_full.load(Ordering::SeqCst) {
            return Err(StoreError::DiskFull {
                message: "s3 bucket storage full".into(),
            });
        }
        let mut meta = self.read_meta()?;
        if self.conditional_writes {
            match condition {
                PutCondition::IfNoneMatch => {
                    if meta.contains_key(key) {
                        return Ok(PutOutcome::PreconditionFailed);
                    }
                }
                PutCondition::IfMatch(expected_etag) => {
                    if meta.get(key).map(String::as_str) != Some(expected_etag) {
                        return Ok(PutOutcome::PreconditionFailed);
                    }
                }
            }
        }
        let path = self.object_path(key);
        let tmp = self
            .root
            .join("objects")
            .join(format!(".tmp-{}", std::process::id()));
        {
            let mut file = File::create(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        #[cfg(windows)]
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        fs::rename(&tmp, &path)?;
        let etag = format!("\"{}\"", sha256_hex(bytes));
        meta.insert(key.to_owned(), etag.clone());
        self.write_meta(&meta)?;
        Ok(PutOutcome::Stored { etag })
    }

    fn get_object(&self, key: &str) -> Result<(Vec<u8>, String), StoreError> {
        let _lock = self.acquire_lock()?;
        let meta = self.read_meta()?;
        let Some(etag) = meta.get(key) else {
            return Err(StoreError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("object not found: {key}"),
            )));
        };
        let bytes = fs::read(self.object_path(key))?;
        Ok((bytes, etag.clone()))
    }

    fn head_object(&self, key: &str) -> Result<bool, StoreError> {
        let _lock = self.acquire_lock()?;
        let meta = self.read_meta()?;
        Ok(meta.contains_key(key) && self.object_path(key).exists())
    }

    fn delete_object(&self, key: &str) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let mut meta = self.read_meta()?;
        meta.remove(key);
        let _ = fs::remove_file(self.object_path(key));
        self.write_meta(&meta)
    }

    fn list_prefix(&self, prefix: &str) -> Result<Vec<String>, StoreError> {
        let _lock = self.acquire_lock()?;
        let meta = self.read_meta()?;
        Ok(meta
            .keys()
            .filter(|k| k.starts_with(prefix))
            .cloned()
            .collect())
    }

    fn corrupt_key(&self, key: &str) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        let path = self.object_path(key);
        let mut bytes = fs::read(&path)?;
        if bytes.is_empty() {
            bytes.push(0xff);
        } else {
            bytes[0] ^= 0xff;
        }
        fs::write(&path, &bytes)?;
        Ok(())
    }

    fn snapshot_to(&self, dest: &Path) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        if dest.exists() {
            fs::remove_dir_all(dest)?;
        }
        fs::create_dir_all(dest.join("objects"))?;
        fs::copy(self.meta_path(), dest.join("etags.json"))?;
        for entry in fs::read_dir(self.root.join("objects"))? {
            let entry = entry?;
            if entry.path().is_file() {
                fs::copy(entry.path(), dest.join("objects").join(entry.file_name()))?;
            }
        }
        Ok(())
    }

    fn restore_from(&self, src: &Path) -> Result<(), StoreError> {
        let _lock = self.acquire_lock()?;
        fs::copy(src.join("etags.json"), self.meta_path())?;
        for entry in fs::read_dir(self.root.join("objects"))? {
            let entry = entry?;
            if entry.path().is_file() {
                let _ = fs::remove_file(entry.path());
            }
        }
        for entry in fs::read_dir(src.join("objects"))? {
            let entry = entry?;
            if entry.path().is_file() {
                fs::copy(
                    entry.path(),
                    self.root.join("objects").join(entry.file_name()),
                )?;
            }
        }
        Ok(())
    }
}
