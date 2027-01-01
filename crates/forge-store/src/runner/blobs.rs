use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::runner::{
    CacheLookupOutcome, HashedBlobRef, JobSpec, RunnerError, verify_blob_digest,
};

use super::Result;
use crate::{SqliteStore, records::sha256_hex};

/// A job-scoped handle for the trusted coordinator. Mount only the fresh
/// workspace in the job's isolation environment, never this store's root.
pub struct IsolatedBlobStore<'lease> {
    root: PathBuf,
    job: String,
    attempt: String,
    cache_scope: String,
    _store: PhantomData<&'lease SqliteStore>,
}

impl IsolatedBlobStore<'_> {
    pub(super) fn new(root: PathBuf, job: &JobSpec, fence: u64) -> Self {
        let isolation = job.isolation();
        let job = sha256_hex(isolation.workspace_namespace.as_bytes());
        Self {
            root,
            attempt: format!("{job}-{fence}"),
            job,
            cache_scope: sha256_hex(isolation.cache_namespace.as_bytes()),
            _store: PhantomData,
        }
    }

    pub fn create_workspace(&self) -> Result<PathBuf> {
        let parent = self.root.join("workspaces");
        fs::create_dir_all(&parent)?;
        let path = parent.join(&self.attempt);
        fs::create_dir(&path)?;
        Ok(path)
    }

    pub fn put_cache(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let path = self.cache_path(key);
        let digest = sha256_hex(bytes);
        atomic_write(&path, &[digest.as_bytes(), bytes])
    }

    pub fn lookup_cache(&self, key: &str) -> Result<CacheLookupOutcome> {
        let path = self.cache_path(key);
        let entry = match fs::read(&path) {
            Ok(entry) => entry,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(CacheLookupOutcome::Miss),
            Err(err) => return Err(err.into()),
        };
        let Some((expected, bytes)) = entry.split_at_checked(64) else {
            return Ok(CacheLookupOutcome::Miss);
        };
        if !is_lowercase_hex_sha256(expected) {
            return Ok(CacheLookupOutcome::Miss);
        }
        if expected == sha256_hex(bytes).as_bytes() {
            return Ok(CacheLookupOutcome::Hit(bytes.to_vec()));
        }
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        Ok(CacheLookupOutcome::CorruptFallbackToMiss)
    }

    pub fn write_artifact(&self, reference: &HashedBlobRef, bytes: &[u8]) -> Result<()> {
        if !matches_reference(reference, bytes) {
            return Err(RunnerError::InvalidBlob.into());
        }
        atomic_write(&self.artifact_path(reference), &[bytes])
    }

    pub fn read_artifact(&self, reference: &HashedBlobRef) -> Result<Vec<u8>> {
        let bytes = fs::read(self.artifact_path(reference))?;
        if !matches_reference(reference, &bytes) {
            return Err(RunnerError::InvalidBlob.into());
        }
        Ok(bytes)
    }

    fn artifact_path(&self, reference: &HashedBlobRef) -> PathBuf {
        let name = sha256_hex(reference.name.as_bytes());
        let digest = sha256_hex(reference.sha256.to_ascii_lowercase().as_bytes());
        self.root
            .join("artifacts")
            .join(&self.job)
            .join(&self.attempt)
            .join(format!("{name}-{digest}"))
    }

    fn cache_path(&self, key: &str) -> PathBuf {
        self.root
            .join("caches")
            .join(&self.cache_scope)
            .join(sha256_hex(key.as_bytes()))
    }
}

fn is_lowercase_hex_sha256(bytes: &[u8]) -> bool {
    bytes.len() == 64 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn matches_reference(reference: &HashedBlobRef, bytes: &[u8]) -> bool {
    !reference.name.is_empty()
        && verify_blob_digest(reference, &sha256_hex(bytes), bytes.len() as u64)
}

fn atomic_write(path: &Path, chunks: &[&[u8]]) -> Result<()> {
    static NEXT_FILE: AtomicU64 = AtomicU64::new(0);
    let parent = path.parent().expect("blob paths have a parent");
    fs::create_dir_all(parent)?;
    let (mut file, temp) = loop {
        let id = NEXT_FILE.fetch_add(1, Ordering::Relaxed);
        let name = format!(".{}-{id}.tmp", std::process::id());
        let temp = parent.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(file) => break (file, temp),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    };
    let written = chunks
        .iter()
        .try_for_each(|chunk| file.write_all(chunk))
        .and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    Ok(result?)
}
