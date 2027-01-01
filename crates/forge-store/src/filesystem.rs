use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::roles::{BackendDescriptor, FileDigest, FileStore, Guarantee, StorageRole};
use crate::sha256::Sha256;
use crate::{StoreError, sha256_hex};

pub struct FilesystemFileStore(PathBuf);

impl FilesystemFileStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        use Guarantee::*;
        &[ContentAddressed, WriteOnce, RangeReads, Checksums]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Files,
            name: "filesystem",
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        fs::create_dir_all(path.as_ref())?;
        Ok(Self(fs::canonicalize(path)?))
    }

    fn path(&self, digest: &FileDigest) -> PathBuf {
        self.0.join(digest.as_str())
    }

    // Hash and capture in the same pass. A second read after verification could
    // serve different bytes if a file was damaged between the two reads.
    fn read_checked(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<(Vec<u8>, bool), StoreError> {
        let mut file = File::open(self.path(digest))?;
        let mut hash = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut position = 0_u64;
        let end = offset.saturating_add(len);
        let mut result = Vec::new();
        loop {
            let read = match file.read(&mut buffer) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if read == 0 {
                break;
            }
            let bytes = &buffer[..read];
            hash.update(bytes);
            let next = position + read as u64;
            let start = offset.max(position);
            let stop = end.min(next);
            if start < stop {
                result.extend_from_slice(
                    &bytes[(start - position) as usize..(stop - position) as usize],
                );
            }
            position = next;
        }
        Ok((result, hash.finish() == digest.as_str()))
    }

    fn require_checksum(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let (bytes, valid) = self.read_checked(digest, offset, len)?;
        if !valid {
            return Err(StoreError::Backend {
                backend: Self::descriptor().name.into(),
                message: format!("file checksum mismatch for {}", digest.as_str()),
            });
        }
        Ok(bytes)
    }
}

impl FilesystemFileStore {
    pub(crate) fn put_traced(
        &self,
        bytes: &[u8],
        mut checkpoint: impl FnMut(crate::WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<FileDigest, StoreError> {
        let digest: FileDigest = sha256_hex(bytes).parse()?;
        let target = self.path(&digest);
        if !target.try_exists()? {
            let (mut file, staged) = StagedFile::create(&self.0)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            checkpoint(crate::WriteBoundary::Prepared)?;
            match fs::hard_link(&staged.0, &target) {
                Ok(()) => (),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
                Err(err) => return Err(err.into()),
            }
        }
        if fs::read(&target)? != bytes {
            return Err(StoreError::Backend {
                backend: Self::descriptor().name.into(),
                message: format!("existing contents do not match digest {}", digest.as_str()),
            });
        }
        #[cfg(unix)]
        File::open(&self.0)?.sync_all()?;
        checkpoint(crate::WriteBoundary::Durable)?;
        Ok(digest)
    }
}

impl FileStore for FilesystemFileStore {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError> {
        self.put_traced(bytes, |_| Ok(()))
    }

    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError> {
        self.require_checksum(digest, 0, u64::MAX)
    }

    fn read_range(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        self.require_checksum(digest, offset, len)
    }

    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        self.read_checked(digest, 0, 0).map(|(_, valid)| valid)
    }

    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        Ok(self.path(digest).try_exists()?)
    }
}

struct StagedFile(PathBuf);

impl StagedFile {
    fn create(root: &Path) -> io::Result<(File, Self)> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = root.join(format!(
                ".staged-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(file) => return Ok((file, Self(path))),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
                Err(err) => return Err(err),
            }
        }
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}
