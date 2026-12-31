use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::roles::{BackendDescriptor, FileDigest, FileStore, Guarantee, StorageRole};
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
}

impl FileStore for FilesystemFileStore {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError> {
        let digest: FileDigest = sha256_hex(bytes).parse()?;
        let target = self.path(&digest);
        if !target.try_exists()? {
            let (mut file, staged) = StagedFile::create(&self.0)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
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
        Ok(digest)
    }

    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError> {
        Ok(fs::read(self.path(digest))?)
    }

    fn read_range(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        let mut file = File::open(self.path(digest))?;
        file.seek(SeekFrom::Start(offset))?;
        let mut result = Vec::new();
        file.take(len).read_to_end(&mut result)?;
        Ok(result)
    }

    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        Ok(sha256_hex(&self.get(digest)?) == digest.as_str())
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
