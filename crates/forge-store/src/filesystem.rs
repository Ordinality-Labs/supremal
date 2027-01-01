use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::roles::{BackendDescriptor, FileDigest, FileStore, Guarantee, StorageRole};
use crate::sha256::{HashingWriter, STREAM_CHUNK_SIZE, Sha256, sha256_reader};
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
    pub fn put_once_reader(&self, mut reader: impl Read) -> Result<FileDigest, StoreError> {
        let (file, staged) = StagedFile::create(&self.0)?;
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_SIZE, HashingWriter::new(file));
        let mut buffer = [0_u8; STREAM_CHUNK_SIZE];
        loop {
            let read = match reader.read(&mut buffer) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if read == 0 {
                break;
            }
            writer.write_all(&buffer[..read])?;
        }
        let hashing = writer
            .into_inner()
            .map_err(io::IntoInnerError::into_error)?;
        let (file, _, hex_digest) = hashing.into_parts();
        file.sync_all()?;
        drop(file);

        let digest: FileDigest = hex_digest.parse()?;
        let target = self.path(&digest);
        let linked_new = match fs::hard_link(&staged.0, &target) {
            Ok(()) => true,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => false,
            Err(err) => return Err(err.into()),
        };
        if !linked_new && !files_match(&target, &staged.0)? {
            return Err(StoreError::Backend {
                backend: Self::descriptor().name.into(),
                message: format!("existing contents do not match digest {}", digest.as_str()),
            });
        }
        #[cfg(unix)]
        File::open(&self.0)?.sync_all()?;
        Ok(digest)
    }

    pub(crate) fn copy_verified_to(
        &self,
        digest: &FileDigest,
        dest: &Path,
        create_dest: impl FnOnce(&Path) -> Result<File, StoreError>,
    ) -> Result<u64, StoreError> {
        let mut src = File::open(self.path(digest))?;
        let dest_file = create_dest(dest)?;
        let result = (|| -> Result<u64, StoreError> {
            let mut writer =
                BufWriter::with_capacity(STREAM_CHUNK_SIZE, HashingWriter::new(dest_file));
            let mut buffer = [0_u8; STREAM_CHUNK_SIZE];
            loop {
                let read = match src.read(&mut buffer) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    other => other?,
                };
                if read == 0 {
                    break;
                }
                writer.write_all(&buffer[..read])?;
            }
            let hashing = writer
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?;
            let (dest_file, size_bytes, actual_sha) = hashing.into_parts();
            if actual_sha != digest.as_str() {
                return Err(StoreError::Backend {
                    backend: Self::descriptor().name.into(),
                    message: format!("file checksum mismatch for {}", digest.as_str()),
                });
            }
            dest_file.sync_all()?;
            Ok(size_bytes)
        })();
        if result.is_err() {
            let _ = fs::remove_file(dest);
        }
        result
    }

    pub(crate) fn put_traced(
        &self,
        bytes: &[u8],
        mut checkpoint: impl FnMut(crate::WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<FileDigest, StoreError> {
        let digest: FileDigest = sha256_hex(bytes).parse()?;
        let target = self.path(&digest);
        let mut linked_new = false;
        if !target.try_exists()? {
            let (file, staged) = StagedFile::create(&self.0)?;
            let mut writer = BufWriter::with_capacity(STREAM_CHUNK_SIZE, file);
            writer.write_all(bytes)?;
            let file = writer
                .into_inner()
                .map_err(io::IntoInnerError::into_error)?;
            file.sync_all()?;
            drop(file);
            checkpoint(crate::WriteBoundary::Prepared)?;
            match fs::hard_link(&staged.0, &target) {
                Ok(()) => linked_new = true,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
                Err(err) => return Err(err.into()),
            }
        }
        if !linked_new && !file_matches_bytes(&target, bytes)? {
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
        let file = File::open(self.path(digest))?;
        let (_, actual) = sha256_reader(file)?;
        Ok(actual == digest.as_str())
    }

    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        Ok(self.path(digest).try_exists()?)
    }
}

fn file_matches_bytes(path: &Path, expected: &[u8]) -> io::Result<bool> {
    let mut file = File::open(path)?;
    let mut buffer = [0_u8; STREAM_CHUNK_SIZE];
    let mut offset = 0usize;
    loop {
        let read = match file.read(&mut buffer) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if read == 0 {
            return Ok(offset == expected.len());
        }
        if offset + read > expected.len() || buffer[..read] != expected[offset..offset + read] {
            return Ok(false);
        }
        offset += read;
    }
}

fn files_match(a: &Path, b: &Path) -> io::Result<bool> {
    let mut file_a = File::open(a)?;
    let mut file_b = File::open(b)?;
    let mut buf_a = [0_u8; STREAM_CHUNK_SIZE];
    let mut buf_b = [0_u8; STREAM_CHUNK_SIZE];
    loop {
        let read_a = match file_a.read(&mut buf_a) {
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if read_a == 0 {
            loop {
                match file_b.read(&mut buf_b[..1]) {
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(0) => return Ok(true),
                    Ok(_) => return Ok(false),
                    Err(err) => return Err(err),
                }
            }
        }
        let mut filled_b = 0usize;
        while filled_b < read_a {
            let read_b = match file_b.read(&mut buf_b[filled_b..read_a]) {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => other?,
            };
            if read_b == 0 {
                return Ok(false);
            }
            filled_b += read_b;
        }
        if buf_a[..read_a] != buf_b[..read_a] {
            return Ok(false);
        }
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
