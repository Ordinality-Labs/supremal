use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::roles::{BackendDescriptor, FileDigest, FileStore, Guarantee, StorageRole};
use crate::sha256::{STREAM_BUFFER_BYTES, Sha256, stream_copy_sha256};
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
        let root = fs::canonicalize(path)?;
        cleanup_orphaned_staged_files(&root)?;
        Ok(Self(root))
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
        let mut buffer = [0_u8; STREAM_BUFFER_BYTES];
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

    pub(crate) fn stream_copy_checked(
        &self,
        digest: &FileDigest,
        dst: &mut File,
    ) -> Result<u64, StoreError> {
        let mut src = File::open(self.path(digest))?;
        let (size_bytes, actual_sha) = stream_copy_sha256(&mut src, dst)?;
        if actual_sha != digest.as_str() {
            return Err(StoreError::Backend {
                backend: Self::descriptor().name.into(),
                message: format!("file checksum mismatch for {}", digest.as_str()),
            });
        }
        Ok(size_bytes)
    }

    /// Restore a batch of content-addressed files into an empty `files/` directory
    /// using 64 KiB streaming copies, verifying each SHA-256 digest during the copy,
    /// and running a single directory `sync_all()` at the end of the batch.
    pub fn restore_from_paths<I, P>(&self, entries: I) -> Result<usize, StoreError>
    where
        I: IntoIterator<Item = (P, FileDigest)>,
        P: AsRef<Path>,
    {
        if fs::read_dir(&self.0)?.next().transpose()?.is_some() {
            return Err(StoreError::InvalidInput(format!(
                "batched file restore requires an empty target directory: {}",
                self.0.display()
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700))?;
        }

        let mut restored = 0usize;
        for (source_path, expected_digest) in entries {
            let source_path = source_path.as_ref();
            let target = self.path(&expected_digest);
            let mut src = File::open(source_path)?;
            let mut dst = create_private_new_file(&target)?;
            let copy_result = stream_copy_sha256(&mut src, &mut dst);
            drop(dst);
            let (_, actual_sha) = match copy_result {
                Ok(res) => res,
                Err(err) => {
                    let _ = fs::remove_file(&target);
                    return Err(err.into());
                }
            };
            if actual_sha != expected_digest.as_str() {
                let _ = fs::remove_file(&target);
                return Err(StoreError::Backend {
                    backend: Self::descriptor().name.into(),
                    message: format!(
                        "restored file digest mismatch for {} (expected {}, found {actual_sha})",
                        source_path.display(),
                        expected_digest.as_str()
                    ),
                });
            }
            restored += 1;
        }

        #[cfg(unix)]
        File::open(&self.0)?.sync_all()?;

        Ok(restored)
    }
}

fn create_private_new_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new().write(true).create_new(true).open(path)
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
        let mut published_new = false;
        if !target.try_exists()? {
            let (mut file, staged) = StagedFile::create(&self.0)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            drop(file);
            checkpoint(crate::WriteBoundary::Prepared)?;
            match fs::hard_link(&staged.0, &target) {
                Ok(()) => published_new = true,
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => (),
                Err(err) => return Err(err.into()),
            }
        }
        if !published_new && !self.verify_checksum(&digest)? {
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

fn cleanup_orphaned_staged_files(root: &Path) -> Result<(), StoreError> {
    let current_pid = std::process::id();
    for entry in fs::read_dir(root)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(pid) = parse_staged_pid(name) else {
            continue;
        };
        if pid == current_pid || pid_is_alive(pid) {
            continue;
        }
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if !file_type.is_file() {
            continue;
        }
        match fs::remove_file(entry.path()) {
            Ok(()) => (),
            Err(err) if err.kind() == io::ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn parse_staged_pid(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(".staged-")?;
    let (pid_str, seq_str) = rest.split_once('-')?;
    let pid: u32 = pid_str.parse().ok()?;
    seq_str.parse::<u64>().ok()?;
    Some(pid)
}

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(unix)]
    {
        let Ok(output) = std::process::Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "stat="])
            .output()
        else {
            return true;
        };
        ps_reports_live_process(output.status.code(), &output.stdout, &output.stderr)
    }
    #[cfg(windows)]
    {
        let pid_str = pid.to_string();
        let Ok(output) = std::process::Command::new("tasklist")
            .args(["/NH", "/FO", "CSV", "/FI"])
            .arg(format!("PID eq {pid_str}"))
            .output()
        else {
            return true;
        };
        tasklist_reports_live_process(output.status.success(), &output.stdout, &output.stderr, pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        true
    }
}

#[cfg(any(unix, test))]
fn ps_reports_live_process(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> bool {
    // ps exits 1 with no output when the selected PID does not exist. Other
    // failures are inconclusive and must not authorize deleting a staged write.
    if code == Some(1) && stdout.iter().all(u8::is_ascii_whitespace) && stderr.is_empty() {
        return false;
    }
    if code != Some(0) || !stderr.is_empty() {
        return true;
    }
    let state = String::from_utf8_lossy(stdout);
    let state = state.trim();
    state.is_empty() || !state.starts_with('Z')
}

#[cfg(any(windows, test))]
fn tasklist_reports_live_process(success: bool, stdout: &[u8], stderr: &[u8], pid: u32) -> bool {
    const NO_TASKS: &str = "INFO: No tasks are running which match the specified criteria.";

    if !success {
        return true;
    }
    let stdout_text = String::from_utf8_lossy(stdout);
    let stdout_trimmed = stdout_text.trim().trim_start_matches('\u{feff}');
    if stdout_trimmed.contains(&format!(",\"{pid}\",")) {
        return true;
    }
    let stderr_text = String::from_utf8_lossy(stderr);
    let stderr_trimmed = stderr_text.trim().trim_start_matches('\u{feff}');
    // Retain staged files if a localized or unexpected response cannot prove
    // that the selected owner is gone. Orphan cleanup is best effort.
    let confirmed_absent = (stdout_trimmed == NO_TASKS && stderr_trimmed.is_empty())
        || (stdout_trimmed.is_empty() && stderr_trimmed == NO_TASKS);
    !confirmed_absent
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        FilesystemFileStore, StoreError, ps_reports_live_process, tasklist_reports_live_process,
    };
    use crate::roles::{FileDigest, FileStore};
    use crate::sha256_hex;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "sup-fs-unit-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn restore_from_paths_rejects_tampered_file_and_cleans_up_target() {
        let src = TempDir::new("restore-tampered-src");
        let dst = TempDir::new("restore-tampered-dst");
        let store = FilesystemFileStore::open(&dst.0).unwrap();

        let original: Vec<u8> = (0..150_001).map(|i| (i % 251) as u8).collect();
        let expected_digest: FileDigest = sha256_hex(&original).parse().unwrap();

        let mut tampered = original;
        tampered[100_000] ^= 0xff;
        let tampered_path = src.0.join(expected_digest.as_str());
        fs::write(&tampered_path, &tampered).unwrap();

        let err = store
            .restore_from_paths([(tampered_path.as_path(), expected_digest.clone())])
            .unwrap_err();
        assert!(
            matches!(&err, StoreError::Backend { backend, message }
                if backend == "filesystem"
                    && message.contains("restored file digest mismatch")
                    && message.contains(expected_digest.as_str())),
            "unexpected error: {err:?}"
        );
        assert!(!store.exists(&expected_digest).unwrap());
    }

    #[test]
    fn restore_from_paths_refuses_non_empty_directory() {
        let src = TempDir::new("restore-nonempty-src");
        let dst = TempDir::new("restore-nonempty-dst");
        let store = FilesystemFileStore::open(&dst.0).unwrap();
        store.put_once(b"existing").unwrap();

        let payload = b"incoming";
        let digest: FileDigest = sha256_hex(payload).parse().unwrap();
        let file_path = src.0.join(digest.as_str());
        fs::write(&file_path, payload).unwrap();

        let err = store
            .restore_from_paths([(file_path.as_path(), digest)])
            .unwrap_err();
        assert!(matches!(err, StoreError::InvalidInput(_)), "got: {err:?}");
    }

    #[test]
    fn restore_from_paths_copies_multichunk_files_and_sets_private_permissions() {
        let src = TempDir::new("restore-ok-src");
        let dst = TempDir::new("restore-ok-dst");
        let store = FilesystemFileStore::open(&dst.0).unwrap();

        let large: Vec<u8> = (0..140_000).map(|i| (i % 239) as u8).collect();
        let small = b"small artifact\n".to_vec();
        let large_digest: FileDigest = sha256_hex(&large).parse().unwrap();
        let small_digest: FileDigest = sha256_hex(&small).parse().unwrap();

        let large_src = src.0.join(large_digest.as_str());
        let small_src = src.0.join(small_digest.as_str());
        fs::write(&large_src, &large).unwrap();
        fs::write(&small_src, &small).unwrap();

        let count = store
            .restore_from_paths([
                (large_src.as_path(), large_digest.clone()),
                (small_src.as_path(), small_digest.clone()),
            ])
            .unwrap();
        assert_eq!(count, 2);
        assert_eq!(store.get(&large_digest).unwrap(), large);
        assert_eq!(store.get(&small_digest).unwrap(), small);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&dst.0).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            for digest in [&large_digest, &small_digest] {
                let file_mode = fs::metadata(dst.0.join(digest.as_str()))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(file_mode, 0o600);
            }
        }
    }

    #[test]
    fn inconclusive_process_probes_preserve_staged_writes() {
        assert!(ps_reports_live_process(
            Some(1),
            b"",
            b"ps: permission denied\n"
        ));
        assert!(ps_reports_live_process(Some(2), b"", b""));
        assert!(ps_reports_live_process(None, b"", b""));
        assert!(ps_reports_live_process(Some(0), b"", b""));
        assert!(tasklist_reports_live_process(false, b"", b"", 42));
        assert!(tasklist_reports_live_process(true, b"", b"", 42));
        assert!(tasklist_reports_live_process(
            true,
            b"unexpected response",
            b"",
            42
        ));
        assert!(tasklist_reports_live_process(
            true,
            b"",
            b"ERROR: Access is denied.\r\n",
            42
        ));
        assert!(tasklist_reports_live_process(
            true,
            b"INFO: No tasks are running which match the specified criteria.\r\n",
            b"ERROR: Access is denied.\r\n",
            42
        ));
    }

    #[test]
    fn successful_process_probes_distinguish_live_dead_and_zombie_owners() {
        assert!(ps_reports_live_process(Some(0), b"S+\n", b""));
        assert!(!ps_reports_live_process(Some(0), b"Z\n", b""));
        assert!(!ps_reports_live_process(Some(1), b"", b""));
        assert!(tasklist_reports_live_process(
            true,
            b"\"sup.exe\",\"42\",\"Console\"\n",
            b"",
            42
        ));
        assert!(!tasklist_reports_live_process(
            true,
            b"INFO: No tasks are running which match the specified criteria.\n",
            b"",
            42
        ));
        assert!(!tasklist_reports_live_process(
            true,
            b"",
            b"INFO: No tasks are running which match the specified criteria.\r\n",
            42
        ));
    }
}
