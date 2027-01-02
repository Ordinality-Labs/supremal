use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::roles::{BackendDescriptor, FileDigest, FileStore, Guarantee, StorageRole};
use crate::sha256::Sha256;
use crate::{StoreError, sha256_hex};

pub struct FilesystemFileStore {
    root: PathBuf,
    read_only: bool,
}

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
        Ok(Self {
            root,
            read_only: false,
        })
    }

    pub fn open_readonly(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let root = fs::canonicalize(path.as_ref())?;
        if !fs::metadata(&root)?.is_dir() {
            return Err(StoreError::InvalidInput(format!(
                "file store path is not a directory: {}",
                root.display()
            )));
        }
        Ok(Self {
            root,
            read_only: true,
        })
    }

    fn path(&self, digest: &FileDigest) -> PathBuf {
        self.root.join(digest.as_str())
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
        if self.read_only {
            return Err(StoreError::Backend {
                backend: Self::descriptor().name.into(),
                message: "cannot write to a read-only file store".into(),
            });
        }
        let digest: FileDigest = sha256_hex(bytes).parse()?;
        let target = self.path(&digest);
        let mut published_new = false;
        if !target.try_exists()? {
            let (mut file, staged) = StagedFile::create(&self.root)?;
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
        File::open(&self.root)?.sync_all()?;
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
    use super::{ps_reports_live_process, tasklist_reports_live_process};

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

    #[test]
    fn open_readonly_rejects_writes_and_non_directories() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        use super::FilesystemFileStore;
        use crate::StoreError;
        use crate::roles::FileStore;

        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "sup-fs-readonly-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let missing = root.join("does-not-exist");
        assert!(matches!(
            FilesystemFileStore::open_readonly(&missing),
            Err(StoreError::Io(_))
        ));
        assert!(!missing.exists());

        let file_path = root.join("not-a-dir");
        fs::write(&file_path, b"hello").unwrap();
        assert!(matches!(
            FilesystemFileStore::open_readonly(&file_path),
            Err(StoreError::InvalidInput(_))
        ));

        let files_dir = root.join("files");
        let rw = FilesystemFileStore::open(&files_dir).unwrap();
        let digest = rw.put_once(b"immutable payload").unwrap();
        let staged = files_dir.join(".staged-999999-1");
        fs::write(&staged, b"orphan").unwrap();

        let ro = FilesystemFileStore::open_readonly(&files_dir).unwrap();
        assert!(staged.exists());
        assert_eq!(ro.get(&digest).unwrap(), b"immutable payload");
        assert_eq!(ro.read_range(&digest, 0, 9).unwrap(), b"immutable");
        assert!(ro.verify_checksum(&digest).unwrap());
        assert!(ro.exists(&digest).unwrap());
        assert!(matches!(
            ro.put_once(b"new payload"),
            Err(StoreError::Backend { backend, message })
                if backend == "filesystem" && message.contains("read-only")
        ));

        fs::remove_dir_all(&root).unwrap();
    }
}
