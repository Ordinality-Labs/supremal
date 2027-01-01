use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::StoreError;
use forge_store::conformance::{BackendInfo, Fault, FilesFixture, files_suite, git_suite};
use forge_store::roles::{FileDigest, FileStore, Guarantee, StorageRole};
use forge_store_s3::{S3Config, S3FileStore, S3GitDataStore, WriteBoundary};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-s3-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct S3ConformanceFixture {
    _root: TestDir,
    store_dir: PathBuf,
    snapshot_dir: PathBuf,
}

impl S3ConformanceFixture {
    fn new() -> Self {
        let root = TestDir::new("conformance");
        let store_dir = root.0.join("bucket");
        let snapshot_dir = root.0.join("snapshot");
        Self {
            _root: root,
            store_dir,
            snapshot_dir,
        }
    }

    fn open_store(&self) -> Result<S3FileStore, StoreError> {
        S3FileStore::open(S3Config::local_fixture(&self.store_dir))
    }
}

impl FilesFixture for S3ConformanceFixture {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            name: S3FileStore::descriptor().name.into(),
            version: "s3-adapter-0.1.0".into(),
            settings: vec![
                "tls=rustls".into(),
                "conditional_writes=If-None-Match+If-Match".into(),
                "checksum=sha256-full-object".into(),
            ],
        }
    }

    fn open(&self) -> Result<Box<dyn FileStore>, StoreError> {
        Ok(Box::new(self.open_store()?))
    }

    fn interrupt_put(&self, bytes: &[u8], fault: Fault) -> Result<(), StoreError> {
        let store = self.open_store()?;
        match fault {
            Fault::KillPrepared | Fault::DropConnection => {
                let err = store
                    .put_traced(bytes, |boundary| {
                        if boundary == WriteBoundary::Prepared {
                            Err(StoreError::Backend {
                                backend: "s3".into(),
                                message: "simulated upload abort before publication".into(),
                            })
                        } else {
                            Ok(())
                        }
                    })
                    .unwrap_err();
                assert!(matches!(err, StoreError::Backend { .. }));
                Ok(())
            }
            Fault::KillDurable => {
                let err = store
                    .put_traced(bytes, |boundary| {
                        if boundary == WriteBoundary::Durable {
                            Err(StoreError::Backend {
                                backend: "s3".into(),
                                message: "simulated lost HTTP response after object publication"
                                    .into(),
                            })
                        } else {
                            Ok(())
                        }
                    })
                    .unwrap_err();
                assert!(matches!(err, StoreError::Backend { .. }));
                Ok(())
            }
            Fault::StorageFull => {
                store.set_storage_full(true);
                let err = store.put_once(bytes).unwrap_err();
                store.set_storage_full(false);
                assert!(matches!(err, StoreError::DiskFull { .. }));
                Ok(())
            }
        }
    }

    fn restore(&self) -> Result<(), StoreError> {
        let store = self.open_store()?;
        store.snapshot_to(&self.snapshot_dir)?;
        store.restore_from(&self.snapshot_dir)?;
        Ok(())
    }

    fn corrupt(&self, digest: &FileDigest) -> Result<(), StoreError> {
        self.open_store()?.corrupt_local_file(digest)
    }
}

#[test]
fn s3_passes_files_conformance_suite_and_admission() {
    let fixture = S3ConformanceFixture::new();
    let report = files_suite(&fixture, 42);
    assert!(
        report.passed(),
        "S3 files conformance failed: {}",
        report.to_json()
    );
    report
        .admit(S3FileStore::descriptor(), &fixture.info())
        .unwrap();
}

#[test]
fn s3_git_data_store_passes_conformance_when_conditional_writes_supported() {
    let dir = TestDir::new("git");
    let file_store = S3FileStore::open(S3Config::local_fixture(&dir.0)).unwrap();
    let git_store = S3GitDataStore::open_checked(file_store).unwrap();
    assert!(git_store.capabilities().supports_conditional_refs());

    let info = BackendInfo {
        name: S3GitDataStore::descriptor().name.into(),
        version: "s3-adapter-0.1.0".into(),
        settings: vec!["conditional_writes=If-None-Match+If-Match".into()],
    };
    let report = git_suite(&git_store, info.clone(), 42);
    assert!(
        report.passed(),
        "S3 git conformance failed: {}",
        report.to_json()
    );
    report.admit(S3GitDataStore::descriptor(), &info).unwrap();
}

#[test]
fn s3_refuses_git_data_store_when_provider_lacks_conditional_writes() {
    let dir = TestDir::new("no-conditional");
    let mut cfg = S3Config::local_fixture(&dir.0);
    cfg.local_conditional_writes = false;

    // Provider without conditional writes can still hold files...
    let file_store = S3FileStore::open(cfg).unwrap();
    let digest = file_store.put_once(b"still serves files").unwrap();
    assert_eq!(file_store.get(&digest).unwrap(), b"still serves files");

    // ...but is refused for GitDataStore refs with MissingGuarantee.
    let err = match S3GitDataStore::open_checked(file_store) {
        Ok(_) => panic!("expected S3GitDataStore to reject provider without conditional writes"),
        Err(err) => err,
    };
    assert!(matches!(
        err,
        StoreError::MissingGuarantee {
            role: StorageRole::GitData,
            guarantee: Guarantee::AtomicRefUpdatesWithExpectedValues,
            ..
        }
    ));
}
