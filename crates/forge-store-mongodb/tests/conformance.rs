use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::conformance::{BackendInfo, Fault, RecordsFixture, records_suite};
use forge_store::roles::{Guarantee, RecordsStore, StorageRole};
use forge_store::{DerivedRecord, ObservationInput, StoreError, ViewMeta, sha256_hex};
use forge_store_mongodb::{
    MAX_INLINE_PAYLOAD_BYTES, MongoConfig, MongoRecordsStore, WriteBoundary,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-mongodb-{label}-{}-{}",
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

struct MongoConformanceFixture {
    _root: TestDir,
    store_dir: PathBuf,
    snapshot_dir: PathBuf,
}

impl MongoConformanceFixture {
    fn new() -> Self {
        let root = TestDir::new("conformance");
        let store_dir = root.0.join("replica");
        let snapshot_dir = root.0.join("snapshot");
        Self {
            _root: root,
            store_dir,
            snapshot_dir,
        }
    }

    fn open_store(&self) -> Result<MongoRecordsStore, StoreError> {
        MongoRecordsStore::open(MongoConfig::local_replica_set(&self.store_dir))
    }
}

impl RecordsFixture for MongoConformanceFixture {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            name: MongoRecordsStore::descriptor().name.into(),
            version: "mongodb-adapter-0.1.0".into(),
            settings: vec![
                "topology=replica-set".into(),
                "write_concern=majority".into(),
                "read_concern=majority".into(),
                format!("max_inline_bytes={MAX_INLINE_PAYLOAD_BYTES}"),
            ],
        }
    }

    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
        Ok(Box::new(self.open_store()?))
    }

    fn interrupt_append(&self, input: &ObservationInput, fault: Fault) -> Result<(), StoreError> {
        let mut store = self.open_store()?;
        match fault {
            Fault::KillPrepared | Fault::DropConnection => {
                let err = store
                    .append_traced(input, |boundary| {
                        if boundary == WriteBoundary::Prepared {
                            Err(StoreError::Backend {
                                backend: "mongodb".into(),
                                message: "simulated writer kill before commit".into(),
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
                    .append_traced(input, |boundary| {
                        if boundary == WriteBoundary::Durable {
                            Err(StoreError::Backend {
                                backend: "mongodb".into(),
                                message: "simulated lost reply after majority commit".into(),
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
                let err = store.append_observation(input).unwrap_err();
                store.set_storage_full(false);
                assert!(matches!(err, StoreError::DiskFull { .. }));
                Ok(())
            }
        }
    }

    fn interrupt_commit(
        &self,
        expected: &ViewMeta,
        next: &ViewMeta,
        rows: &[DerivedRecord],
    ) -> Result<(), StoreError> {
        let mut store = self.open_store()?;
        let err = store
            .commit_traced(Some(expected), next, rows, |boundary| {
                if boundary == WriteBoundary::Prepared {
                    Err(StoreError::Backend {
                        backend: "mongodb".into(),
                        message: "simulated transaction abort before commit".into(),
                    })
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
        assert!(matches!(err, StoreError::Backend { .. }));
        Ok(())
    }

    fn restore(&self) -> Result<(), StoreError> {
        let store = self.open_store()?;
        store.snapshot_to(&self.snapshot_dir)?;
        store.restore_from(&self.snapshot_dir)?;
        Ok(())
    }
}

#[test]
fn mongodb_passes_records_conformance_suite_and_admission() {
    let fixture = MongoConformanceFixture::new();
    let report = records_suite(&fixture, 42);
    assert!(
        report.passed(),
        "MongoDB conformance failed: {}",
        report.to_json()
    );
    report
        .admit(MongoRecordsStore::descriptor(), &fixture.info())
        .unwrap();
}

#[test]
fn mongodb_requires_replica_set_for_remote_connections() {
    let err = MongoConfig::remote("mongodb://127.0.0.1:27017", "supremal")
        .validate()
        .unwrap_err();
    assert!(matches!(
        err,
        StoreError::MissingGuarantee {
            role: StorageRole::Records,
            guarantee: Guarantee::AtomicMultiRecordCommit,
            ..
        }
    ));

    MongoConfig::remote("mongodb://127.0.0.1:27017/?replicaSet=rs0", "supremal")
        .validate()
        .unwrap();
    MongoConfig::remote("mongodb+srv://cluster.example.invalid", "supremal")
        .validate()
        .unwrap();
}

#[test]
fn mongodb_offloads_payloads_above_inline_limit_by_content_hash() {
    let dir = TestDir::new("large-payload");
    let mut config = MongoConfig::local_replica_set(&dir.0);
    config.max_inline_bytes = 64;
    let mut store = MongoRecordsStore::open(config).unwrap();

    let large_payload = "x".repeat(256);
    let digest = sha256_hex(large_payload.as_bytes());
    let first = ObservationInput {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "acct".into(),
        native_id: "pr-1".into(),
        observed_at_ms: 100,
        occurred_at_ms: 90,
        payload_digest: digest.clone(),
        payload: large_payload.clone(),
    };
    let second = ObservationInput {
        native_id: "pr-2".into(),
        ..first.clone()
    };

    assert_eq!(store.append_observation(&first).unwrap(), Some(1));
    assert_eq!(store.append_observation(&second).unwrap(), Some(2));
    // Identical large payload is stored once under its SHA-256 digest.
    assert_eq!(store.offloaded_blob_count().unwrap(), 1);

    let rows = store.observations_after(0).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].payload, large_payload);
    assert_eq!(rows[1].payload, large_payload);
}
