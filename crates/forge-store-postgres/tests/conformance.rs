use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::conformance::{BackendInfo, Fault, RecordsFixture, records_suite};
use forge_store::roles::RecordsStore;
use forge_store::{DerivedRecord, ObservationInput, StoreError, ViewMeta};
use forge_store_postgres::{PostgresConfig, PostgresRecordsStore, WriteBoundary};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-postgres-{label}-{}-{}",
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

struct PostgresConformanceFixture {
    _root: TestDir,
    store_dir: PathBuf,
    snapshot_dir: PathBuf,
}

impl PostgresConformanceFixture {
    fn new() -> Self {
        let root = TestDir::new("conformance");
        let store_dir = root.0.join("pg");
        let snapshot_dir = root.0.join("snapshot");
        Self {
            _root: root,
            store_dir,
            snapshot_dir,
        }
    }

    fn open_store(&self) -> Result<PostgresRecordsStore, StoreError> {
        PostgresRecordsStore::open(PostgresConfig::local_fixture(&self.store_dir))
    }
}

impl RecordsFixture for PostgresConformanceFixture {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            name: PostgresRecordsStore::descriptor().name.into(),
            version: "postgres-adapter-0.1.0".into(),
            settings: vec![
                "isolation=serializable".into(),
                "tls=rustls-required-remote".into(),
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
                                backend: "postgres".into(),
                                message: "simulated abort before commit".into(),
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
                                backend: "postgres".into(),
                                message: "simulated lost reply after commit".into(),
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
                        backend: "postgres".into(),
                        message: "simulated transaction rollback".into(),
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
fn postgres_passes_records_conformance_suite_and_admission() {
    let fixture = PostgresConformanceFixture::new();
    let report = records_suite(&fixture, 42);
    assert!(
        report.passed(),
        "PostgreSQL conformance failed: {}",
        report.to_json()
    );
    report
        .admit(PostgresRecordsStore::descriptor(), &fixture.info())
        .unwrap();
}

#[test]
fn postgres_requires_tls_for_non_local_hosts() {
    let mut remote = PostgresConfig::remote("postgres://db.example.com:5432/supremal");
    remote.validate().unwrap();
    remote.require_tls = false;
    assert!(matches!(
        remote.validate().unwrap_err(),
        StoreError::InvalidInput(_)
    ));

    let mut local = PostgresConfig::remote("postgres://127.0.0.1:5432/supremal");
    local.require_tls = false;
    local.validate().unwrap();
}
