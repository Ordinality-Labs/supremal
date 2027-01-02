use std::sync::atomic::{AtomicBool, Ordering};

use super::super::*;
use super::local::{LocalFiles, LocalRecords};
use crate::roles::{FileDigest, FileStore, Guarantee, RecordsStore};
use crate::{
    DerivedRecord, FilesystemFileStore, ObservationInput, SqliteStore, StoreError, ViewMeta,
    sha256_hex,
};

struct LosesRecords {
    local: LocalRecords,
    duplicate: bool,
    lost: AtomicBool,
}
impl RecordsFixture for LosesRecords {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
        let store = self.local.open()?;
        if self.duplicate && self.lost.load(Ordering::SeqCst) {
            Ok(Box::new(super::broken::BrokenRecords {
                inner: store,
                broken: Guarantee::UniqueKeys,
            }))
        } else {
            Ok(store)
        }
    }
    fn interrupt_append(&self, input: &ObservationInput, fault: Fault) -> Result<(), StoreError> {
        self.local.interrupt_append(input, fault)?;
        if fault == Fault::KillDurable {
            self.lost.store(true, Ordering::SeqCst);
            if !self.duplicate {
                rusqlite::Connection::open(self.local.0.0.join("records.db"))?.execute(
                    "DELETE FROM observations WHERE native_id=?1",
                    [&input.native_id],
                )?;
            }
        }
        Ok(())
    }
    fn interrupt_commit(
        &self,
        expected: &ViewMeta,
        next: &ViewMeta,
        rows: &[DerivedRecord],
    ) -> Result<(), StoreError> {
        self.local.interrupt_commit(expected, next, rows)
    }
    fn restore(&self) -> Result<(), StoreError> {
        self.local.restore()
    }
}

#[test]
fn lost_accepted_records_and_double_application_after_lost_reply_refuse_admission() {
    for duplicate in [false, true] {
        let fixture = LosesRecords {
            local: LocalRecords::new_durable(),
            duplicate,
            lost: AtomicBool::new(false),
        };
        let report = records_suite(&fixture, 7);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "lost_reply_after_durable_commit" && c.error.is_some()),
            "{}",
            report.to_json()
        );
        assert!(
            report
                .admit(SqliteStore::descriptor(), &report.backend)
                .is_err()
        );
    }
}

struct LosesFiles(LocalFiles);
impl FilesFixture for LosesFiles {
    fn info(&self) -> BackendInfo {
        self.0.info()
    }
    fn open(&self) -> Result<Box<dyn FileStore>, StoreError> {
        self.0.open()
    }
    fn interrupt_put(&self, bytes: &[u8], fault: Fault) -> Result<(), StoreError> {
        self.0.interrupt_put(bytes, fault)?;
        if fault == Fault::KillDurable {
            std::fs::remove_file(self.0.0.0.join("files").join(sha256_hex(bytes)))?;
        }
        Ok(())
    }
    fn restore(&self) -> Result<(), StoreError> {
        self.0.restore()
    }
    fn corrupt(&self, digest: &FileDigest) -> Result<(), StoreError> {
        self.0.corrupt(digest)
    }
}
#[test]
fn lost_accepted_files_refuse_admission() {
    let report = files_suite(&LosesFiles(LocalFiles::new()), 7);
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.name == "lost_reply_after_file_publication" && c.error.is_some()),
        "{}",
        report.to_json()
    );
    assert!(
        report
            .admit(FilesystemFileStore::descriptor(), &report.backend)
            .is_err()
    );
}
