mod common;

use std::sync::atomic::{AtomicBool, Ordering};

use common::{
    IsolatedSecretsFixture, LocalFiles, LocalGitData, LocalRecords, LocalRelationships, LocalSearch,
};
use forge_store::roles::{
    FileDigest, FileStore, Guarantee, RecordsStore, SYSTEM_SECRET_BACKEND, StorageRole,
};
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, ObservationInput,
    SqliteRelationshipStore, SqliteSearchStore, SqliteStore, StoreError, ViewMeta, sha256_hex,
};
use forge_store_conformance::{
    BackendInfo, FaultKind, FaultOutcome, FaultStatus, FilesFixture, RecordsFixture, SuiteConfig,
    files_suite, git_data_suite, records_suite, redact_error, relationships_suite, search_suite,
    secrets_suite,
};

fn assert_json_report_structure(report: &forge_store_conformance::Report, expected_role: &str) {
    let json = report.to_json();
    assert_eq!(json["schema"], "supremal.storage-conformance.v1");
    assert_eq!(json["role"], expected_role);
    assert_eq!(json["seed"], report.seed());
    assert_eq!(json["passed"], true);
    assert!(
        json["backend"]["name"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(json["guarantees"].as_array().is_some_and(|a| !a.is_empty()));
    assert!(json["fault_scenarios"].is_array());
    assert!(json["diagnostics"].as_array().is_some_and(|a| a.is_empty()));
    assert!(json["schedule"].as_array().is_some_and(|a| !a.is_empty()));
}

#[test]
fn sqlite_records_adapter_passes_conformance_and_replays_deterministically() {
    let report = records_suite(&LocalRecords::new(), SuiteConfig::new(42));
    assert!(report.passed(), "{}", report.to_json());
    assert!(report.all_faults_exercised(), "{}", report.to_json());
    report
        .admit(SqliteStore::descriptor(), report.backend())
        .unwrap();
    assert_json_report_structure(&report, "records");

    let repeated = records_suite(&LocalRecords::new(), SuiteConfig::new(42));
    assert_eq!(report, repeated);
    assert_eq!(report.to_json(), repeated.to_json());

    let changed = records_suite(&LocalRecords::new(), SuiteConfig::new(43));
    assert!(changed.passed(), "{}", changed.to_json());
    assert_ne!(report.workload_digest(), changed.workload_digest());
}

#[test]
fn bare_git_adapter_passes_conformance_and_replays_deterministically() {
    let report = git_data_suite(&LocalGitData::new(), SuiteConfig::new(42));
    assert!(report.passed(), "{}", report.to_json());
    assert!(report.all_faults_exercised(), "{}", report.to_json());
    report
        .admit(BareGitDataStore::descriptor(), report.backend())
        .unwrap();
    assert_json_report_structure(&report, "git_data");

    let repeated = git_data_suite(&LocalGitData::new(), SuiteConfig::new(42));
    assert_eq!(report, repeated);
    assert_eq!(report.to_json(), repeated.to_json());

    let changed = git_data_suite(&LocalGitData::new(), SuiteConfig::new(43));
    assert!(changed.passed(), "{}", changed.to_json());
    assert_ne!(report.workload_digest(), changed.workload_digest());
}

#[test]
fn filesystem_files_adapter_passes_conformance_and_replays_deterministically() {
    let report = files_suite(&LocalFiles::new(), SuiteConfig::new(42));
    assert!(report.passed(), "{}", report.to_json());
    assert!(report.all_faults_exercised(), "{}", report.to_json());
    report
        .admit(FilesystemFileStore::descriptor(), report.backend())
        .unwrap();
    assert_json_report_structure(&report, "files");

    let repeated = files_suite(&LocalFiles::new(), SuiteConfig::new(42));
    assert_eq!(report, repeated);
    assert_eq!(report.to_json(), repeated.to_json());

    let changed = files_suite(&LocalFiles::new(), SuiteConfig::new(43));
    assert!(changed.passed(), "{}", changed.to_json());
    assert_ne!(report.workload_digest(), changed.workload_digest());
}

#[test]
fn sqlite_relationships_adapter_passes_conformance_and_replays_deterministically() {
    let report = relationships_suite(&LocalRelationships::new(), SuiteConfig::new(42));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(SqliteRelationshipStore::descriptor(), report.backend())
        .unwrap();
    assert_json_report_structure(&report, "relationships");

    let repeated = relationships_suite(&LocalRelationships::new(), SuiteConfig::new(42));
    assert_eq!(report, repeated);
    assert_eq!(report.to_json(), repeated.to_json());
}

#[test]
fn sqlite_search_adapter_passes_conformance_and_replays_deterministically() {
    let report = search_suite(&LocalSearch::new(), SuiteConfig::new(42));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(SqliteSearchStore::descriptor(), report.backend())
        .unwrap();
    assert_json_report_structure(&report, "search");

    let repeated = search_suite(&LocalSearch::new(), SuiteConfig::new(42));
    assert_eq!(report, repeated);
    assert_eq!(report.to_json(), repeated.to_json());
}

#[test]
fn isolated_secrets_fixture_passes_conformance_and_replays_deterministically() {
    let report = secrets_suite(&IsolatedSecretsFixture::new(), SuiteConfig::new(42));
    assert!(report.passed(), "{}", report.to_json());
    assert!(report.all_faults_exercised(), "{}", report.to_json());
    report
        .admit(SYSTEM_SECRET_BACKEND, report.backend())
        .unwrap();
    assert_json_report_structure(&report, "secrets");

    let repeated = secrets_suite(&IsolatedSecretsFixture::new(), SuiteConfig::new(42));
    assert_eq!(report, repeated);
    assert_eq!(report.to_json(), repeated.to_json());
}

#[test]
fn wrong_roles_changed_metadata_and_skipped_authoritative_faults_are_not_admitted() {
    let report = files_suite(&LocalFiles::new(), SuiteConfig::new(42));
    assert!(
        report
            .admit(SqliteStore::descriptor(), report.backend())
            .is_err()
    );
    assert!(
        report
            .admit(SYSTEM_SECRET_BACKEND, report.backend())
            .is_err()
    );
    let mut wrong = FilesystemFileStore::descriptor();
    wrong.name = "untested-backend";
    assert!(report.admit(wrong, report.backend()).is_err());

    let mut changed = report.backend().clone();
    changed.version.push_str("-changed");
    assert!(
        report
            .admit(FilesystemFileStore::descriptor(), &changed)
            .is_err()
    );

    changed = report.backend().clone();
    changed.settings.push("changed-setting".into());
    assert!(
        report
            .admit(FilesystemFileStore::descriptor(), &changed)
            .is_err()
    );

    // An authoritative fixture that skips optional fault hooks passes baseline checks
    // but must not be admitted until fault scenarios are exercised.
    struct MinimalFiles(LocalFiles);
    impl FilesFixture for MinimalFiles {
        fn info(&self) -> BackendInfo {
            self.0.info()
        }
        fn open(&self) -> Result<Box<dyn FileStore + Send + Sync>, StoreError> {
            self.0.open()
        }
    }
    let minimal = files_suite(&MinimalFiles(LocalFiles::new()), SuiteConfig::new(42));
    assert!(minimal.passed(), "{}", minimal.to_json());
    assert!(!minimal.all_faults_exercised());
    assert!(
        minimal
            .fault_scenarios()
            .iter()
            .all(|s| s.status == FaultStatus::Skipped)
    );
    assert!(
        minimal
            .admit(FilesystemFileStore::descriptor(), minimal.backend())
            .is_err()
    );
}

#[test]
fn redacted_errors_never_leak_provider_credentials() {
    let err = StoreError::Backend {
        backend: "test-backend".into(),
        message: "connection failed: password=seeded-test-credential".into(),
    };
    let redacted = redact_error(err);
    assert!(!redacted.contains("seeded-test-credential"));
    assert!(!redacted.contains("password="));
}

#[test]
fn lost_durable_record_refuses_admission() {
    struct LosesRecords {
        local: LocalRecords,
        lost: AtomicBool,
    }
    impl RecordsFixture for LosesRecords {
        fn info(&self) -> BackendInfo {
            self.local.info()
        }
        fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
            self.local.open()
        }
        fn interrupt_append(
            &self,
            input: &ObservationInput,
            fault: FaultKind,
        ) -> Result<FaultOutcome, StoreError> {
            let outcome = self.local.interrupt_append(input, fault)?;
            if fault == FaultKind::KillDurable {
                self.lost.store(true, Ordering::SeqCst);
                rusqlite::Connection::open(self.local.db_path())
                    .unwrap()
                    .execute(
                        "DELETE FROM observations WHERE native_id = ?1",
                        [&input.native_id],
                    )
                    .unwrap();
            }
            Ok(outcome)
        }
        fn interrupt_commit(
            &self,
            expected: &ViewMeta,
            next: &ViewMeta,
            rows: &[DerivedRecord],
        ) -> Result<FaultOutcome, StoreError> {
            self.local.interrupt_commit(expected, next, rows)
        }
        fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
            self.local.skew_clock(delta_ms)
        }
        fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
            self.local.export_and_restore()
        }
    }

    let fixture = LosesRecords {
        local: LocalRecords::new(),
        lost: AtomicBool::new(false),
    };
    let report = records_suite(&fixture, SuiteConfig::new(7));
    assert!(fixture.lost.load(Ordering::SeqCst));
    assert!(!report.passed());
    assert!(
        report
            .fault_scenarios()
            .iter()
            .any(|s| s.fault == FaultKind::KillDurable && s.status == FaultStatus::Failed),
        "{}",
        report.to_json()
    );
    assert!(
        report
            .admit(SqliteStore::descriptor(), report.backend())
            .is_err()
    );
}

#[test]
fn lost_durable_file_refuses_admission() {
    struct LosesFiles(LocalFiles);
    impl FilesFixture for LosesFiles {
        fn info(&self) -> BackendInfo {
            self.0.info()
        }
        fn open(&self) -> Result<Box<dyn FileStore + Send + Sync>, StoreError> {
            self.0.open()
        }
        fn interrupt_put(
            &self,
            bytes: &[u8],
            fault: FaultKind,
        ) -> Result<FaultOutcome, StoreError> {
            let outcome = self.0.interrupt_put(bytes, fault)?;
            if fault == FaultKind::KillDurable {
                std::fs::remove_file(self.0.files_path().join(sha256_hex(bytes)))?;
            }
            Ok(outcome)
        }
        fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
            self.0.skew_clock(delta_ms)
        }
        fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
            self.0.export_and_restore()
        }
        fn corrupt(&self, digest: &FileDigest) -> Result<FaultOutcome, StoreError> {
            self.0.corrupt(digest)
        }
    }

    let report = files_suite(&LosesFiles(LocalFiles::new()), SuiteConfig::new(7));
    assert!(!report.passed());
    assert!(
        report
            .fault_scenarios()
            .iter()
            .any(|s| s.fault == FaultKind::KillDurable && s.status == FaultStatus::Failed),
        "{}",
        report.to_json()
    );
    assert!(
        report
            .admit(FilesystemFileStore::descriptor(), report.backend())
            .is_err()
    );
}

#[test]
fn all_six_storage_roles_have_distinct_suite_coverage() {
    assert_eq!(StorageRole::ALL.len(), 6);
    assert_eq!(
        StorageRole::ALL
            .iter()
            .flat_map(|r| r.required_guarantees().iter().copied())
            .filter(|g| matches!(
                g,
                Guarantee::AtomicMultiRecordCommit
                    | Guarantee::CompareAndSet
                    | Guarantee::UniqueKeys
                    | Guarantee::ReadYourOwnWrites
                    | Guarantee::OrderedAppend
                    | Guarantee::ObjectsDurableBeforeRefs
                    | Guarantee::AtomicRefUpdatesWithExpectedValues
                    | Guarantee::ContentAddressed
                    | Guarantee::WriteOnce
                    | Guarantee::RangeReads
                    | Guarantee::Checksums
                    | Guarantee::RepeatableUpsert
                    | Guarantee::TaggedWithSourceRevision
                    | Guarantee::OsProtected
            ))
            .count(),
        16 // RepeatableUpsert & TaggedWithSourceRevision appear on both Relationships and Search
    );
}
