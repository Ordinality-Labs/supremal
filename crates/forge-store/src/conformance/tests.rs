mod broken;
mod durability;
mod local;

use super::*;
use crate::roles::{SYSTEM_SECRET_BACKEND, StorageRole};
use crate::{
    BareGitDataStore, FilesystemFileStore, SqliteRelationshipStore, SqliteSearchStore, SqliteStore,
};
use local::{LocalFiles, LocalRecords, Root, sqlite_info};

#[test]
#[ignore = "child process checkpoint worker; exercised by the conformance suites"]
fn process_worker() {
    let root = std::env::var_os("SUP_STORAGE_CONFORMANCE_ROOT")
        .expect("worker needs a disposable fixture root");
    local::worker(std::path::Path::new(&root));
}

#[test]
fn sqlite_passes_seeded_races_crashes_lost_replies_and_restore() {
    let report = records_suite(&LocalRecords::new(), 42);
    println!("{}", report.to_json());
    report
        .admit(SqliteStore::descriptor(), &report.backend)
        .unwrap();
    let repeated = records_suite(&LocalRecords::new(), 42);
    assert_eq!(report, repeated);
    let changed = records_suite(&LocalRecords::new(), 43);
    assert!(changed.passed(), "{}", changed.to_json());
    assert_ne!(
        report.to_json()["workload_digest"],
        changed.to_json()["workload_digest"]
    );
}

#[test]
fn filesystem_passes_seeded_races_crashes_lost_replies_and_restore() {
    let report = files_suite(&LocalFiles::new(), 42);
    println!("{}", report.to_json());
    report
        .admit(FilesystemFileStore::descriptor(), &report.backend)
        .unwrap();
    assert_eq!(report, files_suite(&LocalFiles::new(), 42));
}

#[test]
fn git_and_rebuildable_indexes_pass_their_role_suites() {
    let root = Root::new();
    let git = BareGitDataStore::open(root.0.join("repo.git")).unwrap();
    let version = std::process::Command::new("git")
        .arg("--version")
        .output()
        .unwrap();
    let report = git_suite(
        &git,
        BackendInfo {
            name: "bare-git".into(),
            version: String::from_utf8(version.stdout).unwrap().trim().into(),
            settings: vec!["loose objects synced before refs; expected-value update-ref".into()],
        },
        42,
    );
    report
        .admit(BareGitDataStore::descriptor(), &report.backend)
        .unwrap();
    let mut relationships = SqliteRelationshipStore::open(root.0.join("indexes.db")).unwrap();
    let report = relationships_suite(
        &mut relationships,
        sqlite_info("sqlite-tables", &root.0.join("indexes.db")),
        42,
    );
    report
        .admit(SqliteRelationshipStore::descriptor(), &report.backend)
        .unwrap();
    let mut search = SqliteSearchStore::open(root.0.join("indexes.db")).unwrap();
    let report = search_suite(
        &mut search,
        sqlite_info("sqlite-fts", &root.0.join("indexes.db")),
        42,
    );
    report
        .admit(SqliteSearchStore::descriptor(), &report.backend)
        .unwrap();
}

#[test]
fn incomplete_metadata_failed_reports_and_wrong_roles_are_never_admitted() {
    let report = Report::new(
        StorageRole::Records,
        BackendInfo {
            name: "sqlite".into(),
            version: "".into(),
            settings: vec![],
        },
        42,
    );
    assert!(!report.passed());
    assert!(
        report
            .admit(SqliteStore::descriptor(), &report.backend)
            .is_err()
    );
    let report = files_suite(&LocalFiles::new(), 42);
    assert!(
        report
            .admit(SqliteStore::descriptor(), &report.backend)
            .is_err()
    );
    assert!(
        report
            .admit(SYSTEM_SECRET_BACKEND, &report.backend)
            .is_err()
    );
    let mut wrong = FilesystemFileStore::descriptor();
    wrong.name = "untested-backend";
    assert!(report.admit(wrong, &report.backend).is_err());
    let mut changed = report.backend.clone();
    changed.version.push_str("-changed");
    assert!(
        report
            .admit(FilesystemFileStore::descriptor(), &changed)
            .is_err()
    );
    changed = report.backend.clone();
    changed.settings.push("changed-setting".into());
    assert!(
        report
            .admit(FilesystemFileStore::descriptor(), &changed)
            .is_err()
    );
}

#[test]
fn reports_do_not_include_sensitive_provider_error_details() {
    let mut report = Report::new(
        StorageRole::Records,
        BackendInfo {
            name: "test-backend".into(),
            version: "test-version".into(),
            settings: vec!["test-settings".into()],
        },
        42,
    );
    let err = StoreError::Backend {
        backend: "test-backend".into(),
        message: "connection failed: password=seeded-test-credential".into(),
    };
    report.check("connection_failure", None, Err(error(err)));
    let json = report.to_json().to_string();
    assert!(!json.contains("seeded-test-credential"));
    assert!(!json.contains("password="));
    assert!(!report.passed());
}
