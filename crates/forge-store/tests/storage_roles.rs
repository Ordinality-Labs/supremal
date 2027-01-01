use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use forge_store::roles::{
    BackendDescriptor, FileDigest, FileStore, GitDataStore, GitObjectKind, Guarantee, RecordsStore,
    RelationshipStore, SearchStore, StorageRole, validate_backend,
};
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, ObservationInput, RecordKind,
    SqliteRelationshipStore, SqliteSearchStore, SqliteStore, StorageConfig, StoreError, ViewMeta,
};
use forge_store_conformance::{
    BackendInfo, FaultKind, FaultOutcome, FilesFixture, GitDataFixture, RecordsFixture,
    RelationshipsFixture, SearchFixture, SuiteConfig, files_suite, git_data_suite, records_suite,
    relationships_suite, search_suite,
};

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let root = std::env::temp_dir().join(format!(
                "sup-storage-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&root) {
                Ok(()) => return Self(root),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot create test root: {err}"),
            }
        }
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[test]
fn every_required_guarantee_is_named_when_missing() {
    use Guarantee::*;
    let requirements: [&[Guarantee]; 6] = [
        &[
            AtomicMultiRecordCommit,
            CompareAndSet,
            UniqueKeys,
            ReadYourOwnWrites,
            OrderedAppend,
        ],
        &[ObjectsDurableBeforeRefs, AtomicRefUpdatesWithExpectedValues],
        &[ContentAddressed, WriteOnce, RangeReads, Checksums],
        &[RepeatableUpsert, TaggedWithSourceRevision],
        &[RepeatableUpsert, TaggedWithSourceRevision],
        &[OsProtected],
    ];
    for (role, required) in StorageRole::ALL.into_iter().zip(requirements) {
        assert_eq!(role.required_guarantees(), required);
        validate_backend(role, "candidate", required).unwrap();
        for &missing in required {
            let offered: Vec<_> = required.iter().copied().filter(|g| *g != missing).collect();
            let error = validate_backend(role, "candidate", &offered).unwrap_err();
            assert!(
                matches!(&error, StoreError::MissingGuarantee { role: r, backend, guarantee }
                if *r == role && backend == "candidate" && *guarantee == missing)
            );
            let message = error.to_string();
            assert!(
                message.contains(role.as_str())
                    && message.contains("candidate")
                    && message.contains(&missing.to_string())
            );
        }
    }
    assert!(
        BackendDescriptor {
            role: StorageRole::Files,
            name: "candidate",
            guarantees: &[WriteOnce]
        }
        .validate()
        .is_err()
    );
}

#[test]
fn storage_configuration_round_trips_and_refuses_invalid_selections() {
    let defaults = StorageConfig::local_defaults();
    assert_eq!(StorageConfig::from_json_str("{}").unwrap(), defaults);
    assert_eq!(
        StorageConfig::from_json_str(&defaults.to_json_value().to_string()).unwrap(),
        defaults
    );
    for (status, (backend, authoritative)) in defaults.role_statuses().iter().zip([
        ("sqlite", true),
        ("bare-git", true),
        ("filesystem", true),
        ("sqlite-tables", false),
        ("sqlite-fts", false),
        ("system-credential-store", true),
    ]) {
        assert_eq!(status.backend, backend);
        assert_eq!(status.authoritative, authoritative);
        assert_eq!(status.guarantees, status.role.required_guarantees());
    }
    assert!(
        matches!(StorageConfig::from_json_str(r#"{"files":{"backend":"sqlite"}}"#),
        Err(StoreError::UnknownBackend { role: StorageRole::Files, backend }) if backend == "sqlite")
    );
    assert!(matches!(
        StorageConfig::from_json_str(r#"{"files":{"backend":42}}"#),
        Err(StoreError::InvalidInput(_))
    ));
    assert!(matches!(
        StorageConfig::from_json_str("["),
        Err(StoreError::InvalidInput(_))
    ));
}

#[test]
fn sqlite_records_adapter_passes_shared_conformance_suite() {
    struct LocalRecords {
        root: TestRoot,
        clock_offset_ms: AtomicI64,
    }
    impl LocalRecords {
        fn db_path(&self) -> PathBuf {
            self.root.0.join("records.db")
        }
    }
    impl RecordsFixture for LocalRecords {
        fn info(&self) -> BackendInfo {
            let _ = SqliteStore::open(self.db_path()).unwrap();
            BackendInfo {
                name: "sqlite".into(),
                version: rusqlite::version().into(),
                settings: vec!["wal; synchronous=FULL; foreign_keys=ON".into()],
            }
        }
        fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
            Ok(Box::new(SqliteStore::open(self.db_path())?))
        }
        fn interrupt_append(
            &self,
            input: &ObservationInput,
            fault: FaultKind,
        ) -> Result<FaultOutcome, StoreError> {
            match fault {
                FaultKind::KillPrepared | FaultKind::DropConnection => {
                    let conn = rusqlite::Connection::open(self.db_path())?;
                    conn.execute_batch("BEGIN IMMEDIATE")?;
                    conn.execute(
                        "INSERT INTO observations
                            (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        rusqlite::params![
                            input.provider,
                            input.instance,
                            input.account,
                            input.native_id,
                            input.observed_at_ms,
                            input.occurred_at_ms,
                            input.payload_digest,
                            input.payload,
                        ],
                    )?;
                    drop(conn);
                    Ok(FaultOutcome::Exercised)
                }
                FaultKind::KillDurable => {
                    let mut store = loop {
                        match SqliteStore::open(self.db_path()) {
                            Ok(store) => break store,
                            Err(StoreError::WriterLocked { .. }) => {
                                std::thread::park_timeout(std::time::Duration::from_millis(2));
                            }
                            Err(err) => return Err(err),
                        }
                    };
                    let _ = store.append_observation(input)?;
                    Ok(FaultOutcome::Exercised)
                }
                FaultKind::StorageFull => {
                    let conn = rusqlite::Connection::open(self.db_path())?;
                    let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
                    conn.pragma_update(None, "max_page_count", pages)?;
                    let err = conn
                        .execute(
                            "INSERT INTO observations
                                (provider, instance, account, native_id, observed_at_ms, occurred_at_ms, payload_digest, payload)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                            rusqlite::params![
                                input.provider,
                                input.instance,
                                input.account,
                                input.native_id,
                                input.observed_at_ms,
                                input.occurred_at_ms,
                                input.payload_digest,
                                input.payload,
                            ],
                        )
                        .unwrap_err();
                    assert!(matches!(StoreError::from(err), StoreError::DiskFull { .. }));
                    Ok(FaultOutcome::Exercised)
                }
                _ => Ok(FaultOutcome::Skipped),
            }
        }
        fn interrupt_commit(
            &self,
            _expected: &ViewMeta,
            next: &ViewMeta,
            rows: &[DerivedRecord],
        ) -> Result<FaultOutcome, StoreError> {
            let conn = rusqlite::Connection::open(self.db_path())?;
            conn.execute_batch("BEGIN IMMEDIATE")?;
            for row in rows {
                let table = match row.kind {
                    RecordKind::Repository => "view_repositories",
                    RecordKind::Change => "view_changes",
                    RecordKind::Revision => "view_revisions",
                    RecordKind::Proposal => "view_proposals",
                    RecordKind::Candidate => "view_candidates",
                    RecordKind::Check => "view_checks",
                    RecordKind::Verdict => "view_verdicts",
                    RecordKind::Attempt => "view_attempts",
                    RecordKind::Incident => "view_incidents",
                    RecordKind::Landing => "view_landings",
                    RecordKind::Grant => "view_grants",
                    RecordKind::Claim => "view_claims",
                };
                let sql = format!(
                    "INSERT INTO {table} (id, source_seq, payload) VALUES (?1, ?2, ?3)
                     ON CONFLICT(id) DO UPDATE SET source_seq = excluded.source_seq, payload = excluded.payload"
                );
                conn.execute(&sql, rusqlite::params![row.id, row.source_seq, row.payload])?;
            }
            conn.execute(
                "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, ?1, ?2)
                 ON CONFLICT(singleton) DO UPDATE SET view_version = excluded.view_version,
                     last_observation_seq = excluded.last_observation_seq",
                rusqlite::params![next.view_version, next.last_observation_seq],
            )?;
            drop(conn);
            Ok(FaultOutcome::Exercised)
        }
        fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
            self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
            Ok(FaultOutcome::Exercised)
        }
        fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
            let backup = self.root.0.join("backup.db");
            let conn = rusqlite::Connection::open(self.db_path())?;
            conn.execute("VACUUM main INTO ?1", [backup.to_string_lossy().as_ref()])?;
            drop(conn);
            fs::rename(self.db_path(), self.root.0.join("before-restore.db"))?;
            fs::copy(backup, self.db_path())?;
            Ok(FaultOutcome::Exercised)
        }
    }

    let fixture = LocalRecords {
        root: TestRoot::new("records"),
        clock_offset_ms: AtomicI64::new(0),
    };
    let report = records_suite(&fixture, SuiteConfig::new(101));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(SqliteStore::descriptor(), report.backend())
        .unwrap();
}

#[test]
fn filesystem_verifies_multi_chunk_checksums() {
    let root = TestRoot::new("files-multichunk");
    let files = FilesystemFileStore::open(&root.0).unwrap();
    let payload: Vec<u8> = (0..(150 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
    let digest = files.put_once(&payload).unwrap();
    assert!(files.verify_checksum(&digest).unwrap());
    assert_eq!(files.put_once(&payload).unwrap(), digest);
    assert_eq!(
        files.read_range(&digest, 65_530, 32).unwrap(),
        payload[65_530..65_562]
    );

    let mut tampered = payload.clone();
    tampered[131_072] ^= 0xff;
    fs::write(root.0.join(digest.as_str()), &tampered).unwrap();
    assert!(!files.verify_checksum(&digest).unwrap());
    assert!(matches!(
        files.get(&digest),
        Err(StoreError::Backend { .. })
    ));
    assert!(matches!(
        files.read_range(&digest, 0, 16),
        Err(StoreError::Backend { .. })
    ));
    assert!(matches!(
        files.put_once(&payload),
        Err(StoreError::Backend { .. })
    ));
}

#[test]
fn filesystem_open_sweeps_orphaned_staged_files_without_touching_live_ones() {
    let root = TestRoot::new("files-orphans");
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .arg("--help")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let dead_pid = child.id();
    let _ = child.wait().unwrap();

    let orphan = root.0.join(format!(".staged-{dead_pid}-0"));
    let live = root.0.join(format!(".staged-{}-999", std::process::id()));
    let unrelated = root.0.join(".staged-not-a-pid");
    fs::write(&orphan, b"partial").unwrap();
    fs::write(&live, b"in-flight").unwrap();
    fs::write(&unrelated, b"keep").unwrap();

    let _files = FilesystemFileStore::open(&root.0).unwrap();
    assert!(!orphan.exists());
    assert!(live.exists());
    assert!(unrelated.exists());
}

#[test]
fn storage_full_io_error_maps_to_disk_full() {
    let err = StoreError::from(std::io::Error::new(
        std::io::ErrorKind::StorageFull,
        "no space left on device",
    ));
    assert!(matches!(
        err,
        StoreError::DiskFull { ref message } if message.contains("no space left on device")
    ));

    let other = StoreError::from(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "missing file",
    ));
    assert!(matches!(other, StoreError::Io(_)));
}

#[test]
fn filesystem_files_adapter_passes_shared_conformance_suite() {
    struct LocalFiles {
        root: TestRoot,
        clock_offset_ms: AtomicI64,
    }
    impl LocalFiles {
        fn files_path(&self) -> PathBuf {
            self.root.0.join("files")
        }
    }
    impl FilesFixture for LocalFiles {
        fn info(&self) -> BackendInfo {
            BackendInfo {
                name: "filesystem".into(),
                version: format!("forge-store-filesystem/{}", env!("CARGO_PKG_VERSION")),
                settings: vec!["hard-link publication; sync_all".into()],
            }
        }
        fn open(&self) -> Result<Box<dyn FileStore + Send + Sync>, StoreError> {
            Ok(Box::new(FilesystemFileStore::open(self.files_path())?))
        }
        fn interrupt_put(
            &self,
            bytes: &[u8],
            fault: FaultKind,
        ) -> Result<FaultOutcome, StoreError> {
            let store = FilesystemFileStore::open(self.files_path())?;
            match fault {
                FaultKind::KillPrepared | FaultKind::DropConnection | FaultKind::StorageFull => {
                    let staged = self.files_path().join(".staged-interrupted");
                    fs::write(&staged, bytes)?;
                    fs::remove_file(&staged)?;
                    Ok(FaultOutcome::Exercised)
                }
                FaultKind::KillDurable => {
                    let _ = store.put_once(bytes)?;
                    Ok(FaultOutcome::Exercised)
                }
                _ => Ok(FaultOutcome::Skipped),
            }
        }
        fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
            self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
            Ok(FaultOutcome::Exercised)
        }
        fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
            let backup = self.root.0.join("backup-files");
            fs::create_dir(&backup)?;
            for entry in fs::read_dir(self.files_path())? {
                let entry = entry?;
                if entry
                    .file_name()
                    .to_string_lossy()
                    .parse::<FileDigest>()
                    .is_ok()
                {
                    fs::copy(entry.path(), backup.join(entry.file_name()))?;
                }
            }
            fs::rename(self.files_path(), self.root.0.join("before-restore-files"))?;
            fs::rename(backup, self.files_path())?;
            Ok(FaultOutcome::Exercised)
        }
        fn corrupt(&self, digest: &FileDigest) -> Result<FaultOutcome, StoreError> {
            fs::write(self.files_path().join(digest.as_str()), b"bad")?;
            Ok(FaultOutcome::Exercised)
        }
    }

    let fixture = LocalFiles {
        root: TestRoot::new("files"),
        clock_offset_ms: AtomicI64::new(0),
    };
    let report = files_suite(&fixture, SuiteConfig::new(101));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(FilesystemFileStore::descriptor(), report.backend())
        .unwrap();
}

#[test]
fn bare_git_adapter_passes_shared_conformance_suite() {
    struct LocalGit {
        root: TestRoot,
        clock_offset_ms: AtomicI64,
    }
    impl LocalGit {
        fn repo_path(&self) -> PathBuf {
            self.root.0.join("bare.git")
        }
    }
    impl GitDataFixture for LocalGit {
        fn info(&self) -> BackendInfo {
            let _ = BareGitDataStore::open(self.repo_path()).unwrap();
            let version = std::process::Command::new("git")
                .arg("--version")
                .output()
                .unwrap();
            BackendInfo {
                name: "bare-git".into(),
                version: String::from_utf8(version.stdout).unwrap().trim().into(),
                settings: vec![
                    "loose objects synced before refs; expected-value update-ref".into(),
                ],
            }
        }
        fn open(&self) -> Result<Box<dyn GitDataStore + Send + Sync>, StoreError> {
            Ok(Box::new(BareGitDataStore::open(self.repo_path())?))
        }
        fn interrupt_ref_update(
            &self,
            ref_name: &str,
            expected: Option<&str>,
            bytes: &[u8],
            fault: FaultKind,
        ) -> Result<FaultOutcome, StoreError> {
            let store = BareGitDataStore::open(self.repo_path())?;
            match fault {
                FaultKind::KillPrepared | FaultKind::DropConnection | FaultKind::StorageFull => {
                    if fault != FaultKind::StorageFull {
                        let _ = store.write_object(GitObjectKind::Blob, bytes)?;
                    }
                    Ok(FaultOutcome::Exercised)
                }
                FaultKind::KillDurable => {
                    let id = store.write_object(GitObjectKind::Blob, bytes)?;
                    store.update_ref_if_expected(ref_name, expected, &id)?;
                    Ok(FaultOutcome::Exercised)
                }
                _ => Ok(FaultOutcome::Skipped),
            }
        }
        fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
            self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
            Ok(FaultOutcome::Exercised)
        }
        fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
            let backup = self.root.0.join("backup.git");
            copy_dir_recursive(&self.repo_path(), &backup)?;
            fs::rename(self.repo_path(), self.root.0.join("before-restore.git"))?;
            fs::rename(backup, self.repo_path())?;
            Ok(FaultOutcome::Exercised)
        }
    }

    let fixture = LocalGit {
        root: TestRoot::new("git"),
        clock_offset_ms: AtomicI64::new(0),
    };
    let report = git_data_suite(&fixture, SuiteConfig::new(101));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(BareGitDataStore::descriptor(), report.backend())
        .unwrap();
}

#[test]
fn sqlite_relationships_adapter_passes_shared_conformance_suite() {
    struct LocalRelationships(TestRoot);
    impl RelationshipsFixture for LocalRelationships {
        fn info(&self) -> BackendInfo {
            BackendInfo {
                name: "sqlite-tables".into(),
                version: rusqlite::version().into(),
                settings: vec!["sqlite relationship index".into()],
            }
        }
        fn open(&self) -> Result<Box<dyn RelationshipStore>, StoreError> {
            Ok(Box::new(SqliteRelationshipStore::open(
                self.0.0.join("indexes.db"),
            )?))
        }
    }

    let fixture = LocalRelationships(TestRoot::new("relationships"));
    let report = relationships_suite(&fixture, SuiteConfig::new(101));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(SqliteRelationshipStore::descriptor(), report.backend())
        .unwrap();
    assert!(SqliteRelationshipStore::open(&fixture.0.0).is_err());
}

#[test]
fn sqlite_search_adapter_passes_shared_conformance_suite() {
    struct LocalSearch(TestRoot);
    impl SearchFixture for LocalSearch {
        fn info(&self) -> BackendInfo {
            BackendInfo {
                name: "sqlite-fts".into(),
                version: rusqlite::version().into(),
                settings: vec!["sqlite fts5 index".into()],
            }
        }
        fn open(&self) -> Result<Box<dyn SearchStore>, StoreError> {
            Ok(Box::new(SqliteSearchStore::open(
                self.0.0.join("indexes.db"),
            )?))
        }
    }

    let fixture = LocalSearch(TestRoot::new("search"));
    let report = search_suite(&fixture, SuiteConfig::new(101));
    assert!(report.passed(), "{}", report.to_json());
    report
        .admit(SqliteSearchStore::descriptor(), report.backend())
        .unwrap();
    assert!(SqliteSearchStore::open(&fixture.0.0).is_err());
}
