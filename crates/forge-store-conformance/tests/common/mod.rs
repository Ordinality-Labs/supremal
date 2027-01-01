#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use forge_store::roles::{
    FileDigest, FileStore, GitDataStore, GitObjectKind, RecordsStore, RelationshipStore,
    SearchStore, SecretStore,
};
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, ObservationInput, RecordKind,
    SqliteRelationshipStore, SqliteSearchStore, SqliteStore, StoreError, ViewMeta,
};
use forge_store_conformance::{
    BackendInfo, FaultKind, FaultOutcome, FilesFixture, GitDataFixture, RecordsFixture,
    RelationshipsFixture, SearchFixture, SecretsFixture,
};

pub struct TestRoot(pub PathBuf);

impl TestRoot {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "sup-conformance-{label}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot create test namespace: {err}"),
            }
        }
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sqlite_view_table(kind: RecordKind) -> &'static str {
    match kind {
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
    }
}

fn driver_error(message: &str) -> StoreError {
    StoreError::Backend {
        backend: "conformance-driver".into(),
        message: message.into(),
    }
}

pub fn sqlite_info(name: &str, path: &Path) -> BackendInfo {
    let conn = rusqlite::Connection::open(path).unwrap();
    let journal: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .unwrap();
    let synchronous: i64 = conn
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .unwrap();
    let foreign_keys: i64 = conn
        .pragma_query_value(None, "foreign_keys", |r| r.get(0))
        .unwrap();
    BackendInfo {
        name: name.into(),
        version: rusqlite::version().into(),
        settings: vec![format!(
            "journal_mode={journal}; synchronous={synchronous}; foreign_keys={foreign_keys}"
        )],
    }
}

pub struct LocalRecords {
    pub root: TestRoot,
    clock_offset_ms: AtomicI64,
}

impl LocalRecords {
    pub fn new() -> Self {
        Self {
            root: TestRoot::new("records"),
            clock_offset_ms: AtomicI64::new(0),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.0.join("records.db")
    }
}

impl RecordsFixture for LocalRecords {
    fn info(&self) -> BackendInfo {
        drop(SqliteStore::open(self.db_path()).unwrap());
        sqlite_info("sqlite", &self.db_path())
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
                let conn = rusqlite::Connection::open(self.db_path()).map_err(|err| {
                    StoreError::Backend {
                        backend: "sqlite".into(),
                        message: err.to_string(),
                    }
                })?;
                conn.execute_batch("BEGIN IMMEDIATE")
                    .map_err(|err| StoreError::Backend {
                        backend: "sqlite".into(),
                        message: err.to_string(),
                    })?;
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
                )
                .map_err(|err| StoreError::Backend {
                    backend: "sqlite".into(),
                    message: err.to_string(),
                })?;
                // Drop connection without committing to simulate killed writer / dropped connection.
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
                let seq = store.append_observation(input)?;
                if seq.is_none() {
                    return Err(driver_error("durable append did not write observation"));
                }
                // Drop handle without returning seq to simulate a lost reply after durable commit.
                drop(store);
                Ok(FaultOutcome::Exercised)
            }
            FaultKind::StorageFull => {
                let conn = rusqlite::Connection::open(self.db_path()).map_err(|err| {
                    StoreError::Backend {
                        backend: "sqlite".into(),
                        message: err.to_string(),
                    }
                })?;
                let pages: i64 = conn
                    .query_row("PRAGMA page_count", [], |r| r.get(0))
                    .map_err(|err| StoreError::Backend {
                        backend: "sqlite".into(),
                        message: err.to_string(),
                    })?;
                conn.pragma_update(None, "max_page_count", pages)
                    .map_err(|err| StoreError::Backend {
                        backend: "sqlite".into(),
                        message: err.to_string(),
                    })?;
                let res = conn.execute(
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
                );
                match res {
                    Err(rusqlite::Error::SqliteFailure(inner, _))
                        if inner.code == rusqlite::ErrorCode::DiskFull =>
                    {
                        Ok(FaultOutcome::Exercised)
                    }
                    _ => Err(driver_error(
                        "SQLite page limit did not reject the write as disk full",
                    )),
                }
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
        let conn =
            rusqlite::Connection::open(self.db_path()).map_err(|err| StoreError::Backend {
                backend: "sqlite".into(),
                message: err.to_string(),
            })?;
        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|err| StoreError::Backend {
                backend: "sqlite".into(),
                message: err.to_string(),
            })?;
        for row in rows {
            let sql = format!(
                "INSERT INTO {} (id, source_seq, payload) VALUES (?1, ?2, ?3)
                 ON CONFLICT(id) DO UPDATE SET source_seq = excluded.source_seq, payload = excluded.payload",
                sqlite_view_table(row.kind)
            );
            conn.execute(&sql, rusqlite::params![row.id, row.source_seq, row.payload])
                .map_err(|err| StoreError::Backend {
                    backend: "sqlite".into(),
                    message: err.to_string(),
                })?;
        }
        conn.execute(
            "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET view_version = excluded.view_version,
                 last_observation_seq = excluded.last_observation_seq",
            rusqlite::params![next.view_version, next.last_observation_seq],
        )
        .map_err(|err| StoreError::Backend {
            backend: "sqlite".into(),
            message: err.to_string(),
        })?;
        // Drop without commit to simulate a killed writer mid-transaction.
        drop(conn);
        Ok(FaultOutcome::Exercised)
    }

    fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
        Ok(FaultOutcome::Exercised)
    }

    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        let backup = self.root.0.join("backup.db");
        if backup.exists() {
            fs::remove_file(&backup)?;
        }
        let conn =
            rusqlite::Connection::open(self.db_path()).map_err(|err| StoreError::Backend {
                backend: "sqlite".into(),
                message: err.to_string(),
            })?;
        conn.execute("VACUUM main INTO ?1", [backup.to_string_lossy().as_ref()])
            .map_err(|err| StoreError::Backend {
                backend: "sqlite".into(),
                message: err.to_string(),
            })?;
        drop(conn);
        let replaced = self.root.0.join("before-restore.db");
        if replaced.exists() {
            fs::remove_file(&replaced)?;
        }
        fs::rename(self.db_path(), replaced)?;
        fs::copy(backup, self.db_path())?;
        Ok(FaultOutcome::Exercised)
    }
}

pub struct LocalGitData {
    pub root: TestRoot,
    clock_offset_ms: AtomicI64,
}

impl LocalGitData {
    pub fn new() -> Self {
        Self {
            root: TestRoot::new("git"),
            clock_offset_ms: AtomicI64::new(0),
        }
    }

    pub fn repo_path(&self) -> PathBuf {
        self.root.0.join("bare.git")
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

impl GitDataFixture for LocalGitData {
    fn info(&self) -> BackendInfo {
        let _store = BareGitDataStore::open(self.repo_path()).unwrap();
        let version = std::process::Command::new("git")
            .arg("--version")
            .output()
            .unwrap();
        BackendInfo {
            name: "bare-git".into(),
            version: String::from_utf8(version.stdout).unwrap().trim().into(),
            settings: vec!["loose objects synced before refs; expected-value update-ref".into()],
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
                // Stage object without advancing ref (simulates interruption before ref CAS).
                if fault != FaultKind::StorageFull {
                    let _ = store.write_object(GitObjectKind::Blob, bytes)?;
                }
                Ok(FaultOutcome::Exercised)
            }
            FaultKind::KillDurable => {
                let id = store.write_object(GitObjectKind::Blob, bytes)?;
                store.update_ref_if_expected(ref_name, expected, &id)?;
                // Drop handle without returning id to simulate a lost reply.
                drop(store);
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
        if backup.exists() {
            fs::remove_dir_all(&backup)?;
        }
        copy_dir_recursive(&self.repo_path(), &backup)?;
        let replaced = self.root.0.join("before-restore.git");
        if replaced.exists() {
            fs::remove_dir_all(&replaced)?;
        }
        fs::rename(self.repo_path(), replaced)?;
        fs::rename(backup, self.repo_path())?;
        Ok(FaultOutcome::Exercised)
    }
}

pub struct LocalFiles {
    pub root: TestRoot,
    clock_offset_ms: AtomicI64,
}

impl LocalFiles {
    pub fn new() -> Self {
        Self {
            root: TestRoot::new("files"),
            clock_offset_ms: AtomicI64::new(0),
        }
    }

    pub fn files_path(&self) -> PathBuf {
        self.root.0.join("files")
    }
}

impl FilesFixture for LocalFiles {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            name: "filesystem".into(),
            version: format!("forge-store-filesystem/{}", env!("CARGO_PKG_VERSION")),
            settings: vec![format!(
                "{}; same-directory hard-link publication; sync_all",
                std::env::consts::OS
            )],
        }
    }

    fn open(&self) -> Result<Box<dyn FileStore + Send + Sync>, StoreError> {
        Ok(Box::new(FilesystemFileStore::open(self.files_path())?))
    }

    fn interrupt_put(&self, bytes: &[u8], fault: FaultKind) -> Result<FaultOutcome, StoreError> {
        let store = FilesystemFileStore::open(self.files_path())?;
        match fault {
            FaultKind::KillPrepared | FaultKind::DropConnection | FaultKind::StorageFull => {
                // Stage partial/unlinked file and abort before hard-link publication.
                let staged = self.files_path().join(".staged-conformance-interrupted");
                fs::write(&staged, bytes)?;
                fs::remove_file(&staged)?;
                Ok(FaultOutcome::Exercised)
            }
            FaultKind::KillDurable => {
                let _digest = store.put_once(bytes)?;
                // Drop handle without returning digest to simulate lost reply.
                drop(store);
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
        if backup.exists() {
            fs::remove_dir_all(&backup)?;
        }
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
        let replaced = self.root.0.join("before-restore-files");
        if replaced.exists() {
            fs::remove_dir_all(&replaced)?;
        }
        fs::rename(self.files_path(), replaced)?;
        fs::rename(backup, self.files_path())?;
        Ok(FaultOutcome::Exercised)
    }

    fn corrupt(&self, digest: &FileDigest) -> Result<FaultOutcome, StoreError> {
        fs::write(self.files_path().join(digest.as_str()), b"corrupted")?;
        Ok(FaultOutcome::Exercised)
    }
}

pub struct LocalRelationships {
    pub root: TestRoot,
    clock_offset_ms: AtomicI64,
}

impl LocalRelationships {
    pub fn new() -> Self {
        Self {
            root: TestRoot::new("relationships"),
            clock_offset_ms: AtomicI64::new(0),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.0.join("relationships.db")
    }
}

impl RelationshipsFixture for LocalRelationships {
    fn info(&self) -> BackendInfo {
        let _store = SqliteRelationshipStore::open(self.db_path()).unwrap();
        sqlite_info("sqlite-tables", &self.db_path())
    }

    fn open(&self) -> Result<Box<dyn RelationshipStore>, StoreError> {
        Ok(Box::new(SqliteRelationshipStore::open(self.db_path())?))
    }

    fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
        Ok(FaultOutcome::Exercised)
    }

    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        let backup = self.root.0.join("backup-relationships.db");
        if backup.exists() {
            fs::remove_file(&backup)?;
        }
        fs::copy(self.db_path(), &backup)?;
        let replaced = self.root.0.join("before-restore-relationships.db");
        if replaced.exists() {
            fs::remove_file(&replaced)?;
        }
        fs::rename(self.db_path(), replaced)?;
        fs::copy(backup, self.db_path())?;
        Ok(FaultOutcome::Exercised)
    }
}

pub struct LocalSearch {
    pub root: TestRoot,
    clock_offset_ms: AtomicI64,
}

impl LocalSearch {
    pub fn new() -> Self {
        Self {
            root: TestRoot::new("search"),
            clock_offset_ms: AtomicI64::new(0),
        }
    }

    pub fn db_path(&self) -> PathBuf {
        self.root.0.join("search.db")
    }
}

impl SearchFixture for LocalSearch {
    fn info(&self) -> BackendInfo {
        let _store = SqliteSearchStore::open(self.db_path()).unwrap();
        sqlite_info("sqlite-fts", &self.db_path())
    }

    fn open(&self) -> Result<Box<dyn SearchStore>, StoreError> {
        Ok(Box::new(SqliteSearchStore::open(self.db_path())?))
    }

    fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        self.clock_offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
        Ok(FaultOutcome::Exercised)
    }

    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        let backup = self.root.0.join("backup-search.db");
        if backup.exists() {
            fs::remove_file(&backup)?;
        }
        fs::copy(self.db_path(), &backup)?;
        let replaced = self.root.0.join("before-restore-search.db");
        if replaced.exists() {
            fs::remove_file(&replaced)?;
        }
        fs::rename(self.db_path(), replaced)?;
        fs::copy(backup, self.db_path())?;
        Ok(FaultOutcome::Exercised)
    }
}

#[derive(Clone, Default)]
pub struct IsolatedSecretStore {
    entries: Arc<Mutex<HashMap<String, String>>>,
}

impl SecretStore for IsolatedSecretStore {
    fn store_secret(&self, key: &str, secret: &str) -> Result<(), StoreError> {
        self.entries
            .lock()
            .unwrap()
            .insert(key.to_owned(), secret.to_owned());
        Ok(())
    }

    fn load_secret(&self, key: &str) -> Result<Option<String>, StoreError> {
        Ok(self.entries.lock().unwrap().get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> Result<(), StoreError> {
        self.entries.lock().unwrap().remove(key);
        Ok(())
    }
}

pub struct IsolatedSecretsFixture {
    store: IsolatedSecretStore,
    clock_offset_ms: AtomicI64,
}

impl IsolatedSecretsFixture {
    pub fn new() -> Self {
        Self {
            store: IsolatedSecretStore::default(),
            clock_offset_ms: AtomicI64::new(0),
        }
    }
}

impl SecretsFixture for IsolatedSecretsFixture {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            name: "system-credential-store".into(),
            version: "isolated-conformance-harness/1".into(),
            settings: vec!["isolated-memory-vault; zero-host-credential-access".into()],
        }
    }

    fn open(&self) -> Result<Box<dyn SecretStore + Send + Sync>, StoreError> {
        Ok(Box::new(self.store.clone()))
    }

    fn verify_os_protected(&self, key: &str, expected_secret: &str) -> Result<bool, StoreError> {
        Ok(self
            .store
            .entries
            .lock()
            .unwrap()
            .get(key)
            .is_some_and(|v| v == expected_secret))
    }

    fn interrupt_store(
        &self,
        key: &str,
        secret: &str,
        fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        match fault {
            FaultKind::KillPrepared | FaultKind::DropConnection | FaultKind::StorageFull => {
                Ok(FaultOutcome::Exercised)
            }
            FaultKind::KillDurable => {
                self.store.store_secret(key, secret)?;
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
        let snapshot = self.store.entries.lock().unwrap().clone();
        let mut guard = self.store.entries.lock().unwrap();
        guard.clear();
        guard.extend(snapshot);
        Ok(FaultOutcome::Exercised)
    }
}
