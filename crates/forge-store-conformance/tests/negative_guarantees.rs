//! Negative self-tests pairing each of the 14 `Guarantee` variants with a
//! deliberately broken adapter and verifying that the conformance suite rejects it.

mod common;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use common::{
    IsolatedSecretsFixture, LocalFiles, LocalGitData, LocalRecords, LocalRelationships, LocalSearch,
};
use forge_store::roles::{
    BackendDescriptor, FileDigest, FileStore, GitDataStore, GitObject, GitObjectKind, Guarantee,
    RecordsStore, RelationshipEdge, RelationshipStore, SYSTEM_SECRET_BACKEND, SearchDocument,
    SearchStore, SecretStore,
};
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, NewAction, NewActionLogEntry,
    Observation, ObservationInput, RecordKind, SqliteRelationshipStore, SqliteSearchStore,
    SqliteStore, StoreError, ViewMeta,
};
use forge_store_conformance::{
    BackendInfo, FaultKind, FaultOutcome, FilesFixture, GitDataFixture, RecordsFixture,
    RelationshipsFixture, Report, SearchFixture, SecretsFixture, SuiteConfig, files_suite,
    git_data_suite, records_suite, relationships_suite, search_suite, secrets_suite,
};

fn assert_rejected(report: Report, descriptor: BackendDescriptor, guarantee: Guarantee) {
    assert!(
        report
            .guarantee_outcomes()
            .iter()
            .any(|outcome| outcome.guarantee == guarantee && !outcome.passed),
        "expected broken {guarantee} to fail: {}",
        report.to_json()
    );
    assert!(!report.passed(), "broken {guarantee} unexpectedly passed");
    assert!(
        report.admit(descriptor, report.backend()).is_err(),
        "broken {guarantee} was unexpectedly admitted"
    );
}

// ---------------------------------------------------------------------------
// RecordsStore broken adapters (5 guarantees)
// ---------------------------------------------------------------------------

struct BrokenRecordsFixture {
    local: LocalRecords,
    broken: Guarantee,
}

impl RecordsFixture for BrokenRecordsFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
        Ok(Box::new(BrokenRecords {
            inner: self.local.open()?,
            broken: self.broken,
        }))
    }
    fn interrupt_append(
        &self,
        input: &ObservationInput,
        fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        self.local.interrupt_append(input, fault)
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

struct BrokenRecords {
    inner: Box<dyn RecordsStore>,
    broken: Guarantee,
}

impl RecordsStore for BrokenRecords {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        let result = self.inner.append_observation(input)?;
        if self.broken == Guarantee::UniqueKeys && result.is_none() {
            let mut duplicate = input.clone();
            duplicate.payload_digest.push_str("-duplicate");
            return self.inner.append_observation(&duplicate);
        }
        Ok(result)
    }
    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        let mut rows = self.inner.observations_after(after)?;
        if self.broken == Guarantee::OrderedAppend {
            rows.reverse();
        }
        Ok(rows)
    }
    fn upsert_view(&mut self, row: &DerivedRecord) -> Result<(), StoreError> {
        self.inner.upsert_view(row)
    }
    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        self.inner.view_meta()
    }
    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        if self.broken == Guarantee::ReadYourOwnWrites {
            return Ok(None);
        }
        self.inner.get_derived(kind, id)
    }
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        self.inner.record_action(action)
    }
    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        self.inner.append_action_log(entry)
    }
    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        rows: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        let rows = if self.broken == Guarantee::AtomicMultiRecordCommit {
            &rows[..rows.len().min(1)]
        } else {
            rows
        };
        if self.broken == Guarantee::CompareAndSet {
            let actual = self.inner.view_meta()?;
            return self
                .inner
                .commit_derived_if_revision(actual.as_ref(), next, rows);
        }
        self.inner.commit_derived_if_revision(expected, next, rows)
    }
}

#[test]
fn negative_01_atomic_multi_record_commit() {
    let fixture = BrokenRecordsFixture {
        local: LocalRecords::new(),
        broken: Guarantee::AtomicMultiRecordCommit,
    };
    assert_rejected(
        records_suite(&fixture, SuiteConfig::new(42)),
        SqliteStore::descriptor(),
        Guarantee::AtomicMultiRecordCommit,
    );
}

#[test]
fn negative_02_compare_and_set() {
    let fixture = BrokenRecordsFixture {
        local: LocalRecords::new(),
        broken: Guarantee::CompareAndSet,
    };
    assert_rejected(
        records_suite(&fixture, SuiteConfig::new(42)),
        SqliteStore::descriptor(),
        Guarantee::CompareAndSet,
    );
}

#[test]
fn negative_03_unique_keys() {
    let fixture = BrokenRecordsFixture {
        local: LocalRecords::new(),
        broken: Guarantee::UniqueKeys,
    };
    assert_rejected(
        records_suite(&fixture, SuiteConfig::new(42)),
        SqliteStore::descriptor(),
        Guarantee::UniqueKeys,
    );
}

#[test]
fn negative_04_read_your_own_writes() {
    let fixture = BrokenRecordsFixture {
        local: LocalRecords::new(),
        broken: Guarantee::ReadYourOwnWrites,
    };
    assert_rejected(
        records_suite(&fixture, SuiteConfig::new(42)),
        SqliteStore::descriptor(),
        Guarantee::ReadYourOwnWrites,
    );
}

#[test]
fn negative_05_ordered_append() {
    let fixture = BrokenRecordsFixture {
        local: LocalRecords::new(),
        broken: Guarantee::OrderedAppend,
    };
    assert_rejected(
        records_suite(&fixture, SuiteConfig::new(42)),
        SqliteStore::descriptor(),
        Guarantee::OrderedAppend,
    );
}

// ---------------------------------------------------------------------------
// GitDataStore broken adapters (2 guarantees)
// ---------------------------------------------------------------------------

struct BrokenGitFixture {
    local: LocalGitData,
    broken: Guarantee,
}

impl GitDataFixture for BrokenGitFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn GitDataStore + Send + Sync>, StoreError> {
        Ok(Box::new(BrokenGit {
            inner: self.local.open()?,
            broken: self.broken,
        }))
    }
    fn interrupt_ref_update(
        &self,
        ref_name: &str,
        expected: Option<&str>,
        bytes: &[u8],
        fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        self.local
            .interrupt_ref_update(ref_name, expected, bytes, fault)
    }
    fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        self.local.skew_clock(delta_ms)
    }
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        self.local.export_and_restore()
    }
}

struct BrokenGit {
    inner: Box<dyn GitDataStore + Send + Sync>,
    broken: Guarantee,
}

impl GitDataStore for BrokenGit {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError> {
        self.inner.write_object(kind, bytes)
    }
    fn read_object(&self, id: &str) -> Result<GitObject, StoreError> {
        self.inner.read_object(id)
    }
    fn read_ref(&self, name: &str) -> Result<Option<String>, StoreError> {
        self.inner.read_ref(name)
    }
    fn list_refs(&self) -> Result<Vec<(String, String)>, StoreError> {
        self.inner.list_refs()
    }
    fn update_ref_if_expected(
        &self,
        name: &str,
        expected: Option<&str>,
        id: &str,
    ) -> Result<(), StoreError> {
        if self.broken == Guarantee::ObjectsDurableBeforeRefs && id.bytes().all(|b| b == b'f') {
            return Ok(());
        }
        if self.broken == Guarantee::AtomicRefUpdatesWithExpectedValues {
            return self.inner.update_ref_if_expected(
                name,
                self.inner.read_ref(name)?.as_deref(),
                id,
            );
        }
        self.inner.update_ref_if_expected(name, expected, id)
    }
}

#[test]
fn negative_06_objects_durable_before_refs() {
    let fixture = BrokenGitFixture {
        local: LocalGitData::new(),
        broken: Guarantee::ObjectsDurableBeforeRefs,
    };
    assert_rejected(
        git_data_suite(&fixture, SuiteConfig::new(42)),
        BareGitDataStore::descriptor(),
        Guarantee::ObjectsDurableBeforeRefs,
    );
}

#[test]
fn negative_07_atomic_ref_updates_with_expected_values() {
    let fixture = BrokenGitFixture {
        local: LocalGitData::new(),
        broken: Guarantee::AtomicRefUpdatesWithExpectedValues,
    };
    assert_rejected(
        git_data_suite(&fixture, SuiteConfig::new(42)),
        BareGitDataStore::descriptor(),
        Guarantee::AtomicRefUpdatesWithExpectedValues,
    );
}

// ---------------------------------------------------------------------------
// FileStore broken adapters (4 guarantees)
// ---------------------------------------------------------------------------

struct BrokenFilesFixture {
    local: LocalFiles,
    broken: Guarantee,
    seen: Arc<Mutex<HashSet<String>>>,
}

impl FilesFixture for BrokenFilesFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn FileStore + Send + Sync>, StoreError> {
        Ok(Box::new(BrokenFiles {
            inner: self.local.open()?,
            broken: self.broken,
            seen: self.seen.clone(),
        }))
    }
    fn interrupt_put(&self, bytes: &[u8], fault: FaultKind) -> Result<FaultOutcome, StoreError> {
        self.local.interrupt_put(bytes, fault)
    }
    fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        self.local.skew_clock(delta_ms)
    }
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        self.local.export_and_restore()
    }
    fn corrupt(&self, digest: &FileDigest) -> Result<FaultOutcome, StoreError> {
        self.local.corrupt(digest)
    }
}

struct BrokenFiles {
    inner: Box<dyn FileStore + Send + Sync>,
    broken: Guarantee,
    seen: Arc<Mutex<HashSet<String>>>,
}

impl FileStore for BrokenFiles {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError> {
        let digest = self.inner.put_once(bytes)?;
        let repeated = !self.seen.lock().unwrap().insert(digest.as_str().into());
        if self.broken == Guarantee::ContentAddressed
            || (self.broken == Guarantee::WriteOnce && repeated)
        {
            return "f".repeat(64).parse();
        }
        Ok(digest)
    }
    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError> {
        self.inner.get(digest)
    }
    fn read_range(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        if self.broken == Guarantee::RangeReads {
            return self.inner.get(digest);
        }
        self.inner.read_range(digest, offset, len)
    }
    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        if self.broken == Guarantee::Checksums {
            return Ok(true);
        }
        self.inner.verify_checksum(digest)
    }
    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        self.inner.exists(digest)
    }
}

#[test]
fn negative_08_content_addressed() {
    let fixture = BrokenFilesFixture {
        local: LocalFiles::new(),
        broken: Guarantee::ContentAddressed,
        seen: Arc::new(Mutex::new(HashSet::new())),
    };
    assert_rejected(
        files_suite(&fixture, SuiteConfig::new(42)),
        FilesystemFileStore::descriptor(),
        Guarantee::ContentAddressed,
    );
}

#[test]
fn negative_09_write_once() {
    let fixture = BrokenFilesFixture {
        local: LocalFiles::new(),
        broken: Guarantee::WriteOnce,
        seen: Arc::new(Mutex::new(HashSet::new())),
    };
    assert_rejected(
        files_suite(&fixture, SuiteConfig::new(42)),
        FilesystemFileStore::descriptor(),
        Guarantee::WriteOnce,
    );
}

#[test]
fn negative_10_range_reads() {
    let fixture = BrokenFilesFixture {
        local: LocalFiles::new(),
        broken: Guarantee::RangeReads,
        seen: Arc::new(Mutex::new(HashSet::new())),
    };
    assert_rejected(
        files_suite(&fixture, SuiteConfig::new(42)),
        FilesystemFileStore::descriptor(),
        Guarantee::RangeReads,
    );
}

#[test]
fn negative_11_checksums() {
    let fixture = BrokenFilesFixture {
        local: LocalFiles::new(),
        broken: Guarantee::Checksums,
        seen: Arc::new(Mutex::new(HashSet::new())),
    };
    assert_rejected(
        files_suite(&fixture, SuiteConfig::new(42)),
        FilesystemFileStore::descriptor(),
        Guarantee::Checksums,
    );
}

// ---------------------------------------------------------------------------
// RelationshipStore & SearchStore broken adapters (2 guarantees)
// ---------------------------------------------------------------------------

struct BrokenRelationshipsFixture {
    local: LocalRelationships,
    broken: Guarantee,
}

impl RelationshipsFixture for BrokenRelationshipsFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn RelationshipStore>, StoreError> {
        Ok(Box::new(BrokenRelationships {
            inner: self.local.open()?,
            broken: self.broken,
        }))
    }
}

struct BrokenRelationships {
    inner: Box<dyn RelationshipStore>,
    broken: Guarantee,
}

impl RelationshipStore for BrokenRelationships {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError> {
        self.inner.upsert_edge(edge)
    }
    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        let mut rows = self.inner.edges_from(id)?;
        if self.broken == Guarantee::RepeatableUpsert {
            rows.extend(rows.clone());
        }
        Ok(rows)
    }
    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        let mut rows = self.inner.edges_to(id)?;
        if self.broken == Guarantee::TaggedWithSourceRevision {
            for row in &mut rows {
                row.source_revision = 0;
            }
        }
        Ok(rows)
    }
    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError> {
        self.inner.delete_for_source_revision(revision)
    }
    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        self.inner.latest_source_revision()
    }
}

struct BrokenSearchFixture {
    local: LocalSearch,
    broken: Guarantee,
}

impl SearchFixture for BrokenSearchFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn SearchStore>, StoreError> {
        Ok(Box::new(BrokenSearch {
            inner: self.local.open()?,
            broken: self.broken,
        }))
    }
}

struct BrokenSearch {
    inner: Box<dyn SearchStore>,
    broken: Guarantee,
}

impl SearchStore for BrokenSearch {
    fn upsert_document(&mut self, doc: &SearchDocument) -> Result<(), StoreError> {
        self.inner.upsert_document(doc)
    }
    fn search_terms(&self, terms: &[&str], limit: u32) -> Result<Vec<SearchDocument>, StoreError> {
        let mut rows = self.inner.search_terms(terms, limit)?;
        if self.broken == Guarantee::RepeatableUpsert {
            rows.extend(rows.clone());
        } else {
            for row in &mut rows {
                row.source_revision = 0;
            }
        }
        Ok(rows)
    }
    fn delete_document(&mut self, id: &str) -> Result<(), StoreError> {
        self.inner.delete_document(id)
    }
    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        self.inner.latest_source_revision()
    }
}

#[test]
fn negative_12_repeatable_upsert() {
    let rel = BrokenRelationshipsFixture {
        local: LocalRelationships::new(),
        broken: Guarantee::RepeatableUpsert,
    };
    assert_rejected(
        relationships_suite(&rel, SuiteConfig::new(42)),
        SqliteRelationshipStore::descriptor(),
        Guarantee::RepeatableUpsert,
    );

    let search = BrokenSearchFixture {
        local: LocalSearch::new(),
        broken: Guarantee::RepeatableUpsert,
    };
    assert_rejected(
        search_suite(&search, SuiteConfig::new(42)),
        SqliteSearchStore::descriptor(),
        Guarantee::RepeatableUpsert,
    );
}

#[test]
fn negative_13_tagged_with_source_revision() {
    let rel = BrokenRelationshipsFixture {
        local: LocalRelationships::new(),
        broken: Guarantee::TaggedWithSourceRevision,
    };
    assert_rejected(
        relationships_suite(&rel, SuiteConfig::new(42)),
        SqliteRelationshipStore::descriptor(),
        Guarantee::TaggedWithSourceRevision,
    );

    let search = BrokenSearchFixture {
        local: LocalSearch::new(),
        broken: Guarantee::TaggedWithSourceRevision,
    };
    assert_rejected(
        search_suite(&search, SuiteConfig::new(42)),
        SqliteSearchStore::descriptor(),
        Guarantee::TaggedWithSourceRevision,
    );
}

// ---------------------------------------------------------------------------
// SecretStore broken adapter (1 guarantee)
// ---------------------------------------------------------------------------

struct UnprotectedSecretsFixture {
    inner: IsolatedSecretsFixture,
}

impl SecretsFixture for UnprotectedSecretsFixture {
    fn info(&self) -> BackendInfo {
        self.inner.info()
    }
    fn open(&self) -> Result<Box<dyn SecretStore + Send + Sync>, StoreError> {
        self.inner.open()
    }
    fn verify_os_protected(&self, _key: &str, _expected_secret: &str) -> Result<bool, StoreError> {
        // Simulates an adapter storing secrets in unprotected plaintext storage.
        Ok(false)
    }
    fn interrupt_store(
        &self,
        key: &str,
        secret: &str,
        fault: FaultKind,
    ) -> Result<FaultOutcome, StoreError> {
        self.inner.interrupt_store(key, secret, fault)
    }
    fn skew_clock(&self, delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        self.inner.skew_clock(delta_ms)
    }
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        self.inner.export_and_restore()
    }
}

#[test]
fn negative_14_os_protected() {
    let fixture = UnprotectedSecretsFixture {
        inner: IsolatedSecretsFixture::new(),
    };
    assert_rejected(
        secrets_suite(&fixture, SuiteConfig::new(42)),
        SYSTEM_SECRET_BACKEND,
        Guarantee::OsProtected,
    );
}
