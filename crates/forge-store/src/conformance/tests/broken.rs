use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use super::super::*;
use super::local::{LocalFiles, LocalRecords, Root, sqlite_info};
use crate::roles::*;
use crate::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, NewAction, NewActionLogEntry,
    Observation, ObservationInput, RecordKind, SqliteRelationshipStore, SqliteSearchStore,
    SqliteStore, StoreError, ViewMeta,
};

fn rejected(report: Report, descriptor: BackendDescriptor, guarantee: Guarantee) {
    assert!(
        report
            .checks
            .iter()
            .any(|c| c.guarantee == Some(guarantee) && c.error.is_some()),
        "broken {guarantee}: {}",
        report.to_json()
    );
    assert!(!report.passed());
    assert!(report.admit(descriptor, &report.backend).is_err());
}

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
    fn interrupt_append(&self, input: &ObservationInput, fault: Fault) -> Result<(), StoreError> {
        self.local.interrupt_append(input, fault)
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
pub(super) struct BrokenRecords {
    pub(super) inner: Box<dyn RecordsStore>,
    pub(super) broken: Guarantee,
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
fn every_records_guarantee_has_a_failing_behavioral_control() {
    for &broken in StorageRole::Records.required_guarantees() {
        let fixture = BrokenRecordsFixture {
            local: LocalRecords::new(),
            broken,
        };
        rejected(
            records_suite(&fixture, 42),
            SqliteStore::descriptor(),
            broken,
        );
    }
}

struct BrokenFilesFixture {
    local: LocalFiles,
    broken: Guarantee,
    seen: Arc<Mutex<HashSet<String>>>,
}
impl FilesFixture for BrokenFilesFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn FileStore>, StoreError> {
        Ok(Box::new(BrokenFiles {
            inner: self.local.open()?,
            broken: self.broken,
            seen: self.seen.clone(),
        }))
    }
    fn interrupt_put(&self, bytes: &[u8], fault: Fault) -> Result<(), StoreError> {
        self.local.interrupt_put(bytes, fault)
    }
    fn restore(&self) -> Result<(), StoreError> {
        self.local.restore()
    }
    fn corrupt(&self, digest: &FileDigest) -> Result<(), StoreError> {
        self.local.corrupt(digest)
    }
}
struct BrokenFiles {
    inner: Box<dyn FileStore>,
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
fn every_files_guarantee_has_a_failing_behavioral_control() {
    for &broken in StorageRole::Files.required_guarantees() {
        let fixture = BrokenFilesFixture {
            local: LocalFiles::new(),
            broken,
            seen: Arc::new(Mutex::new(HashSet::new())),
        };
        rejected(
            files_suite(&fixture, 42),
            FilesystemFileStore::descriptor(),
            broken,
        );
    }
}

struct BrokenGit {
    inner: BareGitDataStore,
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
fn every_git_guarantee_has_a_failing_behavioral_control() {
    for &broken in StorageRole::GitData.required_guarantees() {
        let root = Root::new();
        let store = BrokenGit {
            inner: BareGitDataStore::open(root.0.join("repo.git")).unwrap(),
            broken,
        };
        let info = BackendInfo {
            name: "bare-git".into(),
            version: "negative-control".into(),
            settings: vec!["intentionally broken".into()],
        };
        rejected(
            git_suite(&store, info, 42),
            BareGitDataStore::descriptor(),
            broken,
        );
    }
}

struct BrokenRelationships {
    inner: SqliteRelationshipStore,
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
struct BrokenSearch {
    inner: SqliteSearchStore,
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
fn both_rebuildable_roles_reject_each_broken_guarantee() {
    for &broken in StorageRole::Relationships.required_guarantees() {
        let root = Root::new();
        let mut relationships = BrokenRelationships {
            inner: SqliteRelationshipStore::open(root.0.join("relations.db")).unwrap(),
            broken,
        };
        rejected(
            relationships_suite(
                &mut relationships,
                sqlite_info("sqlite-tables", &root.0.join("relations.db")),
                42,
            ),
            SqliteRelationshipStore::descriptor(),
            broken,
        );
        let mut search = BrokenSearch {
            inner: SqliteSearchStore::open(root.0.join("search.db")).unwrap(),
            broken,
        };
        rejected(
            search_suite(
                &mut search,
                sqlite_info("sqlite-fts", &root.0.join("search.db")),
                42,
            ),
            SqliteSearchStore::descriptor(),
            broken,
        );
    }
}

#[derive(Clone, Copy)]
enum CorruptedReadFault {
    ServeCorruptedGet,
    ServeCorruptedReadRange,
}

struct CorruptedReadFilesFixture {
    local: LocalFiles,
    fault: CorruptedReadFault,
    corrupted: Arc<Mutex<Option<FileDigest>>>,
}

impl FilesFixture for CorruptedReadFilesFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn FileStore>, StoreError> {
        Ok(Box::new(CorruptedReadFiles {
            inner: self.local.open()?,
            fault: self.fault,
            corrupted: self.corrupted.clone(),
        }))
    }
    fn interrupt_put(&self, bytes: &[u8], fault: Fault) -> Result<(), StoreError> {
        self.local.interrupt_put(bytes, fault)
    }
    fn restore(&self) -> Result<(), StoreError> {
        self.local.restore()
    }
    fn corrupt(&self, digest: &FileDigest) -> Result<(), StoreError> {
        *self.corrupted.lock().unwrap() = Some(digest.clone());
        self.local.corrupt(digest)
    }
}

struct CorruptedReadFiles {
    inner: Box<dyn FileStore>,
    fault: CorruptedReadFault,
    corrupted: Arc<Mutex<Option<FileDigest>>>,
}

impl FileStore for CorruptedReadFiles {
    fn put_once(&self, bytes: &[u8]) -> Result<FileDigest, StoreError> {
        self.inner.put_once(bytes)
    }
    fn get(&self, digest: &FileDigest) -> Result<Vec<u8>, StoreError> {
        if matches!(self.fault, CorruptedReadFault::ServeCorruptedGet)
            && self.corrupted.lock().unwrap().as_ref() == Some(digest)
        {
            return Ok(b"corrupted bytes".to_vec());
        }
        self.inner.get(digest)
    }
    fn read_range(
        &self,
        digest: &FileDigest,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, StoreError> {
        if matches!(self.fault, CorruptedReadFault::ServeCorruptedReadRange)
            && self.corrupted.lock().unwrap().as_ref() == Some(digest)
        {
            return Ok(b"corr".to_vec());
        }
        self.inner.read_range(digest, offset, len)
    }
    fn verify_checksum(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        self.inner.verify_checksum(digest)
    }
    fn exists(&self, digest: &FileDigest) -> Result<bool, StoreError> {
        self.inner.exists(digest)
    }
}

#[test]
fn corrupted_file_reads_in_get_and_read_range_refuse_admission() {
    for fault in [
        CorruptedReadFault::ServeCorruptedGet,
        CorruptedReadFault::ServeCorruptedReadRange,
    ] {
        let fixture = CorruptedReadFilesFixture {
            local: LocalFiles::new(),
            fault,
            corrupted: Arc::new(Mutex::new(None)),
        };
        rejected(
            files_suite(&fixture, 42),
            FilesystemFileStore::descriptor(),
            Guarantee::Checksums,
        );
    }
}

#[derive(Clone, Copy)]
enum ActionFault {
    AcceptDuplicateIdempotencyKey,
    FailRecordAction,
    FailAppendActionLog,
}

struct BrokenActionRecordsFixture {
    local: LocalRecords,
    fault: ActionFault,
}

impl RecordsFixture for BrokenActionRecordsFixture {
    fn info(&self) -> BackendInfo {
        self.local.info()
    }
    fn open(&self) -> Result<Box<dyn RecordsStore>, StoreError> {
        Ok(Box::new(BrokenActionRecords {
            inner: self.local.open()?,
            fault: self.fault,
        }))
    }
    fn interrupt_append(&self, input: &ObservationInput, fault: Fault) -> Result<(), StoreError> {
        self.local.interrupt_append(input, fault)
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

struct BrokenActionRecords {
    inner: Box<dyn RecordsStore>,
    fault: ActionFault,
}

impl RecordsStore for BrokenActionRecords {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        self.inner.append_observation(input)
    }
    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        self.inner.observations_after(after)
    }
    fn upsert_view(&mut self, row: &DerivedRecord) -> Result<(), StoreError> {
        self.inner.upsert_view(row)
    }
    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        self.inner.view_meta()
    }
    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        self.inner.get_derived(kind, id)
    }
    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        match self.fault {
            ActionFault::AcceptDuplicateIdempotencyKey => {
                let _ = self.inner.record_action(action);
                Ok(())
            }
            ActionFault::FailRecordAction => Err(StoreError::Backend {
                backend: "broken-records".into(),
                message: "record_action failed".into(),
            }),
            ActionFault::FailAppendActionLog => self.inner.record_action(action),
        }
    }
    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        if matches!(self.fault, ActionFault::FailAppendActionLog) {
            return Err(StoreError::Backend {
                backend: "broken-records".into(),
                message: "append_action_log failed".into(),
            });
        }
        self.inner.append_action_log(entry)
    }
    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        rows: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        self.inner.commit_derived_if_revision(expected, next, rows)
    }
}

#[test]
fn broken_record_action_and_append_action_log_refuse_admission() {
    for fault in [
        ActionFault::AcceptDuplicateIdempotencyKey,
        ActionFault::FailRecordAction,
        ActionFault::FailAppendActionLog,
    ] {
        let fixture = BrokenActionRecordsFixture {
            local: LocalRecords::new(),
            fault,
        };
        let report = records_suite(&fixture, 42);
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.name == "action_ledger_and_log" && c.error.is_some()),
            "{}",
            report.to_json()
        );
        assert!(!report.passed());
        assert!(
            report
                .admit(SqliteStore::descriptor(), &report.backend)
                .is_err()
        );
    }
}

#[derive(Clone, Copy)]
enum ListRefsFault {
    EmptyList,
    WrongTargetId,
    IncludeUnpublishedRef,
}

struct BrokenListRefsGit {
    inner: BareGitDataStore,
    fault: ListRefsFault,
    seed: u64,
}

impl GitDataStore for BrokenListRefsGit {
    fn write_object(&self, kind: GitObjectKind, bytes: &[u8]) -> Result<String, StoreError> {
        self.inner.write_object(kind, bytes)
    }
    fn read_object(&self, id: &str) -> Result<GitObject, StoreError> {
        self.inner.read_object(id)
    }
    fn read_ref(&self, name: &str) -> Result<Option<String>, StoreError> {
        self.inner.read_ref(name)
    }
    fn update_ref_if_expected(
        &self,
        name: &str,
        expected: Option<&str>,
        id: &str,
    ) -> Result<(), StoreError> {
        self.inner.update_ref_if_expected(name, expected, id)
    }
    fn list_refs(&self) -> Result<Vec<(String, String)>, StoreError> {
        let mut refs = self.inner.list_refs()?;
        match self.fault {
            ListRefsFault::EmptyList => Ok(Vec::new()),
            ListRefsFault::WrongTargetId => {
                for (_, id) in &mut refs {
                    *id = "0".repeat(id.len());
                }
                Ok(refs)
            }
            ListRefsFault::IncludeUnpublishedRef => {
                let target = format!("refs/tags/conformance-{}", self.seed);
                if !refs.iter().any(|(name, _)| name == &target) {
                    refs.push((target, "0".repeat(40)));
                }
                Ok(refs)
            }
        }
    }
}

#[test]
fn broken_git_list_refs_refuses_admission() {
    for fault in [
        ListRefsFault::EmptyList,
        ListRefsFault::WrongTargetId,
        ListRefsFault::IncludeUnpublishedRef,
    ] {
        let root = Root::new();
        let store = BrokenListRefsGit {
            inner: BareGitDataStore::open(root.0.join("repo.git")).unwrap(),
            fault,
            seed: 42,
        };
        let info = BackendInfo {
            name: "bare-git".into(),
            version: "negative-control".into(),
            settings: vec!["intentionally broken list_refs".into()],
        };
        let report = git_suite(&store, info, 42);
        assert!(!report.passed(), "{}", report.to_json());
        assert!(
            report
                .admit(BareGitDataStore::descriptor(), &report.backend)
                .is_err()
        );
    }
}
