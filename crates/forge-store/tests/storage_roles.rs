use std::fs;
use std::path::PathBuf;
use std::sync::Barrier;

use forge_store::roles::{
    BackendDescriptor, FileDigest, FileStore, GitDataStore, GitObjectKind, GitRefUpdate, Guarantee,
    RecordsStore, RelationshipEdge, RelationshipStore, SearchDocument, SearchStore, StorageRole,
    validate_backend,
};
use forge_store::{
    BareGitDataStore, DerivedRecord, FilesystemFileStore, ObservationInput, RecordKind,
    SqliteRelationshipStore, SqliteSearchStore, SqliteStore, StorageConfig, StoreError, ViewMeta,
};

struct TestRoot(PathBuf);

impl TestRoot {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("sup-storage-{label}-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for TestRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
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
fn records_adapter_orders_observations_and_compares_view_revision() {
    let root = TestRoot::new("records");
    let db = root.0.join("records.db");
    let mut sqlite = SqliteStore::open(&db).unwrap();
    let records: &mut dyn RecordsStore = &mut sqlite;
    assert!(records.observations_after(0).unwrap().is_empty());
    let mut input = ObservationInput {
        provider: "fixture".into(),
        instance: "local".into(),
        account: "account".into(),
        native_id: "project".into(),
        observed_at_ms: 2,
        occurred_at_ms: 2,
        payload_digest: "first".into(),
        payload: "{}".into(),
    };
    let first = records.append_observation(&input).unwrap().unwrap();
    assert_eq!(records.append_observation(&input).unwrap(), None);
    input.payload_digest = "second".into();
    input.occurred_at_ms = 1;
    let second = records.append_observation(&input).unwrap().unwrap();
    assert!(second > first);
    assert_eq!(records.observations_after(first).unwrap()[0].seq, second);

    let mut record = DerivedRecord {
        kind: RecordKind::Repository,
        id: "repository".into(),
        source_seq: first,
        payload: "{}".into(),
    };
    let mut related = DerivedRecord {
        kind: RecordKind::Change,
        id: "change".into(),
        ..record.clone()
    };
    let before = ViewMeta {
        view_version: 1,
        last_observation_seq: first,
    };
    let after = ViewMeta {
        view_version: 1,
        last_observation_seq: second,
    };
    assert_eq!(records.view_meta().unwrap(), None);
    assert!(
        records
            .commit_derived_if_revision(None, &before, &[record.clone(), related.clone()])
            .unwrap()
    );
    assert_eq!(
        records.get_derived(related.kind, &related.id).unwrap(),
        Some(related.clone())
    );
    record.source_seq = second;
    related.source_seq = second;
    assert!(
        !records
            .commit_derived_if_revision(None, &after, &[record.clone(), related.clone()])
            .unwrap()
    );
    assert_eq!(records.view_meta().unwrap(), Some(before.clone()));
    assert_eq!(
        records
            .get_derived(record.kind, &record.id)
            .unwrap()
            .unwrap()
            .source_seq,
        first
    );
    assert!(
        records
            .commit_derived_if_revision(Some(&before), &after, &[record.clone(), related])
            .unwrap()
    );
    assert_eq!(records.view_meta().unwrap(), Some(after));
    assert_eq!(
        records.get_derived(record.kind, &record.id).unwrap(),
        Some(record)
    );
}

#[test]
fn filesystem_publishes_once_and_detects_corruption() {
    let root = TestRoot::new("files");
    let filesystem = FilesystemFileStore::open(&root.0).unwrap();
    let files: &dyn FileStore = &filesystem;
    let digest: FileDigest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        .parse()
        .unwrap();
    assert!(!files.exists(&digest).unwrap());
    assert!(files.get(&digest).is_err());
    assert!("../file".parse::<FileDigest>().is_err());
    let gate = Barrier::new(2);
    std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            gate.wait();
            filesystem.put_once(b"abc").unwrap()
        });
        let right = scope.spawn(|| {
            gate.wait();
            filesystem.put_once(b"abc").unwrap()
        });
        assert_eq!(left.join().unwrap(), digest);
        assert_eq!(right.join().unwrap(), digest);
    });
    assert!(files.exists(&digest).unwrap());
    assert_eq!(files.get(&digest).unwrap(), b"abc");
    assert_eq!(files.read_range(&digest, 1, 100).unwrap(), b"bc");
    assert!(files.read_range(&digest, 3, 8).unwrap().is_empty());
    assert!(files.verify_checksum(&digest).unwrap());
    fs::write(root.0.join(digest.as_str()), b"bad").unwrap();
    assert!(!files.verify_checksum(&digest).unwrap());
    assert!(files.put_once(b"abc").is_err());
    assert!(files.get(&digest).is_err());
    assert!(files.read_range(&digest, 0, 1).is_err());
}

#[test]
fn git_cannot_publish_missing_objects_or_overwrite_a_changed_ref() {
    let root = TestRoot::new("git");
    let path = root.0.join("bare.git");
    let bare = BareGitDataStore::open(&path).unwrap();
    let git: &dyn GitDataStore = &bare;
    let name = "refs/tags/test";
    assert_eq!(git.read_ref(name).unwrap(), None);
    assert!(git.list_refs().unwrap().is_empty());
    assert!(
        git.update_ref_if_expected(name, None, &"1".repeat(40))
            .is_err()
    );
    assert_eq!(git.read_ref(name).unwrap(), None);
    let first = git
        .write_object(GitObjectKind::Blob, b"one\x00\xff")
        .unwrap();
    let second = git.write_object(GitObjectKind::Blob, b"two").unwrap();
    let third = git.write_object(GitObjectKind::Blob, b"three").unwrap();
    let reopened = BareGitDataStore::open(&path).unwrap();
    let blob = reopened.read_object(&first).unwrap();
    assert_eq!(blob.kind, GitObjectKind::Blob);
    assert_eq!(blob.bytes, b"one\x00\xff");
    git.update_ref_if_expected(name, None, &first).unwrap();
    assert!(git.update_ref_if_expected(name, None, &second).is_err());
    let gate = Barrier::new(2);
    let (left, right) = std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            gate.wait();
            bare.update_ref_if_expected(name, Some(&first), &second)
        });
        let right = scope.spawn(|| {
            gate.wait();
            reopened.update_ref_if_expected(name, Some(&first), &third)
        });
        (left.join().unwrap(), right.join().unwrap())
    });
    assert_ne!(left.is_ok(), right.is_ok());
    let winner = if left.is_ok() { second } else { third };
    assert_eq!(
        git.read_ref(name).unwrap().as_deref(),
        Some(winner.as_str())
    );
    assert_eq!(git.list_refs().unwrap(), [(name.into(), winner)]);
}

#[test]
fn git_writes_large_objects_and_updates_or_deletes_refs_atomically() {
    let root = TestRoot::new("git-atomic");
    let path = root.0.join("bare.git");
    let bare = BareGitDataStore::open(&path).unwrap();
    let git: &dyn GitDataStore = &bare;

    // Missing object maps to NotFound.
    let missing_oid = "1".repeat(40);
    assert!(matches!(
        git.read_object(&missing_oid).unwrap_err(),
        StoreError::NotFound { .. }
    ));

    // Large object (>64 KiB OS pipe buffer) writes without deadlocking.
    let large_payload: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
    let large_oid = git
        .write_object(GitObjectKind::Blob, &large_payload)
        .unwrap();
    let read_back = git.read_object(&large_oid).unwrap();
    assert_eq!(read_back.kind, GitObjectKind::Blob);
    assert_eq!(read_back.bytes, large_payload);

    let alt_oid = git.write_object(GitObjectKind::Blob, b"alternate").unwrap();

    // Empty ref batch and invalid ref names return InvalidInput.
    assert!(matches!(
        git.update_refs_atomically(&[]).unwrap_err(),
        StoreError::InvalidInput(_)
    ));
    assert!(matches!(
        git.update_refs_atomically(&[GitRefUpdate {
            name: "HEAD".into(),
            expected: None,
            new_id: Some(large_oid.clone()),
        }])
        .unwrap_err(),
        StoreError::InvalidInput(_)
    ));

    // Atomic multi-ref creation succeeds.
    git.update_refs_atomically(&[
        GitRefUpdate {
            name: "refs/tags/one".into(),
            expected: None,
            new_id: Some(large_oid.clone()),
        },
        GitRefUpdate {
            name: "refs/tags/two".into(),
            expected: None,
            new_id: Some(large_oid.clone()),
        },
    ])
    .unwrap();
    assert_eq!(
        git.read_ref("refs/tags/one").unwrap().as_deref(),
        Some(large_oid.as_str())
    );
    assert_eq!(
        git.read_ref("refs/tags/two").unwrap().as_deref(),
        Some(large_oid.as_str())
    );

    // Atomic multi-ref batch with one CAS mismatch returns Conflict and rolls back all refs.
    let err = git
        .update_refs_atomically(&[
            GitRefUpdate {
                name: "refs/tags/one".into(),
                expected: Some(large_oid.clone()),
                new_id: Some(alt_oid.clone()),
            },
            GitRefUpdate {
                name: "refs/tags/two".into(),
                expected: Some(alt_oid.clone()), // wrong expected OID
                new_id: Some(alt_oid.clone()),
            },
        ])
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict { .. }), "got {err:?}");
    assert_eq!(
        git.read_ref("refs/tags/one").unwrap().as_deref(),
        Some(large_oid.as_str()),
        "first ref must be rolled back when second ref fails CAS"
    );

    // Single-ref CAS conflict also maps to Conflict.
    assert!(matches!(
        git.update_ref_if_expected("refs/tags/one", Some(&alt_oid), &alt_oid)
            .unwrap_err(),
        StoreError::Conflict { .. }
    ));

    // Ref deletion with wrong expected OID returns Conflict and keeps the ref.
    assert!(matches!(
        git.update_refs_atomically(&[GitRefUpdate {
            name: "refs/tags/two".into(),
            expected: Some(alt_oid.clone()),
            new_id: None,
        }])
        .unwrap_err(),
        StoreError::Conflict { .. }
    ));
    assert_eq!(
        git.read_ref("refs/tags/two").unwrap().as_deref(),
        Some(large_oid.as_str())
    );

    // Atomic update + deletion succeeds together.
    git.update_refs_atomically(&[
        GitRefUpdate {
            name: "refs/tags/one".into(),
            expected: Some(large_oid.clone()),
            new_id: Some(alt_oid.clone()),
        },
        GitRefUpdate {
            name: "refs/tags/two".into(),
            expected: Some(large_oid),
            new_id: None,
        },
    ])
    .unwrap();
    assert_eq!(
        git.read_ref("refs/tags/one").unwrap().as_deref(),
        Some(alt_oid.as_str())
    );
    assert_eq!(git.read_ref("refs/tags/two").unwrap(), None);
}

#[test]
fn relationships_upsert_and_remove_edges_by_revision() {
    let root = TestRoot::new("relationships");
    let path = root.0.join("indexes.db");
    let mut sqlite = SqliteRelationshipStore::open(&path).unwrap();
    let relationships: &mut dyn RelationshipStore = &mut sqlite;
    assert_eq!(relationships.latest_source_revision().unwrap(), None);
    let mut edge = RelationshipEdge {
        from: "change".into(),
        to: "project".into(),
        kind: "targets".into(),
        source_revision: 17,
    };
    relationships.upsert_edge(&edge).unwrap();
    relationships.upsert_edge(&edge).unwrap();
    assert_eq!(relationships.edges_from("change").unwrap(), [edge.clone()]);
    edge.source_revision = u64::MAX;
    relationships.upsert_edge(&edge).unwrap();
    relationships.delete_for_source_revision(17).unwrap();
    drop(sqlite);
    let mut sqlite = SqliteRelationshipStore::open(&path).unwrap();
    let relationships: &mut dyn RelationshipStore = &mut sqlite;
    assert_eq!(relationships.edges_to("project").unwrap(), [edge]);
    assert_eq!(
        relationships.latest_source_revision().unwrap(),
        Some(u64::MAX)
    );
    relationships.delete_for_source_revision(u64::MAX).unwrap();
    assert!(relationships.edges_to("project").unwrap().is_empty());
    assert!(SqliteRelationshipStore::open(&root.0).is_err());
}

#[test]
fn search_indexes_literal_terms_and_updates_source_revision() {
    let root = TestRoot::new("search");
    let path = root.0.join("indexes.db");
    let mut sqlite = SqliteSearchStore::open(&path).unwrap();
    let search: &mut dyn SearchStore = &mut sqlite;
    assert_eq!(search.latest_source_revision().unwrap(), None);
    let mut doc = SearchDocument {
        id: "doc".into(),
        text: "Working trunk".into(),
        source_revision: 7,
    };
    search.upsert_document(&doc).unwrap();
    search.upsert_document(&doc).unwrap();
    assert_eq!(
        search.search_terms(&["working", "TRUNK"], 10).unwrap(),
        [doc.clone()]
    );
    assert!(
        search
            .search_terms(&["working", "missing"], 10)
            .unwrap()
            .is_empty()
    );
    assert!(search.search_terms(&["\" OR *"], 10).unwrap().is_empty());
    assert!(search.search_terms(&[], 10).unwrap().is_empty());
    doc.text = "Healthy trunk".into();
    doc.source_revision = u64::MAX;
    search.upsert_document(&doc).unwrap();
    drop(sqlite);
    let mut sqlite = SqliteSearchStore::open(&path).unwrap();
    let search: &mut dyn SearchStore = &mut sqlite;
    assert!(search.search_terms(&["working"], 10).unwrap().is_empty());
    assert_eq!(search.search_terms(&["healthy"], 10).unwrap(), [doc]);
    assert_eq!(search.latest_source_revision().unwrap(), Some(u64::MAX));
    search.delete_document("doc").unwrap();
    search.delete_document("doc").unwrap();
    assert!(search.search_terms(&["healthy"], 10).unwrap().is_empty());
    assert_eq!(search.latest_source_revision().unwrap(), None);
    assert!(SqliteSearchStore::open(&root.0).is_err());
}
