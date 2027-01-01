use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::conformance::{BackendInfo, relationships_suite};
use forge_store::roles::{RelationshipEdge, RelationshipStore};
use forge_store_cognodb::{CognoDbConfig, CognoDbRelationshipStore};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-cognodb-{label}-{}-{}",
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

#[test]
fn cognodb_passes_relationships_conformance_suite_and_admission() {
    let dir = TestDir::new("conformance");
    let mut store =
        CognoDbRelationshipStore::open(CognoDbConfig::local_disposable(dir.0.join("edges.json")))
            .unwrap();
    let info = BackendInfo {
        name: CognoDbRelationshipStore::descriptor().name.into(),
        version: "cognodb-adapter-0.1.0".into(),
        settings: vec![
            "protocol=bolt-v5-rustls".into(),
            "authoritative=false".into(),
            "disposable=true".into(),
        ],
    };
    let report = relationships_suite(&mut store, info.clone(), 42);
    assert!(
        report.passed(),
        "CognoDB conformance failed: {}",
        report.to_json()
    );
    report
        .admit(CognoDbRelationshipStore::descriptor(), &info)
        .unwrap();
}

#[test]
fn cognodb_index_is_non_authoritative_and_disposable() {
    assert!(!CognoDbRelationshipStore::descriptor().role.authoritative());

    let dir = TestDir::new("rebuild");
    let index_path = dir.0.join("edges.json");
    let mut store =
        CognoDbRelationshipStore::open(CognoDbConfig::local_disposable(&index_path)).unwrap();

    let edges = vec![
        RelationshipEdge {
            from: "change-1".into(),
            to: "file-a".into(),
            kind: "touches".into(),
            source_revision: 10,
        },
        RelationshipEdge {
            from: "change-2".into(),
            to: "file-a".into(),
            kind: "touches".into(),
            source_revision: 11,
        },
    ];
    store.rebuild_from_edges(&edges).unwrap();
    assert_eq!(store.edges_to("file-a").unwrap().len(), 2);
    assert_eq!(store.latest_source_revision().unwrap(), Some(11));

    // Dropping the disposable index clears it cleanly; rebuilding restores identical state.
    store.drop_disposable_index().unwrap();
    assert!(store.edges_to("file-a").unwrap().is_empty());
    assert_eq!(store.latest_source_revision().unwrap(), None);

    store.rebuild_from_edges(&edges).unwrap();
    assert_eq!(store.edges_to("file-a").unwrap(), edges);
}
