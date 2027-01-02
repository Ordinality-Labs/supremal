use crate::roles::{
    GitDataStore, GitObjectKind, Guarantee, RelationshipEdge, RelationshipStore, SearchDocument,
    SearchStore, StorageRole,
};

use super::{BackendInfo, Report, ensure, error};

pub fn relationships_suite(
    store: &mut dyn RelationshipStore,
    info: BackendInfo,
    seed: u64,
) -> Report {
    let mut report = Report::new(StorageRole::Relationships, info, seed);
    let mut edge = RelationshipEdge {
        from: format!("from-{seed}"),
        to: "target".into(),
        kind: "depends-on".into(),
        source_revision: 1,
    };
    report.check(
        "repeatable_edge_upsert",
        Some(Guarantee::RepeatableUpsert),
        (|| {
            store.upsert_edge(&edge).map_err(error)?;
            store.upsert_edge(&edge).map_err(error)?;
            ensure(
                store.edges_from(&edge.from).map_err(error)? == [edge.clone()],
                "edge retry duplicated or changed the relationship",
            )
        })(),
    );
    report.check(
        "edge_source_revision",
        Some(Guarantee::TaggedWithSourceRevision),
        (|| {
            edge.source_revision = u64::MAX;
            store.upsert_edge(&edge).map_err(error)?;
            store.delete_for_source_revision(1).map_err(error)?;
            ensure(
                store.edges_to(&edge.to).map_err(error)? == [edge.clone()],
                "edge lost its source revision",
            )?;
            ensure(
                store.latest_source_revision().map_err(error)? == Some(u64::MAX),
                "source revision was truncated",
            )?;
            store.delete_for_source_revision(u64::MAX).map_err(error)?;
            ensure(
                store.edges_from(&edge.from).map_err(error)?.is_empty(),
                "revision deletion left stale index data",
            )
        })(),
    );
    report
}

pub fn search_suite(store: &mut dyn SearchStore, info: BackendInfo, seed: u64) -> Report {
    let mut report = Report::new(StorageRole::Search, info, seed);
    let mut doc = SearchDocument {
        id: format!("doc-{seed}"),
        text: "working trunk".into(),
        source_revision: 1,
    };
    report.check(
        "repeatable_document_upsert",
        Some(Guarantee::RepeatableUpsert),
        (|| {
            store.upsert_document(&doc).map_err(error)?;
            store.upsert_document(&doc).map_err(error)?;
            ensure(
                store.search_terms(&["working"], 10).map_err(error)? == [doc.clone()],
                "document retry duplicated or changed the search result",
            )
        })(),
    );
    report.check(
        "document_source_revision",
        Some(Guarantee::TaggedWithSourceRevision),
        (|| {
            doc.source_revision = u64::MAX;
            doc.text = "healthy trunk".into();
            store.upsert_document(&doc).map_err(error)?;
            ensure(
                store
                    .search_terms(&["working"], 10)
                    .map_err(error)?
                    .is_empty(),
                "upsert left obsolete search terms",
            )?;
            ensure(
                store.search_terms(&["healthy"], 10).map_err(error)? == [doc.clone()],
                "search result lost source revision",
            )?;
            ensure(
                store.latest_source_revision().map_err(error)? == Some(u64::MAX),
                "source revision was truncated",
            )?;
            store.delete_document(&doc.id).map_err(error)?;
            store.delete_document(&doc.id).map_err(error)?;
            ensure(
                store
                    .search_terms(&["healthy"], 10)
                    .map_err(error)?
                    .is_empty(),
                "deleted index data remains visible",
            )
        })(),
    );
    report
}

/// Git's process/crash publication suite remains in `tests/push_safety.rs`;
/// this reusable suite tests the Git role's object/ref port itself.
pub fn git_suite(store: &(dyn GitDataStore + Sync), info: BackendInfo, seed: u64) -> Report {
    let mut report = Report::new(StorageRole::GitData, info, seed);
    let name = format!("refs/tags/conformance-{seed}");
    let first = store
        .write_object(GitObjectKind::Blob, b"first")
        .map_err(error);
    report.check(
        "durable_objects_before_refs",
        Some(Guarantee::ObjectsDurableBeforeRefs),
        (|| {
            let first = first.as_ref().map_err(Clone::clone)?;
            ensure(
                store.read_object(first).map_err(error)?.bytes == b"first",
                "acknowledged object is missing",
            )?;
            let absent = "f".repeat(first.len());
            ensure(
                store.update_ref_if_expected(&name, None, &absent).is_err(),
                "ref to a nonexistent object was accepted",
            )?;
            ensure(
                store.read_ref(&name).map_err(error)?.is_none(),
                "invalid ref was published",
            )?;
            ensure(
                !store
                    .list_refs()
                    .map_err(error)?
                    .iter()
                    .any(|(ref_name, _)| ref_name == &name),
                "unpublished ref appeared in list_refs",
            )
        })(),
    );
    report.check(
        "ref_expected_values",
        Some(Guarantee::AtomicRefUpdatesWithExpectedValues),
        (|| {
            let first = first.as_ref().map_err(Clone::clone)?;
            let second = store
                .write_object(GitObjectKind::Blob, b"second")
                .map_err(error)?;
            store
                .update_ref_if_expected(&name, None, first)
                .map_err(error)?;
            ensure(
                store.update_ref_if_expected(&name, None, &second).is_err(),
                "a stale expected ref was accepted",
            )?;
            ensure(
                store.read_ref(&name).map_err(error)?.as_ref() == Some(first),
                "failed CAS changed the ref",
            )?;
            store
                .update_ref_if_expected(&name, Some(first), &second)
                .map_err(error)?;
            ensure(
                store.read_ref(&name).map_err(error)?.as_ref() == Some(&second),
                "accepted ref update was lost",
            )?;
            let listed: Vec<_> = store
                .list_refs()
                .map_err(error)?
                .into_iter()
                .filter(|(ref_name, _)| ref_name == &name)
                .collect();
            ensure(
                listed == [(name.clone(), second)],
                "accepted ref update was missing or mismatched in list_refs",
            )
        })(),
    );
    report.check(
        "racing_ref_updates",
        Some(Guarantee::AtomicRefUpdatesWithExpectedValues),
        (|| {
            let before = store
                .read_ref(&name)
                .map_err(error)?
                .ok_or("missing initial ref")?;
            let left = store
                .write_object(GitObjectKind::Blob, b"left")
                .map_err(error)?;
            let right = store
                .write_object(GitObjectKind::Blob, b"right")
                .map_err(error)?;
            let barrier = std::sync::Barrier::new(2);
            let (a, b) = std::thread::scope(|scope| {
                let a = scope.spawn(|| {
                    barrier.wait();
                    store.update_ref_if_expected(&name, Some(&before), &left)
                });
                let b = scope.spawn(|| {
                    barrier.wait();
                    store.update_ref_if_expected(&name, Some(&before), &right)
                });
                (a.join(), b.join())
            });
            let a = a.map_err(|_| "ref writer panicked")?.is_ok();
            let b = b.map_err(|_| "ref writer panicked")?.is_ok();
            ensure(
                a != b,
                "competing ref writes did not have exactly one winner",
            )?;
            let winner = if a { left } else { right };
            ensure(
                store.read_ref(&name).map_err(error)?.as_ref() == Some(&winner),
                "ref does not name the accepted winner",
            )?;
            let listed: Vec<_> = store
                .list_refs()
                .map_err(error)?
                .into_iter()
                .filter(|(ref_name, _)| ref_name == &name)
                .collect();
            ensure(
                listed == [(name.clone(), winner)],
                "list_refs does not name the accepted winner",
            )
        })(),
    );
    report
}
