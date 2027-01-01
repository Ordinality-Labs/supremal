use forge_store::roles::{
    Guarantee, RelationshipEdge, RelationshipStore, SearchDocument, SearchStore, StorageRole,
};
use forge_store::{StoreError, sha256_hex};

use crate::{
    BackendInfo, DeterministicRng, FaultKind, FaultOutcome, Report, SuiteConfig, ensure,
    redact_error,
};

/// Disposable namespace fixture for a rebuildable [`RelationshipStore`] backend.
pub trait RelationshipsFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn RelationshipStore>, StoreError>;

    /// Optional hook to exercise export/restore or index rebuild round-trips.
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Optional hook to inject a simulated clock jump.
    fn skew_clock(&self, _delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }
}

/// Disposable namespace fixture for a rebuildable [`SearchStore`] backend.
pub trait SearchFixture: Sync {
    fn info(&self) -> BackendInfo;
    fn open(&self) -> Result<Box<dyn SearchStore>, StoreError>;

    /// Optional hook to exercise export/restore or index rebuild round-trips.
    fn export_and_restore(&self) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }

    /// Optional hook to inject a simulated clock jump.
    fn skew_clock(&self, _delta_ms: i64) -> Result<FaultOutcome, StoreError> {
        Ok(FaultOutcome::Skipped)
    }
}

/// Run the full `RelationshipStore` conformance suite against `fixture`.
pub fn relationships_suite(fixture: &dyn RelationshipsFixture, config: SuiteConfig) -> Report {
    let seed = config.seed;
    let mut report = Report::new(StorageRole::Relationships, fixture.info(), seed);
    let mut rng = DeterministicRng::new(seed);
    let nonce = rng.next_u64();
    let mut edge = RelationshipEdge {
        from: format!("from-{seed}-{nonce}"),
        to: format!("target-{seed}"),
        kind: "depends-on".into(),
        source_revision: 17,
    };
    report.set_workload_digest(sha256_hex(
        format!("relationships:{seed}:{edge:?}").as_bytes(),
    ));
    for step in [
        "repeatable_edge_upsert",
        "edge_source_revision",
        "clock_skew_relationships",
        "export_and_restore_relationships",
    ] {
        report.push_schedule(step);
    }

    report.record_check(
        "repeatable_edge_upsert",
        Some(Guarantee::RepeatableUpsert),
        None,
        (|| {
            let mut store = fixture.open().map_err(redact_error)?;
            ensure(
                store
                    .latest_source_revision()
                    .map_err(redact_error)?
                    .is_none(),
                "fresh relationship store already has a source revision",
            )?;
            store.upsert_edge(&edge).map_err(redact_error)?;
            store.upsert_edge(&edge).map_err(redact_error)?;
            ensure(
                store.edges_from(&edge.from).map_err(redact_error)? == [edge.clone()],
                "edge retry duplicated or changed the relationship",
            )
        })(),
    );

    report.record_check(
        "edge_source_revision",
        Some(Guarantee::TaggedWithSourceRevision),
        None,
        (|| {
            let mut store = fixture.open().map_err(redact_error)?;
            edge.source_revision = u64::MAX;
            store.upsert_edge(&edge).map_err(redact_error)?;
            store.delete_for_source_revision(17).map_err(redact_error)?;
            drop(store);

            let reopened = fixture.open().map_err(redact_error)?;
            ensure(
                reopened.edges_to(&edge.to).map_err(redact_error)? == [edge.clone()],
                "edge lost its source revision across reopen",
            )?;
            ensure(
                reopened.latest_source_revision().map_err(redact_error)? == Some(u64::MAX),
                "source revision was truncated",
            )?;
            Ok(())
        })(),
    );

    report.record_fault(
        "clock_skew_relationships",
        FaultKind::ClockSkew,
        None,
        (|| {
            if fixture.skew_clock(-86_400_000).map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let reopened = fixture.open().map_err(redact_error)?;
            ensure(
                reopened.edges_to(&edge.to).map_err(redact_error)? == [edge.clone()],
                "clock skew altered stored relationships",
            )?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report.record_fault(
        "export_and_restore_relationships",
        FaultKind::ExportRestore,
        None,
        (|| {
            if fixture.export_and_restore().map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let reopened = fixture.open().map_err(redact_error)?;
            ensure(
                reopened.edges_to(&edge.to).map_err(redact_error)? == [edge.clone()],
                "restore lost relationship edges",
            )?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report.record_check(
        "edge_revision_cleanup",
        Some(Guarantee::TaggedWithSourceRevision),
        None,
        (|| {
            let mut store = fixture.open().map_err(redact_error)?;
            store
                .delete_for_source_revision(u64::MAX)
                .map_err(redact_error)?;
            ensure(
                store
                    .edges_from(&edge.from)
                    .map_err(redact_error)?
                    .is_empty(),
                "revision deletion left stale index data",
            )?;
            ensure(
                store.edges_to(&edge.to).map_err(redact_error)?.is_empty(),
                "revision deletion left stale reverse index data",
            )
        })(),
    );

    report
}

/// Run the full `SearchStore` conformance suite against `fixture`.
pub fn search_suite(fixture: &dyn SearchFixture, config: SuiteConfig) -> Report {
    let seed = config.seed;
    let mut report = Report::new(StorageRole::Search, fixture.info(), seed);
    let mut rng = DeterministicRng::new(seed);
    let nonce = rng.next_u64();
    let mut doc = SearchDocument {
        id: format!("doc-{seed}-{nonce}"),
        text: "Working trunk".into(),
        source_revision: 7,
    };
    report.set_workload_digest(sha256_hex(format!("search:{seed}:{doc:?}").as_bytes()));
    for step in [
        "repeatable_document_upsert",
        "document_source_revision",
        "clock_skew_search",
        "export_and_restore_search",
        "document_delete_cleanup",
    ] {
        report.push_schedule(step);
    }

    report.record_check(
        "repeatable_document_upsert",
        Some(Guarantee::RepeatableUpsert),
        None,
        (|| {
            let mut store = fixture.open().map_err(redact_error)?;
            ensure(
                store
                    .latest_source_revision()
                    .map_err(redact_error)?
                    .is_none(),
                "fresh search store already has a source revision",
            )?;
            store.upsert_document(&doc).map_err(redact_error)?;
            store.upsert_document(&doc).map_err(redact_error)?;
            ensure(
                store
                    .search_terms(&["working", "TRUNK"], 10)
                    .map_err(redact_error)?
                    == [doc.clone()],
                "document retry duplicated or changed the search result",
            )?;
            ensure(
                store
                    .search_terms(&["working", "missing"], 10)
                    .map_err(redact_error)?
                    .is_empty(),
                "multi-term search returned non-matching document",
            )?;
            ensure(
                store
                    .search_terms(&["\" OR *"], 10)
                    .map_err(redact_error)?
                    .is_empty(),
                "literal query syntax was not escaped",
            )?;
            ensure(
                store
                    .search_terms(&[], 10)
                    .map_err(redact_error)?
                    .is_empty(),
                "empty search terms returned documents",
            )
        })(),
    );

    report.record_check(
        "document_source_revision",
        Some(Guarantee::TaggedWithSourceRevision),
        None,
        (|| {
            let mut store = fixture.open().map_err(redact_error)?;
            doc.source_revision = u64::MAX;
            doc.text = "Healthy trunk".into();
            store.upsert_document(&doc).map_err(redact_error)?;
            drop(store);

            let reopened = fixture.open().map_err(redact_error)?;
            ensure(
                reopened
                    .search_terms(&["working"], 10)
                    .map_err(redact_error)?
                    .is_empty(),
                "upsert left obsolete search terms",
            )?;
            ensure(
                reopened
                    .search_terms(&["healthy"], 10)
                    .map_err(redact_error)?
                    == [doc.clone()],
                "search result lost source revision across reopen",
            )?;
            ensure(
                reopened.latest_source_revision().map_err(redact_error)? == Some(u64::MAX),
                "source revision was truncated",
            )
        })(),
    );

    report.record_fault(
        "clock_skew_search",
        FaultKind::ClockSkew,
        None,
        (|| {
            if fixture.skew_clock(-86_400_000).map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let reopened = fixture.open().map_err(redact_error)?;
            ensure(
                reopened
                    .search_terms(&["healthy"], 10)
                    .map_err(redact_error)?
                    == [doc.clone()],
                "clock skew altered indexed search documents",
            )?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report.record_fault(
        "export_and_restore_search",
        FaultKind::ExportRestore,
        None,
        (|| {
            if fixture.export_and_restore().map_err(redact_error)? == FaultOutcome::Skipped {
                return Ok(FaultOutcome::Skipped);
            }
            let reopened = fixture.open().map_err(redact_error)?;
            ensure(
                reopened
                    .search_terms(&["healthy"], 10)
                    .map_err(redact_error)?
                    == [doc.clone()],
                "restore lost indexed search documents",
            )?;
            Ok(FaultOutcome::Exercised)
        })(),
    );

    report.record_check(
        "document_delete_cleanup",
        Some(Guarantee::TaggedWithSourceRevision),
        None,
        (|| {
            let mut store = fixture.open().map_err(redact_error)?;
            store.delete_document(&doc.id).map_err(redact_error)?;
            store.delete_document(&doc.id).map_err(redact_error)?;
            ensure(
                store
                    .search_terms(&["healthy"], 10)
                    .map_err(redact_error)?
                    .is_empty(),
                "deleted index data remains visible",
            )?;
            ensure(
                store
                    .latest_source_revision()
                    .map_err(redact_error)?
                    .is_none(),
                "deleted document left stale source revision",
            )
        })(),
    );

    report
}
