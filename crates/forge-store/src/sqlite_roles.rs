use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};

use crate::roles::{
    BackendDescriptor, Guarantee, RecordsStore, RelationshipEdge, RelationshipStore,
    SearchDocument, SearchStore, StorageRole,
};
use crate::{
    DerivedRecord, NewAction, NewActionLogEntry, Observation, ObservationInput, RecordKind,
    SqliteStore, StoreError, ViewMeta, automation,
};

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        if let rusqlite::Error::SqliteFailure(inner, msg) = &err
            && inner.code == rusqlite::ErrorCode::DiskFull
        {
            return Self::DiskFull {
                message: msg.clone().unwrap_or_else(|| inner.to_string()),
            };
        }
        Self::Backend {
            backend: SqliteStore::descriptor().name.into(),
            message: err.to_string(),
        }
    }
}

impl SqliteStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        use Guarantee::*;
        &[
            AtomicMultiRecordCommit,
            CompareAndSet,
            UniqueKeys,
            ReadYourOwnWrites,
            OrderedAppend,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Records,
            name: "sqlite",
            guarantees: Self::declared_guarantees(),
        }
    }
}

const UPSERT_EDGE_SQL: &str =
    "INSERT INTO relationship_edges (source, target, kind, revision) VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(source, target, kind) DO UPDATE SET revision = excluded.revision";

const UPSERT_SEARCH_DOC_SQL: &str = "INSERT INTO search_documents (id, revision) VALUES (?1, ?2)
     ON CONFLICT(id) DO UPDATE SET revision = excluded.revision RETURNING rowid";

const UPSERT_SEARCH_TERM_SQL: &str =
    "INSERT OR REPLACE INTO search_terms (rowid, body) VALUES (?1, ?2)";

pub(super) fn upsert_derived(conn: &Connection, record: &DerivedRecord) -> Result<(), StoreError> {
    let sql = format!(
        "INSERT INTO {} (id, source_seq, payload) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET source_seq = excluded.source_seq, payload = excluded.payload",
        record.kind.table_name()
    );
    let mut stmt = conn.prepare_cached(&sql)?;
    stmt.execute(params![record.id, record.source_seq, record.payload])?;
    Ok(())
}

impl SqliteStore {
    /// Upsert a batch of derived view records in a single SQLite transaction.
    pub fn upsert_views(&mut self, records: &[DerivedRecord]) -> Result<(), StoreError> {
        if records.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        for record in records {
            if record.kind != RecordKind::Claim
                || automation::claim_is_current(&tx, &self.path, record.source_seq)?
            {
                upsert_derived(&tx, record)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

impl RecordsStore for SqliteStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        SqliteStore::append_observation(self, input)
    }

    fn append_observations(
        &mut self,
        inputs: &[ObservationInput],
    ) -> Result<Vec<Option<i64>>, StoreError> {
        SqliteStore::append_observations(self, inputs)
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        self.read_observations(Some(after))
    }

    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        if record.kind != RecordKind::Claim
            || automation::claim_is_current(&tx, &self.path, record.source_seq)?
        {
            upsert_derived(&tx, record)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn upsert_views(&mut self, records: &[DerivedRecord]) -> Result<(), StoreError> {
        SqliteStore::upsert_views(self, records)
    }

    fn view_meta(&self) -> Result<Option<ViewMeta>, StoreError> {
        SqliteStore::view_meta(self)
    }

    fn get_derived(&self, kind: RecordKind, id: &str) -> Result<Option<DerivedRecord>, StoreError> {
        if kind == RecordKind::Claim && self.is_automation_stopped()? {
            return Ok(None);
        }
        let sql = format!(
            "SELECT source_seq, payload FROM {} WHERE id = ?1",
            kind.table_name()
        );
        Ok(self
            .conn
            .query_row(&sql, [id], |row| {
                Ok(DerivedRecord {
                    kind,
                    id: id.into(),
                    source_seq: row.get(0)?,
                    payload: row.get(1)?,
                })
            })
            .optional()?)
    }

    fn record_action(&mut self, action: &NewAction) -> Result<(), StoreError> {
        SqliteStore::record_action(self, action)
    }

    fn append_action_log(&mut self, entry: &NewActionLogEntry) -> Result<(), StoreError> {
        SqliteStore::append_action_log(self, entry)
    }

    fn commit_derived_if_revision(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
    ) -> Result<bool, StoreError> {
        self.commit_traced(expected, next, records, |_| Ok(()))
    }
}

impl SqliteStore {
    pub(crate) fn commit_traced(
        &mut self,
        expected: Option<&ViewMeta>,
        next: &ViewMeta,
        records: &[DerivedRecord],
        mut checkpoint: impl FnMut(crate::WriteBoundary) -> Result<(), StoreError>,
    ) -> Result<bool, StoreError> {
        if expected == Some(next) {
            return Err(StoreError::InvalidInput(
                "a derived commit must change the view revision".into(),
            ));
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if super::read_view_meta(&tx)?.as_ref() != expected {
            return Ok(false);
        }
        for record in records {
            if record.kind != RecordKind::Claim
                || automation::claim_is_current(&tx, &self.path, record.source_seq)?
            {
                upsert_derived(&tx, record)?;
            }
        }
        tx.execute(
            "INSERT INTO view_meta (singleton, view_version, last_observation_seq) VALUES (1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET view_version = excluded.view_version,
                 last_observation_seq = excluded.last_observation_seq",
            params![next.view_version, next.last_observation_seq],
        )?;
        checkpoint(crate::WriteBoundary::Prepared)?;
        tx.commit()?;
        checkpoint(crate::WriteBoundary::Durable)?;
        Ok(true)
    }
}

pub struct SqliteRelationshipStore(Connection);

impl SqliteRelationshipStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::RepeatableUpsert,
            Guarantee::TaggedWithSourceRevision,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Relationships,
            name: "sqlite-tables",
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let conn = Connection::open(path)?;
        crate::configure_writable_connection(&conn)
            .map_err(|err| index_error(Self::descriptor(), err))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS relationship_edges (
                source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
                revision BLOB NOT NULL, PRIMARY KEY (source, target, kind)
             );
             CREATE INDEX IF NOT EXISTS relationship_edges_target ON relationship_edges (target);
             CREATE INDEX IF NOT EXISTS relationship_edges_revision ON relationship_edges (revision);",
        ).map_err(|err| index_error(Self::descriptor(), err))?;
        Ok(Self(conn))
    }

    pub fn upsert_edges(&mut self, edges: &[RelationshipEdge]) -> Result<(), StoreError> {
        if edges.is_empty() {
            return Ok(());
        }
        let tx = self.0.transaction()?;
        {
            let mut stmt = tx.prepare_cached(UPSERT_EDGE_SQL)?;
            for edge in edges {
                stmt.execute(params![
                    edge.from,
                    edge.to,
                    edge.kind,
                    edge.source_revision.to_be_bytes()
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn edges(&self, column: &str, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        let sql = format!(
            "SELECT source, target, kind, revision FROM relationship_edges
            WHERE {column} = ?1 ORDER BY source, target, kind"
        );
        let mut stmt = self.0.prepare(&sql)?;
        Ok(stmt
            .query_map([id], |row| {
                Ok(RelationshipEdge {
                    from: row.get(0)?,
                    to: row.get(1)?,
                    kind: row.get(2)?,
                    source_revision: u64::from_be_bytes(row.get(3)?),
                })
            })?
            .collect::<Result<_, _>>()?)
    }
}

impl RelationshipStore for SqliteRelationshipStore {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError> {
        let mut stmt = self.0.prepare_cached(UPSERT_EDGE_SQL)?;
        stmt.execute(params![
            edge.from,
            edge.to,
            edge.kind,
            edge.source_revision.to_be_bytes()
        ])?;
        Ok(())
    }

    fn upsert_edges(&mut self, edges: &[RelationshipEdge]) -> Result<(), StoreError> {
        SqliteRelationshipStore::upsert_edges(self, edges)
    }

    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.edges("source", id)
    }

    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.edges("target", id)
    }

    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError> {
        self.0.execute(
            "DELETE FROM relationship_edges WHERE revision = ?1",
            [revision.to_be_bytes()],
        )?;
        Ok(())
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        latest_revision(&self.0, "SELECT MAX(revision) FROM relationship_edges")
    }
}

pub struct SqliteSearchStore(Connection);

impl SqliteSearchStore {
    pub const fn declared_guarantees() -> &'static [Guarantee] {
        &[
            Guarantee::RepeatableUpsert,
            Guarantee::TaggedWithSourceRevision,
        ]
    }

    pub const fn descriptor() -> BackendDescriptor {
        BackendDescriptor {
            role: StorageRole::Search,
            name: "sqlite-fts",
            guarantees: Self::declared_guarantees(),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        Self::descriptor().validate()?;
        let conn = Connection::open(path)?;
        crate::configure_writable_connection(&conn)
            .map_err(|err| index_error(Self::descriptor(), err))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS search_documents (
                rowid INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, revision BLOB NOT NULL
             );
             CREATE VIRTUAL TABLE IF NOT EXISTS search_terms USING fts5(body);",
        )
        .map_err(|err| index_error(Self::descriptor(), err))?;
        Ok(Self(conn))
    }

    pub fn upsert_documents(&mut self, docs: &[SearchDocument]) -> Result<(), StoreError> {
        if docs.is_empty() {
            return Ok(());
        }
        let tx = self.0.transaction()?;
        {
            let mut doc_stmt = tx.prepare_cached(UPSERT_SEARCH_DOC_SQL)?;
            let mut term_stmt = tx.prepare_cached(UPSERT_SEARCH_TERM_SQL)?;
            for doc in docs {
                let rowid: i64 = doc_stmt
                    .query_row(params![doc.id, doc.source_revision.to_be_bytes()], |row| {
                        row.get(0)
                    })?;
                term_stmt.execute(params![rowid, doc.text])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

impl SearchStore for SqliteSearchStore {
    fn upsert_document(&mut self, doc: &SearchDocument) -> Result<(), StoreError> {
        let tx = self.0.transaction()?;
        {
            let mut doc_stmt = tx.prepare_cached(UPSERT_SEARCH_DOC_SQL)?;
            let mut term_stmt = tx.prepare_cached(UPSERT_SEARCH_TERM_SQL)?;
            let rowid: i64 = doc_stmt
                .query_row(params![doc.id, doc.source_revision.to_be_bytes()], |row| {
                    row.get(0)
                })?;
            term_stmt.execute(params![rowid, doc.text])?;
        }
        tx.commit()?;
        Ok(())
    }

    fn upsert_documents(&mut self, docs: &[SearchDocument]) -> Result<(), StoreError> {
        SqliteSearchStore::upsert_documents(self, docs)
    }

    fn search_terms(&self, terms: &[&str], limit: u32) -> Result<Vec<SearchDocument>, StoreError> {
        let query = terms
            .iter()
            .filter(|term| !term.trim().is_empty())
            .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" AND ");
        if query.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self.0.prepare(
            "SELECT d.id, s.body, d.revision FROM search_terms s
             JOIN search_documents d ON d.rowid = s.rowid
             WHERE search_terms MATCH ?1 ORDER BY s.rank, d.id LIMIT ?2",
        )?;
        Ok(stmt
            .query_map(params![query, limit], |row| {
                Ok(SearchDocument {
                    id: row.get(0)?,
                    text: row.get(1)?,
                    source_revision: u64::from_be_bytes(row.get(2)?),
                })
            })?
            .collect::<Result<_, _>>()?)
    }

    fn delete_document(&mut self, id: &str) -> Result<(), StoreError> {
        let tx = self.0.transaction()?;
        let rowid: Option<i64> = tx
            .query_row(
                "DELETE FROM search_documents WHERE id = ?1 RETURNING rowid",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(rowid) = rowid {
            tx.execute("DELETE FROM search_terms WHERE rowid = ?1", [rowid])?;
        }
        tx.commit()?;
        Ok(())
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        latest_revision(&self.0, "SELECT MAX(revision) FROM search_documents")
    }
}

fn latest_revision(conn: &Connection, sql: &str) -> Result<Option<u64>, StoreError> {
    let revision: Option<[u8; 8]> = conn.query_row(sql, [], |row| row.get(0))?;
    Ok(revision.map(u64::from_be_bytes))
}

fn index_error(descriptor: BackendDescriptor, error: rusqlite::Error) -> StoreError {
    match StoreError::from(error) {
        StoreError::Backend { message, .. } => StoreError::Backend {
            backend: descriptor.name.into(),
            message,
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_derived_commit_rolls_back_all_records_and_metadata() {
        let path = crate::tests::temp_db("derived-rollback");
        let mut store = SqliteStore::open(&path).unwrap();
        store
            .conn
            .execute_batch(
                "CREATE TRIGGER reject_change BEFORE INSERT ON view_changes
             BEGIN SELECT RAISE(ABORT, 'cannot write change'); END;",
            )
            .unwrap();
        let records: &mut dyn RecordsStore = &mut store;
        let repo = DerivedRecord {
            kind: RecordKind::Repository,
            id: "repo".into(),
            source_seq: 1,
            payload: "{}".into(),
        };
        let change = DerivedRecord {
            kind: RecordKind::Change,
            id: "change".into(),
            ..repo.clone()
        };
        let next = ViewMeta {
            view_version: 1,
            last_observation_seq: 1,
        };
        let error = records
            .commit_derived_if_revision(None, &next, &[repo, change])
            .unwrap_err();
        assert!(matches!(error, StoreError::Backend { backend, .. } if backend == "sqlite"));
        assert_eq!(
            records.get_derived(RecordKind::Repository, "repo").unwrap(),
            None
        );
        assert_eq!(records.view_meta().unwrap(), None);
        drop(store);
        crate::tests::cleanup(&path);
    }

    #[test]
    fn auxiliary_sqlite_stores_apply_unified_tuning() {
        let dir = crate::tests::temp_db("aux-tuning");
        let rel_path = dir.with_file_name("relations.db");
        let search_path = dir.with_file_name("search.db");

        let rel = SqliteRelationshipStore::open(&rel_path).unwrap();
        let search = SqliteSearchStore::open(&search_path).unwrap();

        for conn in [&rel.0, &search.0] {
            let journal: String = conn
                .query_row("PRAGMA journal_mode", [], |r| r.get(0))
                .unwrap();
            let sync: i64 = conn
                .query_row("PRAGMA synchronous", [], |r| r.get(0))
                .unwrap();
            let busy: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |r| r.get(0))
                .unwrap();
            let cache: i64 = conn
                .query_row("PRAGMA cache_size", [], |r| r.get(0))
                .unwrap();
            let temp: i64 = conn
                .query_row("PRAGMA temp_store", [], |r| r.get(0))
                .unwrap();
            let fk: i64 = conn
                .query_row("PRAGMA foreign_keys", [], |r| r.get(0))
                .unwrap();
            assert_eq!(journal.to_lowercase(), "wal");
            assert_eq!(sync, 1);
            assert_eq!(busy, 5000);
            assert_eq!(cache, -64000);
            assert_eq!(temp, 2);
            assert_eq!(fk, 1);
        }

        drop((rel, search));
        crate::tests::cleanup(&dir);
    }

    #[test]
    fn batch_upserts_commit_200_views_edges_and_search_docs_atomically() {
        let dir = crate::tests::temp_db("batch-roles");
        let rel_path = dir.with_file_name("relations.db");
        let search_path = dir.with_file_name("search.db");

        let mut records = SqliteStore::open(&dir).unwrap();
        let views: Vec<DerivedRecord> = (0..200_i64)
            .map(|i| DerivedRecord {
                kind: RecordKind::Proposal,
                id: format!("prop/{i}"),
                source_seq: i + 1,
                payload: format!(r#"{{"i":{i}}}"#),
            })
            .collect();
        records.upsert_views(&views).unwrap();
        assert_eq!(
            records
                .list_view_records(RecordKind::Proposal)
                .unwrap()
                .len(),
            200
        );

        let mut rel = SqliteRelationshipStore::open(&rel_path).unwrap();
        let edges: Vec<RelationshipEdge> = (0..200_u64)
            .map(|i| RelationshipEdge {
                from: "repo/a".into(),
                to: format!("pr/{i}"),
                kind: "contains".into(),
                source_revision: i + 1,
            })
            .collect();
        rel.upsert_edges(&edges).unwrap();
        assert_eq!(rel.edges_from("repo/a").unwrap().len(), 200);
        assert_eq!(rel.latest_source_revision().unwrap(), Some(200));

        // Prove upsert_edges executes in a single transaction via mid-batch trigger abort.
        rel.0
            .execute_batch(
                "CREATE TRIGGER reject_edge_201 BEFORE INSERT ON relationship_edges
                 WHEN NEW.target = 'pr/abort'
                 BEGIN SELECT RAISE(ABORT, 'abort batch'); END;",
            )
            .unwrap();
        let err = rel
            .upsert_edges(&[
                RelationshipEdge {
                    from: "repo/b".into(),
                    to: "pr/ok".into(),
                    kind: "contains".into(),
                    source_revision: 201,
                },
                RelationshipEdge {
                    from: "repo/b".into(),
                    to: "pr/abort".into(),
                    kind: "contains".into(),
                    source_revision: 202,
                },
            ])
            .unwrap_err();
        assert!(matches!(err, StoreError::Backend { .. }));
        assert!(rel.edges_from("repo/b").unwrap().is_empty());

        let mut search = SqliteSearchStore::open(&search_path).unwrap();
        let docs: Vec<SearchDocument> = (0..200_u64)
            .map(|i| SearchDocument {
                id: format!("doc/{i}"),
                text: format!("supremal batch token_{i}"),
                source_revision: i + 1,
            })
            .collect();
        search.upsert_documents(&docs).unwrap();
        assert_eq!(search.latest_source_revision().unwrap(), Some(200));
        let hits = search.search_terms(&["token_199"], 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "doc/199");

        drop((records, rel, search));
        crate::tests::cleanup(&dir);
    }
}
