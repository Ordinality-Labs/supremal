use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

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
        if let rusqlite::Error::SqliteFailure(inner, msg) = &err {
            if inner.code == rusqlite::ErrorCode::DiskFull {
                return Self::DiskFull {
                    message: msg.clone().unwrap_or_else(|| inner.to_string()),
                };
            }
            if matches!(
                inner.extended_code.get(),
                rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
                    | rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY
            ) {
                return Self::Conflict {
                    message: msg.clone().unwrap_or_else(|| inner.to_string()),
                };
            }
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

pub(super) fn upsert_derived(conn: &Connection, record: &DerivedRecord) -> Result<(), StoreError> {
    let sql = format!(
        "INSERT INTO {} (id, source_seq, payload) VALUES (?1, ?2, ?3)
         ON CONFLICT(id) DO UPDATE SET source_seq = excluded.source_seq, payload = excluded.payload",
        record.kind.table_name()
    );
    conn.execute(&sql, params![record.id, record.source_seq, record.payload])?;
    Ok(())
}

impl RecordsStore for SqliteStore {
    fn append_observation(&mut self, input: &ObservationInput) -> Result<Option<i64>, StoreError> {
        SqliteStore::append_observation(self, input)
    }

    fn observations_after(&self, after: i64) -> Result<Vec<Observation>, StoreError> {
        self.read_observations(Some(after))
    }

    fn upsert_view(&mut self, record: &DerivedRecord) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if record.kind != RecordKind::Claim
            || automation::claim_is_current(&tx, &self.path, record.source_seq)?
        {
            upsert_derived(&tx, record)?;
        }
        tx.commit()?;
        Ok(())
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
        let descriptor = Self::descriptor();
        let conn = Connection::open(path).map_err(|err| index_error(descriptor, err))?;
        configure_index_connection(&conn).map_err(|err| index_error(descriptor, err))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS relationship_edges (
                source TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL,
                revision BLOB NOT NULL, PRIMARY KEY (source, target, kind)
             );
             CREATE INDEX IF NOT EXISTS relationship_edges_target ON relationship_edges (target);
             CREATE INDEX IF NOT EXISTS relationship_edges_revision ON relationship_edges (revision);",
        )
        .map_err(|err| index_error(descriptor, err))?;
        Ok(Self(conn))
    }

    fn edges(&self, column: &str, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        let descriptor = Self::descriptor();
        let sql = format!(
            "SELECT source, target, kind, revision FROM relationship_edges
            WHERE {column} = ?1 ORDER BY source, target, kind"
        );
        let mut stmt = self
            .0
            .prepare(&sql)
            .map_err(|err| index_error(descriptor, err))?;
        stmt.query_map([id], |row| {
            Ok(RelationshipEdge {
                from: row.get(0)?,
                to: row.get(1)?,
                kind: row.get(2)?,
                source_revision: u64::from_be_bytes(row.get(3)?),
            })
        })
        .map_err(|err| index_error(descriptor, err))?
        .collect::<Result<_, _>>()
        .map_err(|err| index_error(descriptor, err))
    }
}

impl RelationshipStore for SqliteRelationshipStore {
    fn upsert_edge(&mut self, edge: &RelationshipEdge) -> Result<(), StoreError> {
        let descriptor = Self::descriptor();
        self.0
            .execute(
                "INSERT INTO relationship_edges (source, target, kind, revision) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(source, target, kind) DO UPDATE SET revision = excluded.revision",
                params![edge.from, edge.to, edge.kind, edge.source_revision.to_be_bytes()],
            )
            .map_err(|err| index_error(descriptor, err))?;
        Ok(())
    }

    fn edges_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.edges("source", id)
    }

    fn edges_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        self.edges("target", id)
    }

    fn delete_for_source_revision(&mut self, revision: u64) -> Result<(), StoreError> {
        let descriptor = Self::descriptor();
        self.0
            .execute(
                "DELETE FROM relationship_edges WHERE revision = ?1",
                [revision.to_be_bytes()],
            )
            .map_err(|err| index_error(descriptor, err))?;
        Ok(())
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        latest_revision(
            &self.0,
            Self::descriptor(),
            "SELECT MAX(revision) FROM relationship_edges",
        )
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
        let descriptor = Self::descriptor();
        let conn = Connection::open(path).map_err(|err| index_error(descriptor, err))?;
        configure_index_connection(&conn).map_err(|err| index_error(descriptor, err))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS search_documents (
                rowid INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, revision BLOB NOT NULL
             );
             CREATE VIRTUAL TABLE IF NOT EXISTS search_terms USING fts5(body);",
        )
        .map_err(|err| index_error(descriptor, err))?;
        Ok(Self(conn))
    }
}

impl SearchStore for SqliteSearchStore {
    fn upsert_document(&mut self, doc: &SearchDocument) -> Result<(), StoreError> {
        let descriptor = Self::descriptor();
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| index_error(descriptor, err))?;
        let rowid: i64 = tx
            .query_row(
                "INSERT INTO search_documents (id, revision) VALUES (?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET revision = excluded.revision RETURNING rowid",
                params![doc.id, doc.source_revision.to_be_bytes()],
                |row| row.get(0),
            )
            .map_err(|err| index_error(descriptor, err))?;
        tx.execute(
            "INSERT OR REPLACE INTO search_terms (rowid, body) VALUES (?1, ?2)",
            params![rowid, doc.text],
        )
        .map_err(|err| index_error(descriptor, err))?;
        tx.commit().map_err(|err| index_error(descriptor, err))?;
        Ok(())
    }

    fn search_terms(&self, terms: &[&str], limit: u32) -> Result<Vec<SearchDocument>, StoreError> {
        let descriptor = Self::descriptor();
        let query = terms
            .iter()
            .filter(|term| !term.trim().is_empty())
            .map(|term| format!("\"{}\"", term.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" AND ");
        if query.is_empty() || limit == 0 {
            return Ok(Vec::new());
        }
        let mut stmt = self
            .0
            .prepare(
                "SELECT d.id, s.body, d.revision FROM search_terms s
                 JOIN search_documents d ON d.rowid = s.rowid
                 WHERE search_terms MATCH ?1 ORDER BY s.rank, d.id LIMIT ?2",
            )
            .map_err(|err| index_error(descriptor, err))?;
        stmt.query_map(params![query, limit], |row| {
            Ok(SearchDocument {
                id: row.get(0)?,
                text: row.get(1)?,
                source_revision: u64::from_be_bytes(row.get(2)?),
            })
        })
        .map_err(|err| index_error(descriptor, err))?
        .collect::<Result<_, _>>()
        .map_err(|err| index_error(descriptor, err))
    }

    fn delete_document(&mut self, id: &str) -> Result<(), StoreError> {
        let descriptor = Self::descriptor();
        let tx = self
            .0
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| index_error(descriptor, err))?;
        let rowid: Option<i64> = tx
            .query_row(
                "DELETE FROM search_documents WHERE id = ?1 RETURNING rowid",
                [id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| index_error(descriptor, err))?;
        if let Some(rowid) = rowid {
            tx.execute("DELETE FROM search_terms WHERE rowid = ?1", [rowid])
                .map_err(|err| index_error(descriptor, err))?;
        }
        tx.commit().map_err(|err| index_error(descriptor, err))?;
        Ok(())
    }

    fn latest_source_revision(&self) -> Result<Option<u64>, StoreError> {
        latest_revision(
            &self.0,
            Self::descriptor(),
            "SELECT MAX(revision) FROM search_documents",
        )
    }
}

fn configure_index_connection(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = FULL;",
    )
}

fn latest_revision(
    conn: &Connection,
    descriptor: BackendDescriptor,
    sql: &str,
) -> Result<Option<u64>, StoreError> {
    let revision: Option<[u8; 8]> = conn
        .query_row(sql, [], |row| row.get(0))
        .map_err(|err| index_error(descriptor, err))?;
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
    fn sqlite_store_and_index_stores_configure_wal_synchronous_and_busy_timeout() {
        let db = crate::tests::temp_db("pragmas-records");
        let store = SqliteStore::open(&db).unwrap();
        let ro = SqliteStore::open_readonly(&db).unwrap();
        let rel_path = db.with_file_name("relationships.db");
        let rel = SqliteRelationshipStore::open(&rel_path).unwrap();
        let search_path = db.with_file_name("search.db");
        let search = SqliteSearchStore::open(&search_path).unwrap();

        for conn in [&store.conn, &rel.0, &search.0] {
            let journal: String = conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            let sync: i64 = conn
                .pragma_query_value(None, "synchronous", |row| row.get(0))
                .unwrap();
            let timeout: i64 = conn
                .pragma_query_value(None, "busy_timeout", |row| row.get(0))
                .unwrap();
            assert_eq!(journal.to_ascii_lowercase(), "wal");
            assert_eq!(sync, 2);
            assert_eq!(timeout, 5_000);
        }
        let ro_timeout: i64 = ro
            .conn
            .pragma_query_value(None, "busy_timeout", |row| row.get(0))
            .unwrap();
        assert_eq!(ro_timeout, 5_000);

        drop((search, rel, ro, store));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn relationship_and_search_stores_attribute_errors_to_their_backends() {
        let db = crate::tests::temp_db("index-errors");
        let rel_path = db.with_file_name("relationships.db");
        let mut rel = SqliteRelationshipStore::open(&rel_path).unwrap();
        rel.0
            .execute_batch("DROP TABLE relationship_edges;")
            .unwrap();
        let edge = RelationshipEdge {
            from: "a".into(),
            to: "b".into(),
            kind: "links".into(),
            source_revision: 1,
        };
        for err in [
            rel.upsert_edge(&edge).unwrap_err(),
            rel.edges_from("a").unwrap_err(),
            rel.delete_for_source_revision(1).unwrap_err(),
            rel.latest_source_revision().unwrap_err(),
        ] {
            assert!(
                matches!(err, StoreError::Backend { ref backend, .. } if backend == "sqlite-tables"),
                "expected sqlite-tables backend error, got {err:?}"
            );
        }

        let search_path = db.with_file_name("search.db");
        let mut search = SqliteSearchStore::open(&search_path).unwrap();
        search
            .0
            .execute_batch("DROP TABLE search_documents;")
            .unwrap();
        let doc = SearchDocument {
            id: "doc-1".into(),
            text: "hello world".into(),
            source_revision: 1,
        };
        for err in [
            search.upsert_document(&doc).unwrap_err(),
            search.search_terms(&["hello"], 10).unwrap_err(),
            search.delete_document("doc-1").unwrap_err(),
            search.latest_source_revision().unwrap_err(),
        ] {
            assert!(
                matches!(err, StoreError::Backend { ref backend, .. } if backend == "sqlite-fts"),
                "expected sqlite-fts backend error, got {err:?}"
            );
        }

        drop((search, rel));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn duplicate_actions_and_action_log_return_conflict_and_reject_invalid_entries() {
        let db = crate::tests::temp_db("action-conflicts");
        let mut store = SqliteStore::open(&db).unwrap();
        let action = NewAction {
            id: "act-1".into(),
            idempotency_key: "idem-1".into(),
            action_class: "A1".into(),
            state: "drafted".into(),
            actor: "agent".into(),
            account: "acct".into(),
            grant_id: None,
            payload: "{}".into(),
            outcome: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        };
        store.record_action(&action).unwrap();

        // Duplicate primary key -> Conflict
        let dup_pk = NewAction {
            idempotency_key: "idem-2".into(),
            ..action.clone()
        };
        assert!(matches!(
            store.record_action(&dup_pk).unwrap_err(),
            StoreError::Conflict { .. }
        ));

        // Duplicate idempotency_key -> Conflict
        let dup_key = NewAction {
            id: "act-2".into(),
            ..action.clone()
        };
        assert!(matches!(
            store.record_action(&dup_key).unwrap_err(),
            StoreError::Conflict { .. }
        ));

        let entry = NewActionLogEntry {
            action_id: "act-1".into(),
            idempotency_key: "idem-1".into(),
            event_kind: "intent".into(),
            state: "drafted".into(),
            initiator: "person".into(),
            agent: None,
            executor: "local".into(),
            account: "acct".into(),
            grant_id: None,
            detail: "created".into(),
            created_at_ms: 1,
        };
        store.append_action_log(&entry).unwrap();

        // Duplicate (action_id, idempotency_key, event_kind, state) -> Conflict
        assert!(matches!(
            store.append_action_log(&entry).unwrap_err(),
            StoreError::Conflict { .. }
        ));

        // Empty action_id or idempotency_key -> InvalidInput
        let empty_action_id = NewActionLogEntry {
            action_id: String::new(),
            ..entry.clone()
        };
        assert!(matches!(
            store.append_action_log(&empty_action_id).unwrap_err(),
            StoreError::InvalidInput(_)
        ));
        let empty_key = NewActionLogEntry {
            idempotency_key: String::new(),
            ..entry.clone()
        };
        assert!(matches!(
            store.append_action_log(&empty_key).unwrap_err(),
            StoreError::InvalidInput(_)
        ));

        // Foreign key violation (nonexistent action_id) -> rejected
        let orphan = NewActionLogEntry {
            action_id: "missing-action".into(),
            ..entry
        };
        assert!(store.append_action_log(&orphan).is_err());

        drop(store);
        crate::tests::cleanup(&db);
    }
}
