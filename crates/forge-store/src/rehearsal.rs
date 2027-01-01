use rusqlite::{OptionalExtension, params};

use crate::{SqliteStore, StoreError};

#[derive(Debug, Clone, Copy)]
pub enum RehearsalKind {
    Trunk,
    Pair,
}

#[derive(Debug, Clone, Copy)]
pub struct RehearsalKey<'a> {
    pub kind: RehearsalKind,
    pub left_commit: &'a str,
    pub right_commit: &'a str,
    pub attributes: &'a str,
}

impl RehearsalKey<'_> {
    fn parts(&self) -> Result<(&str, &str, &str), StoreError> {
        let valid = |oid: &str| {
            matches!(oid.len(), 40 | 64)
                && oid
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if !valid(self.left_commit) || !valid(self.right_commit) {
            return Err(StoreError::InvalidInput(
                "cache keys require full commit IDs".into(),
            ));
        }
        let (left, right) = (self.left_commit, self.right_commit);
        Ok(match self.kind {
            RehearsalKind::Trunk => ("trunk", left, right),
            RehearsalKind::Pair if left > right => ("pair", right, left),
            RehearsalKind::Pair => ("pair", left, right),
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct CachedMerge {
    pub clean: bool,
    /// Identity of the generated tree, not a promise it is available in Git.
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
    pub computed_at_ms: i64,
}

const REHEARSAL_SELECT_SQL: &str =
    "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
     WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes = ?4";

const REHEARSAL_UPSERT_SQL: &str = "INSERT INTO rehearsal_cache
     (kind, left_commit, right_commit, attributes, clean, tree_oid, conflict_paths, computed_at_ms)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
     ON CONFLICT (kind, left_commit, right_commit, attributes) DO UPDATE SET
        clean = excluded.clean, tree_oid = excluded.tree_oid,
        conflict_paths = excluded.conflict_paths, computed_at_ms = excluded.computed_at_ms";

fn read_cached_merge(row: &rusqlite::Row<'_>) -> rusqlite::Result<CachedMerge> {
    let json: String = row.get(2)?;
    let conflict_paths = serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(2, rusqlite::types::Type::Text, Box::new(error))
    })?;
    Ok(CachedMerge {
        clean: row.get(0)?,
        tree_oid: row.get(1)?,
        conflict_paths,
        computed_at_ms: row.get(3)?,
    })
}

impl SqliteStore {
    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        let (kind, left, right) = key.parts()?;
        let mut statement = self.conn.prepare_cached(REHEARSAL_SELECT_SQL)?;
        Ok(statement
            .query_row(
                params![kind, left, right, key.attributes],
                read_cached_merge,
            )
            .optional()?)
    }

    pub fn get_rehearsal_batch<'a>(
        &self,
        keys: impl IntoIterator<Item = RehearsalKey<'a>>,
    ) -> Result<Vec<Option<CachedMerge>>, StoreError> {
        let mut statement = self.conn.prepare_cached(REHEARSAL_SELECT_SQL)?;
        keys.into_iter()
            .map(|key| {
                let (kind, left, right) = key.parts()?;
                Ok(statement
                    .query_row(
                        params![kind, left, right, key.attributes],
                        read_cached_merge,
                    )
                    .optional()?)
            })
            .collect()
    }

    pub fn put_rehearsal_batch<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare_cached(REHEARSAL_UPSERT_SQL)?;
            for (key, result) in entries {
                let (kind, left, right) = key.parts()?;
                let paths = serde_json::to_string(&result.conflict_paths)
                    .map_err(|error| StoreError::InvalidInput(error.to_string()))?;
                statement.execute(params![
                    kind,
                    left,
                    right,
                    key.attributes,
                    result.clean,
                    result.tree_oid,
                    paths,
                    result.computed_at_ms
                ])?;
            }
        }
        Ok(tx.commit()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_persists_exact_commit_keys_and_conflict_paths() {
        let db = crate::tests::temp_db("rehearsal");
        let mut store = SqliteStore::open(&db).unwrap();
        let (a, b, c) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let key = RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &a,
            right_commit: &b,
            attributes: "",
        };
        assert!(store.get_rehearsal(key).unwrap().is_none());
        let result = || CachedMerge {
            clean: false,
            tree_oid: Some(c.clone()),
            conflict_paths: vec!["quote\" and newline\n".into()],
            computed_at_ms: 123,
        };
        store.put_rehearsal_batch([(key, &result())]).unwrap();
        drop(store);
        let store = SqliteStore::open_readonly(&db).unwrap();
        assert_eq!(
            store
                .get_rehearsal(RehearsalKey {
                    left_commit: &b,
                    right_commit: &a,
                    ..key
                })
                .unwrap(),
            Some(result())
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    attributes: "other",
                    ..key
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    right_commit: &c,
                    ..key
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    kind: RehearsalKind::Trunk,
                    ..key
                })
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    right_commit: "main",
                    ..key
                })
                .is_err()
        );
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn get_rehearsal_batch_returns_hits_and_misses_in_input_order() {
        let db = crate::tests::temp_db("rehearsal-batch");
        let mut store = SqliteStore::open(&db).unwrap();
        let (a, b, c) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
        let k1 = RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &a,
            right_commit: &b,
            attributes: "",
        };
        let k2 = RehearsalKey {
            kind: RehearsalKind::Trunk,
            left_commit: &a,
            right_commit: &c,
            attributes: "attr=1",
        };
        let k_miss = RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &b,
            right_commit: &c,
            attributes: "",
        };
        let m1 = CachedMerge {
            clean: true,
            tree_oid: Some(c.clone()),
            conflict_paths: vec![],
            computed_at_ms: 10,
        };
        let m2 = CachedMerge {
            clean: false,
            tree_oid: None,
            conflict_paths: vec!["src/lib.rs".into()],
            computed_at_ms: 20,
        };
        store.put_rehearsal_batch([(k1, &m1), (k2, &m2)]).unwrap();

        let reversed_k1 = RehearsalKey {
            left_commit: &b,
            right_commit: &a,
            ..k1
        };
        let results = store
            .get_rehearsal_batch([k2, k_miss, reversed_k1])
            .unwrap();
        assert_eq!(results, vec![Some(m2), None, Some(m1)]);

        drop(store);
        crate::tests::cleanup(&db);
    }
}
