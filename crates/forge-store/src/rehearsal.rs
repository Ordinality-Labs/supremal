use rusqlite::{OptionalExtension, params};

use crate::{SqliteStore, StoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RehearsalKind {
    Trunk,
    Pair,
}

impl RehearsalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Trunk => "trunk",
            Self::Pair => "pair",
        }
    }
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
            RehearsalKind::Trunk => (self.kind.as_str(), left, right),
            RehearsalKind::Pair if left > right => (self.kind.as_str(), right, left),
            RehearsalKind::Pair => (self.kind.as_str(), left, right),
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

fn cached_merge_from_row(row: &rusqlite::Row<'_>, offset: usize) -> rusqlite::Result<CachedMerge> {
    let json: String = row.get(offset + 2)?;
    let conflict_paths = serde_json::from_str(&json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            offset + 2,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
    })?;
    Ok(CachedMerge {
        clean: row.get(offset)?,
        tree_oid: row.get(offset + 1)?,
        conflict_paths,
        computed_at_ms: row.get(offset + 3)?,
    })
}

impl SqliteStore {
    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        let (kind, left, right) = key.parts()?;
        let mut statement = self.conn.prepare_cached(
            "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
             WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes = ?4",
        )?;
        Ok(statement
            .query_row(params![kind, left, right, key.attributes], |row| {
                cached_merge_from_row(row, 0)
            })
            .optional()?)
    }

    pub fn list_rehearsals(
        &self,
        kind: RehearsalKind,
        attributes: &str,
    ) -> Result<Vec<(String, String, CachedMerge)>, StoreError> {
        let mut statement = self.conn.prepare_cached(
            "SELECT left_commit, right_commit, clean, tree_oid, conflict_paths, computed_at_ms
             FROM rehearsal_cache
             WHERE kind = ?1 AND attributes = ?2",
        )?;
        let rows = statement.query_map(params![kind.as_str(), attributes], |row| {
            Ok((row.get(0)?, row.get(1)?, cached_merge_from_row(row, 2)?))
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    pub fn put_rehearsal_batch<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
    ) -> Result<(), StoreError> {
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO rehearsal_cache
                 (kind, left_commit, right_commit, attributes, clean, tree_oid, conflict_paths, computed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (kind, left_commit, right_commit, attributes) DO UPDATE SET
                    clean = excluded.clean, tree_oid = excluded.tree_oid,
                    conflict_paths = excluded.conflict_paths, computed_at_ms = excluded.computed_at_ms",
            )?;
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
    fn list_rehearsals_filters_by_kind_and_attributes() {
        let db = crate::tests::temp_db("rehearsal-list");
        let mut store = SqliteStore::open(&db).unwrap();
        let (a, b, c, d) = (
            "a".repeat(40),
            "b".repeat(40),
            "c".repeat(40),
            "d".repeat(40),
        );
        let merge_clean = CachedMerge {
            clean: true,
            tree_oid: Some(d.clone()),
            conflict_paths: Vec::new(),
            computed_at_ms: 100,
        };
        let merge_conflict = CachedMerge {
            clean: false,
            tree_oid: None,
            conflict_paths: vec!["src/lib.rs".into()],
            computed_at_ms: 200,
        };
        store
            .put_rehearsal_batch([
                (
                    RehearsalKey {
                        kind: RehearsalKind::Trunk,
                        left_commit: &a,
                        right_commit: &b,
                        attributes: "attr-1",
                    },
                    &merge_clean,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &c,
                        right_commit: &b,
                        attributes: "attr-1",
                    },
                    &merge_conflict,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &a,
                        right_commit: &c,
                        attributes: "attr-1",
                    },
                    &merge_clean,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &a,
                        right_commit: &b,
                        attributes: "attr-2",
                    },
                    &merge_clean,
                ),
            ])
            .unwrap();
        drop(store);

        let store = SqliteStore::open_readonly(&db).unwrap();
        let pairs_attr1 = store
            .list_rehearsals(RehearsalKind::Pair, "attr-1")
            .unwrap();
        assert_eq!(pairs_attr1.len(), 2);
        assert!(pairs_attr1.contains(&(a.clone(), c.clone(), merge_clean)));
        // Pair (c, b) is stored canonicalized as (b, c).
        assert!(pairs_attr1.contains(&(b.clone(), c.clone(), merge_conflict)));

        let trunk_attr1 = store
            .list_rehearsals(RehearsalKind::Trunk, "attr-1")
            .unwrap();
        assert_eq!(trunk_attr1.len(), 1);
        assert_eq!(trunk_attr1[0].0, a);
        assert_eq!(trunk_attr1[0].1, b);
        assert!(trunk_attr1[0].2.clean);

        assert!(
            store
                .list_rehearsals(RehearsalKind::Trunk, "attr-2")
                .unwrap()
                .is_empty()
        );
        drop(store);
        crate::tests::cleanup(&db);
    }
}
