use rusqlite::{OptionalExtension, params};

use crate::{SqliteStore, StoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug, PartialEq, Eq)]
pub struct RehearsalRecord {
    pub kind: RehearsalKind,
    pub left_commit: String,
    pub right_commit: String,
    pub attributes: String,
    pub merge: CachedMerge,
}

impl SqliteStore {
    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        let (kind, left, right) = key.parts()?;
        let mut statement = self.conn.prepare(
            "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
             WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes = ?4",
        )?;
        Ok(statement
            .query_row(params![kind, left, right, key.attributes], |row| {
                let json: String = row.get(2)?;
                let conflict_paths = serde_json::from_str(&json).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        2,
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(CachedMerge {
                    clean: row.get(0)?,
                    tree_oid: row.get(1)?,
                    conflict_paths,
                    computed_at_ms: row.get(3)?,
                })
            })
            .optional()?)
    }

    /// List cached rehearsal results involving `commit_oid`, newest first.
    pub fn list_rehearsals_for_commit(
        &self,
        commit_oid: &str,
    ) -> Result<Vec<RehearsalRecord>, StoreError> {
        if commit_oid.trim().is_empty() || self.schema_version()? < 3 {
            return Ok(Vec::new());
        }
        let mut statement = self.conn.prepare(
            "SELECT kind, left_commit, right_commit, attributes, clean, tree_oid, conflict_paths, computed_at_ms
             FROM rehearsal_cache
             WHERE left_commit = ?1 OR right_commit = ?1
             ORDER BY computed_at_ms DESC",
        )?;
        let rows = statement.query_map([commit_oid], |row| {
            let kind_str: String = row.get(0)?;
            let kind = match kind_str.as_str() {
                "trunk" => RehearsalKind::Trunk,
                _ => RehearsalKind::Pair,
            };
            let json: String = row.get(6)?;
            let conflict_paths = serde_json::from_str(&json).map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    6,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?;
            Ok(RehearsalRecord {
                kind,
                left_commit: row.get(1)?,
                right_commit: row.get(2)?,
                attributes: row.get(3)?,
                merge: CachedMerge {
                    clean: row.get(4)?,
                    tree_oid: row.get(5)?,
                    conflict_paths,
                    computed_at_ms: row.get(7)?,
                },
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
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
}
