use std::collections::HashMap;

use rusqlite::{OptionalExtension, params, params_from_iter};

use crate::{SqliteStore, StoreError};

const GET_BATCH_CHUNK_SIZE: usize = 200;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedMerge {
    pub clean: bool,
    /// Identity of the generated tree, not a promise it is available in Git.
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
    pub computed_at_ms: i64,
}

fn parse_conflict_paths(column: usize, json: &str) -> rusqlite::Result<Vec<String>> {
    serde_json::from_str(json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(
            column,
            rusqlite::types::Type::Text,
            Box::new(error),
        )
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
                let json: String = row.get(2)?;
                Ok(CachedMerge {
                    clean: row.get(0)?,
                    tree_oid: row.get(1)?,
                    conflict_paths: parse_conflict_paths(2, &json)?,
                    computed_at_ms: row.get(3)?,
                })
            })
            .optional()?)
    }

    pub fn get_rehearsal_batch<'a>(
        &self,
        keys: &[RehearsalKey<'a>],
    ) -> Result<Vec<Option<CachedMerge>>, StoreError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let mut canonical = Vec::with_capacity(keys.len());
        for key in keys {
            let (kind, left, right) = key.parts()?;
            canonical.push((kind, left, right, key.attributes));
        }
        let mut results = Vec::with_capacity(canonical.len());
        for chunk in canonical.chunks(GET_BATCH_CHUNK_SIZE) {
            if chunk.len() == 1 {
                let (kind, left, right, attributes) = chunk[0];
                let mut statement = self.conn.prepare_cached(
                    "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
                     WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes = ?4",
                )?;
                let entry = statement
                    .query_row(params![kind, left, right, attributes], |row| {
                        let json: String = row.get(2)?;
                        Ok(CachedMerge {
                            clean: row.get(0)?,
                            tree_oid: row.get(1)?,
                            conflict_paths: parse_conflict_paths(2, &json)?,
                            computed_at_ms: row.get(3)?,
                        })
                    })
                    .optional()?;
                results.push(entry);
                continue;
            }
            let mut sql = String::from(
                "SELECT kind, left_commit, right_commit, attributes, clean, tree_oid, conflict_paths, computed_at_ms
                 FROM rehearsal_cache
                 WHERE (kind, left_commit, right_commit, attributes) IN (VALUES ",
            );
            for i in 0..chunk.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push_str("(?,?,?,?)");
            }
            sql.push(')');
            let mut bind = Vec::with_capacity(chunk.len() * 4);
            for &(kind, left, right, attributes) in chunk {
                bind.push(kind);
                bind.push(left);
                bind.push(right);
                bind.push(attributes);
            }
            let mut statement = self.conn.prepare_cached(&sql)?;
            let mut found: HashMap<(String, String, String, String), CachedMerge> =
                HashMap::with_capacity(chunk.len());
            let mut rows = statement.query(params_from_iter(bind))?;
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let left: String = row.get(1)?;
                let right: String = row.get(2)?;
                let attributes: String = row.get(3)?;
                let json: String = row.get(6)?;
                let entry = CachedMerge {
                    clean: row.get(4)?,
                    tree_oid: row.get(5)?,
                    conflict_paths: parse_conflict_paths(6, &json)?,
                    computed_at_ms: row.get(7)?,
                };
                found.insert((kind, left, right, attributes), entry);
            }
            for &(kind, left, right, attributes) in chunk {
                let key = (
                    kind.to_owned(),
                    left.to_owned(),
                    right.to_owned(),
                    attributes.to_owned(),
                );
                results.push(found.get(&key).cloned());
            }
        }
        Ok(results)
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
    fn batch_lookup_handles_hits_misses_chunking_canonical_pairs_and_validation() {
        let db = crate::tests::temp_db("rehearsal-batch");
        let mut store = SqliteStore::open(&db).unwrap();
        assert!(store.get_rehearsal_batch(&[]).unwrap().is_empty());

        let commits: Vec<String> = (0..220).map(|i| format!("{i:040x}")).collect();
        let entry_for = |i: usize| CachedMerge {
            clean: i.is_multiple_of(2),
            tree_oid: Some(format!("{:040x}", i + 1000)),
            conflict_paths: if i.is_multiple_of(2) {
                Vec::new()
            } else {
                vec![format!("file-{i}.txt")]
            },
            computed_at_ms: i as i64,
        };
        let stored: Vec<(usize, CachedMerge)> = (0..210).map(|i| (i, entry_for(i))).collect();
        store
            .put_rehearsal_batch(stored.iter().map(|(i, merge)| {
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &commits[*i],
                        right_commit: &commits[*i + 1],
                        attributes: "attrs",
                    },
                    merge,
                )
            }))
            .unwrap();
        drop(store);

        let store = SqliteStore::open_readonly(&db).unwrap();
        // Single-element hit and miss
        let single_hit = store
            .get_rehearsal_batch(&[RehearsalKey {
                kind: RehearsalKind::Pair,
                left_commit: &commits[1],
                right_commit: &commits[0],
                attributes: "attrs",
            }])
            .unwrap();
        assert_eq!(single_hit, vec![Some(entry_for(0))]);
        let single_miss = store
            .get_rehearsal_batch(&[RehearsalKey {
                kind: RehearsalKind::Trunk,
                left_commit: &commits[0],
                right_commit: &commits[1],
                attributes: "attrs",
            }])
            .unwrap();
        assert_eq!(single_miss, vec![None]);

        // Multi-chunk batch (> 200 keys) with reversed pairs, misses, and duplicates
        let mut keys = Vec::new();
        for i in 0..215 {
            keys.push(RehearsalKey {
                kind: RehearsalKind::Pair,
                left_commit: &commits[i + 1],
                right_commit: &commits[i],
                attributes: "attrs",
            });
        }
        // Duplicate of index 0 and wrong attributes
        keys.push(RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &commits[0],
            right_commit: &commits[1],
            attributes: "attrs",
        });
        keys.push(RehearsalKey {
            kind: RehearsalKind::Pair,
            left_commit: &commits[0],
            right_commit: &commits[1],
            attributes: "other",
        });

        let batch = store.get_rehearsal_batch(&keys).unwrap();
        assert_eq!(batch.len(), keys.len());
        for (i, item) in batch.iter().take(210).enumerate() {
            assert_eq!(item.as_ref(), Some(&entry_for(i)));
        }
        for item in &batch[210..215] {
            assert!(item.is_none());
        }
        assert_eq!(batch[215].as_ref(), Some(&entry_for(0)));
        assert!(batch[216].is_none());

        // Invalid OID fails validation
        assert!(
            store
                .get_rehearsal_batch(&[RehearsalKey {
                    kind: RehearsalKind::Pair,
                    left_commit: "not-an-oid",
                    right_commit: &commits[0],
                    attributes: "attrs",
                }])
                .is_err()
        );

        drop(store);
        crate::tests::cleanup(&db);
    }
}
