use std::collections::HashSet;

use rusqlite::{OptionalExtension, params, types::ValueRef};

use crate::{SqliteStore, StoreError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

fn is_valid_oid(oid: &str) -> bool {
    matches!(oid.len(), 40 | 64)
        && oid
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
        if !is_valid_oid(self.left_commit) || !is_valid_oid(self.right_commit) {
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

fn decode_conflict_paths(col: usize, json: &str) -> rusqlite::Result<Vec<String>> {
    if json == "[]" {
        return Ok(Vec::new());
    }
    serde_json::from_str(json).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(col, rusqlite::types::Type::Text, Box::new(error))
    })
}

fn dedup_valid_oids<'a>(oids: &[&'a str]) -> Result<Vec<&'a str>, StoreError> {
    let mut seen = HashSet::with_capacity(oids.len());
    let mut unique = Vec::with_capacity(oids.len());
    for &oid in oids {
        if !is_valid_oid(oid) {
            return Err(StoreError::InvalidInput(
                "cache keys require full commit IDs".into(),
            ));
        }
        if seen.insert(oid) {
            unique.push(oid);
        }
    }
    Ok(unique)
}

fn placeholder_list(start_index: usize, count: usize) -> String {
    let mut list = String::with_capacity(count * 5);
    for i in 0..count {
        if i > 0 {
            list.push(',');
        }
        list.push('?');
        list.push_str(&(start_index + i).to_string());
    }
    list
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
                let conflict_paths = decode_conflict_paths(2, &json)?;
                Ok(CachedMerge {
                    clean: row.get(0)?,
                    tree_oid: row.get(1)?,
                    conflict_paths,
                    computed_at_ms: row.get(3)?,
                })
            })
            .optional()?)
    }

    /// Bulk-load cached rehearsal rows matching `kind`, `attributes`, and any
    /// `(left_commit, right_commit)` pair drawn from `left_commits` x `right_commits`.
    pub fn get_rehearsal_batch(
        &self,
        kind: RehearsalKind,
        attributes: &str,
        left_commits: &[&str],
        right_commits: &[&str],
    ) -> Result<Vec<(String, String, CachedMerge)>, StoreError> {
        const CHUNK_LIMIT: usize = 900;

        let left_unique = dedup_valid_oids(left_commits)?;
        let right_unique = dedup_valid_oids(right_commits)?;
        if left_unique.is_empty() || right_unique.is_empty() {
            return Ok(Vec::new());
        }

        let right_set: HashSet<&str> = right_unique.iter().copied().collect();
        let kind_str = kind.as_str();
        let mut rows_out = Vec::new();

        for left_chunk in left_unique.chunks(CHUNK_LIMIT) {
            let left_placeholders = placeholder_list(3, left_chunk.len());
            let sql = format!(
                "SELECT left_commit, right_commit, clean, tree_oid, conflict_paths, computed_at_ms
                 FROM rehearsal_cache
                 WHERE kind = ?1 AND attributes = ?2
                   AND left_commit IN ({left_placeholders})"
            );
            let mut params_vec: Vec<ValueRef<'_>> = Vec::with_capacity(2 + left_chunk.len());
            params_vec.push(ValueRef::Text(kind_str.as_bytes()));
            params_vec.push(ValueRef::Text(attributes.as_bytes()));
            params_vec.extend(left_chunk.iter().map(|s| ValueRef::Text(s.as_bytes())));
            self.query_rehearsal_batch_rows(&sql, &params_vec, &right_set, &mut rows_out)?;
        }

        Ok(rows_out)
    }

    fn query_rehearsal_batch_rows(
        &self,
        sql: &str,
        params_vec: &[ValueRef<'_>],
        right_set: &HashSet<&str>,
        out: &mut Vec<(String, String, CachedMerge)>,
    ) -> Result<(), StoreError> {
        let mut statement = self.conn.prepare(sql)?;
        let mut rows = statement.query(rusqlite::params_from_iter(params_vec.iter().copied()))?;
        while let Some(row) = rows.next()? {
            let right = row.get_ref(1)?.as_str().map_err(rusqlite::Error::from)?;
            if !right_set.contains(right) {
                continue;
            }
            let left = row.get_ref(0)?.as_str().map_err(rusqlite::Error::from)?;
            let clean: bool = row.get(2)?;
            let tree_oid: Option<String> = row.get(3)?;
            let json = row.get_ref(4)?.as_str().map_err(rusqlite::Error::from)?;
            let conflict_paths = decode_conflict_paths(4, json)?;
            let computed_at_ms: i64 = row.get(5)?;
            out.push((
                left.to_owned(),
                right.to_owned(),
                CachedMerge {
                    clean,
                    tree_oid,
                    conflict_paths,
                    computed_at_ms,
                },
            ));
        }
        Ok(())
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
    fn batch_lookup_returns_matching_rows_and_validates_oids() {
        let db = crate::tests::temp_db("rehearsal-batch");
        let mut store = SqliteStore::open(&db).unwrap();
        let (trunk, a, b, c, d) = (
            "0".repeat(40),
            "1".repeat(40),
            "2".repeat(40),
            "3".repeat(40),
            "4".repeat(40),
        );
        let clean = CachedMerge {
            clean: true,
            tree_oid: Some("a".repeat(40)),
            conflict_paths: Vec::new(),
            computed_at_ms: 100,
        };
        let conflict = CachedMerge {
            clean: false,
            tree_oid: Some("b".repeat(40)),
            conflict_paths: vec!["file.txt".into()],
            computed_at_ms: 200,
        };
        store
            .put_rehearsal_batch([
                (
                    RehearsalKey {
                        kind: RehearsalKind::Trunk,
                        left_commit: &trunk,
                        right_commit: &a,
                        attributes: "",
                    },
                    &clean,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Trunk,
                        left_commit: &trunk,
                        right_commit: &b,
                        attributes: "attr",
                    },
                    &conflict,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &b,
                        right_commit: &a,
                        attributes: "",
                    },
                    &conflict,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &a,
                        right_commit: &c,
                        attributes: "",
                    },
                    &clean,
                ),
                (
                    RehearsalKey {
                        kind: RehearsalKind::Pair,
                        left_commit: &c,
                        right_commit: &d,
                        attributes: "",
                    },
                    &clean,
                ),
            ])
            .unwrap();

        let trunk_rows = store
            .get_rehearsal_batch(RehearsalKind::Trunk, "", &[&trunk], &[&a, &b, &c])
            .unwrap();
        assert_eq!(trunk_rows.len(), 1);
        assert_eq!(trunk_rows[0].0, trunk);
        assert_eq!(trunk_rows[0].1, a);
        assert_eq!(trunk_rows[0].2, clean);

        let pair_commits = [a.as_str(), b.as_str(), c.as_str()];
        let mut pair_rows = store
            .get_rehearsal_batch(RehearsalKind::Pair, "", &pair_commits, &pair_commits)
            .unwrap();
        pair_rows.sort_by(|x, y| (&x.0, &x.1).cmp(&(&y.0, &y.1)));
        assert_eq!(pair_rows.len(), 2);
        assert_eq!((&pair_rows[0].0, &pair_rows[0].1), (&a, &b));
        assert_eq!(pair_rows[0].2, conflict);
        assert_eq!((&pair_rows[1].0, &pair_rows[1].1), (&a, &c));
        assert_eq!(pair_rows[1].2, clean);

        assert!(
            store
                .get_rehearsal_batch(RehearsalKind::Pair, "", &[], &pair_commits)
                .unwrap()
                .is_empty()
        );
        assert!(
            store
                .get_rehearsal_batch(RehearsalKind::Pair, "", &["not-an-oid"], &pair_commits)
                .is_err()
        );

        drop(store);
        crate::tests::cleanup(&db);
    }
}
