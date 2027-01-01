use rusqlite::{OptionalExtension, params};

use crate::migrations::REHEARSAL_CACHE_BOUNDED_SCHEMA_VERSION;
use crate::records::sha256_hex;
use crate::{SqliteStore, StoreError};

/// Default maximum number of rows retained in `rehearsal_cache`.
/// Large enough to hold a full 200-branch rehearsal wave (20,100 rows) while
/// keeping steady-state SQLite growth well within Design §19 budgets.
pub const DEFAULT_REHEARSAL_CACHE_MAX_ROWS: usize = 25_000;

/// Default time-to-live (7 days in milliseconds) for cached rehearsal rows.
pub const DEFAULT_REHEARSAL_CACHE_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1_000;

/// Eviction bounds for `rehearsal_cache`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RehearsalCachePolicy {
    /// Maximum number of rows retained; oldest rows by `computed_at_ms` are
    /// evicted when exceeded.
    pub max_rows: usize,
    /// Maximum age in milliseconds relative to `now_ms`; rows older than
    /// `now_ms - ttl_ms` are evicted. Negative values disable TTL eviction.
    pub ttl_ms: i64,
}

impl Default for RehearsalCachePolicy {
    fn default() -> Self {
        Self {
            max_rows: DEFAULT_REHEARSAL_CACHE_MAX_ROWS,
            ttl_ms: DEFAULT_REHEARSAL_CACHE_TTL_MS,
        }
    }
}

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

    fn attributes_hash(&self) -> String {
        sha256_hex(self.attributes.as_bytes())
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

impl SqliteStore {
    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        let (kind, left, right) = key.parts()?;
        let version = self.schema_version()?;
        if version < 3 {
            return Ok(None);
        }
        let (sql, attr_param) = if version < REHEARSAL_CACHE_BOUNDED_SCHEMA_VERSION {
            (
                "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
                 WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes = ?4",
                key.attributes.to_owned(),
            )
        } else {
            (
                "SELECT clean, tree_oid, conflict_paths, computed_at_ms FROM rehearsal_cache
                 WHERE kind = ?1 AND left_commit = ?2 AND right_commit = ?3 AND attributes_hash = ?4",
                key.attributes_hash(),
            )
        };
        let mut statement = self.conn.prepare(sql)?;
        Ok(statement
            .query_row(params![kind, left, right, attr_param], |row| {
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

    pub fn put_rehearsal_batch<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
    ) -> Result<(), StoreError> {
        let entries: Vec<_> = entries.into_iter().collect();
        let now_ms = entries
            .iter()
            .map(|(_, merge)| merge.computed_at_ms)
            .max()
            .unwrap_or(0);
        self.put_rehearsal_batch_with_policy(entries, now_ms, RehearsalCachePolicy::default())?;
        Ok(())
    }

    /// Upsert rehearsal cache entries and enforce `policy` (TTL and LRU row cap),
    /// running `PRAGMA incremental_vacuum` when rows are evicted.
    ///
    /// Returns the number of evicted rows.
    pub fn put_rehearsal_batch_with_policy<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
        now_ms: i64,
        policy: RehearsalCachePolicy,
    ) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "INSERT INTO rehearsal_cache
                 (kind, left_commit, right_commit, attributes_hash, clean, tree_oid, conflict_paths, computed_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
                 ON CONFLICT (kind, left_commit, right_commit, attributes_hash) DO UPDATE SET
                    clean = excluded.clean, tree_oid = excluded.tree_oid,
                    conflict_paths = excluded.conflict_paths, computed_at_ms = excluded.computed_at_ms",
            )?;
            for (key, result) in entries {
                let (kind, left, right) = key.parts()?;
                let attributes_hash = key.attributes_hash();
                let paths = serde_json::to_string(&result.conflict_paths)
                    .map_err(|error| StoreError::InvalidInput(error.to_string()))?;
                statement.execute(params![
                    kind,
                    left,
                    right,
                    attributes_hash,
                    result.clean,
                    result.tree_oid,
                    paths,
                    result.computed_at_ms
                ])?;
            }
        }
        let evicted = prune_rehearsal_cache_in_tx(&tx, now_ms, policy)?;
        tx.commit()?;
        if evicted > 0 {
            self.conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(evicted)
    }

    /// Evict expired and excess least-recently-used rows from `rehearsal_cache`
    /// according to `policy`, reclaiming freed SQLite pages with
    /// `PRAGMA incremental_vacuum`.
    pub fn prune_rehearsal_cache(
        &mut self,
        now_ms: i64,
        policy: RehearsalCachePolicy,
    ) -> Result<usize, StoreError> {
        let tx = self.conn.transaction()?;
        let evicted = prune_rehearsal_cache_in_tx(&tx, now_ms, policy)?;
        tx.commit()?;
        if evicted > 0 {
            self.conn.execute_batch("PRAGMA incremental_vacuum;")?;
        }
        Ok(evicted)
    }

    /// Refresh `computed_at_ms` for a cached rehearsal entry to maintain LRU
    /// recency. Returns `true` if a matching row was updated.
    pub fn touch_rehearsal(
        &mut self,
        key: RehearsalKey<'_>,
        now_ms: i64,
    ) -> Result<bool, StoreError> {
        let (kind, left, right) = key.parts()?;
        let attributes_hash = key.attributes_hash();
        let updated = self.conn.execute(
            "UPDATE rehearsal_cache SET computed_at_ms = ?1
             WHERE kind = ?2 AND left_commit = ?3 AND right_commit = ?4 AND attributes_hash = ?5",
            params![now_ms, kind, left, right, attributes_hash],
        )?;
        Ok(updated > 0)
    }
}

fn prune_rehearsal_cache_in_tx(
    tx: &rusqlite::Transaction<'_>,
    now_ms: i64,
    policy: RehearsalCachePolicy,
) -> Result<usize, StoreError> {
    let mut evicted = 0_usize;
    if policy.ttl_ms >= 0 {
        let cutoff = now_ms.saturating_sub(policy.ttl_ms);
        evicted += tx.execute(
            "DELETE FROM rehearsal_cache WHERE computed_at_ms < ?1",
            params![cutoff],
        )?;
    }
    let total: i64 = tx.query_row("SELECT COUNT(*) FROM rehearsal_cache", [], |row| row.get(0))?;
    let total = usize::try_from(total).unwrap_or(0);
    if total > policy.max_rows {
        let excess = i64::try_from(total - policy.max_rows).unwrap_or(i64::MAX);
        evicted += tx.execute(
            "DELETE FROM rehearsal_cache
             WHERE rowid IN (
                 SELECT rowid FROM rehearsal_cache
                 ORDER BY computed_at_ms ASC, rowid ASC
                 LIMIT ?1
             )",
            params![excess],
        )?;
    }
    Ok(evicted)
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
    fn rehearsal_cache_bounds_rows_by_ttl_and_lru_and_reclaims_pages() {
        let db = crate::tests::temp_db("rehearsal-eviction");
        let mut store = SqliteStore::open(&db).unwrap();

        let auto_vacuum: i64 = store
            .conn
            .query_row("PRAGMA auto_vacuum;", [], |row| row.get(0))
            .unwrap();
        assert_eq!(auto_vacuum, 2, "expected PRAGMA auto_vacuum = INCREMENTAL");

        let index_exists: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                 WHERE type = 'index' AND name = 'idx_rehearsal_cache_computed_at'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(index_exists, 1);

        let large_attrs = "path/*.bin binary\n".repeat(500);
        let trunk = format!("{:040x}", 1);
        let make_oid = |n: usize| format!("{:040x}", n + 10);

        // Insert 200 rows across two waves with large conflict payloads so SQLite
        // allocates multiple pages, then evict down to 10 rows and verify
        // incremental_vacuum reclaims freed pages.
        let mut commits = Vec::new();
        let mut merges = Vec::new();
        for i in 0..200_usize {
            commits.push(make_oid(i));
            merges.push(CachedMerge {
                clean: false,
                tree_oid: None,
                conflict_paths: vec![format!("src/module_{i}/{}", "x".repeat(400))],
                computed_at_ms: 1_000 + i as i64,
            });
        }
        let entries: Vec<_> = commits
            .iter()
            .zip(merges.iter())
            .map(|(oid, merge)| {
                (
                    RehearsalKey {
                        kind: RehearsalKind::Trunk,
                        left_commit: &trunk,
                        right_commit: oid,
                        attributes: &large_attrs,
                    },
                    merge,
                )
            })
            .collect();
        store
            .put_rehearsal_batch_with_policy(
                entries,
                1_200,
                RehearsalCachePolicy {
                    max_rows: 500,
                    ttl_ms: 10_000,
                },
            )
            .unwrap();

        // Confirm attributes_hash is stored as fixed-length 64-char SHA-256 hex.
        let stored_hash: String = store
            .conn
            .query_row(
                "SELECT attributes_hash FROM rehearsal_cache LIMIT 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_hash.len(), 64);
        assert_eq!(stored_hash, sha256_hex(large_attrs.as_bytes()));

        let pages_before: i64 = store
            .conn
            .query_row("PRAGMA page_count;", [], |row| row.get(0))
            .unwrap();

        // Refresh the oldest entry (index 0) so LRU retains it while evicting older untouched rows.
        assert!(
            store
                .touch_rehearsal(
                    RehearsalKey {
                        kind: RehearsalKind::Trunk,
                        left_commit: &trunk,
                        right_commit: &commits[0],
                        attributes: &large_attrs,
                    },
                    2_000,
                )
                .unwrap()
        );

        let evicted = store
            .prune_rehearsal_cache(
                2_000,
                RehearsalCachePolicy {
                    max_rows: 10,
                    ttl_ms: 10_000,
                },
            )
            .unwrap();
        assert_eq!(evicted, 190);

        let remaining: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM rehearsal_cache", [], |row| row.get(0))
            .unwrap();
        assert_eq!(remaining, 10);

        // Touched oldest row survived LRU eviction; untouched row 1 was evicted.
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    kind: RehearsalKind::Trunk,
                    left_commit: &trunk,
                    right_commit: &commits[0],
                    attributes: &large_attrs,
                })
                .unwrap()
                .is_some()
        );
        assert!(
            store
                .get_rehearsal(RehearsalKey {
                    kind: RehearsalKind::Trunk,
                    left_commit: &trunk,
                    right_commit: &commits[1],
                    attributes: &large_attrs,
                })
                .unwrap()
                .is_none()
        );

        let pages_after: i64 = store
            .conn
            .query_row("PRAGMA page_count;", [], |row| row.get(0))
            .unwrap();
        assert!(
            pages_after < pages_before,
            "expected PRAGMA incremental_vacuum to shrink page_count ({pages_before} -> {pages_after})"
        );

        // TTL eviction clears all remaining rows once past TTL.
        let ttl_evicted = store
            .prune_rehearsal_cache(
                20_000,
                RehearsalCachePolicy {
                    max_rows: 100,
                    ttl_ms: 5_000,
                },
            )
            .unwrap();
        assert_eq!(ttl_evicted, 10);
        let final_count: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM rehearsal_cache", [], |row| row.get(0))
            .unwrap();
        assert_eq!(final_count, 0);

        drop(store);
        crate::tests::cleanup(&db);
    }
}
