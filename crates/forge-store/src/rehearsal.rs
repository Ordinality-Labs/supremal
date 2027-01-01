use std::path::Path;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde_json::{Value, json};

use crate::migrations::{REHEARSAL_SNAPSHOT_SCHEMA_VERSION, read_user_version};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedMerge {
    pub clean: bool,
    /// Identity of the generated tree, not a promise it is available in Git.
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
    pub computed_at_ms: i64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotCoverage {
    pub heads_total: usize,
    pub heads_checked: usize,
    pub pairs_total: usize,
    pub pairs_checked: usize,
    pub hit_head_limit: bool,
    pub hit_time_limit: bool,
}

impl SnapshotCoverage {
    pub fn complete(&self) -> bool {
        !self.hit_head_limit
            && !self.hit_time_limit
            && self.heads_checked == self.heads_total
            && self.pairs_checked == self.pairs_total
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotHead {
    pub label: String,
    pub commit: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotComparison {
    pub left_commit: String,
    pub right_commit: String,
    pub left: Option<String>,
    pub right: Option<String>,
    pub clean: bool,
    pub tree_oid: Option<String>,
    pub conflict_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotNextItem {
    pub change: String,
    pub commit: String,
    pub rule_order: u8,
    pub step: String,
    pub actor: String,
    pub reason_code: String,
    pub message: String,
    pub do_not_push: bool,
    pub evidence_age_ms: u64,
    pub evidence: Value,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RehearsalSnapshot {
    pub seq: i64,
    pub repository: String,
    pub trunk_commit: String,
    pub fingerprint: String,
    pub computed_at_ms: i64,
    pub complete: bool,
    pub head_limit: usize,
    pub timeout_secs: u64,
    pub coverage: SnapshotCoverage,
    pub heads: Vec<SnapshotHead>,
    pub trunk_comparisons: Vec<SnapshotComparison>,
    pub pair_comparisons: Vec<SnapshotComparison>,
    pub next_items: Vec<SnapshotNextItem>,
}

impl RehearsalSnapshot {
    fn to_payload_json(&self) -> Result<String, StoreError> {
        let value = json!({
            "head_limit": self.head_limit,
            "timeout_secs": self.timeout_secs,
            "coverage": {
                "heads_total": self.coverage.heads_total,
                "heads_checked": self.coverage.heads_checked,
                "pairs_total": self.coverage.pairs_total,
                "pairs_checked": self.coverage.pairs_checked,
                "hit_head_limit": self.coverage.hit_head_limit,
                "hit_time_limit": self.coverage.hit_time_limit,
            },
            "heads": self.heads.iter().map(|h| json!({
                "label": h.label,
                "commit": h.commit,
            })).collect::<Vec<_>>(),
            "trunk_comparisons": self.trunk_comparisons.iter().map(comparison_to_json).collect::<Vec<_>>(),
            "pair_comparisons": self.pair_comparisons.iter().map(comparison_to_json).collect::<Vec<_>>(),
            "next_items": self.next_items.iter().map(|item| json!({
                "change": item.change,
                "commit": item.commit,
                "rule_order": item.rule_order,
                "step": item.step,
                "actor": item.actor,
                "reason_code": item.reason_code,
                "message": item.message,
                "do_not_push": item.do_not_push,
                "evidence_age_ms": item.evidence_age_ms,
                "evidence": item.evidence,
            })).collect::<Vec<_>>(),
        });
        serde_json::to_string(&value).map_err(|error| StoreError::InvalidInput(error.to_string()))
    }

    fn from_row(
        seq: i64,
        repository: String,
        trunk_commit: String,
        fingerprint: String,
        complete: bool,
        computed_at_ms: i64,
        payload: &str,
    ) -> Result<Self, StoreError> {
        let value: Value = serde_json::from_str(payload).map_err(|error| {
            StoreError::InvalidInput(format!("corrupt rehearsal snapshot: {error}"))
        })?;
        let cov = &value["coverage"];
        let coverage = SnapshotCoverage {
            heads_total: cov["heads_total"].as_u64().unwrap_or(0) as usize,
            heads_checked: cov["heads_checked"].as_u64().unwrap_or(0) as usize,
            pairs_total: cov["pairs_total"].as_u64().unwrap_or(0) as usize,
            pairs_checked: cov["pairs_checked"].as_u64().unwrap_or(0) as usize,
            hit_head_limit: cov["hit_head_limit"].as_bool().unwrap_or(false),
            hit_time_limit: cov["hit_time_limit"].as_bool().unwrap_or(false),
        };
        let heads = value["heads"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        Some(SnapshotHead {
                            label: item["label"].as_str()?.to_owned(),
                            commit: item["commit"].as_str()?.to_owned(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let trunk_comparisons = parse_comparisons(&value["trunk_comparisons"]);
        let pair_comparisons = parse_comparisons(&value["pair_comparisons"]);
        let next_items = value["next_items"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        Some(SnapshotNextItem {
                            change: item["change"].as_str()?.to_owned(),
                            commit: item["commit"].as_str()?.to_owned(),
                            rule_order: item["rule_order"].as_u64().unwrap_or(0) as u8,
                            step: item["step"].as_str()?.to_owned(),
                            actor: item["actor"].as_str()?.to_owned(),
                            reason_code: item["reason_code"].as_str()?.to_owned(),
                            message: item["message"].as_str()?.to_owned(),
                            do_not_push: item["do_not_push"].as_bool().unwrap_or(false),
                            evidence_age_ms: item["evidence_age_ms"].as_u64().unwrap_or(0),
                            evidence: item["evidence"].clone(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            seq,
            repository,
            trunk_commit,
            fingerprint,
            computed_at_ms,
            complete,
            head_limit: value["head_limit"].as_u64().unwrap_or(200) as usize,
            timeout_secs: value["timeout_secs"].as_u64().unwrap_or(60),
            coverage,
            heads,
            trunk_comparisons,
            pair_comparisons,
            next_items,
        })
    }
}

fn comparison_to_json(row: &SnapshotComparison) -> Value {
    json!({
        "left_commit": row.left_commit,
        "right_commit": row.right_commit,
        "left": row.left,
        "right": row.right,
        "clean": row.clean,
        "tree_oid": row.tree_oid,
        "conflict_paths": row.conflict_paths,
    })
}

fn parse_comparisons(value: &Value) -> Vec<SnapshotComparison> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|item| {
                    Some(SnapshotComparison {
                        left_commit: item["left_commit"].as_str()?.to_owned(),
                        right_commit: item["right_commit"].as_str()?.to_owned(),
                        left: item["left"].as_str().map(str::to_owned),
                        right: item["right"].as_str().map(str::to_owned),
                        clean: item["clean"].as_bool().unwrap_or(false),
                        tree_oid: item["tree_oid"].as_str().map(str::to_owned),
                        conflict_paths: item["conflict_paths"]
                            .as_array()
                            .map(|paths| {
                                paths
                                    .iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Transactional SQLite handle for rehearsal cache and snapshot coordination.
///
/// Uses short SQLite `IMMEDIATE` transactions with a 5-second busy timeout rather
/// than holding the long-lived OS writer lock across Git subprocesses.
pub struct RehearsalStore(Connection);

impl SqliteStore {
    /// Open a transactional handle for reading/writing `rehearsal_cache` and
    /// `rehearsal_snapshots` concurrently with the server and CLI.
    pub fn open_rehearsal(path: impl AsRef<Path>) -> Result<RehearsalStore, StoreError> {
        Self::descriptor().validate()?;
        Ok(RehearsalStore(Self::open_transactional(path.as_ref())?))
    }

    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        get_rehearsal_conn(&self.conn, key)
    }

    pub fn put_rehearsal_batch<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
    ) -> Result<(), StoreError> {
        put_rehearsal_batch_conn(&mut self.conn, entries)
    }

    pub fn latest_rehearsal_snapshot(&self) -> Result<Option<RehearsalSnapshot>, StoreError> {
        latest_rehearsal_snapshot_conn(&self.conn)
    }

    pub fn save_rehearsal_snapshot(
        &mut self,
        snapshot: &RehearsalSnapshot,
    ) -> Result<Option<i64>, StoreError> {
        save_rehearsal_snapshot_conn(&mut self.conn, snapshot)
    }
}

impl RehearsalStore {
    pub fn get_rehearsal(&self, key: RehearsalKey<'_>) -> Result<Option<CachedMerge>, StoreError> {
        get_rehearsal_conn(&self.0, key)
    }

    pub fn put_rehearsal_batch<'a>(
        &mut self,
        entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
    ) -> Result<(), StoreError> {
        put_rehearsal_batch_conn(&mut self.0, entries)
    }

    pub fn latest_rehearsal_snapshot(&self) -> Result<Option<RehearsalSnapshot>, StoreError> {
        latest_rehearsal_snapshot_conn(&self.0)
    }

    pub fn save_rehearsal_snapshot(
        &mut self,
        snapshot: &RehearsalSnapshot,
    ) -> Result<Option<i64>, StoreError> {
        save_rehearsal_snapshot_conn(&mut self.0, snapshot)
    }
}

fn get_rehearsal_conn(
    conn: &Connection,
    key: RehearsalKey<'_>,
) -> Result<Option<CachedMerge>, StoreError> {
    let (kind, left, right) = key.parts()?;
    let mut statement = conn.prepare(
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

fn put_rehearsal_batch_conn<'a>(
    conn: &mut Connection,
    entries: impl IntoIterator<Item = (RehearsalKey<'a>, &'a CachedMerge)>,
) -> Result<(), StoreError> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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

pub(crate) fn latest_rehearsal_snapshot_conn(
    conn: &Connection,
) -> Result<Option<RehearsalSnapshot>, StoreError> {
    if read_user_version(conn)? < REHEARSAL_SNAPSHOT_SCHEMA_VERSION {
        return Ok(None);
    }
    let row: Option<(i64, String, String, String, bool, i64, String)> = conn
        .query_row(
            "SELECT seq, repository, trunk_commit, fingerprint, complete, computed_at_ms, payload
               FROM rehearsal_snapshots
              ORDER BY seq DESC
              LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            },
        )
        .optional()?;
    match row {
        Some((seq, repository, trunk_commit, fingerprint, complete, computed_at_ms, payload)) => {
            Ok(Some(RehearsalSnapshot::from_row(
                seq,
                repository,
                trunk_commit,
                fingerprint,
                complete,
                computed_at_ms,
                &payload,
            )?))
        }
        None => Ok(None),
    }
}

fn save_rehearsal_snapshot_conn(
    conn: &mut Connection,
    snapshot: &RehearsalSnapshot,
) -> Result<Option<i64>, StoreError> {
    let payload = snapshot.to_payload_json()?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let existing: Option<(String, String, String, bool, String)> = tx
        .query_row(
            "SELECT repository, trunk_commit, fingerprint, complete, payload
               FROM rehearsal_snapshots
              ORDER BY seq DESC
              LIMIT 1",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )
        .optional()?;
    if let Some((repo, trunk, fp, complete, existing_payload)) = existing
        && repo == snapshot.repository
        && trunk == snapshot.trunk_commit
        && fp == snapshot.fingerprint
        && complete == snapshot.complete
        && existing_payload == payload
    {
        return Ok(None);
    }
    tx.execute(
        "INSERT INTO rehearsal_snapshots
         (repository, trunk_commit, fingerprint, complete, computed_at_ms, payload)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            snapshot.repository,
            snapshot.trunk_commit,
            snapshot.fingerprint,
            snapshot.complete,
            snapshot.computed_at_ms,
            payload,
        ],
    )?;
    let seq = tx.last_insert_rowid();
    tx.commit()?;
    Ok(Some(seq))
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
    fn snapshot_persists_deduplicates_and_emits_api_events() {
        let db = crate::tests::temp_db("rehearsal-snapshot");
        let mut store = SqliteStore::open_rehearsal(&db).unwrap();
        assert!(store.latest_rehearsal_snapshot().unwrap().is_none());

        let trunk = "a".repeat(40);
        let head_a = "b".repeat(40);
        let head_b = "c".repeat(40);
        let mut snapshot = RehearsalSnapshot {
            seq: 0,
            repository: "/tmp/repo".into(),
            trunk_commit: trunk.clone(),
            fingerprint: "fp-1".into(),
            computed_at_ms: 1000,
            complete: true,
            head_limit: 200,
            timeout_secs: 60,
            coverage: SnapshotCoverage {
                heads_total: 2,
                heads_checked: 2,
                pairs_total: 1,
                pairs_checked: 1,
                hit_head_limit: false,
                hit_time_limit: false,
            },
            heads: vec![
                SnapshotHead {
                    label: "first".into(),
                    commit: head_a.clone(),
                },
                SnapshotHead {
                    label: "second".into(),
                    commit: head_b.clone(),
                },
            ],
            trunk_comparisons: vec![],
            pair_comparisons: vec![SnapshotComparison {
                left_commit: head_a.clone(),
                right_commit: head_b.clone(),
                left: Some("first".into()),
                right: Some("second".into()),
                clean: false,
                tree_oid: None,
                conflict_paths: vec!["path.txt".into()],
            }],
            next_items: vec![SnapshotNextItem {
                change: "second".into(),
                commit: head_b.clone(),
                rule_order: 7,
                step: "wait".into(),
                actor: "none".into(),
                reason_code: "queued_sibling_conflict".into(),
                message: "Will conflict with a change ahead of it.".into(),
                do_not_push: true,
                evidence_age_ms: 0,
                evidence: json!({
                    "kind": "queued_sibling_conflict",
                    "blocking_change": "first",
                    "paths": ["path.txt"],
                }),
            }],
        };

        let seq1 = store.save_rehearsal_snapshot(&snapshot).unwrap().unwrap();
        assert_eq!(seq1, 1);
        // Identical snapshot does not insert a duplicate row or emit another event.
        assert!(store.save_rehearsal_snapshot(&snapshot).unwrap().is_none());

        // Concurrent readonly access succeeds while RehearsalStore is open.
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        let loaded = readonly.latest_rehearsal_snapshot().unwrap().unwrap();
        assert_eq!(loaded.seq, 1);
        assert_eq!(loaded.trunk_commit, trunk);
        assert_eq!(loaded.next_items.len(), 1);
        assert_eq!(loaded.pair_comparisons[0].conflict_paths, vec!["path.txt"]);

        let events = readonly.api_events_after(0, 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, "rehearsal");
        assert_eq!(events[0].source_seq, 1);
        assert_eq!(events[0].changed_id, trunk);
        assert_eq!(events[0].state.as_deref(), Some("complete"));

        // Updating fingerprint/completeness inserts a new snapshot and emits a second event.
        snapshot.fingerprint = "fp-2".into();
        snapshot.complete = false;
        let seq2 = store.save_rehearsal_snapshot(&snapshot).unwrap().unwrap();
        assert_eq!(seq2, 2);

        let events = readonly.api_events_after(0, 10).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].kind, "rehearsal");
        assert_eq!(events[1].state.as_deref(), Some("incomplete"));

        drop(readonly);
        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn pre_v24_readonly_store_returns_no_snapshot() {
        let db = crate::tests::temp_db("rehearsal-pre-v24");
        let mut conn = Connection::open(&db).unwrap();
        for version in 1..=23 {
            if version == 10 {
                continue;
            }
            if version == 9 {
                conn.execute_batch("PRAGMA user_version = 10;").unwrap();
                continue;
            }
            crate::migrations::apply_migration(&mut conn, version).unwrap();
        }
        drop(conn);
        let readonly = SqliteStore::open_readonly(&db).unwrap();
        assert!(readonly.latest_rehearsal_snapshot().unwrap().is_none());
        drop(readonly);
        crate::tests::cleanup(&db);
    }
}
