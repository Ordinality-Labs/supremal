//! Inline disposable index coordinator for `relationships.db` and `search.db`.
//!
//! Keeps disposable SQLite index files synchronized with authoritative records in
//! `supremal.db`, checks freshness against `view_meta.last_observation_seq`,
//! quarantines corrupt files before clean rebuilds, and degrades gracefully to
//! authoritative queries if an index cannot be used or rebuilt.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::account::AccountId;
use serde_json::Value;

use crate::profile::{CachedRepository, Profile};
use crate::roles::{RelationshipEdge, RelationshipStore, SearchDocument, SearchStore, StorageRole};
use crate::{RecordKind, SqliteRelationshipStore, SqliteSearchStore, SqliteStore, StoreError};

const REPO_DOC_PREFIX: &str = "repo:";
const VIEW_DOC_PREFIX: &str = "view:";
const RELATION_FIELDS: [&str; 19] = [
    "repository",
    "change",
    "change_id",
    "proposal",
    "proposal_id",
    "revision",
    "revision_id",
    "candidate",
    "candidate_id",
    "incident",
    "incident_id",
    "check",
    "check_id",
    "actor",
    "account",
    "author",
    "parent",
    "target",
    "depends_on",
];

/// Health status of a single disposable index database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexHealthStatus {
    Fresh {
        revision: i64,
    },
    Missing {
        expected_revision: i64,
    },
    Stale {
        index_revision: Option<i64>,
        expected_revision: i64,
    },
    Corrupt {
        detail: String,
    },
}

impl IndexHealthStatus {
    pub fn is_healthy(&self) -> bool {
        matches!(self, Self::Fresh { .. })
    }
}

/// Diagnostic report for a disposable index role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexHealthReport {
    pub role: StorageRole,
    pub profile: Option<String>,
    pub path: PathBuf,
    pub status: IndexHealthStatus,
}

impl SqliteStore {
    /// Path to the sibling disposable relationships index database.
    pub fn relationships_database_path(&self) -> PathBuf {
        self.path.with_file_name("relationships.db")
    }

    /// Path to the sibling disposable search index database.
    pub fn search_database_path(&self) -> PathBuf {
        self.path.with_file_name("search.db")
    }

    /// Query outgoing relationship edges from `relationships.db`, rebuilding or
    /// quarantining if stale/corrupt and falling back to authoritative records
    /// if the index is unavailable.
    pub fn relationships_from(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        match self.ensure_fresh_relationships_index() {
            Ok(store) => match store.edges_from(id) {
                Ok(edges) => Ok(edges),
                Err(err) => {
                    eprintln!(
                        "WARNING: disposable relationships index query failed; falling back to authoritative store: {err}"
                    );
                    self.authoritative_relationships_from(id)
                }
            },
            Err(err) => {
                eprintln!(
                    "WARNING: disposable relationships index unavailable; falling back to authoritative store: {err}"
                );
                self.authoritative_relationships_from(id)
            }
        }
    }

    /// Query incoming relationship edges from `relationships.db`, rebuilding or
    /// quarantining if stale/corrupt and falling back to authoritative records
    /// if the index is unavailable.
    pub fn relationships_to(&self, id: &str) -> Result<Vec<RelationshipEdge>, StoreError> {
        match self.ensure_fresh_relationships_index() {
            Ok(store) => match store.edges_to(id) {
                Ok(edges) => Ok(edges),
                Err(err) => {
                    eprintln!(
                        "WARNING: disposable relationships index query failed; falling back to authoritative store: {err}"
                    );
                    self.authoritative_relationships_to(id)
                }
            },
            Err(err) => {
                eprintln!(
                    "WARNING: disposable relationships index unavailable; falling back to authoritative store: {err}"
                );
                self.authoritative_relationships_to(id)
            }
        }
    }

    /// Rebuild both disposable index databases from authoritative records.
    pub fn rebuild_indexes(&self) -> Result<(), StoreError> {
        let target_rev = self.authoritative_revision()?;
        let _ = self.rebuild_search_index(target_rev)?;
        let _ = self.rebuild_relationships_index(target_rev)?;
        Ok(())
    }

    /// Inspect both disposable index databases read-only without mutating files.
    pub fn check_index_health(&self) -> Result<Vec<IndexHealthReport>, StoreError> {
        let expected_revision = self.authoritative_revision()?;
        let profile = profile_name_for_database(&self.path);
        Ok(vec![
            inspect_relationships_index(
                &self.relationships_database_path(),
                profile.clone(),
                expected_revision,
            ),
            inspect_search_index(&self.search_database_path(), profile, expected_revision),
        ])
    }

    pub(crate) fn sync_indexes_after_rebuild(&self, target_rev: i64) {
        if let Err(err) = self.rebuild_search_index(target_rev) {
            eprintln!("WARNING: failed to rebuild disposable search index: {err}");
        }
        if let Err(err) = self.rebuild_relationships_index(target_rev) {
            eprintln!("WARNING: failed to rebuild disposable relationships index: {err}");
        }
    }

    pub(crate) fn sync_cached_repository(&self, account: &AccountId, repository: &str) {
        let target_rev = match self.authoritative_revision() {
            Ok(rev) => rev,
            Err(err) => {
                eprintln!("WARNING: failed to read authoritative revision for index sync: {err}");
                return;
            }
        };
        if let Err(err) = self.upsert_cached_repository_in_search(account, repository, target_rev) {
            eprintln!("WARNING: failed to update disposable search index: {err}");
        }
        if let Err(err) =
            self.upsert_cached_repository_in_relationships(account, repository, target_rev)
        {
            eprintln!("WARNING: failed to update disposable relationships index: {err}");
        }
    }

    pub(crate) fn sync_disconnected_account(&self, account: &AccountId) {
        let target_rev = match self.authoritative_revision() {
            Ok(rev) => rev,
            Err(err) => {
                eprintln!("WARNING: failed to read authoritative revision for index sync: {err}");
                return;
            }
        };
        if let Err(err) = self.remove_account_from_search(account, target_rev) {
            eprintln!("WARNING: failed to prune disposable search index: {err}");
        }
        if let Err(err) = self.remove_account_from_relationships(account, target_rev) {
            eprintln!("WARNING: failed to prune disposable relationships index: {err}");
        }
    }

    pub(crate) fn search_cached_repositories_via_index(
        &self,
        text: &str,
    ) -> Result<Vec<CachedRepository>, StoreError> {
        let needle = text.to_ascii_lowercase();
        let store = match self.ensure_fresh_search_index() {
            Ok(store) => store,
            Err(err) => {
                eprintln!(
                    "WARNING: disposable search index unavailable; falling back to authoritative store: {err}"
                );
                return self.search_cached_repositories_authoritative(&needle);
            }
        };

        if needle.trim().is_empty() {
            return self.search_cached_repositories_authoritative("");
        }

        let terms: Vec<&str> = needle.split_whitespace().collect();
        let docs = match store.search_terms(&terms, u32::MAX) {
            Ok(docs) => docs,
            Err(err) => {
                eprintln!(
                    "WARNING: disposable search index query failed; falling back to authoritative store: {err}"
                );
                return self.search_cached_repositories_authoritative(&needle);
            }
        };

        let mut pairs = Vec::new();
        for doc in docs {
            if let Some((account, repository)) = parse_repo_doc_id(&doc.id)
                && repository.contains(&needle)
            {
                pairs.push((account.to_owned(), repository.to_owned()));
            }
        }
        self.hydrate_visible_cached_repositories(&pairs)
    }

    fn authoritative_revision(&self) -> Result<i64, StoreError> {
        Ok(self
            .view_meta()?
            .map_or(0, |meta| meta.last_observation_seq))
    }

    fn ensure_fresh_search_index(&self) -> Result<SqliteSearchStore, StoreError> {
        let expected_rev = self.authoritative_revision()?;
        let path = self.search_database_path();
        if path.exists() {
            match open_verified_search_readonly(&path) {
                Ok(store) => {
                    let latest = store.latest_source_revision()?;
                    let synced = store.synced_revision()?;
                    if is_fresh(latest, synced, expected_rev) {
                        return Ok(store);
                    }
                }
                Err(_) => {
                    quarantine_corrupt_index(&path)?;
                }
            }
        }
        self.rebuild_search_index(expected_rev)
    }

    fn ensure_fresh_relationships_index(&self) -> Result<SqliteRelationshipStore, StoreError> {
        let expected_rev = self.authoritative_revision()?;
        let path = self.relationships_database_path();
        if path.exists() {
            match open_verified_relationships_readonly(&path) {
                Ok(store) => {
                    let latest = store.latest_source_revision()?;
                    let synced = store.synced_revision()?;
                    if is_fresh(latest, synced, expected_rev) {
                        return Ok(store);
                    }
                }
                Err(_) => {
                    quarantine_corrupt_index(&path)?;
                }
            }
        }
        self.rebuild_relationships_index(expected_rev)
    }

    fn rebuild_search_index(&self, target_rev: i64) -> Result<SqliteSearchStore, StoreError> {
        let path = self.search_database_path();
        let mut store = open_or_recreate_search(&path)?;
        if store.clear().is_err() {
            drop(store);
            quarantine_corrupt_index(&path)?;
            store = open_fresh_search(&path)?;
        }
        for doc in self.collect_authoritative_search_documents(target_rev)? {
            store.upsert_document(&doc)?;
        }
        store.set_synced_revision(target_rev)?;
        secure_index_files(&path)?;
        Ok(store)
    }

    fn rebuild_relationships_index(
        &self,
        target_rev: i64,
    ) -> Result<SqliteRelationshipStore, StoreError> {
        let path = self.relationships_database_path();
        let mut store = open_or_recreate_relationships(&path)?;
        if store.clear().is_err() {
            drop(store);
            quarantine_corrupt_index(&path)?;
            store = open_fresh_relationships(&path)?;
        }
        for edge in self.collect_authoritative_relationships(target_rev)? {
            store.upsert_edge(&edge)?;
        }
        store.set_synced_revision(target_rev)?;
        secure_index_files(&path)?;
        Ok(store)
    }

    fn upsert_cached_repository_in_search(
        &self,
        account: &AccountId,
        repository: &str,
        target_rev: i64,
    ) -> Result<(), StoreError> {
        let path = self.search_database_path();
        if path.exists()
            && let Ok(mut store) = open_verified_search_rw(&path)
            && is_fresh(
                store.latest_source_revision()?,
                store.synced_revision()?,
                target_rev,
            )
        {
            let doc = SearchDocument {
                id: repo_doc_id(&account.to_string(), repository),
                text: repository.to_owned(),
                source_revision: target_rev,
            };
            store.upsert_document(&doc)?;
            store.set_synced_revision(target_rev)?;
            secure_index_files(&path)?;
            return Ok(());
        }
        self.rebuild_search_index(target_rev)?;
        Ok(())
    }

    fn upsert_cached_repository_in_relationships(
        &self,
        account: &AccountId,
        repository: &str,
        target_rev: i64,
    ) -> Result<(), StoreError> {
        let path = self.relationships_database_path();
        if path.exists()
            && let Ok(mut store) = open_verified_relationships_rw(&path)
            && is_fresh(
                store.latest_source_revision()?,
                store.synced_revision()?,
                target_rev,
            )
        {
            let edge = RelationshipEdge {
                from: format!("account:{account}"),
                to: format!("repository:{repository}"),
                kind: "caches".to_owned(),
                source_revision: target_rev,
            };
            store.upsert_edge(&edge)?;
            store.set_synced_revision(target_rev)?;
            secure_index_files(&path)?;
            return Ok(());
        }
        self.rebuild_relationships_index(target_rev)?;
        Ok(())
    }

    fn remove_account_from_search(
        &self,
        account: &AccountId,
        target_rev: i64,
    ) -> Result<(), StoreError> {
        let path = self.search_database_path();
        if path.exists()
            && let Ok(mut store) = open_verified_search_rw(&path)
            && is_fresh(
                store.latest_source_revision()?,
                store.synced_revision()?,
                target_rev,
            )
        {
            let prefix = format!("{REPO_DOC_PREFIX}{account}\n");
            store.delete_documents_with_prefix(&prefix)?;
            store.set_synced_revision(target_rev)?;
            secure_index_files(&path)?;
            return Ok(());
        }
        self.rebuild_search_index(target_rev)?;
        Ok(())
    }

    fn remove_account_from_relationships(
        &self,
        account: &AccountId,
        target_rev: i64,
    ) -> Result<(), StoreError> {
        let path = self.relationships_database_path();
        if path.exists()
            && let Ok(mut store) = open_verified_relationships_rw(&path)
            && is_fresh(
                store.latest_source_revision()?,
                store.synced_revision()?,
                target_rev,
            )
        {
            let source = format!("account:{account}");
            store.delete_edges_from(&source)?;
            store.set_synced_revision(target_rev)?;
            secure_index_files(&path)?;
            return Ok(());
        }
        self.rebuild_relationships_index(target_rev)?;
        Ok(())
    }

    fn collect_authoritative_search_documents(
        &self,
        target_rev: i64,
    ) -> Result<Vec<SearchDocument>, StoreError> {
        let mut docs = Vec::new();
        for kind in RecordKind::ALL {
            for record in self.list_view_records(kind)? {
                docs.push(SearchDocument {
                    id: format!("{VIEW_DOC_PREFIX}{}:{}", kind.as_str(), record.id),
                    text: format!("{} {} {}", kind.as_str(), record.id, record.payload),
                    source_revision: target_rev,
                });
            }
        }
        if self.has_table("repository_cache")? {
            let mut stmt = self.conn.prepare(
                "SELECT account, repository FROM repository_cache ORDER BY repository, account",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (account, repository) = row?;
                docs.push(SearchDocument {
                    id: repo_doc_id(&account, &repository),
                    text: repository,
                    source_revision: target_rev,
                });
            }
        }
        Ok(docs)
    }

    fn collect_authoritative_relationships(
        &self,
        target_rev: i64,
    ) -> Result<Vec<RelationshipEdge>, StoreError> {
        let mut seen = BTreeSet::new();
        let mut edges = Vec::new();
        let mut push_edge = |from: String, to: String, kind: String| {
            if seen.insert((from.clone(), to.clone(), kind.clone())) {
                edges.push(RelationshipEdge {
                    from,
                    to,
                    kind,
                    source_revision: target_rev,
                });
            }
        };

        for kind in RecordKind::ALL {
            for record in self.list_view_records(kind)? {
                let from = format!("{}:{}", kind.as_str(), record.id);
                push_edge(
                    from.clone(),
                    format!("kind:{}", kind.as_str()),
                    "is_a".to_owned(),
                );
                if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&record.payload) {
                    for field in RELATION_FIELDS {
                        match map.get(field) {
                            Some(Value::String(target)) if !target.is_empty() => {
                                push_edge(from.clone(), target.clone(), field.to_owned());
                            }
                            Some(Value::Array(items)) => {
                                for item in items {
                                    if let Value::String(target) = item
                                        && !target.is_empty()
                                    {
                                        push_edge(from.clone(), target.clone(), field.to_owned());
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        if self.has_table("repository_cache")? {
            let mut stmt = self.conn.prepare(
                "SELECT account, repository FROM repository_cache ORDER BY account, repository",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (account, repository) = row?;
                push_edge(
                    format!("account:{account}"),
                    format!("repository:{repository}"),
                    "caches".to_owned(),
                );
            }
        }

        if self.has_table("repository_bindings")? {
            let mut stmt = self.conn.prepare(
                "SELECT account, repository FROM repository_bindings ORDER BY account, repository",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (account, repository) = row?;
                push_edge(
                    format!("account:{account}"),
                    format!("repository:{repository}"),
                    "bound_to".to_owned(),
                );
            }
        }

        Ok(edges)
    }

    fn authoritative_relationships_from(
        &self,
        id: &str,
    ) -> Result<Vec<RelationshipEdge>, StoreError> {
        let target_rev = self.authoritative_revision()?;
        let mut edges: Vec<_> = self
            .collect_authoritative_relationships(target_rev)?
            .into_iter()
            .filter(|edge| edge.from == id)
            .collect();
        edges.sort_by(|a, b| (&a.from, &a.to, &a.kind).cmp(&(&b.from, &b.to, &b.kind)));
        Ok(edges)
    }

    fn authoritative_relationships_to(
        &self,
        id: &str,
    ) -> Result<Vec<RelationshipEdge>, StoreError> {
        let target_rev = self.authoritative_revision()?;
        let mut edges: Vec<_> = self
            .collect_authoritative_relationships(target_rev)?
            .into_iter()
            .filter(|edge| edge.to == id)
            .collect();
        edges.sort_by(|a, b| (&a.from, &a.to, &a.kind).cmp(&(&b.from, &b.to, &b.kind)));
        Ok(edges)
    }

    fn has_table(&self, table: &str) -> Result<bool, StoreError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )?)
    }
}

/// Inspect disposable index health for the configured store path, or for any
/// existing stores/profiles under `data_root`, without creating or modifying files.
pub fn check_index_health_for_root(
    db_path: Option<&Path>,
    data_root: &Path,
) -> Vec<IndexHealthReport> {
    let mut targets = Vec::new();
    if let Some(path) = db_path {
        if path.exists() {
            targets.push(path.to_path_buf());
        }
    } else {
        let root_db = data_root.join("supremal.db");
        if root_db.exists() {
            targets.push(root_db);
        }
        let profiles_dir = data_root.join("profiles");
        if let Ok(entries) = fs::read_dir(&profiles_dir) {
            let mut profile_dbs = Vec::new();
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name) = name.to_str() else {
                    continue;
                };
                if name.starts_with("profile-") {
                    let db = entry.path().join("supremal.db");
                    if db.exists() {
                        profile_dbs.push(db);
                    }
                }
            }
            profile_dbs.sort();
            targets.extend(profile_dbs);
        }
    }

    let mut reports = Vec::new();
    for db in targets {
        match SqliteStore::open_readonly(&db).and_then(|store| store.check_index_health()) {
            Ok(mut store_reports) => reports.append(&mut store_reports),
            Err(err) => {
                let profile = profile_name_for_database(&db);
                for (role, file_name) in [
                    (StorageRole::Relationships, "relationships.db"),
                    (StorageRole::Search, "search.db"),
                ] {
                    reports.push(IndexHealthReport {
                        role,
                        profile: profile.clone(),
                        path: db.with_file_name(file_name),
                        status: IndexHealthStatus::Corrupt {
                            detail: format!("could not read authoritative view metadata: {err}"),
                        },
                    });
                }
            }
        }
    }
    reports
}

fn inspect_relationships_index(
    path: &Path,
    profile: Option<String>,
    expected_revision: i64,
) -> IndexHealthReport {
    let status = if !path.exists() {
        IndexHealthStatus::Missing { expected_revision }
    } else {
        match open_verified_relationships_readonly(path) {
            Ok(store) => match (store.latest_source_revision(), store.synced_revision()) {
                (Ok(latest), Ok(synced)) => {
                    if is_fresh(latest, synced, expected_revision) {
                        IndexHealthStatus::Fresh {
                            revision: expected_revision,
                        }
                    } else {
                        IndexHealthStatus::Stale {
                            index_revision: latest.or(synced),
                            expected_revision,
                        }
                    }
                }
                (Err(err), _) | (_, Err(err)) => IndexHealthStatus::Corrupt {
                    detail: err.to_string(),
                },
            },
            Err(err) => IndexHealthStatus::Corrupt {
                detail: err.to_string(),
            },
        }
    };
    IndexHealthReport {
        role: StorageRole::Relationships,
        profile,
        path: path.to_path_buf(),
        status,
    }
}

fn inspect_search_index(
    path: &Path,
    profile: Option<String>,
    expected_revision: i64,
) -> IndexHealthReport {
    let status = if !path.exists() {
        IndexHealthStatus::Missing { expected_revision }
    } else {
        match open_verified_search_readonly(path) {
            Ok(store) => match (store.latest_source_revision(), store.synced_revision()) {
                (Ok(latest), Ok(synced)) => {
                    if is_fresh(latest, synced, expected_revision) {
                        IndexHealthStatus::Fresh {
                            revision: expected_revision,
                        }
                    } else {
                        IndexHealthStatus::Stale {
                            index_revision: latest.or(synced),
                            expected_revision,
                        }
                    }
                }
                (Err(err), _) | (_, Err(err)) => IndexHealthStatus::Corrupt {
                    detail: err.to_string(),
                },
            },
            Err(err) => IndexHealthStatus::Corrupt {
                detail: err.to_string(),
            },
        }
    };
    IndexHealthReport {
        role: StorageRole::Search,
        profile,
        path: path.to_path_buf(),
        status,
    }
}

fn is_fresh(
    latest_source_revision: Option<i64>,
    synced_revision: Option<i64>,
    expected_revision: i64,
) -> bool {
    match latest_source_revision {
        Some(rev) => rev == expected_revision && synced_revision.is_none_or(|s| s == rev),
        None => synced_revision == Some(expected_revision),
    }
}

fn open_verified_search_readonly(path: &Path) -> Result<SqliteSearchStore, StoreError> {
    let store = SqliteSearchStore::open_readonly(path)?;
    if !store.integrity_check()? {
        return Err(StoreError::Backend {
            backend: SqliteSearchStore::descriptor().name.into(),
            message: "integrity_check failed".into(),
        });
    }
    let _ = store.latest_source_revision()?;
    let _ = store.synced_revision()?;
    Ok(store)
}

fn open_verified_search_rw(path: &Path) -> Result<SqliteSearchStore, StoreError> {
    let store = SqliteSearchStore::open(path)?;
    if !store.integrity_check()? {
        return Err(StoreError::Backend {
            backend: SqliteSearchStore::descriptor().name.into(),
            message: "integrity_check failed".into(),
        });
    }
    let _ = store.latest_source_revision()?;
    let _ = store.synced_revision()?;
    Ok(store)
}

fn open_verified_relationships_readonly(
    path: &Path,
) -> Result<SqliteRelationshipStore, StoreError> {
    let store = SqliteRelationshipStore::open_readonly(path)?;
    if !store.integrity_check()? {
        return Err(StoreError::Backend {
            backend: SqliteRelationshipStore::descriptor().name.into(),
            message: "integrity_check failed".into(),
        });
    }
    let _ = store.latest_source_revision()?;
    let _ = store.synced_revision()?;
    Ok(store)
}

fn open_verified_relationships_rw(path: &Path) -> Result<SqliteRelationshipStore, StoreError> {
    let store = SqliteRelationshipStore::open(path)?;
    if !store.integrity_check()? {
        return Err(StoreError::Backend {
            backend: SqliteRelationshipStore::descriptor().name.into(),
            message: "integrity_check failed".into(),
        });
    }
    let _ = store.latest_source_revision()?;
    let _ = store.synced_revision()?;
    Ok(store)
}

fn open_or_recreate_search(path: &Path) -> Result<SqliteSearchStore, StoreError> {
    if path.exists() {
        match open_verified_search_rw(path) {
            Ok(store) => return Ok(store),
            Err(_) => {
                quarantine_corrupt_index(path)?;
            }
        }
    }
    open_fresh_search(path)
}

fn open_fresh_search(path: &Path) -> Result<SqliteSearchStore, StoreError> {
    precreate_index_file(path)?;
    let store = SqliteSearchStore::open(path)?;
    secure_index_files(path)?;
    Ok(store)
}

fn open_or_recreate_relationships(path: &Path) -> Result<SqliteRelationshipStore, StoreError> {
    if path.exists() {
        match open_verified_relationships_rw(path) {
            Ok(store) => return Ok(store),
            Err(_) => {
                quarantine_corrupt_index(path)?;
            }
        }
    }
    open_fresh_relationships(path)
}

fn open_fresh_relationships(path: &Path) -> Result<SqliteRelationshipStore, StoreError> {
    precreate_index_file(path)?;
    let store = SqliteRelationshipStore::open(path)?;
    secure_index_files(path)?;
    Ok(store)
}

fn quarantine_corrupt_index(path: &Path) -> Result<PathBuf, StoreError> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() {
        return Err(StoreError::InvalidInput(format!(
            "cannot quarantine non-file index path {}",
            path.display()
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("index.db");
    static NEXT_QUARANTINE_ID: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let quarantine = loop {
        let seq = NEXT_QUARANTINE_ID.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!("{file_name}.corrupt-{pid}-{seq}"));
        if !candidate.exists() {
            break candidate;
        }
    };
    fs::rename(path, &quarantine)?;
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&quarantine, Permissions::from_mode(0o600));
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = path.with_file_name(format!("{file_name}{suffix}"));
        if sidecar.exists() {
            let _ = fs::remove_file(sidecar);
        }
    }
    Ok(quarantine)
}

fn precreate_index_file(path: &Path) -> Result<(), StoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(())
}

fn secure_index_files(path: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("index.db");
        for candidate in [
            path.to_path_buf(),
            path.with_file_name(format!("{file_name}-wal")),
            path.with_file_name(format!("{file_name}-shm")),
            path.with_file_name(format!("{file_name}-journal")),
        ] {
            if let Ok(meta) = fs::symlink_metadata(&candidate) {
                if !meta.is_file() {
                    return Err(StoreError::InvalidInput(
                        "index database files must be regular files".into(),
                    ));
                }
                fs::set_permissions(&candidate, Permissions::from_mode(0o600))?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn repo_doc_id(account: &str, repository: &str) -> String {
    format!("{REPO_DOC_PREFIX}{account}\n{repository}")
}

fn parse_repo_doc_id(id: &str) -> Option<(&str, &str)> {
    id.strip_prefix(REPO_DOC_PREFIX)?.split_once('\n')
}

fn profile_name_for_database(path: &Path) -> Option<String> {
    let profile = Profile::from_database(path)?;
    profile
        .database()
        .parent()?
        .file_name()?
        .to_str()?
        .strip_prefix("profile-")
        .map(ToOwned::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DerivedRecord, NewAction, Observation, ObservationInput, sha256_hex};

    fn obs(native_id: &str, payload: &str, at_ms: i64) -> ObservationInput {
        ObservationInput {
            provider: "github".to_owned(),
            instance: "github.com".to_owned(),
            account: "acct-1".to_owned(),
            native_id: native_id.to_owned(),
            observed_at_ms: at_ms,
            occurred_at_ms: at_ms,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.to_owned(),
        }
    }

    fn quarantined_files(dir: &Path, prefix: &str) -> Vec<PathBuf> {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(prefix))
            })
            .collect()
    }

    #[test]
    fn deleting_or_corrupting_indexes_quarantines_and_rebuilds_to_view_meta_revision() {
        let root = crate::tests::temp_db("index-quarantine");
        let profile = Profile::new(&root, "work").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        store.activate_account(&account).unwrap();
        store
            .cache_repository(&CachedRepository {
                account: account.clone(),
                repository: "org/private".to_owned(),
                payload: r#"{"private":true}"#.to_owned(),
            })
            .unwrap();
        store
            .append_observation(&obs("pr/1", r#"{"repository":"org/private"}"#, 10))
            .unwrap();
        store
            .append_observation(&obs("pr/2", r#"{"repository":"org/private"}"#, 20))
            .unwrap();
        store
            .record_action(&NewAction {
                id: "act-1".to_owned(),
                idempotency_key: "idem-1".to_owned(),
                action_class: "A1".to_owned(),
                state: "confirmed".to_owned(),
                actor: "daniel".to_owned(),
                account: "acct-1".to_owned(),
                grant_id: None,
                payload: "{}".to_owned(),
                outcome: Some("ok".to_owned()),
                created_at_ms: 30,
                updated_at_ms: 31,
            })
            .unwrap();

        let projector = |o: &Observation| {
            vec![DerivedRecord {
                kind: RecordKind::Change,
                id: o.native_id.clone(),
                source_seq: o.seq,
                payload: o.payload.clone(),
            }]
        };
        let meta = store.rebuild_views(1, projector).unwrap();
        assert_eq!(meta.last_observation_seq, 2);

        let search_db = SqliteSearchStore::open(profile.search_database()).unwrap();
        assert_eq!(search_db.latest_source_revision().unwrap(), Some(2));
        drop(search_db);
        let rel_db = SqliteRelationshipStore::open(profile.relationships_database()).unwrap();
        assert_eq!(rel_db.latest_source_revision().unwrap(), Some(2));
        drop(rel_db);

        let health = store.check_index_health().unwrap();
        assert!(
            health
                .iter()
                .all(|r| r.status == IndexHealthStatus::Fresh { revision: 2 })
        );

        // Delete search.db -> health reports Missing, next read rebuilds cleanly
        fs::remove_file(profile.search_database()).unwrap();
        let health = store.check_index_health().unwrap();
        assert!(health.iter().any(|r| {
            r.role == StorageRole::Search
                && r.status
                    == IndexHealthStatus::Missing {
                        expected_revision: 2,
                    }
        }));
        let hits = store.search_cached_repositories("private").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].repository, "org/private");
        let search_db = SqliteSearchStore::open(profile.search_database()).unwrap();
        assert_eq!(search_db.latest_source_revision().unwrap(), Some(2));
        drop(search_db);

        // Corrupt both search.db and relationships.db -> health reports Corrupt,
        // next reads quarantine both and rebuild cleanly to match ViewMeta.
        fs::write(profile.search_database(), b"not a valid sqlite database").unwrap();
        fs::write(
            profile.relationships_database(),
            b"corrupt relationship bytes",
        )
        .unwrap();
        let health = store.check_index_health().unwrap();
        assert!(
            health
                .iter()
                .all(|r| matches!(r.status, IndexHealthStatus::Corrupt { .. }))
        );

        let hits = store.search_cached_repositories("private").unwrap();
        assert_eq!(hits.len(), 1);
        let edges = store.relationships_from("change:pr/1").unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e.to == "org/private" && e.kind == "repository")
        );
        assert!(edges.iter().all(|e| e.source_revision == 2));

        let dir = profile.database().parent().unwrap().to_path_buf();
        assert_eq!(quarantined_files(&dir, "search.db.corrupt-").len(), 1);
        assert_eq!(
            quarantined_files(&dir, "relationships.db.corrupt-").len(),
            1
        );

        let health = store.check_index_health().unwrap();
        assert!(
            health
                .iter()
                .all(|r| r.status == IndexHealthStatus::Fresh { revision: 2 })
        );
        // Authoritative actions ledger was never modified or lost.
        assert_eq!(store.list_actions().unwrap().len(), 1);

        drop(store);
        crate::tests::cleanup(&root);
    }

    #[test]
    fn fallback_to_authoritative_store_and_authoritative_writes_never_fail() {
        let root = crate::tests::temp_db("index-fallback");
        let profile = Profile::new(&root, "work").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        store.activate_account(&account).unwrap();
        store
            .cache_repository(&CachedRepository {
                account: account.clone(),
                repository: "org/private".to_owned(),
                payload: r#"{"private":true}"#.to_owned(),
            })
            .unwrap();

        // Replace search.db and relationships.db with directories so open/quarantine/rebuild fail.
        fs::remove_file(profile.search_database()).unwrap();
        fs::create_dir(profile.search_database()).unwrap();
        fs::remove_file(profile.relationships_database()).unwrap();
        fs::create_dir(profile.relationships_database()).unwrap();

        // Authoritative writes must still succeed even when disposable indexes cannot be written.
        store
            .cache_repository(&CachedRepository {
                account: account.clone(),
                repository: "org/second".to_owned(),
                payload: r#"{"private":false}"#.to_owned(),
            })
            .unwrap();
        store
            .append_observation(&obs("pr/1", r#"{"repository":"org/second"}"#, 10))
            .unwrap();
        store
            .rebuild_views(1, |o| {
                vec![DerivedRecord {
                    kind: RecordKind::Change,
                    id: o.native_id.clone(),
                    source_seq: o.seq,
                    payload: o.payload.clone(),
                }]
            })
            .unwrap();

        // Queries fall back gracefully to authoritative supremal.db.
        let hits = store.search_cached_repositories("private").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].repository, "org/private");
        let edges = store.relationships_from("change:pr/1").unwrap();
        assert!(
            edges
                .iter()
                .any(|e| e.to == "org/second" && e.kind == "repository")
        );

        // Disconnect also succeeds despite unwritable indexes.
        store.disconnect_account(&account).unwrap();
        assert!(
            store
                .search_cached_repositories("private")
                .unwrap()
                .is_empty()
        );

        drop(store);
        crate::tests::cleanup(&root);
    }

    #[test]
    fn stale_index_is_detected_by_health_check_and_rebuilt_on_next_read() {
        let root = crate::tests::temp_db("index-stale");
        let profile = Profile::new(&root, "work").unwrap();
        let mut store = SqliteStore::open(profile.database()).unwrap();
        let account = AccountId::new("github", "github.com", "1").unwrap();
        store.activate_account(&account).unwrap();
        store
            .cache_repository(&CachedRepository {
                account,
                repository: "org/private".to_owned(),
                payload: r#"{"private":true}"#.to_owned(),
            })
            .unwrap();
        store
            .append_observation(&obs("pr/1", r#"{"repository":"org/private"}"#, 10))
            .unwrap();
        store
            .append_observation(&obs("pr/2", r#"{"repository":"org/private"}"#, 20))
            .unwrap();
        store
            .rebuild_views(1, |o| {
                vec![DerivedRecord {
                    kind: RecordKind::Change,
                    id: o.native_id.clone(),
                    source_seq: o.seq,
                    payload: o.payload.clone(),
                }]
            })
            .unwrap();

        // Force both indexes back to stale revision 1.
        let mut search = SqliteSearchStore::open(profile.search_database()).unwrap();
        search.clear().unwrap();
        search
            .upsert_document(&SearchDocument {
                id: "stale".into(),
                text: "stale".into(),
                source_revision: 1,
            })
            .unwrap();
        search.set_synced_revision(1).unwrap();
        drop(search);

        let mut rel = SqliteRelationshipStore::open(profile.relationships_database()).unwrap();
        rel.clear().unwrap();
        rel.upsert_edge(&RelationshipEdge {
            from: "stale".into(),
            to: "stale".into(),
            kind: "stale".into(),
            source_revision: 1,
        })
        .unwrap();
        rel.set_synced_revision(1).unwrap();
        drop(rel);

        let health = store.check_index_health().unwrap();
        assert!(health.iter().all(|r| {
            r.status
                == IndexHealthStatus::Stale {
                    index_revision: Some(1),
                    expected_revision: 2,
                }
        }));

        // Next reads trigger automatic rebuild to revision 2.
        assert_eq!(
            store.search_cached_repositories("private").unwrap().len(),
            1
        );
        assert!(!store.relationships_from("change:pr/1").unwrap().is_empty());
        let health = store.check_index_health().unwrap();
        assert!(
            health
                .iter()
                .all(|r| r.status == IndexHealthStatus::Fresh { revision: 2 })
        );

        drop(store);
        crate::tests::cleanup(&root);
    }
}
