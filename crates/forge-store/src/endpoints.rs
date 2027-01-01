//! Local SQLite ledger of contacted external endpoints.

use std::path::Path;

use rusqlite::{Connection, Row, params};

use crate::{SqliteStore, StoreError};

/// Aggregated audit record for a sanitized external endpoint contacted by Supremal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactedEndpoint {
    pub scheme: String,
    pub host: String,
    pub path_prefix: String,
    pub purpose: String,
    pub first_contacted_at_ms: i64,
    pub last_contacted_at_ms: i64,
    pub request_count: i64,
}

impl ContactedEndpoint {
    fn read(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            scheme: row.get(0)?,
            host: row.get(1)?,
            path_prefix: row.get(2)?,
            purpose: row.get(3)?,
            first_contacted_at_ms: row.get(4)?,
            last_contacted_at_ms: row.get(5)?,
            request_count: row.get(6)?,
        })
    }
}

fn validate_endpoint_fields(
    scheme: &str,
    host: &str,
    path_prefix: &str,
    purpose: &str,
) -> Result<(), StoreError> {
    let invalid_chars = |value: &str| {
        value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '?' | '#'))
    };
    if scheme.is_empty()
        || !scheme.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'-' | b'.')
        })
    {
        return Err(StoreError::InvalidInput(
            "contacted endpoint scheme must be lowercase ASCII".to_owned(),
        ));
    }
    if host.is_empty() || invalid_chars(host) || host.contains('@') || host.contains('/') {
        return Err(StoreError::InvalidInput(
            "contacted endpoint host must be sanitized".to_owned(),
        ));
    }
    if path_prefix.is_empty() || !path_prefix.starts_with('/') || invalid_chars(path_prefix) {
        return Err(StoreError::InvalidInput(
            "contacted endpoint path_prefix must start with '/' and omit query/fragment".to_owned(),
        ));
    }
    if purpose.is_empty() || invalid_chars(purpose) {
        return Err(StoreError::InvalidInput(
            "contacted endpoint purpose must be non-empty".to_owned(),
        ));
    }
    Ok(())
}

fn upsert_endpoint(
    conn: &mut Connection,
    scheme: &str,
    host: &str,
    path_prefix: &str,
    purpose: &str,
    contacted_at_ms: i64,
) -> Result<(), StoreError> {
    validate_endpoint_fields(scheme, host, path_prefix, purpose)?;
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO endpoints_contacted (
            scheme, host, path_prefix, purpose,
            first_contacted_at_ms, last_contacted_at_ms, request_count
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?5, 1)
         ON CONFLICT(scheme, host, path_prefix, purpose) DO UPDATE SET
            first_contacted_at_ms = MIN(first_contacted_at_ms, excluded.first_contacted_at_ms),
            last_contacted_at_ms = MAX(last_contacted_at_ms, excluded.last_contacted_at_ms),
            request_count = request_count + 1",
        params![scheme, host, path_prefix, purpose, contacted_at_ms],
    )?;
    tx.commit()?;
    Ok(())
}

impl SqliteStore {
    /// Record a sanitized outbound endpoint using the active store connection.
    pub fn record_contacted_endpoint(
        &mut self,
        scheme: &str,
        host: &str,
        path_prefix: &str,
        purpose: &str,
        contacted_at_ms: i64,
    ) -> Result<(), StoreError> {
        upsert_endpoint(
            &mut self.conn,
            scheme,
            host,
            path_prefix,
            purpose,
            contacted_at_ms,
        )
    }

    /// Record a sanitized outbound endpoint using a short transactional connection.
    ///
    /// Does not require acquiring the long-lived `WriterLock` when the database is
    /// already at the current schema version, allowing CLI processes to record
    /// endpoints concurrently while `sup serve` is active.
    pub fn record_contacted_endpoint_at(
        path: impl AsRef<Path>,
        scheme: &str,
        host: &str,
        path_prefix: &str,
        purpose: &str,
        contacted_at_ms: i64,
    ) -> Result<(), StoreError> {
        validate_endpoint_fields(scheme, host, path_prefix, purpose)?;
        let mut conn = Self::open_transactional(path.as_ref())?;
        upsert_endpoint(
            &mut conn,
            scheme,
            host,
            path_prefix,
            purpose,
            contacted_at_ms,
        )
    }

    /// List all recorded contacted endpoints in deterministic order.
    pub fn list_contacted_endpoints(&self) -> Result<Vec<ContactedEndpoint>, StoreError> {
        let has_table: bool = self.conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'endpoints_contacted')",
            [],
            |row| row.get(0),
        )?;
        if !has_table {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT scheme, host, path_prefix, purpose,
                    first_contacted_at_ms, last_contacted_at_ms, request_count
               FROM endpoints_contacted
              ORDER BY scheme ASC, host ASC, path_prefix ASC, purpose ASC",
        )?;
        let rows = stmt.query_map([], ContactedEndpoint::read)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }
}

/// Read contacted endpoints without creating a database or taking the writer lock.
pub fn contacted_endpoints() -> Result<Vec<ContactedEndpoint>, StoreError> {
    let Some(path) = SqliteStore::configured_path() else {
        return Ok(Vec::new());
    };
    if !path.try_exists()? {
        return Ok(Vec::new());
    }
    SqliteStore::open_readonly(path)?.list_contacted_endpoints()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::export::{ExportOptions, ExportSource, export_bundle, restore_bundle};

    #[test]
    fn upserts_counts_and_timestamps_and_rejects_unsanitized_inputs() {
        let db = crate::tests::temp_db("endpoints-upsert");
        let mut store = SqliteStore::open(&db).unwrap();

        assert!(store.list_contacted_endpoints().unwrap().is_empty());

        store
            .record_contacted_endpoint(
                "https",
                "api.github.com",
                "/graphql",
                "github_graphql",
                2000,
            )
            .unwrap();
        store
            .record_contacted_endpoint(
                "https",
                "api.github.com",
                "/graphql",
                "github_graphql",
                1500,
            )
            .unwrap();
        store
            .record_contacted_endpoint(
                "https",
                "api.github.com",
                "/graphql",
                "github_graphql",
                3500,
            )
            .unwrap();
        store
            .record_contacted_endpoint(
                "https",
                "api.mergify.com",
                "/v1/repos/owner/repo/merge-queue/pause",
                "mergify_queue_pause",
                4000,
            )
            .unwrap();

        let rows = store.list_contacted_endpoints().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0],
            ContactedEndpoint {
                scheme: "https".to_owned(),
                host: "api.github.com".to_owned(),
                path_prefix: "/graphql".to_owned(),
                purpose: "github_graphql".to_owned(),
                first_contacted_at_ms: 1500,
                last_contacted_at_ms: 3500,
                request_count: 3,
            }
        );
        assert_eq!(rows[1].host, "api.mergify.com");
        assert_eq!(rows[1].request_count, 1);

        // Unsanitized inputs must be rejected by the store layer too.
        assert!(
            store
                .record_contacted_endpoint(
                    "https",
                    "user:pass@api.github.com",
                    "/graphql",
                    "github_graphql",
                    1,
                )
                .is_err()
        );
        assert!(
            store
                .record_contacted_endpoint(
                    "https",
                    "api.github.com",
                    "/graphql?token=secret",
                    "github_graphql",
                    1,
                )
                .is_err()
        );
        assert!(
            store
                .record_contacted_endpoint(
                    "https",
                    "api.github.com",
                    "/graphql#frag",
                    "github_graphql",
                    1,
                )
                .is_err()
        );

        drop(store);
        crate::tests::cleanup(&db);
    }

    #[test]
    fn transactional_record_succeeds_while_writer_lock_is_held() {
        let db = crate::tests::temp_db("endpoints-concurrent");
        let writer = SqliteStore::open(&db).unwrap();

        // Another process/thread cannot acquire WriterLock, but transactional
        // endpoint recording must succeed without failing on WriterLocked.
        assert!(SqliteStore::open(&db).is_err());
        SqliteStore::record_contacted_endpoint_at(
            &db,
            "https",
            "api.github.com",
            "/user",
            "github_auth_verify",
            5000,
        )
        .unwrap();

        let reader = SqliteStore::open_readonly(&db).unwrap();
        let rows = reader.list_contacted_endpoints().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "api.github.com");
        assert_eq!(rows[0].path_prefix, "/user");
        assert_eq!(rows[0].request_count, 1);

        drop((reader, writer));
        crate::tests::cleanup(&db);
    }

    #[test]
    fn backup_export_and_restore_preserves_endpoints_contacted() {
        let db = crate::tests::temp_db("endpoints-backup");
        let root = db
            .parent()
            .unwrap()
            .join(format!("endpoints-backup-bundle-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let bundle = root.join("bundle");
        let restored = root.join("restored");

        let mut store = SqliteStore::open(&db).unwrap();
        store
            .record_contacted_endpoint(
                "https",
                "gitlab.com",
                "/api/v4/projects",
                "gitlab_api",
                9000,
            )
            .unwrap();
        drop(store);

        export_bundle(
            &ExportSource {
                data_root: root.clone(),
                database: db.clone(),
                git_dir: None,
                files_dir: None,
            },
            &bundle,
            ExportOptions {
                exported_at_ms: 9500,
            },
        )
        .unwrap();
        let restored_db = restored.join("supremal.db");
        restore_bundle(&bundle, &restored).unwrap();

        let reader = SqliteStore::open_readonly(&restored_db).unwrap();
        let rows = reader.list_contacted_endpoints().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "gitlab.com");
        assert_eq!(rows[0].path_prefix, "/api/v4/projects");
        assert_eq!(rows[0].purpose, "gitlab_api");
        assert_eq!(rows[0].request_count, 1);

        drop(reader);
        let _ = std::fs::remove_dir_all(&root);
        crate::tests::cleanup(&db);
    }
}
