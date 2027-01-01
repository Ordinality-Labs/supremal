use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use forge_store::export::{
    ExportOptions, ExportSource, export_bundle, restore_bundle, verify_bundle,
};
use forge_store::rollback::{discover_backups, rollback_to_backup, verify_backup};
use forge_store::{
    CURRENT_SCHEMA_VERSION, ObservationInput, SqliteRelationshipStore, SqliteSearchStore,
    SqliteStore, StoreError, backup_path_for, sha256_hex,
};
use rusqlite::Connection;
use serde_json::Value;

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-probe-rollback-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn dir_snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        let bytes = fs::read(entry.path()).unwrap();
        map.insert(name, bytes);
    }
    map
}

fn create_newer_wal_db(db_path: &Path, version: u32) {
    let conn = Connection::open(db_path).unwrap();
    conn.execute_batch(&format!(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE sentinel (x INTEGER);
         INSERT INTO sentinel VALUES (42);
         PRAGMA user_version = {version};"
    ))
    .unwrap();
    drop(conn);
}

#[test]
fn newer_schema_refusals_leave_zero_filesystem_changes() {
    let dir = temp_dir("zero-fs-changes");
    let db = dir.join("supremal.db");
    create_newer_wal_db(&db, 99);

    let before = dir_snapshot(&dir);
    assert_eq!(
        before.keys().cloned().collect::<Vec<_>>(),
        vec!["supremal.db"]
    );

    // 1. SqliteStore::open
    let err = match SqliteStore::open(&db) {
        Ok(_) => panic!("SqliteStore::open must refuse newer schema"),
        Err(err) => err,
    };
    assert!(matches!(
        err,
        StoreError::SchemaTooNew {
            found: 99,
            supported: CURRENT_SCHEMA_VERSION
        }
    ));
    let msg = err.to_string();
    assert!(msg.contains("upgrade Supremal"), "got: {msg}");
    assert!(msg.contains("sup store rollback"), "got: {msg}");
    assert_eq!(dir_snapshot(&dir), before);

    // 2. SqliteStore::open_transactional (via open_claims)
    let err = match SqliteStore::open_claims(&db) {
        Ok(_) => panic!("open_claims must refuse newer schema"),
        Err(err) => err,
    };
    assert!(matches!(err, StoreError::SchemaTooNew { found: 99, .. }));
    assert_eq!(dir_snapshot(&dir), before);

    // 3. SqliteStore::stop_at_path
    let err = SqliteStore::stop_at_path(&db, 100, "operator", "incident").unwrap_err();
    assert!(matches!(err, StoreError::SchemaTooNew { found: 99, .. }));
    assert_eq!(dir_snapshot(&dir), before);

    // 4. SqliteStore::open_stop_report (exercises stop_connection)
    let err = match SqliteStore::open_stop_report(&db) {
        Ok(_) => panic!("open_stop_report must refuse newer schema"),
        Err(err) => err,
    };
    assert!(matches!(err, StoreError::SchemaTooNew { found: 99, .. }));
    assert_eq!(dir_snapshot(&dir), before);

    // 5. SqliteRelationshipStore::open
    let err = match SqliteRelationshipStore::open(&db) {
        Ok(_) => panic!("SqliteRelationshipStore::open must refuse newer schema"),
        Err(err) => err,
    };
    assert!(matches!(err, StoreError::SchemaTooNew { found: 99, .. }));
    assert_eq!(dir_snapshot(&dir), before);

    // 6. SqliteSearchStore::open
    let err = match SqliteSearchStore::open(&db) {
        Ok(_) => panic!("SqliteSearchStore::open must refuse newer schema"),
        Err(err) => err,
    };
    assert!(matches!(err, StoreError::SchemaTooNew { found: 99, .. }));
    assert_eq!(dir_snapshot(&dir), before);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn probe_and_migrate_detect_user_version_and_schema_migrations_mismatch() {
    let dir = temp_dir("schema-mismatch");
    let db = dir.join("supremal.db");
    {
        let store = SqliteStore::open(&db).unwrap();
        drop(store);
    }
    // Remove sidecars / writer lock so we only have supremal.db.
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path != db {
            fs::remove_file(path).unwrap();
        }
    }

    // Create a mismatch: user_version = 5 while schema_migrations still records CURRENT_SCHEMA_VERSION.
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA user_version = 5;").unwrap();
    }
    let before = dir_snapshot(&dir);

    let err = match SqliteStore::open(&db) {
        Ok(_) => panic!("expected mismatch error"),
        Err(err) => err,
    };
    assert!(
        matches!(err, StoreError::Migration { version: 5, .. }),
        "got: {err:?}"
    );
    assert_eq!(dir_snapshot(&dir), before);

    let err_ro = match SqliteStore::open_readonly(&db) {
        Ok(_) => panic!("expected mismatch error on readonly"),
        Err(err) => err,
    };
    assert!(matches!(err_ro, StoreError::Migration { version: 5, .. }));

    // If schema_migrations records a version > CURRENT_SCHEMA_VERSION even when user_version is lower,
    // treat it as SchemaTooNew.
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("INSERT INTO schema_migrations (version) VALUES (99);")
            .unwrap();
    }
    let err_new = match SqliteStore::open(&db) {
        Ok(_) => panic!("expected SchemaTooNew"),
        Err(err) => err,
    };
    assert!(matches!(
        err_new,
        StoreError::SchemaTooNew {
            found: 99,
            supported: CURRENT_SCHEMA_VERSION
        }
    ));

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn rollback_discovers_verifies_respects_writer_lock_and_restores_atomically() {
    let dir = temp_dir("rollback-api");
    let db = dir.join("supremal.db");

    // Seed a valid store at CURRENT_SCHEMA_VERSION with one observation.
    {
        let mut store = SqliteStore::open(&db).unwrap();
        let payload = r#"{"rolled_back":true}"#;
        store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct".into(),
                native_id: "pr/1".into(),
                observed_at_ms: 100,
                occurred_at_ms: 100,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload: payload.into(),
            })
            .unwrap();
    }

    // Create a `.bak-v<CURRENT>` backup as if a future migration backed it up.
    let backup_current = backup_path_for(&db, CURRENT_SCHEMA_VERSION);
    fs::copy(&db, &backup_current).unwrap();

    // Also create a corrupt `.bak-v1` backup to verify detection.
    let corrupt_backup = backup_path_for(&db, 1);
    fs::write(&corrupt_backup, b"not a sqlite database").unwrap();

    // Upgrade the live DB to a simulated newer schema v99.
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }

    // Discovery lists both backups sorted by version.
    let entries = discover_backups(&db).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].version, 1);
    assert!(entries[0].error.is_some());
    assert_eq!(entries[1].version, CURRENT_SCHEMA_VERSION);
    assert_eq!(entries[1].schema_version, Some(CURRENT_SCHEMA_VERSION));
    assert!(entries[1].error.is_none());

    // Verification rejects the corrupt backup and passes the valid backup.
    assert!(verify_backup(&db, 1).is_err());
    let verified = verify_backup(&db, CURRENT_SCHEMA_VERSION).unwrap();
    assert!(verified.integrity_ok);
    assert_eq!(verified.schema_version, CURRENT_SCHEMA_VERSION);

    // Rollback must refuse to run while another writer holds `.writer.lock`.
    {
        let lock_path = db.with_file_name("supremal.db.writer.lock");
        let lock_file = fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        lock_file.try_lock().unwrap();
        let err = rollback_to_backup(&db, CURRENT_SCHEMA_VERSION).unwrap_err();
        assert!(
            matches!(err, StoreError::WriterLocked { .. }),
            "got: {err:?}"
        );
        drop(lock_file);
    }

    // Now rollback succeeds, saves a safety backup of the v99 DB, and restores v<CURRENT>.
    let report = rollback_to_backup(&db, CURRENT_SCHEMA_VERSION).unwrap();
    assert_eq!(report.restored_version, CURRENT_SCHEMA_VERSION);
    let safety = report
        .safety_backup
        .expect("safety backup should be created");
    assert!(safety.is_file());
    let safety_conn = Connection::open(&safety).unwrap();
    let safety_ver: u32 = safety_conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(safety_ver, 99);
    drop(safety_conn);

    // Restored DB opens cleanly and contains the original observation.
    let reopened = SqliteStore::open(&db).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(reopened.observation_count().unwrap(), 1);
    drop(reopened);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_and_restore_bundle_accepts_older_schema_omitting_newer_tables() {
    let src = temp_dir("older-bundle-src");
    let bundle = temp_dir("older-bundle");
    let restored = temp_dir("older-bundle-restored");

    let db_path = src.join("supremal.db");
    {
        let mut store = SqliteStore::open(&db_path).unwrap();
        let payload = r#"{"older_schema":true}"#;
        store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct".into(),
                native_id: "pr/old".into(),
                observed_at_ms: 200,
                occurred_at_ms: 200,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload: payload.into(),
            })
            .unwrap();
    }

    export_bundle(
        &ExportSource::from_data_root(&src),
        &bundle,
        ExportOptions {
            exported_at_ms: 1_700_000_000_000,
        },
    )
    .unwrap();

    // Rewrite the bundle to look like a valid schema v15 export (omitting all tables
    // introduced in v16+: dispatched_runs, spending_*, repository_mirrors, mirror_*).
    let newer_tables = [
        "dispatched_runs",
        "spending_budgets",
        "spending_credits",
        "spending_jobs",
        "repository_mirrors",
        "mirror_retained_commits",
        "mirror_remote_refs",
    ];
    let manifest_path = bundle.join("manifest.json");
    let mut manifest: Value =
        serde_json::from_str(&fs::read_to_string(&manifest_path).unwrap()).unwrap();
    manifest["schema_version"] = Value::from(15_u64);
    for table in &newer_tables {
        manifest["counts"]["tables"]
            .as_object_mut()
            .unwrap()
            .remove(*table);
        let rel = format!("records/{table}.jsonl");
        let _ = fs::remove_file(bundle.join(&rel));
        manifest["parts"]
            .as_array_mut()
            .unwrap()
            .retain(|part| part["path"].as_str() != Some(rel.as_str()));
    }
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();

    // Both verify_bundle and restore_bundle must succeed on this valid v15 bundle.
    let verified = verify_bundle(&bundle).unwrap();
    assert_eq!(verified.schema_version, 15);
    let report = restore_bundle(&bundle, &restored).unwrap();
    assert!(report.inventory_matched);
    assert_eq!(report.schema_version, 15);
    let restored_store = SqliteStore::open_readonly(restored.join("supremal.db")).unwrap();
    assert_eq!(restored_store.observation_count().unwrap(), 1);
    drop(restored_store);

    // Removing a table that DID exist in v15 (e.g. review_items, introduced in v13)
    // must still fail verification.
    let mut damaged_manifest = manifest.clone();
    damaged_manifest["counts"]["tables"]
        .as_object_mut()
        .unwrap()
        .remove("review_items");
    damaged_manifest["parts"]
        .as_array_mut()
        .unwrap()
        .retain(|part| part["path"].as_str() != Some("records/review_items.jsonl"));
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&damaged_manifest).unwrap(),
    )
    .unwrap();
    assert!(verify_bundle(&bundle).is_err());

    // Setting schema_version > CURRENT_SCHEMA_VERSION must still fail with SchemaTooNew.
    let mut future_manifest = manifest;
    future_manifest["schema_version"] = Value::from(CURRENT_SCHEMA_VERSION + 5);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&future_manifest).unwrap(),
    )
    .unwrap();
    let err = verify_bundle(&bundle).unwrap_err();
    assert!(
        matches!(err, StoreError::SchemaTooNew { .. }),
        "got: {err:?}"
    );

    fs::remove_dir_all(src).unwrap();
    fs::remove_dir_all(bundle).unwrap();
    fs::remove_dir_all(restored).unwrap();
}
