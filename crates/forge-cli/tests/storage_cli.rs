use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::roles::FileStore;
#[cfg(feature = "mongodb")]
use forge_store::roles::RecordsStore;
use forge_store::{FilesystemFileStore, ObservationInput, SqliteStore, sha256_hex};
use serde_json::Value;

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TestDir(PathBuf);

impl TestDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-storage-cli-{label}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sup() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sup"))
}

fn seed_local_installation(data_dir: &PathBuf) {
    fs::create_dir_all(data_dir).unwrap();
    let db_path = data_dir.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    let payload = r#"{"pr":42,"title":"multi-backend portability"}"#;
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "operator".into(),
            native_id: "pr-42".into(),
            observed_at_ms: 1_700_000_000_000,
            occurred_at_ms: 1_700_000_000_000,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.into(),
        })
        .unwrap();
    let files = FilesystemFileStore::open(data_dir.join("files")).unwrap();
    files.put_once(b"artifact-bytes-v1").unwrap();
}

#[test]
fn sup_storage_export_and_restore_round_trip_offline() {
    let dir = TestDir::new("export-restore");
    let source_dir = dir.0.join("source");
    let bundle_dir = dir.0.join("bundle");
    let target_dir = dir.0.join("restored");
    seed_local_installation(&source_dir);

    let export_out = sup()
        .args([
            "storage",
            "export",
            "--data-dir",
            source_dir.to_str().unwrap(),
            "--output",
            bundle_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        export_out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    let export_json: Value = serde_json::from_slice(&export_out.stdout).unwrap();
    assert_eq!(export_json["ok"], true);
    assert!(bundle_dir.join("manifest.json").is_file());
    assert!(bundle_dir.join("records/observations.jsonl").is_file());

    let verify_out = sup()
        .args([
            "storage",
            "restore",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--verify-only",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(verify_out.status.success());

    let restore_out = sup()
        .args([
            "storage",
            "restore",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--target",
            target_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        restore_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let restore_json: Value = serde_json::from_slice(&restore_out.stdout).unwrap();
    assert_eq!(restore_json["ok"], true);
    assert_eq!(
        restore_json["data"]["inventory"],
        export_json["data"]["manifest"]["counts"]
    );
}

#[cfg(feature = "mongodb")]
#[test]
fn sup_storage_move_round_trips_sqlite_to_mongodb_and_back_with_rollback_preserved() {
    let dir = TestDir::new("move-roundtrip");
    let data_dir = dir.0.join("data");
    let mongo_dir = dir.0.join("mongodb-target");
    let bundle_to_mongo = dir.0.join("bundle-to-mongo");
    let bundle_to_sqlite = dir.0.join("bundle-to-sqlite");
    seed_local_installation(&data_dir);

    // 1. Move SQLite -> MongoDB
    let move_out = sup()
        .args([
            "storage",
            "move",
            "--to",
            "mongodb",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--target-path",
            mongo_dir.to_str().unwrap(),
            "--bundle-dir",
            bundle_to_mongo.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        move_out.status.success(),
        "move to mongodb failed: stdout={} stderr={}",
        String::from_utf8_lossy(&move_out.stdout),
        String::from_utf8_lossy(&move_out.stderr)
    );
    let move_json: Value = serde_json::from_slice(&move_out.stdout).unwrap();
    assert_eq!(move_json["ok"], true);
    assert_eq!(move_json["data"]["source_backend"], "sqlite");
    assert_eq!(move_json["data"]["target_backend"], "mongodb");
    assert_eq!(move_json["data"]["inventory_matched"], true);
    assert_eq!(move_json["data"]["source_preserved"], true);
    assert!(data_dir.join("storage.json.rollback").is_file());

    // Source SQLite DB must still be readable for rollback.
    let preserved_sqlite = SqliteStore::open_readonly(data_dir.join("supremal.db")).unwrap();
    assert_eq!(preserved_sqlite.observations_after(0).unwrap().len(), 1);
    drop(preserved_sqlite);

    // `sup doctor` must report mongodb as active authoritative records backend.
    let doctor_out = sup()
        .env("SUP_DATA_DIR", &data_dir)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doctor_out.status.success());
    let doctor_json: Value = serde_json::from_slice(&doctor_out.stdout).unwrap();
    assert_eq!(doctor_json["ok"], true);
    assert_eq!(doctor_json["data"]["storage"][0]["role"], "records");
    assert_eq!(doctor_json["data"]["storage"][0]["backend"], "mongodb");

    // 2. Move MongoDB -> SQLite and verify identical inventory!
    let moved_back_db = dir.0.join("restored-sqlite.db");
    let move_back = sup()
        .args([
            "storage",
            "move",
            "--to",
            "sqlite",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--target-path",
            moved_back_db.to_str().unwrap(),
            "--bundle-dir",
            bundle_to_sqlite.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        move_back.status.success(),
        "move back to sqlite failed: stdout={} stderr={}",
        String::from_utf8_lossy(&move_back.stdout),
        String::from_utf8_lossy(&move_back.stderr)
    );
    let back_json: Value = serde_json::from_slice(&move_back.stdout).unwrap();
    assert_eq!(back_json["ok"], true);
    assert_eq!(back_json["data"]["source_backend"], "mongodb");
    assert_eq!(back_json["data"]["target_backend"], "sqlite");
    assert_eq!(back_json["data"]["inventory_matched"], true);
    assert_eq!(
        back_json["data"]["inventory"]["tables"],
        move_json["data"]["inventory"]["tables"]
    );
    assert_eq!(
        back_json["data"]["inventory"]["files"],
        move_json["data"]["inventory"]["files"]
    );

    let restored_sqlite = SqliteStore::open_readonly(&moved_back_db).unwrap();
    let rows = restored_sqlite.observations_after(0).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].native_id, "pr-42");
}
