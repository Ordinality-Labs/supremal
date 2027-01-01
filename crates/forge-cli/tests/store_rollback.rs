use std::fs;
use std::path::PathBuf;
use std::process::Command;

use forge_store::{
    CURRENT_SCHEMA_VERSION, ObservationInput, SqliteStore, backup_path_for, sha256_hex,
};
use rusqlite::Connection;
use serde_json::Value;

fn sup_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sup"))
}

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-cli-rollback-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_store_rollback_list_verify_and_restore_workflow() {
    let dir = temp_dir("workflow");
    let db = dir.join("supremal.db");

    {
        let mut store = SqliteStore::open(&db).unwrap();
        let payload = r#"{"cli_rollback":true}"#;
        store
            .append_observation(&ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct".into(),
                native_id: "pr/rollback".into(),
                observed_at_ms: 1_700_000_000_000,
                occurred_at_ms: 1_700_000_000_000,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload: payload.into(),
            })
            .unwrap();
    }

    // Create a `.bak-v<CURRENT>` backup, then simulate a newer v99 database.
    let backup = backup_path_for(&db, CURRENT_SCHEMA_VERSION);
    fs::copy(&db, &backup).unwrap();
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }

    // 1. `sup store rollback --list --db <db> --json`
    let out = Command::new(sup_bin())
        .args(["store", "rollback", "--list", "--db"])
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "list failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(list_json["ok"], true);
    let backups = list_json["data"]["backups"].as_array().unwrap();
    assert_eq!(backups.len(), 1);
    assert_eq!(backups[0]["version"], CURRENT_SCHEMA_VERSION);
    assert_eq!(backups[0]["schema_version"], CURRENT_SCHEMA_VERSION);

    // 2. `sup store rollback --verify-only --version <CURRENT> --db <db> --json`
    let out = Command::new(sup_bin())
        .args(["store", "rollback", "--verify-only", "--version"])
        .arg(CURRENT_SCHEMA_VERSION.to_string())
        .arg("--db")
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "verify-only failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["data"]["verified_only"], true);
    assert_eq!(verify_json["data"]["backup"]["integrity_ok"], true);

    // 3. `sup store rollback --version <CURRENT> --db <db> --json`
    let out = Command::new(sup_bin())
        .args(["store", "rollback", "--version"])
        .arg(CURRENT_SCHEMA_VERSION.to_string())
        .arg("--db")
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rollback failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let rollback_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rollback_json["ok"], true);
    assert_eq!(
        rollback_json["data"]["restored_version"],
        CURRENT_SCHEMA_VERSION
    );
    let safety_path = PathBuf::from(
        rollback_json["data"]["safety_backup"]
            .as_str()
            .expect("safety_backup path"),
    );
    assert!(safety_path.is_file());

    // 4. Restored store opens cleanly and retains the observation.
    let reopened = SqliteStore::open(&db).unwrap();
    assert_eq!(reopened.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    assert_eq!(reopened.observation_count().unwrap(), 1);
    drop(reopened);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cli_store_rollback_refuses_when_writer_lock_is_held() {
    let dir = temp_dir("locked");
    let db = dir.join("supremal.db");
    let store = SqliteStore::open(&db).unwrap();
    let backup = backup_path_for(&db, CURRENT_SCHEMA_VERSION);
    fs::copy(&db, &backup).unwrap();

    // `store` still holds `.writer.lock`.
    let out = Command::new(sup_bin())
        .args(["store", "rollback", "--version"])
        .arg(CURRENT_SCHEMA_VERSION.to_string())
        .arg("--db")
        .arg(&db)
        .arg("--json")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["ok"], false);
    assert!(
        json["data"]["error"]
            .as_str()
            .unwrap()
            .contains("locked by another writer")
    );

    drop(store);
    fs::remove_dir_all(dir).unwrap();
}
