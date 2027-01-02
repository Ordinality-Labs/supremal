use std::fs;
use std::path::PathBuf;
use std::process::Command;

use forge_store::roles::FileStore;
use forge_store::{FilesystemFileStore, ObservationInput, SqliteStore, sha256_hex};
use serde_json::Value;

fn sup_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sup"))
}

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "sup-cli-export-{label}-{}-{id}",
        std::process::id(),
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn cli_export_refuses_corrupt_file_content_without_disclosing_it() {
    let src = temp_dir("corrupt-source");
    let bundle = temp_dir("corrupt-bundle");
    drop(SqliteStore::open(src.join("supremal.db")).unwrap());
    let files = FilesystemFileStore::open(src.join("files")).unwrap();
    let digest = files.put_once(b"original artifact").unwrap();
    let damaged = b"damaged-private-artifact-do-not-emit";
    fs::write(src.join("files").join(digest.as_str()), damaged).unwrap();
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle)
        .arg("--data-dir")
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(response["ok"], false);
    for output in [&out.stdout, &out.stderr] {
        assert!(!String::from_utf8_lossy(output).contains(std::str::from_utf8(damaged).unwrap()));
    }
    assert!(!bundle.join("files").join(digest.as_str()).exists());
    assert_eq!(
        fs::read(src.join("files").join(digest.as_str())).unwrap(),
        damaged
    );
    fs::remove_dir_all(src).unwrap();
    fs::remove_dir_all(bundle).unwrap();
}

#[test]
fn cli_export_restore_backup_and_doctor_workflow() {
    let src = temp_dir("src");
    let bundle = temp_dir("bundle");
    let restored = temp_dir("restored");
    let backups = temp_dir("backups");

    let db_path = src.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    let payload = r#"{"ok":true}"#;
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-cli".into(),
            native_id: "obs-cli-1".into(),
            observed_at_ms: 1_700_000_000_000,
            occurred_at_ms: 1_700_000_000_000,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.into(),
        })
        .unwrap();
    drop(store);

    let files = FilesystemFileStore::open(src.join("files")).unwrap();
    files.put_once(b"cli artifact").unwrap();

    // 1. `sup export --output <bundle> --data-dir <src> --json`
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle)
        .arg("--data-dir")
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let export_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(export_json["ok"], true);
    assert_eq!(export_json["data"]["manifest"]["counts"]["files"], 1);
    assert_eq!(
        export_json["data"]["manifest"]["counts"]["tables"]["observations"],
        1
    );

    // 2. `sup restore --bundle <bundle> --verify-only --json`
    let out = Command::new(sup_bin())
        .args(["restore", "--bundle"])
        .arg(&bundle)
        .args(["--verify-only", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let verify_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(verify_json["ok"], true);
    assert_eq!(verify_json["data"]["verified_only"], true);

    // 3. `sup restore --bundle <bundle> --target <restored> --json`
    let out = Command::new(sup_bin())
        .args(["restore", "--bundle"])
        .arg(&bundle)
        .arg("--target")
        .arg(&restored)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let restore_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(restore_json["ok"], true);
    assert_eq!(restore_json["data"]["inventory_matched"], true);

    // 4. `sup backup schedule`, `run`, `test-restore`, `status`, and `doctor`
    let out = Command::new(sup_bin())
        .args(["backup", "schedule", "--interval", "24h", "--destination"])
        .arg(&backups)
        .args(["--retain", "3", "--data-dir"])
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(sup_bin())
        .args(["backup", "run", "--data-dir"])
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let run_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_json["data"]["ran"], true);

    let out = Command::new(sup_bin())
        .args(["backup", "test-restore", "--data-dir"])
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let test_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(test_json["ok"], true);
    assert!(test_json["data"]["tested_at"].as_str().is_some());

    let out = Command::new(sup_bin())
        .args(["backup", "status", "--data-dir"])
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let status_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status_json["data"]["last_tested_restore_ok"], true);
    assert!(
        status_json["data"]["last_tested_restore_at"]
            .as_str()
            .is_some()
    );

    // `sup doctor --json` shows backups finding with last tested restore date beside it.
    let out = Command::new(sup_bin())
        .args(["doctor", "--json"])
        .env("SUP_STORE_PATH", &db_path)
        .output()
        .unwrap();
    assert!(out.status.success());
    let doctor_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = doctor_json["data"]["findings"].as_array().unwrap();
    let backup_finding = findings
        .iter()
        .find(|f| f["check"] == "backups")
        .expect("backups finding in doctor");
    assert_eq!(backup_finding["status"], "ok");
    assert!(
        backup_finding["value"]
            .as_str()
            .unwrap()
            .contains("last tested restore:")
    );

    // 5. Damaged bundle is refused by CLI and names the damaged part.
    fs::write(bundle.join("records/observations.jsonl"), b"bad\n").unwrap();
    let bad_dst = temp_dir("bad-dst");
    let out = Command::new(sup_bin())
        .args(["restore", "--bundle"])
        .arg(&bundle)
        .arg("--target")
        .arg(&bad_dst)
        .arg("--json")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err_json["ok"], false);
    assert!(
        err_json["data"]["error"]
            .as_str()
            .unwrap()
            .contains("records/observations.jsonl")
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&restored);
    let _ = fs::remove_dir_all(&backups);
    let _ = fs::remove_dir_all(&bad_dst);
}

#[cfg(unix)]
#[test]
fn cli_export_succeeds_on_readonly_files_dir_and_still_rejects_corrupt_content() {
    use std::os::unix::fs::PermissionsExt;

    struct RestorePermissions(Vec<(PathBuf, u32)>);

    impl Drop for RestorePermissions {
        fn drop(&mut self) {
            for (path, mode) in self.0.iter().rev() {
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(*mode));
            }
        }
    }

    let src = temp_dir("ro-source");
    let bundle = temp_dir("ro-bundle");
    let corrupt_bundle = temp_dir("ro-corrupt-bundle");

    drop(SqliteStore::open(src.join("supremal.db")).unwrap());
    let files_dir = src.join("files");
    let files = FilesystemFileStore::open(&files_dir).unwrap();
    let digest = files.put_once(b"readonly artifact").unwrap();
    let file_path = files_dir.join(digest.as_str());
    let staged_path = files_dir.join(".staged-999999-1");
    fs::write(&staged_path, b"dead-pid-staged").unwrap();

    let mut restore = RestorePermissions(Vec::new());
    restore.0.push((file_path.clone(), 0o644));
    restore.0.push((staged_path.clone(), 0o644));
    restore.0.push((files_dir.clone(), 0o755));

    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&staged_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&files_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle)
        .arg("--data-dir")
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export on 0555 files dir failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let export_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(export_json["ok"], true);
    assert_eq!(export_json["data"]["manifest"]["counts"]["files"], 1);
    assert_eq!(
        fs::read(bundle.join("files").join(digest.as_str())).unwrap(),
        b"readonly artifact"
    );
    assert!(staged_path.exists());

    // Corrupt the stored file, re-lock permissions to 0444/0555, and verify export still rejects it.
    fs::set_permissions(&files_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&file_path, b"corrupt-readonly-content").unwrap();
    fs::set_permissions(&file_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&files_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&corrupt_bundle)
        .arg("--data-dir")
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let response: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(response["ok"], false);
    assert!(!corrupt_bundle.join("files").join(digest.as_str()).exists());

    drop(restore);
    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&corrupt_bundle);
}
