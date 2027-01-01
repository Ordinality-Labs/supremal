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

#[test]
fn cli_export_and_backup_run_support_single_profile_flag() {
    use forge_store::profile::Profile;

    let src = temp_dir("profile-cli-src");
    let bundle = temp_dir("profile-cli-bundle");
    let restored = temp_dir("profile-cli-restored");
    let backups = temp_dir("profile-cli-backups");

    // Seed primary DB + two profiles.
    drop(SqliteStore::open(src.join("supremal.db")).unwrap());
    let work = Profile::new(&src, "work").unwrap();
    let personal = Profile::new(&src, "personal").unwrap();

    let mut work_store = SqliteStore::open(work.database()).unwrap();
    let payload = r#"{"profile":"work"}"#;
    work_store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-work".into(),
            native_id: "obs-work-1".into(),
            observed_at_ms: 1_700_000_000_000,
            occurred_at_ms: 1_700_000_000_000,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.into(),
        })
        .unwrap();
    drop(work_store);

    let mut personal_store = SqliteStore::open(personal.database()).unwrap();
    let personal_payload = r#"{"profile":"personal"}"#;
    personal_store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-personal".into(),
            native_id: "obs-personal-1".into(),
            observed_at_ms: 1_700_000_000_000,
            occurred_at_ms: 1_700_000_000_000,
            payload_digest: sha256_hex(personal_payload.as_bytes()),
            payload: personal_payload.into(),
        })
        .unwrap();
    drop(personal_store);

    // 1. Export only the `work` profile.
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle)
        .arg("--data-dir")
        .arg(&src)
        .args(["--profile", "work", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "profile export failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let export_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(export_json["ok"], true);
    assert_eq!(
        export_json["data"]["manifest"]["counts"]["tables"]["observations"],
        1
    );
    assert!(
        export_json["data"]["manifest"]["counts"]["profiles"]
            .as_object()
            .unwrap()
            .is_empty()
    );
    let obs_jsonl = fs::read_to_string(bundle.join("records/observations.jsonl")).unwrap();
    assert!(obs_jsonl.contains("obs-work-1"));
    assert!(!obs_jsonl.contains("obs-personal-1"));

    // Restore the single-profile bundle cleanly.
    let out = Command::new(sup_bin())
        .args(["restore", "--bundle"])
        .arg(&bundle)
        .arg("--target")
        .arg(&restored)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());
    let restore_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(restore_json["data"]["inventory_matched"], true);

    // 2. Invalid profile name fails cleanly.
    let bad_out = temp_dir("profile-cli-bad");
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bad_out)
        .arg("--data-dir")
        .arg(&src)
        .args(["--profile", "../escape", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err_json["ok"], false);

    // 3. Missing profile fails cleanly.
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bad_out)
        .arg("--data-dir")
        .arg(&src)
        .args(["--profile", "missing-profile", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(err_json["ok"], false);

    // 4. `sup backup run --profile work --destination <backups> --force --json` succeeds.
    let out = Command::new(sup_bin())
        .args(["backup", "run", "--data-dir"])
        .arg(&src)
        .args(["--profile", "work", "--destination"])
        .arg(&backups)
        .args(["--force", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "profile backup run failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(run_json["ok"], true);
    assert_eq!(run_json["data"]["ran"], true);

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle);
    let _ = fs::remove_dir_all(&restored);
    let _ = fs::remove_dir_all(&backups);
    let _ = fs::remove_dir_all(&bad_out);
}
