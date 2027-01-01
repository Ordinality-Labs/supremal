use std::fs;
use std::path::PathBuf;
use std::process::Command;

use forge_store::roles::{FileStore, GitDataStore};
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
fn cli_export_compare_and_backup_exit_drill_workflow() {
    let src = temp_dir("drill-src");
    let bundle_a = temp_dir("drill-bundle-a");
    let restored = temp_dir("drill-restored");
    let bundle_b = temp_dir("drill-bundle-b");
    let bundle_diff = temp_dir("drill-bundle-diff");

    let db_path = src.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    let payload = r#"{"kind":"pr","number":7}"#;
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct-drill".into(),
            native_id: "obs-drill-1".into(),
            observed_at_ms: 1_700_000_000_000,
            occurred_at_ms: 1_700_000_000_000,
            payload_digest: sha256_hex(payload.as_bytes()),
            payload: payload.into(),
        })
        .unwrap();
    drop(store);

    let files = FilesystemFileStore::open(src.join("files")).unwrap();
    files.put_once(b"exit-drill artifact\n").unwrap();

    // Seed a bare Git repo with one commit on refs/heads/main.
    let git_dir = src.join("git");
    let git_store = forge_store::BareGitDataStore::open(&git_dir).unwrap();
    let blob_oid = git_store
        .write_object(forge_store::roles::GitObjectKind::Blob, b"drill readme\n")
        .unwrap();
    let mut tree_bytes = b"100644 README.md\0".to_vec();
    for chunk in blob_oid.as_bytes().as_chunks::<2>().0 {
        let hex = std::str::from_utf8(chunk).unwrap();
        tree_bytes.push(u8::from_str_radix(hex, 16).unwrap());
    }
    let tree_oid = git_store
        .write_object(forge_store::roles::GitObjectKind::Tree, &tree_bytes)
        .unwrap();
    let commit_body = format!(
        "tree {tree_oid}\nauthor Drill <drill@example.com> 1700000000 +0000\ncommitter Drill <drill@example.com> 1700000000 +0000\n\ndrill commit\n"
    );
    let commit_oid = git_store
        .write_object(
            forge_store::roles::GitObjectKind::Commit,
            commit_body.as_bytes(),
        )
        .unwrap();
    git_store
        .update_ref_if_expected("refs/heads/main", None, &commit_oid)
        .unwrap();

    // 1. Export -> restore -> re-export, then `sup export compare --json` succeeds (exit 0).
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle_a)
        .arg("--data-dir")
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(sup_bin())
        .args(["restore", "--bundle"])
        .arg(&bundle_a)
        .arg("--target")
        .arg(&restored)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle_b)
        .arg("--data-dir")
        .arg(&restored)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(sup_bin())
        .args(["export", "compare", "--left"])
        .arg(&bundle_a)
        .arg("--right")
        .arg(&bundle_b)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export compare failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let cmp_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(cmp_json["ok"], true);
    assert_eq!(cmp_json["command"], "export compare");
    assert_eq!(cmp_json["data"]["equivalent"], true);

    // 2. `sup backup exit-drill --data-dir <src> --json` succeeds and cleans up temp dir.
    let out = Command::new(sup_bin())
        .args(["backup", "exit-drill", "--data-dir"])
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "exit-drill failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let drill_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(drill_json["ok"], true);
    assert_eq!(drill_json["command"], "backup exit-drill");
    assert_eq!(drill_json["data"]["kept_temp"], false);
    assert!(drill_json["data"]["temp_dir"].is_null());
    let checks = drill_json["data"]["checks"].as_array().unwrap();
    for expected in [
        "export", "restore", "reexport", "compare", "doctor", "trunk", "next", "rehearse", "serve",
        "ui",
    ] {
        let check = checks
            .iter()
            .find(|c| c["name"] == expected)
            .unwrap_or_else(|| panic!("missing check '{expected}' in exit-drill output"));
        assert_eq!(check["ok"], true, "check '{expected}' failed: {check}");
    }

    // 3. `sup backup exit-drill --keep-temp --record-status --json` retains temp dir and updates backup.json.
    let out = Command::new(sup_bin())
        .args(["backup", "exit-drill", "--data-dir"])
        .arg(&src)
        .args(["--keep-temp", "--record-status", "--json"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let keep_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(keep_json["ok"], true);
    assert_eq!(keep_json["data"]["kept_temp"], true);
    let kept_path = PathBuf::from(keep_json["data"]["temp_dir"].as_str().unwrap());
    assert!(kept_path.is_dir());
    assert_eq!(
        keep_json["data"]["backup_state"]["last_tested_restore_ok"],
        true
    );
    let _ = fs::remove_dir_all(&kept_path);

    // 4. Mismatched bundles return exit code 1 with structured mismatch details.
    files.put_once(b"extra file causing mismatch\n").unwrap();
    let out = Command::new(sup_bin())
        .args(["export", "--output"])
        .arg(&bundle_diff)
        .arg("--data-dir")
        .arg(&src)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success());

    let out = Command::new(sup_bin())
        .args(["export", "compare", "--left"])
        .arg(&bundle_a)
        .arg("--right")
        .arg(&bundle_diff)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let diff_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(diff_json["ok"], false);
    assert_eq!(diff_json["data"]["equivalent"], false);
    assert!(
        !diff_json["data"]["report"]["mismatches"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // 5. Tampered bundle returns exit code 1 naming the damaged part.
    fs::write(
        bundle_diff.join("records/observations.jsonl"),
        b"tampered\n",
    )
    .unwrap();
    let out = Command::new(sup_bin())
        .args(["export", "compare", "--left"])
        .arg(&bundle_a)
        .arg("--right")
        .arg(&bundle_diff)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let tamper_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(tamper_json["ok"], false);
    assert!(
        tamper_json["data"]["error"]
            .as_str()
            .unwrap()
            .contains("records/observations.jsonl")
    );

    let _ = fs::remove_dir_all(&src);
    let _ = fs::remove_dir_all(&bundle_a);
    let _ = fs::remove_dir_all(&restored);
    let _ = fs::remove_dir_all(&bundle_b);
    let _ = fs::remove_dir_all(&bundle_diff);
}
