use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);

struct CheckoutSandbox {
    root: PathBuf,
    repo: PathBuf,
    home: PathBuf,
    xdg: PathBuf,
    local_app_data: PathBuf,
}

impl CheckoutSandbox {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "sup-storage-paths-{}-{label}-{id}",
            std::process::id()
        ));
        let repo = root.join("repo");
        let home = root.join("home");
        let xdg = root.join("xdg");
        let local_app_data = root.join("localappdata");
        fs::create_dir_all(&repo).unwrap();
        let init = Command::new("git")
            .current_dir(&repo)
            .args(["init", "-q"])
            .output()
            .unwrap();
        assert!(init.status.success(), "{init:?}");
        Self {
            root,
            repo,
            home,
            xdg,
            local_app_data,
        }
    }

    fn expected_os_data_dir(&self) -> PathBuf {
        if cfg!(target_os = "windows") {
            self.local_app_data.join("supremal")
        } else if cfg!(target_os = "macos") {
            self.home
                .join("Library")
                .join("Application Support")
                .join("supremal")
        } else {
            self.xdg.join("supremal")
        }
    }

    fn sup(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
        cmd.current_dir(&self.repo)
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUP_DATA_DIR")
            .env("HOME", &self.home)
            .env("XDG_DATA_HOME", &self.xdg)
            .env("LOCALAPPDATA", &self.local_app_data);
        cmd
    }

    fn assert_git_clean(&self) {
        let status = Command::new("git")
            .current_dir(&self.repo)
            .args(["status", "--porcelain=v1", "-uall"])
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
        assert!(
            status.stdout.is_empty(),
            "expected clean git working tree, got: {}",
            String::from_utf8_lossy(&status.stdout)
        );
        assert!(
            !self.repo.join(".supremal").exists(),
            "unexpected .supremal directory in git checkout"
        );
    }
}

impl Drop for CheckoutSandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn write_result_explain_input(path: &Path) {
    fs::write(
        path,
        serde_json::to_vec(&json!({
            "result": {
                "id": "run-1",
                "verdict": "pass",
                "tree": "tree-a",
                "base_commit": "base-1",
                "check_name": "lint",
                "workflow_digest": "wf-1",
                "environment": "linux",
                "reporter": "ci",
                "reporter_trusted": true
            },
            "candidate": {
                "tree": "tree-a",
                "base_commit": "base-1",
                "check_name": "lint",
                "workflow_digest": "wf-1",
                "environment": "linux",
                "reporter": "ci",
                "reporter_trusted": true
            }
        }))
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn readonly_commands_leave_clean_checkout_and_missing_store_untouched() {
    let sandbox = CheckoutSandbox::new("readonly-clean");
    let input = sandbox.root.join("explain.json");
    write_result_explain_input(&input);

    // sup claims
    let claims = sandbox.sup().args(["claims", "--json"]).output().unwrap();
    assert!(claims.status.success(), "{claims:?}");
    let claims_json: Value = serde_json::from_slice(&claims.stdout).unwrap();
    assert_eq!(claims_json["data"], json!({ "claims": [] }));

    // sup budget list
    let list = sandbox
        .sup()
        .args(["budget", "list", "--json"])
        .output()
        .unwrap();
    assert!(list.status.success(), "{list:?}");
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["data"], json!({ "budgets": [] }));

    // sup budget status (missing job)
    let status = sandbox
        .sup()
        .args(["budget", "status", "--id", "missing-job", "--json"])
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(1), "{status:?}");
    let status_json: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(
        status_json["data"]["error"]
            .as_str()
            .unwrap()
            .contains("unknown job ID")
    );

    // sup budget credit (read-only without --balance)
    let credit = sandbox
        .sup()
        .args([
            "budget",
            "credit",
            "--provider",
            "ci",
            "--account",
            "work",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(credit.status.success(), "{credit:?}");
    let credit_json: Value = serde_json::from_slice(&credit.stdout).unwrap();
    assert_eq!(credit_json["data"], json!({ "credit": null }));

    // sup auth status
    let auth = sandbox.sup().args(["auth", "status"]).output().unwrap();
    assert!(auth.status.success(), "{auth:?}");

    // sup stop (missing store fails without creating files)
    let stop = sandbox.sup().args(["stop", "--json"]).output().unwrap();
    assert_eq!(stop.status.code(), Some(1), "{stop:?}");

    // sup result explain
    let explain = sandbox
        .sup()
        .args(["result", "explain", "--input"])
        .arg(&input)
        .arg("--json")
        .output()
        .unwrap();
    assert!(explain.status.success(), "{explain:?}");

    // sup reviews (missing store fails read-only without creating files)
    let reviews = sandbox.sup().args(["reviews", "--json"]).output().unwrap();
    assert_eq!(reviews.status.code(), Some(74), "{reviews:?}");

    // sup doctor
    let doctor = sandbox.sup().args(["doctor", "--json"]).output().unwrap();
    assert!(doctor.status.success(), "{doctor:?}");

    sandbox.assert_git_clean();
    assert!(
        !sandbox.expected_os_data_dir().exists(),
        "read-only commands must not create the OS user data directory"
    );
}

#[test]
fn write_commands_use_os_user_data_dir_and_leave_checkout_byte_identical() {
    let sandbox = CheckoutSandbox::new("write-os-dir");
    let expected_dir = sandbox.expected_os_data_dir();
    let expected_db = expected_dir.join("supremal.db");

    // sup budget set writes into OS user data directory
    let set = sandbox
        .sup()
        .args([
            "budget", "set", "--day", "daily", "--money", "100", "--json",
        ])
        .output()
        .unwrap();
    assert!(set.status.success(), "{set:?}");
    assert!(expected_db.exists(), "expected db at {expected_db:?}");
    sandbox.assert_git_clean();

    // sup serve opens the OS user data directory store and leaves checkout clean
    let mut serve = sandbox
        .sup()
        .args(["serve", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(serve.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let started: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(started["ok"], true, "{line}");
    let _ = serve.kill();
    let _ = serve.wait();

    assert!(expected_db.exists());
    sandbox.assert_git_clean();
}

#[test]
fn sup_store_path_overrides_sqlite_location_consistently() {
    let sandbox = CheckoutSandbox::new("store-override");
    let custom_db = sandbox.root.join("custom").join("override.db");
    let input = sandbox.root.join("explain.json");
    write_result_explain_input(&input);

    // budget set writes to SUP_STORE_PATH
    let set = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["budget", "set", "--day", "daily", "--money", "50", "--json"])
        .output()
        .unwrap();
    assert!(set.status.success(), "{set:?}");
    assert!(custom_db.exists());

    // budget list reads from SUP_STORE_PATH
    let list = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["budget", "list", "--json"])
        .output()
        .unwrap();
    assert!(list.status.success(), "{list:?}");
    let list_json: Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_json["data"]["budgets"].as_array().unwrap().len(), 1);

    // claims reads from SUP_STORE_PATH
    let claims = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["claims", "--json"])
        .output()
        .unwrap();
    assert!(claims.status.success(), "{claims:?}");

    // reviews reads from SUP_STORE_PATH
    let reviews = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["reviews", "--json"])
        .output()
        .unwrap();
    assert!(reviews.status.success(), "{reviews:?}");

    // result explain reads from SUP_STORE_PATH
    let explain = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["result", "explain", "--input"])
        .arg(&input)
        .arg("--json")
        .output()
        .unwrap();
    assert!(explain.status.success(), "{explain:?}");

    // auth status reads from SUP_STORE_PATH
    let auth = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["auth", "status"])
        .output()
        .unwrap();
    assert!(auth.status.success(), "{auth:?}");

    // doctor reads queue pauses from SUP_STORE_PATH
    let mut store = forge_store::SqliteStore::open(&custom_db).unwrap();
    store
        .record_queue_pause("owner/repo", "incident", 100)
        .unwrap();
    drop(store);
    let doctor = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doctor.status.success(), "{doctor:?}");
    assert!(String::from_utf8_lossy(&doctor.stdout).contains("owner/repo"));

    // stop operates on SUP_STORE_PATH
    let stop = sandbox
        .sup()
        .env("SUP_STORE_PATH", &custom_db)
        .args(["stop", "--json"])
        .output()
        .unwrap();
    assert!(stop.status.success(), "{stop:?}");

    sandbox.assert_git_clean();
    assert!(!sandbox.expected_os_data_dir().exists());
}

#[test]
fn sup_data_dir_overrides_profile_doctor_and_default_sqlite_path() {
    let sandbox = CheckoutSandbox::new("data-dir-override");
    let data_dir = sandbox.root.join("dedicated-data");

    // profile gh-config uses SUP_DATA_DIR
    let gh_cfg = sandbox
        .sup()
        .env("SUP_DATA_DIR", &data_dir)
        .args(["profile", "work", "gh-config", "github:github.com:123"])
        .output()
        .unwrap();
    assert!(gh_cfg.status.success(), "{gh_cfg:?}");
    let gh_path = String::from_utf8_lossy(&gh_cfg.stdout);
    assert!(
        gh_path.trim().starts_with(&data_dir.display().to_string()),
        "expected profile path under {data_dir:?}, got: {gh_path}"
    );

    // default SQLite path uses SUP_DATA_DIR/supremal.db when SUP_STORE_PATH is unset
    let set = sandbox
        .sup()
        .env("SUP_DATA_DIR", &data_dir)
        .args(["budget", "set", "--day", "daily", "--money", "77", "--json"])
        .output()
        .unwrap();
    assert!(set.status.success(), "{set:?}");
    let db_path = data_dir.join("supremal.db");
    assert!(db_path.exists());

    // doctor reads queue pauses from SUP_DATA_DIR/supremal.db when SUP_STORE_PATH is unset
    let mut store = forge_store::SqliteStore::open(&db_path).unwrap();
    store
        .record_queue_pause("org/default-db", "incident", 100)
        .unwrap();
    drop(store);
    let doctor = sandbox
        .sup()
        .env("SUP_DATA_DIR", &data_dir)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(doctor.status.success(), "{doctor:?}");
    assert!(
        String::from_utf8_lossy(&doctor.stdout).contains("org/default-db"),
        "expected doctor to inspect default store pause warnings: {}",
        String::from_utf8_lossy(&doctor.stdout)
    );

    sandbox.assert_git_clean();
    assert!(!sandbox.expected_os_data_dir().exists());
}

#[test]
fn missing_home_and_overrides_returns_error_without_creating_cwd_store() {
    let sandbox = CheckoutSandbox::new("no-env-error");
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&sandbox.repo)
        .env_remove("SUP_STORE_PATH")
        .env_remove("SUP_DATA_DIR")
        .env_remove("XDG_DATA_HOME")
        .env_remove("HOME")
        .env_remove("LOCALAPPDATA")
        .args(["budget", "list", "--json"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "{out:?}");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("SUP_DATA_DIR"),
        "{body}"
    );
    sandbox.assert_git_clean();
}
