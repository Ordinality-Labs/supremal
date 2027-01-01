use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use forge_core::action::ActorRole;
use forge_store::SqliteStore;
use forge_store::profile::Profile;
use serde_json::Value;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn temp_root(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sup-profile-{label}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn sup_cmd(data_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
    cmd.env("SUP_DATA_DIR", data_dir)
        .env_remove("SUP_STORE_PATH")
        .env_remove("SUP_PROFILE");
    cmd
}

fn http_get(addr: &str, path: &str, token: &str) -> (String, Value) {
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        conn,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let parsed: Value = serde_json::from_str(body).unwrap();
    (head.to_owned(), parsed)
}

#[test]
fn serve_profile_runs_isolated_instances_and_rejects_db_conflict() {
    let root = temp_root("serve");
    let work = Profile::new(&root, "work").unwrap();
    let personal = Profile::new(&root, "personal").unwrap();

    let mut work_store = SqliteStore::open(work.database()).unwrap();
    work_store
        .record_queue_pause("work-org/work-repo", "work incident", 100)
        .unwrap();
    drop(work_store);

    let mut personal_store = SqliteStore::open(personal.database()).unwrap();
    personal_store
        .record_queue_pause("personal-org/personal-repo", "personal incident", 100)
        .unwrap();
    drop(personal_store);

    // Reject conflicting --profile and --db flags.
    let conflict = sup_cmd(&root)
        .args([
            "serve",
            "--profile",
            "work",
            "--db",
            work.database().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(64));

    // Launch two concurrent profile-scoped serve processes.
    let spawn_serve = |name: &str| {
        let mut child = Process(
            sup_cmd(&root)
                .args([
                    "serve",
                    "--bind",
                    "127.0.0.1:0",
                    "--profile",
                    name,
                    "--json",
                ])
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let mut reader = BufReader::new(child.0.stdout.take().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let startup: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(startup["ok"], true);
        assert_eq!(startup["data"]["profile"], name);
        let addr = startup["data"]["address"].as_str().unwrap().to_owned();
        let token = startup["data"]["session_token"]
            .as_str()
            .unwrap()
            .to_owned();
        (child, addr, token)
    };

    let (_work_proc, work_addr, work_token) = spawn_serve("work");
    let (_personal_proc, personal_addr, personal_token) = spawn_serve("personal");

    let (work_head, work_doctor) = http_get(&work_addr, "/api/v1/doctor", &work_token);
    assert!(work_head.starts_with("HTTP/1.1 200 "));
    let work_str = work_doctor.to_string();
    assert!(work_str.contains("work-org/work-repo"));
    assert!(!work_str.contains("personal-org/personal-repo"));

    let (personal_head, personal_doctor) =
        http_get(&personal_addr, "/api/v1/doctor", &personal_token);
    assert!(personal_head.starts_with("HTTP/1.1 200 "));
    let personal_str = personal_doctor.to_string();
    assert!(personal_str.contains("personal-org/personal-repo"));
    assert!(!personal_str.contains("work-org/work-repo"));

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn mcp_and_claims_profile_scoping_isolate_claims_and_reject_store_conflict() {
    let root = temp_root("mcp-claims");

    // Reject conflicting --profile and --store.
    let conflict = sup_cmd(&root)
        .args([
            "claims",
            "--profile",
            "work",
            "--store",
            root.join("other.db").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(64));

    // Issue a delegation and create a claim in profile `work`.
    let delegate_out = sup_cmd(&root)
        .args([
            "delegate",
            "--profile",
            "work",
            "--human",
            "oncall",
            "--agent",
            "bot",
            "--scope",
            "incident",
            "--repository",
            "work/repo",
            "--target",
            "101",
            "--delegation-id",
            "d1",
            "--ttl-ms",
            "3600000",
            "--max-attempts",
            "3",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(delegate_out.status.success(), "{:?}", delegate_out);

    let claim_out = sup_cmd(&root)
        .args([
            "claim",
            "--profile",
            "work",
            "--actor",
            "bot",
            "--scope",
            "incident",
            "--repository",
            "work/repo",
            "--target",
            "101",
            "--delegation-id",
            "d1",
            "--ttl-ms",
            "300000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(claim_out.status.success(), "{:?}", claim_out);

    // Listing claims in `work` shows the claim; listing in `personal` shows none.
    let work_claims = sup_cmd(&root)
        .args(["claims", "--profile", "work", "--json"])
        .output()
        .unwrap();
    assert!(work_claims.status.success());
    let work_json: Value = serde_json::from_slice(&work_claims.stdout).unwrap();
    assert_eq!(work_json["data"]["claims"].as_array().unwrap().len(), 1);

    let personal_claims = sup_cmd(&root)
        .args(["claims", "--profile", "personal", "--json"])
        .output()
        .unwrap();
    assert!(personal_claims.status.success());
    let personal_json: Value = serde_json::from_slice(&personal_claims.stdout).unwrap();
    assert_eq!(personal_json["data"]["claims"].as_array().unwrap().len(), 0);

    // Run `sup mcp --profile work` and `sup mcp --profile personal` over stdio.
    let query_mcp = |profile: &str| {
        let mut child = sup_cmd(&root)
            .args(["mcp", "--profile", profile, "--actor", "bot"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let req = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"forge_claims","arguments":{}}}"#;
        writeln!(child.stdin.take().unwrap(), "{req}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let resp: Value = serde_json::from_slice(&out.stdout).unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let inner: Value = serde_json::from_str(text).unwrap();
        inner["data"]["claims"].as_array().unwrap().len()
    };

    assert_eq!(query_mcp("work"), 1);
    assert_eq!(query_mcp("personal"), 0);

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn ui_profile_serves_active_profile_and_rejects_store_conflict() {
    let root = temp_root("ui");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/ui-view.json");

    // Reject conflicting --profile and --store.
    let conflict = sup_cmd(&root)
        .args([
            "ui",
            "--profile",
            "work",
            "--store",
            root.join("other.db").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(64));

    // `--json` emits the view snapshot with `"profile": "work"`.
    let json_out = sup_cmd(&root)
        .args(["ui", "--profile", "work", "--input"])
        .arg(&fixture)
        .arg("--json")
        .output()
        .unwrap();
    assert!(json_out.status.success(), "{:?}", json_out);
    let json_val: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(json_val["data"]["profile"], "work");

    // Server mode serves `"profile": "work"` on landing, trunk, and views endpoints.
    let mut child = Process(
        sup_cmd(&root)
            .args(["ui", "--port", "0", "--profile", "work", "--input"])
            .arg(&fixture)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut reader = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let url = line
        .trim()
        .strip_prefix("Supremal is listening at ")
        .unwrap();
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    let after_scheme = url.strip_prefix("http://").unwrap();
    let (addr, rest) = after_scheme.split_once('/').unwrap();
    let token = rest
        .strip_prefix("?session=")
        .or_else(|| rest.strip_prefix("?token="))
        .or_else(|| rest.strip_prefix("#token="))
        .unwrap();

    for path in ["/api/v1/views/landing", "/api/v1/views/trunk", "/api/views"] {
        let (head, body) = http_get(addr, path, token);
        assert!(head.starts_with("HTTP/1.1 200 "), "{path}: {head}");
        assert_eq!(body["profile"], "work", "{path}");
    }

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn export_restore_and_backup_scope_to_profile_and_support_all_profiles() {
    let root = temp_root("export");
    let work = Profile::new(&root, "work").unwrap();
    let personal = Profile::new(&root, "personal").unwrap();

    let mut work_store = SqliteStore::open(work.database()).unwrap();
    work_store
        .record_queue_pause("work/repo", "work pause", 100)
        .unwrap();
    drop(work_store);

    let mut personal_store = SqliteStore::open(personal.database()).unwrap();
    personal_store
        .record_queue_pause("personal/repo", "personal pause", 100)
        .unwrap();
    drop(personal_store);

    // Reject conflicting flags.
    let conflict = sup_cmd(&root)
        .args([
            "export",
            "--output",
            root.join("bad").to_str().unwrap(),
            "--profile",
            "work",
            "--db",
            work.database().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(64));

    // Export single profile.
    let work_bundle = root.join("bundle-work");
    let out = sup_cmd(&root)
        .args(["export", "--profile", "work", "--output"])
        .arg(&work_bundle)
        .arg("--json")
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let exported: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(exported["data"]["profile"], "work");
    assert_eq!(exported["data"]["manifest"]["profile"], "work");

    // Restore into a new profile.
    let restore_out = sup_cmd(&root)
        .args(["restore", "--bundle"])
        .arg(&work_bundle)
        .args(["--profile", "work-copy", "--json"])
        .output()
        .unwrap();
    assert!(restore_out.status.success(), "{:?}", restore_out);
    let restored: Value = serde_json::from_slice(&restore_out.stdout).unwrap();
    assert_eq!(restored["data"]["profile"], "work-copy");
    let restored_profile = Profile::new(&root, "work-copy").unwrap();
    assert!(restored_profile.database().exists());

    // Export all profiles into isolated subdirectories.
    let all_dir = root.join("bundle-all");
    let all_out = sup_cmd(&root)
        .args(["export", "--all-profiles", "--output"])
        .arg(&all_dir)
        .arg("--json")
        .output()
        .unwrap();
    assert!(all_out.status.success(), "{:?}", all_out);
    let all_json: Value = serde_json::from_slice(&all_out.stdout).unwrap();
    assert_eq!(all_json["data"]["all_profiles"], true);
    let profiles = all_json["data"]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 3); // personal, work, work-copy
    assert!(all_dir.join("work/manifest.json").exists());
    assert!(all_dir.join("personal/manifest.json").exists());

    // Backup schedule & run scoped to profile `work`.
    let backup_dest = root.join("work-backups");
    let sched_out = sup_cmd(&root)
        .args([
            "backup",
            "schedule",
            "--profile",
            "work",
            "--interval",
            "1h",
            "--destination",
        ])
        .arg(&backup_dest)
        .arg("--json")
        .output()
        .unwrap();
    assert!(sched_out.status.success(), "{:?}", sched_out);
    assert!(work.directory().join("backup.json").exists());
    assert!(!personal.directory().join("backup.json").exists());

    let run_out = sup_cmd(&root)
        .args(["backup", "run", "--profile", "work", "--force", "--json"])
        .output()
        .unwrap();
    assert!(run_out.status.success(), "{:?}", run_out);
    let run_json: Value = serde_json::from_slice(&run_out.stdout).unwrap();
    assert_eq!(run_json["data"]["ran"], true);
    assert_eq!(run_json["data"]["profile"], "work");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn stop_halts_all_profiles_by_default_and_single_profile_when_flagged() {
    let root = temp_root("stop");
    let work = Profile::new(&root, "work").unwrap();
    let personal = Profile::new(&root, "personal").unwrap();

    let seed = |profile_name: &str, repo: &str, target: &str, delegation_id: &str| {
        let del = sup_cmd(&root)
            .args([
                "delegate",
                "--profile",
                profile_name,
                "--human",
                "oncall",
                "--agent",
                "bot",
                "--scope",
                "incident",
                "--repository",
                repo,
                "--target",
                target,
                "--delegation-id",
                delegation_id,
                "--ttl-ms",
                "3600000",
                "--max-attempts",
                "3",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(del.status.success(), "{:?}", del);
        let claim = sup_cmd(&root)
            .args([
                "claim",
                "--profile",
                profile_name,
                "--actor",
                "bot",
                "--scope",
                "incident",
                "--repository",
                repo,
                "--target",
                target,
                "--delegation-id",
                delegation_id,
                "--ttl-ms",
                "300000",
                "--json",
            ])
            .output()
            .unwrap();
        assert!(claim.status.success(), "{:?}", claim);
    };

    seed("work", "work/repo", "1", "d-work-1");
    seed("personal", "personal/repo", "2", "d-personal-1");

    // 1. Scoped `sup stop --profile work` stops ONLY `work`.
    let stop_work = sup_cmd(&root)
        .args(["stop", "--profile", "work", "--json"])
        .output()
        .unwrap();
    assert!(stop_work.status.success(), "{:?}", stop_work);
    let work_json: Value = serde_json::from_slice(&stop_work.stdout).unwrap();
    assert_eq!(work_json["data"]["stopped"], true);
    assert_eq!(work_json["data"]["profile"], "work");
    assert_eq!(work_json["data"]["revoked_claims"], 1);

    // Personal still has its active claim.
    let personal_claims = sup_cmd(&root)
        .args(["claims", "--profile", "personal", "--json"])
        .output()
        .unwrap();
    let personal_claims_json: Value = serde_json::from_slice(&personal_claims.stdout).unwrap();
    assert_eq!(
        personal_claims_json["data"]["claims"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // 2. Re-seed work (resume via store API first) and run one-command `sup stop` across ALL profiles.
    SqliteStore::resume_at_path(&work.database(), ActorRole::Human).unwrap();
    seed("work", "work/repo", "3", "d-work-2");

    let stop_all = sup_cmd(&root).args(["stop", "--json"]).output().unwrap();
    assert!(stop_all.status.success(), "{:?}", stop_all);
    let all_json: Value = serde_json::from_slice(&stop_all.stdout).unwrap();
    assert_eq!(all_json["data"]["stopped"], true);
    assert_eq!(all_json["data"]["revoked_claims"], 2);
    let profiles = all_json["data"]["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 2);
    assert!(
        profiles
            .iter()
            .any(|p| p["profile"] == "work" && p["revoked_claims"] == 1)
    );
    assert!(
        profiles
            .iter()
            .any(|p| p["profile"] == "personal" && p["revoked_claims"] == 1)
    );
    let _ = personal;

    // Both profiles now have 0 active claims.
    for name in ["work", "personal"] {
        let out = sup_cmd(&root)
            .args(["claims", "--profile", name, "--json"])
            .output()
            .unwrap();
        let val: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(val["data"]["claims"].as_array().unwrap().len(), 0, "{name}");
    }

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn reviews_and_budget_support_profile_scoping_and_reject_store_conflict() {
    let root = temp_root("ops");

    // Budget set in `work` is isolated from `personal`.
    let set_out = sup_cmd(&root)
        .args([
            "budget",
            "set",
            "--profile",
            "work",
            "--day",
            "daily",
            "--money",
            "10000000",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(set_out.status.success(), "{:?}", set_out);

    let work_list = sup_cmd(&root)
        .args(["budget", "list", "--profile", "work", "--json"])
        .output()
        .unwrap();
    assert!(work_list.status.success());
    let work_val: Value = serde_json::from_slice(&work_list.stdout).unwrap();
    assert_eq!(work_val["data"]["budgets"].as_array().unwrap().len(), 1);

    let personal_list = sup_cmd(&root)
        .args(["budget", "list", "--profile", "personal", "--json"])
        .output()
        .unwrap();
    assert!(personal_list.status.success());
    let personal_val: Value = serde_json::from_slice(&personal_list.stdout).unwrap();
    assert_eq!(personal_val["data"]["budgets"].as_array().unwrap().len(), 0);

    // Reject conflicting --profile and --store on budget and reviews.
    let budget_conflict = sup_cmd(&root)
        .args([
            "budget",
            "list",
            "--profile",
            "work",
            "--store",
            root.join("other.db").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(budget_conflict.status.code(), Some(64));

    let review_conflict = sup_cmd(&root)
        .args([
            "reviews",
            "--profile",
            "work",
            "--store",
            root.join("other.db").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(review_conflict.status.code(), Some(64));

    // Reviews with --profile works cleanly.
    let review_ok = sup_cmd(&root)
        .args(["reviews", "--profile", "work", "--json"])
        .output()
        .unwrap();
    assert!(review_ok.status.success(), "{:?}", review_ok);

    std::fs::remove_dir_all(root).unwrap();
}
