use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("sup-runner-cli-{}-{id}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn run(&self, args: &[&str], exit: i32) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&self.0)
            .args(["runner", args[0], "--store", "runner.db", "--json"])
            .args(&args[1..])
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(exit), "{stdout}\n{stderr}");
        let envelope: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(envelope["command"], "runner");
        assert_eq!(envelope["ok"], exit == 0);
        envelope["data"].clone()
    }

    fn write_json(&self, file: &str, value: Value) {
        fs::write(self.0.join(file), value.to_string()).unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn lifecycle_fork_policy_and_fenced_runner_commands() {
    let fixture = Fixture::new();
    let run = |args: &[&str]| fixture.run(args, 0);
    assert_eq!(run(&["list"]), json!([]));
    assert_eq!(run(&["status"]), json!([]));
    assert_eq!(run(&["status", "missing"]), Value::Null);
    assert_eq!(
        run(&["register", "r", "untrusted", "linux", "x86_64", "cargo"])["status"],
        "pending"
    );
    assert_eq!(run(&["list"])[0]["id"], "r");
    assert_eq!(
        fixture.run(&["lease", "r", "300000"], 1)["error"],
        "runner is not eligible"
    );
    assert_eq!(run(&["approve", "r"])["status"], "approved");
    assert_eq!(run(&["lease", "r", "300000"]), Value::Null);
    fixture.write_json(
        "trunk.json",
        json!({
            "id": "job", "repository": "owner/repo", "is_fork": true,
            "policy": {
                "checks": ["build"], "trust_class": "trusted", "secrets": ["build-token"],
                "runner": {"platform": "linux", "arch": "x86_64", "tools": ["cargo"]},
                "budget": {"max_duration_secs": 600, "max_cost_micro_usd": 4}
            }
        }),
    );
    fixture.write_json(
        "change.json",
        json!({
            "checks": ["skip"], "secrets": ["release-token"], "trust_class": "protected",
            "runner": {"platform": "macos", "arch": "aarch64"},
            "budget": {"max_duration_secs": 9999, "max_cost_micro_usd": 100}
        }),
    );
    let queued = run(&["enqueue", "trunk.json", "change.json"]);
    assert_eq!(queued["status"], "queued");
    let policy = &queued["policy"]["effective"];
    assert_eq!(policy["checks"], json!(["build"]));
    assert_eq!(policy["trust_class"], "untrusted");
    assert_eq!(policy["secrets"], json!([]));
    assert_eq!(policy["runner"]["platform"], "linux");
    assert_eq!(policy["budget"]["max_cost_micro_usd"], 4);
    assert_eq!(
        queued["policy"]["ignored_overrides"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    let claim = run(&["lease", "r", "300000"]);
    assert_eq!(claim["lease"]["fence"], 1);
    assert_eq!(claim["isolation"]["allow_secrets"], false);
    assert_eq!(run(&["drain", "r"])["status"], "draining");
    assert_eq!(run(&["renew", "r", "job", "1", "360000"])["fence"], 1);
    assert_eq!(
        fixture.run(&["renew", "r", "job", "0", "360000"], 1)["error"],
        "stale lease fence"
    );
    assert_eq!(
        fixture.run(&["log", "r", "job", "0", "stdout", "late"], 1)["error"],
        "stale lease fence"
    );
    assert_eq!(
        fixture.run(&["result", "r", "job", "0", "passed"], 1)["error"],
        "stale lease fence"
    );
    assert_eq!(
        run(&["log", "r", "job", "1", "stderr", "build output"])["logged"],
        true
    );
    fs::write(fixture.0.join("result.txt"), b"verified").unwrap();
    let complete = run(&[
        "result",
        "r",
        "job",
        "1",
        "passed",
        "--cost-micro-usd",
        "3",
        "--net-micro-usd",
        "2",
        "--log-url",
        "https://logs.example/job/1",
        "result.txt",
    ]);
    assert_eq!(complete["status"], "completed");
    assert!(complete["lease"].is_null());
    assert_eq!(complete["completed_runner_id"], "r");
    assert!(complete["enqueued_at_ms"].as_u64().is_some());
    assert!(complete["started_at_ms"].as_u64().is_some());
    assert!(complete["finished_at_ms"].as_u64().is_some());
    assert!(complete["wait_time_ms"].as_u64().is_some());
    assert!(complete["run_duration_ms"].as_u64().is_some());
    assert_eq!(complete["actual_cost_micro_usd"], 3);
    assert_eq!(complete["actual_net_micro_usd"], 2);
    assert_eq!(complete["result"]["log_url"], "https://logs.example/job/1");
    assert_eq!(
        complete["result"]["artifacts"][0]["sha256"],
        forge_store::sha256_hex(b"verified")
    );
    assert_eq!(run(&["status", "job"]), complete);
    assert_eq!(run(&["revoke", "r"])["status"], "revoked");
    assert_eq!(
        fixture.run(&["approve", "r"], 1)["error"],
        "invalid runner status transition"
    );
}

#[test]
fn status_expires_build_leases_and_marks_expired_publishes_uncertain() {
    let fixture = Fixture::new();
    let run = |args: &[&str]| fixture.run(args, 0);
    for (id, trust, publishes) in [
        ("build", "untrusted", false),
        ("release", "protected", true),
    ] {
        run(&["register", id, trust, "linux", "x86_64"]);
        run(&["approve", id]);
        fixture.write_json("trunk.json", json!({
            "id": id, "repository": "owner/repo", "publishes": publishes, "protected_approved": publishes,
            "policy": {
                "checks": ["build"], "trust_class": trust,
                "runner": {"platform": "linux", "arch": "x86_64"},
                "budget": {"max_duration_secs": 10, "max_cost_micro_usd": 4}
            }
        }));
        run(&["enqueue", "trunk.json"]);
        let mut store = forge_store::SqliteStore::open(fixture.0.join("runner.db")).unwrap();
        assert!(store.lease_runner_job(id, 1, 10).unwrap().is_some());
    }
    assert_eq!(run(&["status", "release"])["status"], "uncertain");
    assert_eq!(run(&["status", "build"])["status"], "queued");
    let mut store = forge_store::SqliteStore::open(fixture.0.join("runner.db")).unwrap();
    assert!(store.lease_runner_job("build", 12, 10).unwrap().is_some());
    drop(store);
    let all = run(&["status"]);
    assert_eq!(all[0]["status"], "queued");
    assert_eq!(all[0]["current_fence"], 2);
    assert_eq!(all[1]["status"], "uncertain");
}

#[test]
fn invalid_usage_and_missing_trunk_input_have_structured_errors() {
    let fixture = Fixture::new();
    assert_eq!(
        fixture.run(&["enqueue", "missing.json"], 64)["error"],
        "could not read runner JSON input"
    );
    assert!(
        fixture.run(&["lease", "r", "0"], 64)["error"]
            .as_str()
            .unwrap()
            .starts_with("Usage: sup runner")
    );
    let default = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&fixture.0)
        .args(["runner", "list", "--json"])
        .output()
        .unwrap();
    assert!(default.status.success());
    let default_envelope: Value = serde_json::from_slice(&default.stdout).unwrap();
    assert_eq!(default_envelope["data"], json!([]));
    assert!(!fixture.0.join(".supremal/supremal.db").exists());
}

#[test]
fn runner_list_reads_missing_readonly_and_writer_locked_databases() {
    let fixture = Fixture::new();
    let db = fixture.0.join("runner.db");

    assert_eq!(fixture.run(&["list"], 0), json!([]));
    assert!(!db.exists());

    fixture.run(
        &["register", "r1", "untrusted", "linux", "x86_64", "cargo"],
        0,
    );

    let writer = forge_store::SqliteStore::open(&db).unwrap();
    assert_eq!(fixture.run(&["list"], 0)[0]["id"], "r1");
    drop(writer);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&db, fs::Permissions::from_mode(0o444)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(&db).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(&db, perms).unwrap();
    }
    assert_eq!(fixture.run(&["list"], 0)[0]["id"], "r1");
    for suffix in ["", "-wal", "-shm"] {
        let mut candidate = db.as_os_str().to_os_string();
        candidate.push(suffix);
        let candidate = PathBuf::from(candidate);
        if candidate.exists() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o600)).unwrap();
            }
            #[cfg(not(unix))]
            {
                let mut perms = fs::metadata(&candidate).unwrap().permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                fs::set_permissions(&candidate, perms).unwrap();
            }
        }
    }
}
