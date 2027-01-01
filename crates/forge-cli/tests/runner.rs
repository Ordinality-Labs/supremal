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
    let complete = run(&["result", "r", "job", "1", "passed", "result.txt"]);
    assert_eq!(complete["status"], "completed");
    assert!(complete["lease"].is_null());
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
    assert!(fixture.0.join(".supremal/supremal.db").exists());
}

#[test]
fn stop_revokes_runners_expires_leases_and_blocks_runner_mutations() {
    let fixture = Fixture::new();
    let run = |args: &[&str]| fixture.run(args, 0);

    for (id, trust, publishes) in [
        ("build", "untrusted", false),
        ("release", "protected", true),
    ] {
        run(&["register", id, trust, "linux", "x86_64"]);
        run(&["approve", id]);
        fixture.write_json(
            "trunk.json",
            json!({
                "id": id, "repository": "owner/repo", "publishes": publishes, "protected_approved": publishes,
                "policy": {
                    "checks": ["build"], "trust_class": trust,
                    "runner": {"platform": "linux", "arch": "x86_64"},
                    "budget": {"max_duration_secs": 60, "max_cost_micro_usd": 4}
                }
            }),
        );
        run(&["enqueue", "trunk.json"]);
        run(&["lease", id, "30000"]);
    }

    let stop_output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&fixture.0)
        .env("SUP_STORE_PATH", fixture.0.join("runner.db"))
        .args(["stop", "--json", "--reason", "emergency"])
        .output()
        .unwrap();
    assert!(stop_output.status.success(), "{stop_output:?}");
    let stop_json: Value = serde_json::from_slice(&stop_output.stdout).unwrap();
    assert_eq!(stop_json["data"]["stopped"], true);
    assert_eq!(stop_json["data"]["revoked_runners"], 2);
    assert_eq!(stop_json["data"]["expired_runner_leases"], 2);

    // Verify runner mutations fail closed after stop.
    for blocked in [
        &["register", "new", "untrusted", "linux", "x86_64"][..],
        &["approve", "build"][..],
        &["enqueue", "trunk.json"][..],
        &["lease", "build", "10000"][..],
        &["renew", "build", "build", "1", "10000"][..],
        &["log", "build", "build", "1", "stdout", "late"][..],
        &["result", "build", "build", "1", "passed"][..],
    ] {
        let data = fixture.run(blocked, 74);
        assert!(
            data["error"]
                .as_str()
                .unwrap()
                .contains("automation is stopped"),
            "{blocked:?}: {data}"
        );
    }

    // Read-only runner inspection still works and reflects revoked runners and expired leases.
    let runners = run(&["list"]);
    assert_eq!(runners[0]["status"], "revoked");
    assert_eq!(runners[1]["status"], "revoked");
    assert_eq!(run(&["status", "build"])["status"], "queued");
    assert_eq!(run(&["status", "release"])["status"], "uncertain");
}
