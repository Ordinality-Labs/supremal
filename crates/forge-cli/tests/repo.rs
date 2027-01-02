use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};

struct Store(PathBuf);

impl Store {
    fn run(&self, args: &[&str]) -> (bool, Value) {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .arg("repo")
            .args(args)
            .arg("--store")
            .arg(self.0.join("supremal.db"))
            .arg("--json")
            .output()
            .unwrap();
        let value: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{:?}", String::from_utf8_lossy(&output.stderr)));
        (output.status.success(), value["data"].clone())
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        if self.0.exists() {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
}

#[test]
fn repository_commands_share_lifecycle_output_and_limits() {
    let store = Store(std::env::temp_dir().join(format!("sup-repo-cli-{}", std::process::id())));
    assert_eq!(store.run(&["list"]), (true, json!([])));
    assert!(!store.0.exists());
    let (ok, repo) = store.run(&["create", "local/One", "--description", "Notes"]);
    assert!(ok, "{repo}");
    assert_eq!(repo["visibility"], "private");
    assert!(!store.run(&["create", "local/Two", "--max-repos", "1"]).0);
    assert!(
        !store
            .run(&["create", "local/Two", "--max-size-bytes", "0"])
            .0
    );
    assert_eq!(
        store.run(&["show", "local/One", "--actor", "bob"]),
        store.run(&["show", "local/missing", "--actor", "bob"])
    );
    assert!(store.run(&["rename", "local/One", "Two"]).0);
    assert_eq!(
        store.run(&["show", "local/One"]).1["redirected_from"],
        "One"
    );
    assert_eq!(store.run(&["archive", "local/Two"]).1["state"], "archived");
    assert_eq!(store.run(&["unarchive", "local/Two"]).1["state"], "active");
    assert_eq!(store.run(&["delete", "local/Two"]).1["state"], "deleted");
    assert_eq!(store.run(&["list"]), (true, json!([])));
    assert_eq!(
        store.run(&["list", "--include-deleted"]).1[0]["id"],
        repo["id"]
    );
    let (ok, restored) = store.run(&["restore", repo["id"].as_str().unwrap(), "--as", "Three"]);
    assert!(ok, "{restored}");
    assert_eq!(restored["name"], "Three");
    assert_eq!(restored["id"], repo["id"]);
    assert_eq!(restored["description"], "Notes");
    assert!(store.run(&["delete", "local/Three"]).0);
    assert!(store.run(&["restore", "local/Three"]).0);
}

#[test]
fn repo_import_switch_fork_and_maintenance_cli_commands() {
    let store =
        Store(std::env::temp_dir().join(format!("sup-repo-migrate-cli-{}", std::process::id())));
    assert!(store.run(&["create", "local/App"]).0);

    let report_path = store.0.join("report.json");
    std::fs::write(
        &report_path,
        json!({
            "source": "github",
            "read_only_source": true,
            "estimated_duration_secs": 20,
            "estimated_api_requests": 40,
            "api_budget_remaining": 400,
            "entries": [
                {
                    "kind": "commit",
                    "source_count": 10,
                    "exact_count": 10,
                    "changed_count": 0,
                    "dropped_count": 0
                }
            ],
            "approvals": [{"source_id": "rev-1", "author": "old-dev", "approved_at_ms": 1, "source_verdict_approved": true}]
        })
        .to_string(),
    )
    .unwrap();

    let (ok, imported) = store.run(&[
        "import",
        "local/App",
        "--report-file",
        report_path.to_str().unwrap(),
    ]);
    assert!(ok, "{imported}");
    assert_eq!(imported["approvals_authorizing"], false);

    let (ok, listed) = store.run(&["import", "local/App", "--list"]);
    assert!(ok, "{listed}");
    assert_eq!(listed["runs"].as_array().unwrap().len(), 1);

    // Reject non-read-only import.
    let (ok, _) = store.run(&[
        "import",
        "local/App",
        "--source",
        "gitlab",
        "--read-only",
        "false",
    ]);
    assert!(!ok);

    // Full authority switch lifecycle via CLI.
    let (ok, s1) = store.run(&[
        "switch",
        "local/App",
        "--step",
        "freeze_source",
        "--epoch",
        "1",
    ]);
    assert!(ok, "{s1}");
    assert_eq!(s1["epoch"], 2);

    // Stale epoch rejected.
    assert!(
        !store
            .run(&[
                "switch",
                "local/App",
                "--step",
                "final_sync_and_compare",
                "--epoch",
                "1",
                "--refs-matched",
            ])
            .0
    );

    assert!(
        store
            .run(&[
                "switch",
                "local/App",
                "--step",
                "final_sync_and_compare",
                "--epoch",
                "2",
                "--refs-matched",
            ])
            .0
    );
    assert!(
        store
            .run(&[
                "switch",
                "local/App",
                "--step",
                "switch",
                "--epoch",
                "2",
                "--refs-matched",
                "--approve",
            ])
            .0
    );
    assert!(
        store
            .run(&[
                "switch",
                "local/App",
                "--step",
                "mirror_back",
                "--epoch",
                "3"
            ])
            .0
    );
    let (ok, sealed) = store.run(&[
        "switch",
        "local/App",
        "--step",
        "seal",
        "--epoch",
        "3",
        "--approve",
    ]);
    assert!(ok, "{sealed}");
    assert_eq!(sealed["sealed"], true);
    assert!(
        !store
            .run(&[
                "switch",
                "local/App",
                "--rollback",
                "--epoch",
                "4",
                "--writes-carried-back",
                "--approve",
            ])
            .0
    );

    // Fork and maintenance dry-run.
    let (ok, forked) = store.run(&["fork", "local/App", "AppFork", "--opt-in-share"]);
    assert!(ok, "{forked}");
    assert_eq!(forked["shares_object_store"], true);

    let (ok, maint) = store.run(&[
        "maintenance",
        "local/App",
        "--dry-run",
        "--retention-days",
        "1",
    ]);
    assert!(ok, "{maint}");
    assert_eq!(maint["effective_retention_secs"], 14 * 24 * 60 * 60);
}
