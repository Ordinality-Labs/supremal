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
fn repository_cli_enforces_stop_grants_and_action_log_attribution() {
    let store = Store(
        std::env::temp_dir().join(format!("sup-repo-cli-stop-grants-{}", std::process::id())),
    );
    let db = store.0.join("supremal.db");

    // Automated call without explicit --actor and --account is rejected at usage level.
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "repo",
            "create",
            "local/Auto",
            "--agent",
            "ci-bot",
            "--store",
        ])
        .arg(&db)
        .output()
        .unwrap();
    assert!(!output.status.success());

    // Automated call with explicit --actor and --account but no grant fails with grant_required.
    let (ok, err) = store.run(&[
        "create",
        "alice/Auto",
        "--actor",
        "alice",
        "--agent",
        "ci-bot",
        "--account",
        "github:github.com:42",
    ]);
    assert!(!ok);
    assert_eq!(err["code"], "grant_required");

    // Issue a matching grant and retry.
    let now = forge_server::claims::now_ms();
    forge_store::SqliteStore::open(&db)
        .unwrap()
        .save_grant(&forge_store::GrantRecord {
            id: "cli-grant".into(),
            actor: "ci-bot".into(),
            repository: "alice/Auto".into(),
            max_class: "A2".into(),
            kinds: "create_hosted_repo".into(),
            expires_at_ms: now + 60_000,
            rate_limit_count: 5,
            rate_limit_window_ms: 60_000,
            issued_by: "alice".into(),
            created_at_ms: now,
        })
        .unwrap();
    let (ok, repo) = store.run(&[
        "create",
        "alice/Auto",
        "--actor",
        "alice",
        "--agent",
        "ci-bot",
        "--account",
        "github:github.com:42",
        "--grant-id",
        "cli-grant",
    ]);
    assert!(ok, "{repo}");
    assert_eq!(repo["name"], "Auto");

    // Emergency stop blocks mutations with code=automation_stopped while reads still work.
    forge_store::SqliteStore::stop_at_path(&db, now + 10, "operator", "incident")
        .unwrap()
        .unwrap();
    let (ok, err) = store.run(&["archive", "alice/Auto", "--actor", "alice"]);
    assert!(!ok);
    assert_eq!(err["code"], "automation_stopped");
    let (ok, shown) = store.run(&["show", "alice/Auto", "--actor", "alice"]);
    assert!(ok, "{shown}");
    assert_eq!(shown["repo"]["state"], "active");

    let logs = forge_store::SqliteStore::open_readonly(&db)
        .unwrap()
        .list_all_action_log()
        .unwrap();
    assert_eq!(logs.len(), 3);
    assert_eq!(logs[0].entry.state, "refused");
    assert_eq!(logs[1].entry.state, "confirmed");
    assert_eq!(logs[1].entry.initiator, "alice");
    assert_eq!(logs[1].entry.agent.as_deref(), Some("ci-bot"));
    assert_eq!(logs[1].entry.executor, "sup repo");
    assert_eq!(logs[1].entry.account, "github:github.com:42");
    assert_eq!(logs[1].entry.grant_id.as_deref(), Some("cli-grant"));
    assert_eq!(logs[2].entry.state, "refused");
    assert_eq!(logs[2].entry.event_kind, "archive_hosted_repo");
}
