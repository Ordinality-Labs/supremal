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
fn repository_policy_and_audit_cli_commands() {
    use forge_core::write_policy::{AuditOutcome, PolicyAuditEvent, WritePath};
    use forge_store::SqliteStore;

    let store =
        Store(std::env::temp_dir().join(format!("sup-repo-policy-cli-{}", std::process::id())));
    let run_text = |args: &[&str]| -> (bool, String, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .arg("repo")
            .args(args)
            .arg("--store")
            .arg(store.0.join("supremal.db"))
            .output()
            .unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };

    let (ok, repo) = store.run(&["create", "local/Alpha"]);
    assert!(ok, "{repo}");
    let repo_id = repo["id"].as_str().unwrap().to_string();

    // Private repo hidden from non-owner.
    assert!(
        !store
            .run(&["policy", "show", "local/Alpha", "--actor", "bob"])
            .0
    );

    // Show default policy (JSON and text).
    let (ok, policy) = store.run(&["policy", "show", "local/Alpha"]);
    assert!(ok, "{policy}");
    assert_eq!(policy["repo_id"], repo_id);
    assert_eq!(policy["scan_secrets_globally"], true);
    assert_eq!(policy["allow_owner_override"], false);
    assert_eq!(policy["rules"], json!([]));

    let (ok, stdout, _) = run_text(&["policy", "show", "local/Alpha"]);
    assert!(ok);
    assert!(stdout.contains("scan_secrets_globally=true"));
    assert!(stdout.contains("No ref protection rules."));

    // Set policy defaults.
    let (ok, updated) = store.run(&[
        "policy",
        "set",
        "local/Alpha",
        "--max-push-bytes",
        "1048576",
        "--max-blob-bytes",
        "2048",
        "--scan-secrets",
        "false",
        "--allow-owner-override",
        "true",
    ]);
    assert!(ok, "{updated}");
    assert_eq!(updated["default_max_push_bytes"], 1048576);
    assert_eq!(updated["default_max_blob_bytes"], 2048);
    assert_eq!(updated["scan_secrets_globally"], false);
    assert_eq!(updated["allow_owner_override"], true);

    // Add a ref protection rule.
    let (ok, added) = store.run(&[
        "policy",
        "rule",
        "add",
        "local/Alpha",
        "protect-main",
        "--pattern",
        "refs/heads/main",
        "--allow-direct-push",
        "false",
        "--allow-force-push",
        "false",
        "--allow-delete",
        "false",
        "--require-signature",
        "true",
        "--max-push-bytes",
        "524288",
        "--max-blob-bytes",
        "1024",
        "--scan-secrets",
        "true",
        "--priority",
        "10",
    ]);
    assert!(ok, "{added}");
    assert_eq!(added["name"], "protect-main");
    assert_eq!(added["require_signature"], true);
    assert_eq!(added["max_push_bytes"], 524288);

    // Duplicate rule fails.
    assert!(
        !store
            .run(&[
                "policy",
                "rule",
                "add",
                "local/Alpha",
                "protect-main",
                "--pattern",
                "refs/heads/main",
            ])
            .0
    );

    // Update rule.
    let (ok, modified) = store.run(&[
        "policy",
        "rule",
        "update",
        "local/Alpha",
        "protect-main",
        "--pattern",
        "refs/heads/release/*",
        "--priority",
        "20",
    ]);
    assert!(ok, "{modified}");
    assert_eq!(modified["pattern"], "refs/heads/release/*");
    assert_eq!(modified["priority"], 20);

    // Text output shows the rule.
    let (ok, stdout, _) = run_text(&["policy", "show", "local/Alpha"]);
    assert!(ok);
    assert!(stdout.contains("protect-main"));
    assert!(stdout.contains("refs/heads/release/*"));

    // Remove rule.
    let (ok, removed) = store.run(&["policy", "rule", "remove", "local/Alpha", "protect-main"]);
    assert!(ok, "{removed}");
    assert_eq!(removed["deleted"], true);
    assert_eq!(removed["name"], "protect-main");

    // Seed audit events and query with filters + pagination.
    let db = SqliteStore::open(store.0.join("supremal.db")).unwrap();
    for (idx, (outcome, write_path, ref_name, detail)) in [
        (
            AuditOutcome::Allowed,
            WritePath::GitPush,
            "refs/heads/main",
            "fast-forward ok",
        ),
        (
            AuditOutcome::Refused,
            WritePath::GitPush,
            "refs/heads/main",
            concat!(
                "blocked force push with ",
                "ghp_",
                "123456789012345678901234567890123456"
            ),
        ),
        (
            AuditOutcome::Overridden,
            WritePath::Api,
            "refs/heads/release/v1",
            "owner override",
        ),
    ]
    .into_iter()
    .enumerate()
    {
        db.record_policy_audit_event(
            &repo_id,
            &PolicyAuditEvent {
                write_path,
                actor: "local",
                ref_name,
                outcome,
                rule: "protect-main",
                detail,
            },
            1_700_000_000_000 + (idx as i64) * 1_000,
        )
        .unwrap();
    }

    let (ok, page1) = store.run(&["audit", "local/Alpha", "--limit", "2"]);
    assert!(ok, "{page1}");
    assert_eq!(page1["items"].as_array().unwrap().len(), 2);
    assert_eq!(page1["items"][0]["outcome"], "allowed");
    assert_eq!(page1["items"][1]["outcome"], "refused");
    let cursor = page1["next_cursor"].as_str().unwrap();

    let (ok, page2) = store.run(&["audit", "local/Alpha", "--limit", "2", "--cursor", cursor]);
    assert!(ok, "{page2}");
    assert_eq!(page2["items"].as_array().unwrap().len(), 1);
    assert_eq!(page2["items"][0]["outcome"], "overridden");
    assert!(page2["next_cursor"].is_null());

    let (ok, filtered) = store.run(&[
        "audit",
        "local/Alpha",
        "--outcome",
        "refused",
        "--write-path",
        "git_push",
        "--ref",
        "refs/heads/main",
    ]);
    assert!(ok, "{filtered}");
    assert_eq!(filtered["items"].as_array().unwrap().len(), 1);
    assert!(
        !filtered["items"][0]["detail"]
            .as_str()
            .unwrap()
            .contains(concat!("ghp_", "123456789012345678901234567890123456"))
    );

    let (ok, stdout, _) = run_text(&["audit", "local/Alpha", "--outcome", "overridden"]);
    assert!(ok);
    assert!(stdout.contains("overridden"));
    assert!(stdout.contains("refs/heads/release/v1"));
}
