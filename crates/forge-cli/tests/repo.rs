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
fn edit_and_member_subcommands_enforce_roles_and_update_settings() {
    let store =
        Store(std::env::temp_dir().join(format!("sup-repo-cli-members-{}", std::process::id())));
    let (ok, repo) = store.run(&[
        "create",
        "alice/Service",
        "--actor",
        "alice",
        "--description",
        "Initial",
    ]);
    assert!(ok, "{repo}");
    assert_eq!(repo["visibility"], "private");
    assert_eq!(repo["role"], "owner");

    // Edit description and visibility as owner
    let (ok, edited) = store.run(&[
        "edit",
        "alice/Service",
        "--actor",
        "alice",
        "--description",
        "Updated",
        "--public",
    ]);
    assert!(ok, "{edited}");
    assert_eq!(edited["description"], "Updated");
    assert_eq!(edited["visibility"], "public");

    let (ok, private) = store.run(&["edit", "alice/Service", "--actor", "alice", "--private"]);
    assert!(ok, "{private}");
    assert_eq!(private["visibility"], "private");

    // Add bob as reader and carol as maintainer
    let (ok, bob) = store.run(&[
        "member",
        "add",
        "alice/Service",
        "bob",
        "--role",
        "reader",
        "--actor",
        "alice",
    ]);
    assert!(ok, "{bob}");
    assert_eq!(bob["actor"], "bob");
    assert_eq!(bob["role"], "reader");

    let (ok, carol) = store.run(&[
        "member",
        "add",
        "alice/Service",
        "carol",
        "maintainer",
        "--actor",
        "alice",
    ]);
    assert!(ok, "{carol}");
    assert_eq!(carol["role"], "maintainer");

    let (ok, members) = store.run(&["member", "list", "alice/Service", "--actor", "bob"]);
    assert!(ok, "{members}");
    assert_eq!(members.as_array().unwrap().len(), 2);

    // Reader sees repo but cannot edit
    let (ok, shown) = store.run(&["show", "alice/Service", "--actor", "bob"]);
    assert!(ok, "{shown}");
    assert_eq!(shown["repo"]["role"], "reader");
    assert!(
        !store
            .run(&[
                "edit",
                "alice/Service",
                "--actor",
                "bob",
                "--description",
                "blocked",
            ])
            .0
    );

    // Maintainer can edit description and archive, but cannot change visibility
    let (ok, maintained) = store.run(&[
        "edit",
        "alice/Service",
        "--actor",
        "carol",
        "--description",
        "Maintained",
    ]);
    assert!(ok, "{maintained}");
    assert_eq!(maintained["description"], "Maintained");
    assert!(
        !store
            .run(&["edit", "alice/Service", "--actor", "carol", "--public"])
            .0
    );
    assert!(
        store
            .run(&["archive", "alice/Service", "--actor", "carol"])
            .0
    );

    // Remove bob revokes access
    let (ok, removed) = store.run(&[
        "member",
        "remove",
        "alice/Service",
        "bob",
        "--actor",
        "alice",
    ]);
    assert!(ok, "{removed}");
    assert_eq!(removed["removed"], true);
    assert!(!store.run(&["show", "alice/Service", "--actor", "bob"]).0);
}
