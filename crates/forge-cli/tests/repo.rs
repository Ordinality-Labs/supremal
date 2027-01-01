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
    let (private_ok, mut private_data) = store.run(&["show", "local/One", "--actor", "bob"]);
    let (missing_ok, mut missing_data) = store.run(&["show", "local/missing", "--actor", "bob"]);
    assert!(!private_ok);
    assert!(!missing_ok);
    assert!(private_data["observed_at_ms"].is_u64());
    assert!(missing_data["observed_at_ms"].is_u64());
    private_data
        .as_object_mut()
        .unwrap()
        .remove("observed_at_ms");
    missing_data
        .as_object_mut()
        .unwrap()
        .remove("observed_at_ms");
    assert_eq!(private_data, missing_data);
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
