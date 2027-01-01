use std::process::Command;

use forge_store::SqliteStore;
use serde_json::Value;

fn sup_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sup")
}

#[test]
fn cli_notifications_lists_filters_unread_and_acknowledges() {
    let dir = std::env::temp_dir().join(format!("sup-cli-notif-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("supremal.db");

    let secret = concat!("ghp_", "1234567890abcdefghijklmnop1234567890");
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .record_notification_if_new(
            "github:github.com:42",
            "new_incident",
            "inc:77",
            &format!("Main broken by #77 with {secret}"),
            1_000,
        )
        .unwrap();
    store
        .record_notification_if_new(
            "github:github.com:42",
            "new_decision",
            "dec:88",
            "Decision needed on #88",
            2_000,
        )
        .unwrap();
    drop(store);

    let list = Command::new(sup_bin())
        .args(["notifications", "--db", db.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(
        list.status.success(),
        "{}",
        String::from_utf8_lossy(&list.stderr)
    );
    let stdout = String::from_utf8(list.stdout).unwrap();
    assert!(!stdout.contains("ghp_123456"));
    let parsed: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(parsed["command"], "notifications");
    assert_eq!(parsed["data"]["items"].as_array().unwrap().len(), 2);

    let ack = Command::new(sup_bin())
        .args([
            "notifications",
            "ack",
            "notif-1",
            "--db",
            db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        ack.status.success(),
        "{}",
        String::from_utf8_lossy(&ack.stderr)
    );
    let ack_parsed: Value = serde_json::from_str(&String::from_utf8(ack.stdout).unwrap()).unwrap();
    assert_eq!(ack_parsed["data"]["id"], "notif-1");
    assert_eq!(ack_parsed["data"]["unread"], false);

    let unread = Command::new(sup_bin())
        .args([
            "notifications",
            "--unread",
            "--db",
            db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(unread.status.success());
    let unread_parsed: Value =
        serde_json::from_str(&String::from_utf8(unread.stdout).unwrap()).unwrap();
    assert_eq!(unread_parsed["data"]["items"].as_array().unwrap().len(), 1);
    assert_eq!(unread_parsed["data"]["items"][0]["id"], "notif-2");

    std::fs::remove_dir_all(&dir).unwrap();
}
