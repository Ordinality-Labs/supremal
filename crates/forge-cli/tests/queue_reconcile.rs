use std::fs;
use std::process::Command;

use forge_core::action::ActionKind;
use forge_store::{GrantRecord, SqliteStore};
use serde_json::{Value, json};

fn sup() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sup"))
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("sup-cli-queue-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn suggest_order_surfaces_multi_lane_routing_and_disqualifies_failing_full_ci_gates() {
    let dir = temp_dir("suggest-lanes");
    let input = dir.join("rehearsal.json");
    fs::write(
        &input,
        json!({
            "changes": [
                {
                    "id": "pr-1",
                    "agent": "a",
                    "changed_lines": 20,
                    "queue_position": 1,
                    "changed_files": ["crates/pqvcs-kernel/src/lib.rs"],
                    "rehearsal": { "state": "rehearsed" }
                },
                {
                    "id": "pr-2",
                    "agent": "b",
                    "changed_lines": 15,
                    "queue_position": 2,
                    "changed_files": ["docs/guide.md"],
                    "rehearsal": { "state": "rehearsed" }
                },
                {
                    "id": "pr-3",
                    "agent": "c",
                    "changed_lines": 10,
                    "queue_position": 3,
                    "changed_files": ["docs/other.md"],
                    "failing_negative_checks": ["full-ci / check (linux)"],
                    "rehearsal": { "state": "rehearsed" }
                }
            ],
            "conflicts": []
        })
        .to_string(),
    )
    .unwrap();

    let out = sup()
        .args([
            "suggest",
            "order",
            "--input",
            input.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    let ordered = parsed["data"]["ordered"].as_array().unwrap();
    assert_eq!(ordered.len(), 2);
    let pr1 = ordered.iter().find(|r| r["id"] == "pr-1").unwrap();
    let pr2 = ordered.iter().find(|r| r["id"] == "pr-2").unwrap();
    assert_eq!(pr1["lane"], "core-solo");
    assert_eq!(pr2["lane"], "default");
    let disqualified = parsed["data"]["disqualified"].as_array().unwrap();
    assert_eq!(disqualified.len(), 1);
    assert_eq!(disqualified[0]["id"], "pr-3");
    assert_eq!(disqualified[0]["lane"], "default");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn queue_reconcile_cli_uses_sqlite_ownership_and_resolves_grants() {
    let dir = temp_dir("reconcile");
    let db = dir.join("forge.db");
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .record_trunk_fix_label("org/repo", 10, "sha10", 1_000)
        .unwrap();
    store
        .save_grant(&GrantRecord {
            id: "g-queue".to_owned(),
            actor: "forge".to_owned(),
            repository: "org/repo".to_owned(),
            max_class: "A1".to_owned(),
            kinds: format!(
                "{},{}",
                ActionKind::RemoveLabel.as_str(),
                ActionKind::RequeuePullRequest.as_str()
            ),
            expires_at_ms: 10_000_000,
            rate_limit_count: 10,
            rate_limit_window_ms: 3_600_000,
            issued_by: "alice".to_owned(),
            created_at_ms: 1,
        })
        .unwrap();
    drop(store);

    let input = dir.join("obs.json");
    fs::write(
        &input,
        json!({
            "repository": "org/repo",
            "actor": "forge",
            "now_ms": 700_000,
            "incident": "passing",
            "trunk_fix_candidates": [
                { "pull_request": 10, "head_sha": "sha10", "has_trunk_fix_label": true },
                { "pull_request": 11, "head_sha": "sha11", "has_trunk_fix_label": true }
            ],
            "dequeued_candidates": [
                {
                    "pull_request": 22,
                    "head_sha": "sha22",
                    "dequeued_at_ms": 1_000,
                    "unproven_stacked_batch": true
                }
            ]
        })
        .to_string(),
    )
    .unwrap();

    let out = sup()
        .args([
            "queue",
            "reconcile",
            "--input",
            input.to_str().unwrap(),
            "--store",
            db.to_str().unwrap(),
            "--grant",
            "g-queue",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    let outcomes = parsed["data"]["outcomes"].as_array().unwrap();
    assert_eq!(outcomes.len(), 2);
    assert_eq!(outcomes[0]["status"], "granted");
    assert_eq!(outcomes[0]["kind"], "remove_label");
    assert_eq!(outcomes[0]["pull_request"], 10);
    assert_eq!(outcomes[1]["status"], "granted");
    assert_eq!(outcomes[1]["kind"], "requeue_pull_request");
    assert_eq!(outcomes[1]["pull_request"], 22);
    assert_eq!(outcomes[1]["unproven_stacked_batch"], true);
    let _ = fs::remove_dir_all(&dir);
}
