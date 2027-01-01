use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use forge_core::action::ActionKind;
use forge_core::review::{
    AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem, ReviewItemKind,
    ReviewTarget, SupremalSaw,
};
use forge_store::roles::RecordsStore;
use forge_store::{DerivedRecord, RecordKind, SqliteStore};
use serde_json::{Value, json};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_path(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "supremal-cli-stacks-{name}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&path);
    let _ = fs::remove_file(&path);
    path
}

fn sup(args: &[&str]) -> (i32, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let value: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout from sup {:?} (exit {code}): {err}\nstdout: {stdout}\nstderr: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, value)
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sup_stacks_reconstructs_local_git_stack_passively() {
    let dir = temp_path("git-repo");
    fs::create_dir_all(&dir).unwrap();
    git(&dir, &["init", "-b", "main"]);
    git(&dir, &["config", "user.name", "Test"]);
    git(&dir, &["config", "user.email", "test@example.com"]);
    fs::write(dir.join("base.txt"), "v0\n").unwrap();
    git(&dir, &["add", "base.txt"]);
    git(&dir, &["commit", "-m", "base"]);

    git(&dir, &["checkout", "-b", "stack-1"]);
    fs::write(dir.join("a.txt"), "a\n").unwrap();
    git(&dir, &["add", "a.txt"]);
    git(&dir, &["commit", "-m", "step 1"]);

    git(&dir, &["checkout", "-b", "stack-2"]);
    fs::write(dir.join("b.txt"), "b\n").unwrap();
    git(&dir, &["add", "b.txt"]);
    git(&dir, &["commit", "-m", "step 2"]);

    git(&dir, &["checkout", "main"]);

    let (code, body) = sup(&[
        "stacks",
        "--repo",
        dir.to_str().unwrap(),
        "--trunk",
        "main",
        "--json",
    ]);
    assert_eq!(code, 0);
    assert_eq!(body["command"], "stacks");
    assert_eq!(body["ok"], true);
    let stacks = body["data"]["stacks"].as_array().unwrap();
    assert_eq!(stacks.len(), 1);
    assert_eq!(stacks[0]["members"], json!(["stack-1", "stack-2"]));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sup_stacks_and_reviews_group_stored_stacks_bottom_to_top() {
    let db = temp_path("store.db");
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Stack,
            id: "stack:pr-1".into(),
            source_seq: 1,
            payload: json!({
                "id": "stack:pr-1",
                "root_id": "pr-1",
                "base_ref": "main",
                "members": ["pr-1", "pr-2"],
                "nodes": [
                    { "id": "pr-1", "parent_id": null, "children": ["pr-2"], "depth": 0, "position": 0 },
                    { "id": "pr-2", "parent_id": "pr-1", "children": [], "depth": 1, "position": 1 }
                ]
            })
            .to_string(),
        })
        .unwrap();

    let source = ReviewAccount {
        provider: "github".into(),
        instance: "github.com".into(),
        account: "alice".into(),
    };
    let mk_review = |change: &str, id: &str| ReviewInboxItem {
        id: id.into(),
        kind: ReviewItemKind::ReviewRequest,
        target: ReviewTarget {
            source: source.clone(),
            repository: "org/repo".into(),
            change: change.into(),
        },
        title: format!("Review {change}"),
        facts: FourFacts {
            host_says: HostSays {
                approval_state: Some("review_required".into()),
                approval_rules: None,
            },
            supremal_saw: SupremalSaw {
                revision: format!("sha-{change}"),
                trunk: None,
                rehearsal: None,
                observed_at_ms: 42,
            },
            proof_verifies: ProofVerifies::NotRequired,
            allowed_now: AllowedNow {
                actions: vec![ActionKind::Comment],
            },
        },
        approvals: vec![],
    };
    store
        .replace_review_items(&source, &[mk_review("pr-2", "r2"), mk_review("pr-1", "r1")])
        .unwrap();
    drop(store);

    let (code, stacks_out) = sup(&["stacks", "--store", db.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0);
    assert_eq!(stacks_out["data"]["stacks"][0]["id"], "stack:pr-1");

    let (code, reviews_out) = sup(&["reviews", "--store", db.to_str().unwrap(), "--json"]);
    assert_eq!(code, 0);
    let grouped = reviews_out["data"]["stacks"].as_array().unwrap();
    assert_eq!(grouped.len(), 1);
    assert_eq!(grouped[0]["stack_id"], "stack:pr-1");
    assert_eq!(grouped[0]["items"][0]["change"], "pr-1");
    assert_eq!(grouped[0]["items"][1]["change"], "pr-2");

    let _ = fs::remove_file(&db);
}

#[test]
fn sup_suggest_order_respects_parent_id_topological_order() {
    let input = temp_path("suggest.json");
    fs::write(
        &input,
        json!({
            "changes": [
                {
                    "id": "pr-child",
                    "agent": null,
                    "changed_lines": 10,
                    "queue_position": 0,
                    "parent_id": "pr-parent",
                    "rehearsal": { "state": "rehearsed" }
                },
                {
                    "id": "pr-parent",
                    "agent": null,
                    "changed_lines": 10,
                    "queue_position": 1,
                    "parent_id": null,
                    "rehearsal": { "state": "rehearsed" }
                }
            ],
            "conflicts": []
        })
        .to_string(),
    )
    .unwrap();

    let (code, body) = sup(&[
        "suggest",
        "order",
        "--input",
        input.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code, 0);
    let ordered: Vec<&str> = body["data"]["ordered"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ordered, ["pr-parent", "pr-child"]);

    let _ = fs::remove_file(&input);
}
