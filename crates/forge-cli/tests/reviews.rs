use std::path::Path;
use std::process::Command;

use forge_store::SqliteStore;
use serde_json::{Value, json};

fn run(path: &Path, args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("reviews")
        .args(args)
        .arg("--store")
        .arg(path)
        .arg("--json")
        .output()
        .unwrap();
    let value: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "ordinality.forge.v1");
    (output.status.code().unwrap(), value)
}

#[test]
fn inbox_and_drafts_use_the_cli_envelope_and_report_a_stale_revision() {
    let root = std::env::temp_dir().join(format!("sup-cli-reviews-{}", std::process::id()));
    let path = root.join("sup.db");
    drop(SqliteStore::open(&path).unwrap());
    assert_eq!(
        run(&path, &[]),
        (
            0,
            json!({
                "schema": "ordinality.forge.v1", "command": "reviews", "ok": true, "data": {"items": []}
            })
        )
    );
    assert_eq!(run(&path, &["draft", "save"]).0, 64);
    let (status, saved) = run(
        &path,
        &[
            "draft",
            "save",
            "--id",
            "d1",
            "--provider",
            "github",
            "--instance",
            "github.com",
            "--account",
            "alice",
            "--repository",
            "owner/repo",
            "--change",
            "42",
            "--revision",
            "abc",
            "--body",
            "local draft",
        ],
    );
    assert_eq!(status, 0);
    assert_eq!(
        run(&path, &["draft", "list"]).1["data"]["items"],
        json!([saved["data"]])
    );
    let check = |revision| {
        run(
            &path,
            &["draft", "check", "--id", "d1", "--revision", revision],
        )
    };
    assert_eq!(check("abc").1["data"]["status"], "current");
    let (status, stale) = check("def");
    assert_eq!(status, 1);
    assert_eq!(stale["ok"], false);
    assert_eq!(stale["data"]["status"], "stale");
    assert_eq!(run(&path, &["draft", "delete", "--id", "d1"]).0, 0);
    assert_eq!(run(&path, &["draft", "list"]).1["data"]["items"], json!([]));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn draft_save_preserves_a_body_starting_with_dashes() {
    let root = std::env::temp_dir().join(format!("sup-cli-review-dashes-{}", std::process::id()));
    let path = root.join("sup.db");
    for body in ["---\nhello", "--version", "--json"] {
        let (status, saved) = run(
            &path,
            &[
                "draft",
                "save",
                "--id",
                "d1",
                "--provider",
                "github",
                "--instance",
                "github.com",
                "--account",
                "alice",
                "--repository",
                "owner/repo",
                "--change",
                "42",
                "--revision",
                "abc",
                "--body",
                body,
            ],
        );
        assert_eq!(status, 0);
        assert_eq!(saved["data"]["body"], body);
        assert_eq!(
            run(&path, &["draft", "list"]).1["data"]["items"][0]["body"],
            body
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn review_cli_redacts_tokens_in_save_list_and_inbox_outputs() {
    use forge_core::action::ActionKind;
    use forge_core::review::{
        AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem,
        ReviewItemKind, ReviewTarget, SupremalSaw,
    };

    let root = std::env::temp_dir().join(format!("sup-cli-review-redact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    let draft_token = format!("{}{}{}", "gh", "p_", "CliDraftCanary0123456789AbCdEfGh");
    let item_token = format!("{}{}{}", "gh", "p_", "CliInboxCanary0123456789AbCdEfGh");

    let mut store = SqliteStore::open(&path).unwrap();
    let target = ReviewTarget {
        source: ReviewAccount {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "alice".into(),
        },
        repository: "owner/repo".into(),
        change: "42".into(),
    };
    store
        .replace_review_items(
            &target.source,
            &[ReviewInboxItem {
                id: "pr-42".into(),
                target: target.clone(),
                title: format!("Review item {item_token}"),
                kind: ReviewItemKind::ReviewRequest,
                facts: FourFacts {
                    host_says: HostSays {
                        approval_state: Some("review_required".into()),
                        approval_rules: None,
                    },
                    supremal_saw: SupremalSaw {
                        revision: "abc".into(),
                        trunk: None,
                        rehearsal: None,
                        observed_at_ms: 10,
                    },
                    proof_verifies: ProofVerifies::NotRequired,
                    allowed_now: AllowedNow {
                        actions: vec![ActionKind::Comment],
                    },
                },
                approvals: vec![],
            }],
        )
        .unwrap();
    drop(store);

    let draft_body = format!("Authorization: Bearer {draft_token}");
    let save_args = [
        "draft",
        "save",
        "--id",
        "d-redact",
        "--provider",
        "github",
        "--instance",
        "github.com",
        "--account",
        "alice",
        "--repository",
        "owner/repo",
        "--change",
        "42",
        "--revision",
        "abc",
        "--body",
        draft_body.as_str(),
    ];

    let (status, saved_json) = run(&path, &save_args);
    assert_eq!(status, 0);
    let saved_text = saved_json.to_string();
    assert!(!saved_text.contains(&draft_token));
    assert!(
        saved_json["data"]["body"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );

    let human_save = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("reviews")
        .args(save_args)
        .arg("--store")
        .arg(&path)
        .output()
        .unwrap();
    assert_eq!(human_save.status.code(), Some(0));
    let human_stdout = String::from_utf8(human_save.stdout).unwrap();
    assert!(!human_stdout.contains(&draft_token));
    assert!(human_stdout.contains("[REDACTED]"));

    let (list_status, listed) = run(&path, &["draft", "list"]);
    assert_eq!(list_status, 0);
    let listed_text = listed.to_string();
    assert!(!listed_text.contains(&draft_token));
    assert!(
        listed["data"]["items"][0]["body"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );

    let (inbox_status, inbox) = run(&path, &[]);
    assert_eq!(inbox_status, 0);
    let inbox_text = inbox.to_string();
    assert!(!inbox_text.contains(&item_token));
    assert!(
        inbox["data"]["items"][0]["title"]
            .as_str()
            .unwrap()
            .contains("[REDACTED]")
    );

    std::fs::remove_dir_all(root).unwrap();
}
