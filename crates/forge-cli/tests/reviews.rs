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
fn cli_reviews_json_and_text_outputs_redact_secrets() {
    let token = concat!("ghp_", "cliReviewSecretToken0123456789");
    let root = std::env::temp_dir().join(format!("sup-cli-review-redact-{}", std::process::id()));
    let path = root.join("sup.db");
    let body = format!("please check token {token}");
    let (status, saved) = run(
        &path,
        &[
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
            &body,
        ],
    );
    assert_eq!(status, 0);
    assert!(!saved.to_string().contains(token), "{saved}");
    assert_eq!(saved["data"]["body"], "please check token [REDACTED]");

    let text_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["reviews", "draft", "list", "--store"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(text_out.status.success());
    let stdout = String::from_utf8(text_out.stdout).unwrap();
    assert!(!stdout.contains(token), "{stdout}");
    assert!(stdout.contains("please check token [REDACTED]"), "{stdout}");
    std::fs::remove_dir_all(root).unwrap();
}
