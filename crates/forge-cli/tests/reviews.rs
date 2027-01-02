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
fn review_sync_and_send_require_profile_and_support_preview_for_all_kinds() {
    let root =
        std::env::temp_dir().join(format!("sup-cli-review-sync-send-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    drop(SqliteStore::open(&path).unwrap());

    // 1. sync rejects non-profile store paths before contacting any host.
    let (status, err) = run(&path, &["sync", "--account", "github:github.com:42"]);
    assert_eq!(status, 74);
    assert_eq!(err["ok"], false);
    assert!(
        err["data"]["error"]
            .as_str()
            .unwrap()
            .contains("require --profile")
    );

    // 2. Save a draft and preview `sup reviews draft send`.
    let (status, _) = run(
        &path,
        &[
            "draft",
            "save",
            "--id",
            "d-send",
            "--provider",
            "github",
            "--instance",
            "github.com",
            "--account",
            "42",
            "--repository",
            "owner/repo",
            "--change",
            "7",
            "--revision",
            "sha-1",
            "--body",
            "looks good",
        ],
    );
    assert_eq!(status, 0);

    let (status, preview) = run(
        &path,
        &[
            "draft",
            "send",
            "--id",
            "d-send",
            "--actor",
            "alice",
            "--account",
            "github:github.com:42",
            "--idempotency-key",
            "key-1",
            "--preview",
        ],
    );
    assert_eq!(status, 0, "{preview}");
    assert_eq!(preview["command"], "reviews draft send");
    assert_eq!(preview["data"]["preview"], true);
    assert_eq!(preview["data"]["draft_id"], "d-send");
    assert_eq!(preview["data"]["kind"], "comment");
    assert_eq!(preview["data"]["expected_revision"], "sha-1");

    // Account mismatch is rejected even in preview mode.
    let (status, mismatch) = run(
        &path,
        &[
            "draft",
            "send",
            "--id",
            "d-send",
            "--actor",
            "alice",
            "--account",
            "github:github.com:99",
            "--idempotency-key",
            "key-1",
            "--preview",
        ],
    );
    assert_eq!(status, 1);
    assert_eq!(mismatch["ok"], false);

    // 3. Direct `sup reviews send --preview` works for all 5 ReviewAction kinds.
    for (kind, extra) in [
        ("comment", vec!["--body", "note"]),
        (
            "reply_review",
            vec!["--thread", "PRRT_1", "--body", "reply"],
        ),
        ("resolve_thread", vec!["--thread", "PRRT_1"]),
        ("approve_review", vec![]),
        ("request_changes", vec!["--body", "please fix"]),
    ] {
        let mut args = vec![
            "send",
            "--kind",
            kind,
            "--repository",
            "owner/repo",
            "--change",
            "7",
            "--revision",
            "sha-1",
            "--actor",
            "alice",
            "--account",
            "github:github.com:42",
            "--idempotency-key",
            "key-direct",
            "--preview",
        ];
        args.extend(extra);
        let (status, value) = run(&path, &args);
        assert_eq!(status, 0, "{kind}: {value}");
        assert_eq!(value["command"], "reviews send");
        assert_eq!(value["data"]["preview"], true);
        assert_eq!(value["data"]["kind"], kind);
    }

    // 4. Actual send without a profile database is refused before contacting any host.
    let (status, refused) = run(
        &path,
        &[
            "send",
            "--kind",
            "approve_review",
            "--repository",
            "owner/repo",
            "--change",
            "7",
            "--revision",
            "sha-1",
            "--actor",
            "alice",
            "--account",
            "github:github.com:42",
            "--idempotency-key",
            "key-no-profile",
        ],
    );
    assert_eq!(status, 74);
    assert_eq!(refused["ok"], false);

    std::fs::remove_dir_all(root).unwrap();
}
