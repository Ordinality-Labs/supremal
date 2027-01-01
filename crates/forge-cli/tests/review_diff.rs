use std::path::Path;
use std::process::Command;

use forge_core::diff::{CommentAnchor, CommentSide};
use forge_core::review::{ReviewAccount, ReviewTarget};
use forge_store::SqliteStore;
use serde_json::{Value, json};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.com")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn setup_rebased_repo(root: &Path) -> (String, String, String, String) {
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    std::fs::write(repo.join("app.txt"), "line1\nline2\nline3\nline4\n").unwrap();
    git(&repo, &["add", "app.txt"]);
    git(&repo, &["commit", "-m", "initial"]);
    let base1 = git(&repo, &["rev-parse", "HEAD"]);

    // Feature branch v1 (reviewed)
    git(&repo, &["checkout", "-b", "feature-v1"]);
    std::fs::write(
        repo.join("app.txt"),
        "line1\nline2\nfeature_a\nline3\nline4\n",
    )
    .unwrap();
    git(&repo, &["commit", "-am", "feature v1"]);
    let head1 = git(&repo, &["rev-parse", "HEAD"]);

    // Trunk advances with unrelated change at top
    git(&repo, &["checkout", "main"]);
    std::fs::write(
        repo.join("app.txt"),
        "trunk_top\nline1\nline2\nline3\nline4\n",
    )
    .unwrap();
    git(&repo, &["commit", "-am", "trunk advance"]);
    let base2 = git(&repo, &["rev-parse", "HEAD"]);

    // Feature branch v2 (rebased onto base2, adding feature_b after line3)
    git(&repo, &["checkout", "-b", "feature-v2"]);
    std::fs::write(
        repo.join("app.txt"),
        "trunk_top\nline1\nline2\nfeature_a\nline3\nfeature_b\nline4\n",
    )
    .unwrap();
    git(&repo, &["commit", "-am", "feature v2"]);
    let head2 = git(&repo, &["rev-parse", "HEAD"]);

    (base1, head1, base2, head2)
}

#[test]
fn diff_with_anchors_file_relocates_current_and_outdated_comments() {
    let root = std::env::temp_dir().join(format!("sup-cli-diff-anchors-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (base1, head1, base2, head2) = setup_rebased_repo(&root);
    let repo = root.join("repo");

    let anchors_path = root.join("anchors.json");
    let anchors = json!([
        {
            "id": "c-current",
            "author": "alice",
            "revision": head1,
            "path": "app.txt",
            "side": "new",
            "line": 3,
            "target_line": "feature_a",
            "context_before": ["line2"],
            "context_after": ["line3"],
            "body": "Keep feature_a clean"
        },
        {
            "id": "c-outdated",
            "author": "alice",
            "revision": head1,
            "path": "app.txt",
            "side": "new",
            "line": 99,
            "target_line": "deleted_line_that_does_not_exist",
            "context_before": ["missing_before"],
            "context_after": ["missing_after"],
            "body": "Old comment on removed line"
        }
    ]);
    std::fs::write(&anchors_path, serde_json::to_string(&anchors).unwrap()).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "diff",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base2,
            "--head",
            &head2,
            "--since-base",
            &base1,
            "--since-head",
            &head1,
            "--anchors",
            anchors_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sup diff failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["ok"], true);
    let data = &envelope["data"];
    assert_eq!(data["trunk_changes_removed"], true);
    let comments = data["comments"].as_array().unwrap();
    assert_eq!(comments.len(), 2);

    let current = comments.iter().find(|c| c["id"] == "c-current").unwrap();
    assert_eq!(current["placement"]["kind"], "current");
    assert_eq!(current["placement"]["line"], 4);

    let outdated = comments.iter().find(|c| c["id"] == "c-outdated").unwrap();
    assert_eq!(outdated["placement"]["kind"], "outdated");
    assert!(outdated["placement"]["reason"].is_string());

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn checkpoint_cli_and_diff_store_target_auto_resolve_since_last_review() {
    let root = std::env::temp_dir().join(format!("sup-cli-diff-checkpoint-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let (base1, head1, base2, head2) = setup_rebased_repo(&root);
    let repo = root.join("repo");
    let db = root.join("sup.db");

    // Save checkpoint via `sup reviews checkpoint save`
    let save_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reviews",
            "checkpoint",
            "save",
            "--store",
            db.to_str().unwrap(),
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
            "--base",
            &base1,
            "--head",
            &head1,
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        save_out.status.success(),
        "checkpoint save failed: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );
    let saved: Value = serde_json::from_slice(&save_out.stdout).unwrap();
    assert_eq!(saved["ok"], true);
    assert_eq!(saved["data"]["base_rev"], base1);
    assert_eq!(saved["data"]["head_rev"], head1);

    // Verify `sup reviews checkpoint get` and `list`
    let get_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reviews",
            "checkpoint",
            "get",
            "--store",
            db.to_str().unwrap(),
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
            "--json",
        ])
        .output()
        .unwrap();
    assert!(get_out.status.success());
    let got: Value = serde_json::from_slice(&get_out.stdout).unwrap();
    assert_eq!(got["data"]["head_rev"], head1);

    let list_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reviews",
            "checkpoint",
            "list",
            "--store",
            db.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let listed: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(listed["data"]["items"].as_array().unwrap().len(), 1);

    // Seed a stored comment anchor for the target
    let target = ReviewTarget {
        source: ReviewAccount {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "alice".into(),
        },
        repository: "owner/repo".into(),
        change: "42".into(),
    };
    let store = SqliteStore::open(&db).unwrap();
    store
        .save_review_comment_anchor(
            &target,
            &CommentAnchor {
                id: "stored-c1".into(),
                author: "alice".into(),
                revision: head1.clone(),
                path: "app.txt".into(),
                side: CommentSide::New,
                line: 3,
                target_line: "feature_a".into(),
                context_before: vec!["line2".into()],
                context_after: vec!["line3".into()],
                body: "Stored anchor comment".into(),
            },
        )
        .unwrap();
    drop(store);

    // Run `sup diff --store <db> --target github:github.com:alice:owner/repo:42` WITHOUT --since-base/--since-head
    let diff_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "diff",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            &base2,
            "--head",
            &head2,
            "--store",
            db.to_str().unwrap(),
            "--target",
            "github:github.com:alice:owner/repo:42",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        diff_out.status.success(),
        "sup diff with stored checkpoint failed: {}",
        String::from_utf8_lossy(&diff_out.stderr)
    );
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    assert_eq!(diff_json["ok"], true);
    assert_eq!(diff_json["data"]["compared_against_rev"], head1);
    assert_eq!(diff_json["data"]["trunk_changes_removed"], true);
    let comments = diff_json["data"]["comments"].as_array().unwrap();
    assert_eq!(comments.len(), 1);
    assert_eq!(comments[0]["id"], "stored-c1");
    assert_eq!(comments[0]["placement"]["kind"], "current");
    assert_eq!(comments[0]["placement"]["line"], 4);

    // Delete checkpoint via CLI
    let del_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "reviews",
            "checkpoint",
            "delete",
            "--store",
            db.to_str().unwrap(),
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
            "--json",
        ])
        .output()
        .unwrap();
    assert!(del_out.status.success());

    std::fs::remove_dir_all(&root).unwrap();
}
