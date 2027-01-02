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
fn reviews_and_drafts_omit_disconnected_accounts_and_restore_drafts_on_reconnect() {
    use forge_core::account::AccountId;
    use forge_core::action::ActionKind;
    use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
    use forge_core::review::{
        AllowedNow, FourFacts, HostSays, ProofVerifies, ReviewAccount, ReviewInboxItem,
        ReviewItemKind, ReviewTarget, SupremalSaw,
    };

    let root =
        std::env::temp_dir().join(format!("sup-cli-reviews-disconnect-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    let mut store = SqliteStore::open(&path).unwrap();

    let alice = AccountId::new("github", "github.com", "1").unwrap();
    let bob = AccountId::new("github", "github.com", "2").unwrap();
    store.activate_account(&alice).unwrap();
    store.activate_account(&bob).unwrap();
    for (cred_id, uid, login) in [("cred-alice", "1", "alice"), ("cred-bob", "2", "bob")] {
        store
            .save_credential_ref(&CredentialRef {
                id: cred_id.into(),
                provider: Provider::GitHub,
                instance: "github.com".into(),
                provider_user_id: uid.into(),
                login: login.into(),
                scopes: "repo".into(),
                store_backend: "os-keyring".into(),
                status: CredentialStatus::Active,
                expires_at_ms: None,
                created_at_ms: 1,
                updated_at_ms: 1,
            })
            .unwrap();
    }

    let make_item = |id: &str, account: &str| {
        let source = ReviewAccount {
            provider: "github".into(),
            instance: "github.com".into(),
            account: account.into(),
        };
        ReviewInboxItem {
            id: id.into(),
            kind: ReviewItemKind::ReviewRequest,
            target: ReviewTarget {
                source,
                repository: "owner/repo".into(),
                change: "42".into(),
            },
            title: format!("Review for {account}"),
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
            approvals: Vec::new(),
        }
    };
    store
        .replace_review_items(
            &ReviewAccount {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "alice".into(),
            },
            &[make_item("req-alice", "alice")],
        )
        .unwrap();
    store
        .replace_review_items(
            &ReviewAccount {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "bob".into(),
            },
            &[make_item("req-bob", "bob")],
        )
        .unwrap();
    drop(store);

    for (draft_id, account) in [("d-alice", "alice"), ("d-bob", "bob")] {
        let (status, _) = run(
            &path,
            &[
                "draft",
                "save",
                "--id",
                draft_id,
                "--provider",
                "github",
                "--instance",
                "github.com",
                "--account",
                account,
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
    }

    assert_eq!(
        run(&path, &[]).1["data"]["items"].as_array().unwrap().len(),
        2
    );
    assert_eq!(
        run(&path, &["draft", "list"]).1["data"]["items"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let mut store = SqliteStore::open(&path).unwrap();
    store.disconnect_account(&alice).unwrap();
    drop(store);

    let (status, inbox) = run(&path, &[]);
    assert_eq!(status, 0);
    let items = inbox["data"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["account"], "bob");

    let (status, drafts) = run(&path, &["draft", "list"]);
    assert_eq!(status, 0);
    let draft_items = drafts["data"]["items"].as_array().unwrap();
    assert_eq!(draft_items.len(), 1);
    assert_eq!(draft_items[0]["id"], "d-bob");

    let (status, check_alice) = run(
        &path,
        &["draft", "check", "--id", "d-alice", "--revision", "abc"],
    );
    assert_eq!(status, 1);
    assert_eq!(check_alice["ok"], false);

    let mut store = SqliteStore::open(&path).unwrap();
    store.activate_account(&alice).unwrap();
    drop(store);

    let (_, inbox_after) = run(&path, &[]);
    let items_after = inbox_after["data"]["items"].as_array().unwrap();
    assert_eq!(items_after.len(), 1);
    assert_eq!(items_after[0]["account"], "bob");

    let (_, drafts_after) = run(&path, &["draft", "list"]);
    assert_eq!(drafts_after["data"]["items"].as_array().unwrap().len(), 2);

    std::fs::remove_dir_all(root).unwrap();
}
