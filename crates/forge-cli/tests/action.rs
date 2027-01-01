use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use forge_store::{GrantRecord, SqliteStore};
use serde_json::Value;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TempStore {
    dir: PathBuf,
    db: PathBuf,
}

impl TempStore {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "sup-action-cli-{label}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("supremal.db");
        Self { dir, db }
    }

    fn seed_grant(&self, grant_id: &str, actor: &str, kinds: &str, expires_at_ms: i64) {
        let mut store = SqliteStore::open(&self.db).unwrap();
        store
            .save_grant(&GrantRecord {
                id: grant_id.to_owned(),
                actor: actor.to_owned(),
                repository: "org/repo".to_owned(),
                max_class: "A3".to_owned(),
                kinds: kinds.to_owned(),
                expires_at_ms,
                rate_limit_count: 10,
                rate_limit_window_ms: 60_000,
                issued_by: "operator".to_owned(),
                created_at_ms: 1_000,
            })
            .unwrap();
    }

    fn db_str(&self) -> &str {
        self.db.to_str().unwrap()
    }
}

impl Drop for TempStore {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn run_sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

fn parse_json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn preview_a3(db: &Path, id: &str, json: bool) -> Output {
    let mut args = vec![
        "action",
        "preview",
        "--store",
        db.to_str().unwrap(),
        "--id",
        id,
        "--kind",
        "merge",
        "--repository",
        "org/repo",
        "--subject",
        "pull/27",
        "--expected-revision",
        "rev-1",
        "--effect",
        "merge pull/27 into main",
        "--cost",
        "irreversible",
        "--account",
        "github-login",
        "--initiator",
        "operator",
        "--grant-id",
        "grant-1",
        "--now-ms",
        "1000",
    ];
    if json {
        args.push("--json");
    }
    run_sup(&args)
}

#[test]
fn cli_action_preview_approve_and_send_json_and_human_output() {
    let store = TempStore::new("lifecycle");
    store.seed_grant("grant-1", "operator", "merge", 10_000);

    // 1. JSON flow: preview -> approve -> send.
    let preview_out = preview_a3(&store.db, "merge-json", true);
    assert!(preview_out.status.success());
    let preview_json = parse_json(&preview_out);
    assert_eq!(preview_json["command"], "action preview");
    assert_eq!(preview_json["ok"], true);
    assert_eq!(preview_json["data"]["state"], "previewed");
    let digest = preview_json["data"]["preview_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(digest.len(), 64);

    let approve_out = run_sup(&[
        "action",
        "approve",
        "--store",
        store.db_str(),
        "--id",
        "merge-json",
        "--approver",
        "alice",
        "--expires-at-ms",
        "5000",
        "--preview-digest",
        &digest,
        "--now-ms",
        "1500",
        "--json",
    ]);
    assert!(approve_out.status.success());
    let approve_json = parse_json(&approve_out);
    assert_eq!(approve_json["command"], "action approve");
    assert_eq!(approve_json["ok"], true);
    assert_eq!(approve_json["data"]["state"], "approved");
    assert_eq!(approve_json["data"]["approval"]["approver"], "alice");
    assert_eq!(approve_json["data"]["approval"]["role"], "human");
    assert_eq!(approve_json["data"]["approval"]["expires_at_ms"], 5000);

    let send_out = run_sup(&[
        "action",
        "send",
        "--store",
        store.db_str(),
        "--id",
        "merge-json",
        "--current-revision",
        "rev-1",
        "--now-ms",
        "2000",
        "--json",
    ]);
    assert!(send_out.status.success());
    let send_json = parse_json(&send_out);
    assert_eq!(send_json["command"], "action send");
    assert_eq!(send_json["ok"], true);
    assert_eq!(send_json["data"]["state"], "confirmed");

    // 2. Human-readable flow: preview -> approve -> send.
    let preview_human = preview_a3(&store.db, "merge-human", false);
    assert!(preview_human.status.success());
    let preview_text = String::from_utf8_lossy(&preview_human.stdout);
    assert!(preview_text.contains("Action: merge-human (A3)"));
    assert!(preview_text.contains("State: previewed"));
    assert!(preview_text.contains("Preview digest:"));

    let approve_human = run_sup(&[
        "action",
        "approve",
        "--store",
        store.db_str(),
        "--id",
        "merge-human",
        "--approver",
        "alice",
        "--ttl-ms",
        "3000",
        "--now-ms",
        "1500",
    ]);
    assert!(approve_human.status.success());
    let approve_text = String::from_utf8_lossy(&approve_human.stdout);
    assert!(approve_text.contains("State: approved"));
    assert!(approve_text.contains("Approval: alice (human) expires_at_ms=4500"));

    let send_human = run_sup(&[
        "action",
        "send",
        "--store",
        store.db_str(),
        "--id",
        "merge-human",
        "--current-revision",
        "rev-1",
        "--now-ms",
        "2000",
    ]);
    assert!(send_human.status.success());
    let send_text = String::from_utf8_lossy(&send_human.stdout);
    assert!(send_text.contains("State: confirmed"));
}

#[test]
fn cli_action_approve_refuses_agent_or_expired_and_send_supersedes_expired() {
    let store = TempStore::new("guardrails");
    store.seed_grant("grant-1", "operator", "merge", 10_000);

    // Agent role refused on approve.
    assert!(
        preview_a3(&store.db, "agent-approve", true)
            .status
            .success()
    );
    let agent_out = run_sup(&[
        "action",
        "approve",
        "--store",
        store.db_str(),
        "--id",
        "agent-approve",
        "--approver",
        "bot",
        "--role",
        "agent",
        "--expires-at-ms",
        "5000",
        "--now-ms",
        "1500",
        "--json",
    ]);
    assert!(!agent_out.status.success());
    let agent_json = parse_json(&agent_out);
    assert_eq!(agent_json["ok"], false);
    assert_eq!(agent_json["data"]["state"], "refused");

    // Mismatched preview digest refused on approve.
    assert!(preview_a3(&store.db, "bad-digest", true).status.success());
    let digest_out = run_sup(&[
        "action",
        "approve",
        "--store",
        store.db_str(),
        "--id",
        "bad-digest",
        "--approver",
        "alice",
        "--expires-at-ms",
        "5000",
        "--preview-digest",
        "0000",
        "--now-ms",
        "1500",
        "--json",
    ]);
    assert!(!digest_out.status.success());
    assert_eq!(parse_json(&digest_out)["data"]["state"], "refused");

    // Expired approval at send time transitions to superseded.
    assert!(preview_a3(&store.db, "expired-send", true).status.success());
    let approve_out = run_sup(&[
        "action",
        "approve",
        "--store",
        store.db_str(),
        "--id",
        "expired-send",
        "--approver",
        "alice",
        "--expires-at-ms",
        "2000",
        "--now-ms",
        "1500",
        "--json",
    ]);
    assert!(approve_out.status.success());

    let send_out = run_sup(&[
        "action",
        "send",
        "--store",
        store.db_str(),
        "--id",
        "expired-send",
        "--current-revision",
        "rev-1",
        "--now-ms",
        "2000",
        "--json",
    ]);
    assert!(!send_out.status.success());
    let send_json = parse_json(&send_out);
    assert_eq!(send_json["ok"], false);
    assert_eq!(send_json["data"]["state"], "superseded");
}
