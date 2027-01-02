use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use forge_core::action::{ActionClass, ActionKind, ActorRole, Grant};
#[cfg(unix)]
use forge_store::SqliteStore;
use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "sup-grant-action-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

#[test]
fn non_interactive_grant_mutations_and_action_approve_fail_closed_with_usage() {
    let temp = TempDir::new("non-tty");
    let db = temp.0.join("forge.db");
    let db_str = db.to_str().unwrap();

    for cmd in [
        vec![
            "grant",
            "create",
            "--id",
            "g1",
            "--actor",
            "bot",
            "--repository",
            "org/repo",
            "--max-class",
            "A1",
            "--kind",
            "add_label",
            "--ttl-ms",
            "60000",
            "--rate-limit-count",
            "5",
            "--rate-limit-window-ms",
            "60000",
            "--issued-by",
            "alice",
            "--store",
            db_str,
        ],
        vec![
            "grant",
            "widen",
            "--id",
            "g1",
            "--max-class",
            "A2",
            "--kind",
            "push_branch",
            "--store",
            db_str,
        ],
        vec![
            "grant", "renew", "--id", "g1", "--ttl-ms", "120000", "--store", db_str,
        ],
        vec!["grant", "revoke", "--id", "g1", "--store", db_str],
        vec![
            "action",
            "approve",
            "--kind",
            "merge",
            "--repository",
            "org/repo",
            "--subject",
            "pull/1",
            "--expected-revision",
            "abc",
            "--effect",
            "merge pull/1",
            "--cost",
            "irreversible",
            "--account",
            "github:github.com:1",
            "--idempotency-key",
            "k1",
            "--approver",
            "alice",
            "--store",
            db_str,
        ],
    ] {
        let output = sup(&cmd);
        assert_eq!(
            output.status.code(),
            Some(64),
            "expected EXIT_USAGE (64) for {:?}, got {:?}, stderr: {}",
            cmd,
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    assert!(!db.exists());
}

#[test]
fn read_only_grant_list_action_preview_and_action_list_support_json_and_redact_secrets() {
    let temp = TempDir::new("readonly");
    let db = temp.0.join("forge.db");
    let db_str = db.to_str().unwrap();

    // Empty store returns empty lists without creating the database.
    let list_grants = sup(&["grant", "list", "--store", db_str, "--json"]);
    assert!(list_grants.status.success());
    let val: Value = serde_json::from_slice(&list_grants.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["data"]["grants"], serde_json::json!([]));
    assert!(!db.exists());

    let list_actions = sup(&["action", "list", "--store", db_str, "--json"]);
    assert!(list_actions.status.success());
    let val: Value = serde_json::from_slice(&list_actions.stdout).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["data"]["actions"], serde_json::json!([]));
    assert!(!db.exists());

    // Action preview is side-effect-free and redacts secrets.
    let secret = concat!("ghp_", "1234567890abcdef1234567890abcdef1234");
    let preview = sup(&[
        "action",
        "preview",
        "--kind",
        "add_label",
        "--repository",
        "org/repo",
        "--subject",
        "pull/42",
        "--expected-revision",
        "sha1",
        "--effect",
        secret,
        "--account",
        "github:github.com:1",
        "--idempotency-key",
        "key-1",
        "--json",
    ]);
    assert!(preview.status.success());
    let stdout = String::from_utf8(preview.stdout).unwrap();
    assert!(!stdout.contains(secret), "secret leaked: {stdout}");
    let val: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(val["data"]["class"], "A1");
    assert_eq!(val["data"]["kind"], "add_label");
    assert_eq!(val["data"]["cost"], "no monetary cost");
    assert!(!db.exists());
}

#[cfg(unix)]
#[test]
fn interactive_stop_resume_and_grant_create_restores_working_grant() {
    let temp = TempDir::new("pty-recovery");
    let db = temp.0.join("forge.db");
    let db_str = db.to_str().unwrap();

    // Seed an existing store with one grant.
    let mut store = SqliteStore::open(&db).unwrap();
    store
        .save_grant(&forge_store::GrantRecord {
            id: "old-grant".to_owned(),
            actor: "bot".to_owned(),
            repository: "org/repo".to_owned(),
            max_class: "A1".to_owned(),
            kinds: "add_label".to_owned(),
            expires_at_ms: i64::MAX,
            rate_limit_count: 5,
            rate_limit_window_ms: 60_000,
            issued_by: "alice".to_owned(),
            created_at_ms: 1,
        })
        .unwrap();
    drop(store);

    // 1. Stop automation (deletes all grants).
    let stop = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["stop", "--json"])
        .output()
        .unwrap();
    assert!(stop.status.success());
    let stop_json: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_json["data"]["revoked_grants"], 1);

    // Helper to run `sup` attached to a real PTY via python3.
    let run_pty = |args: &[&str], input: &str| -> Output {
        let script = r#"
import os, pty, select, subprocess, sys, time
input_bytes = sys.argv[1].encode()
cmd = sys.argv[2:]
master, slave = pty.openpty()
proc = subprocess.Popen(cmd, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
os.close(slave)
out = bytearray()
sent = False
while True:
    r, _, _ = select.select([master], [], [], 0.05)
    if master in r:
        try:
            chunk = os.read(master, 4096)
            if not chunk:
                break
            out.extend(chunk)
            if not sent and b": " in out:
                os.write(master, input_bytes)
                sent = True
        except OSError:
            break
    elif proc.poll() is not None:
        break
rc = proc.wait()
os.close(master)
sys.stdout.buffer.write(out)
sys.exit(rc)
"#;
        Command::new("python3")
            .env("SUP_STORE_PATH", &db)
            .arg("-c")
            .arg(script)
            .arg(input)
            .arg(env!("CARGO_BIN_EXE_sup"))
            .args(args)
            .output()
            .expect("run pty helper")
    };

    // 2. Interactive `sup resume` prints guidance to run `sup grant create`.
    let resume = run_pty(&["resume"], "resume\n");
    assert!(
        resume.status.success(),
        "resume failed: {}",
        String::from_utf8_lossy(&resume.stdout)
    );
    let resume_out = String::from_utf8_lossy(&resume.stdout);
    assert!(
        resume_out.contains("sup grant create"),
        "expected sup grant create guidance in: {resume_out}"
    );

    // 3. Interactive `sup grant create` restores a working grant.
    let create = run_pty(
        &[
            "grant",
            "create",
            "--id",
            "recovered-grant",
            "--actor",
            "bot",
            "--repository",
            "org/repo",
            "--max-class",
            "A1",
            "--kind",
            "add_label",
            "--ttl-ms",
            "600000",
            "--rate-limit-count",
            "5",
            "--rate-limit-window-ms",
            "60000",
            "--issued-by",
            "alice",
            "--store",
            db_str,
        ],
        "create\n",
    );
    assert!(
        create.status.success(),
        "grant create failed: {}",
        String::from_utf8_lossy(&create.stdout)
    );

    // 4. `sup grant list --json` shows the recovered grant.
    let listed = sup(&["grant", "list", "--store", db_str, "--json"]);
    assert!(listed.status.success());
    let val: Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(val["data"]["grants"][0]["id"], "recovered-grant");
    assert_eq!(val["data"]["grants"][0]["actor"], "bot");
    assert_eq!(val["data"]["grants"][0]["repository"], "org/repo");

    // Verify grant record is valid according to forge-core rules.
    let store = SqliteStore::open_readonly(&db).unwrap();
    let rec = store.get_grant("recovered-grant").unwrap().unwrap();
    assert_eq!(rec.max_class, "A1");
    let grant = Grant {
        id: rec.id,
        actor: rec.actor,
        repository: rec.repository,
        max_class: ActionClass::parse(&rec.max_class).unwrap(),
        kinds: vec![ActionKind::AddLabel],
        expires_at_ms: rec.expires_at_ms,
        rate_limit_count: rec.rate_limit_count,
        rate_limit_window_ms: rec.rate_limit_window_ms,
        issued_by: rec.issued_by,
        issued_by_role: ActorRole::Human,
    };
    assert!(forge_core::action::validate_grant_create(&grant).is_ok());
}
