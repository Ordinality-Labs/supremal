use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_server::{ServerDescriptor, generate_session_token, write_descriptor};
use forge_store::{NewClaim, NewGrant, SqliteStore};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn temp_db(label: &str) -> PathBuf {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-cli-stop-{label}-{}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("forge.db")
}

fn cleanup(db: &Path) {
    if let Some(parent) = db.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

fn run_sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

fn run_ord_forge(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ord-forge"))
        .args(args)
        .output()
        .expect("run ord-forge")
}

#[test]
fn sup_and_ord_forge_version_commands_succeed() {
    let sup_text = run_sup(&["--version"]);
    assert!(sup_text.status.success());
    assert_eq!(
        sup_text.stdout,
        concat!("sup ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );

    let sup_json = run_sup(&["--version", "--json"]);
    assert!(sup_json.status.success());
    assert_eq!(
        sup_json.stdout,
        concat!(
            r#"{"name":"sup","version":""#,
            env!("CARGO_PKG_VERSION"),
            "\"}\n"
        )
        .as_bytes()
    );

    let legacy_text = run_ord_forge(&["--version"]);
    assert!(legacy_text.status.success());
    assert_eq!(
        legacy_text.stdout,
        concat!("ord-forge ", env!("CARGO_PKG_VERSION"), "\n").as_bytes()
    );
}

#[test]
fn standalone_stop_commits_state_revokes_grants_and_supports_legacy_alias_and_idempotency() {
    let db = temp_db("standalone");
    {
        let mut store = SqliteStore::open(&db).unwrap();
        store
            .create_grant(&NewGrant {
                id: "grant-1".to_owned(),
                actor: "agent-a".to_owned(),
                repository: "Ordinality-Labs/ordinality".to_owned(),
                action_class: "A1".to_owned(),
                created_at_ms: 10,
            })
            .unwrap();
        store
            .create_claim(&NewClaim {
                id: "claim-1".to_owned(),
                owner: "agent-a".to_owned(),
                scope: "inc-1".to_owned(),
                created_at_ms: 11,
            })
            .unwrap();
    }

    let db_str = db.to_str().unwrap();
    let out = run_sup(&[
        "stop",
        "--store",
        db_str,
        "--reason",
        "incident",
        "--idempotency-key",
        "standalone-idem-1",
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(parsed["schema"], "ordinality.forge.v1");
    assert_eq!(parsed["command"], "stop");
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["data"]["mode"], "standalone");
    assert_eq!(parsed["data"]["stopped"], true);
    assert_eq!(parsed["data"]["idempotent_replay"], false);
    assert_eq!(parsed["data"]["revoked_grants"], 1);
    assert_eq!(parsed["data"]["released_claims"], 1);
    assert_eq!(parsed["data"]["halted_workers"], 0);

    // Repeat with the same idempotency key via the ord-forge compatibility alias.
    let replay = run_ord_forge(&[
        "stop",
        "--store",
        db_str,
        "--idempotency-key",
        "standalone-idem-1",
        "--json",
    ]);
    assert_eq!(replay.status.code(), Some(0));
    let replay_json: serde_json::Value = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay_json["schema"], "ordinality.forge.v1");
    assert_eq!(replay_json["command"], "stop");
    assert_eq!(replay_json["ok"], true);
    assert_eq!(replay_json["data"]["id"], parsed["data"]["id"]);
    assert_eq!(replay_json["data"]["idempotent_replay"], true);
    assert_eq!(replay_json["data"]["revoked_grants"], 1);

    let store = SqliteStore::open_readonly(&db).unwrap();
    assert!(store.is_emergency_stopped().unwrap());
    assert!(store.list_active_grants().unwrap().is_empty());
    assert!(store.list_active_claims().unwrap().is_empty());

    drop(store);
    cleanup(&db);
}

#[test]
fn stop_dispatches_to_live_sup_serve_and_never_logs_session_token() {
    let db = temp_db("live-serve");
    {
        let mut store = SqliteStore::open(&db).unwrap();
        store
            .create_grant(&NewGrant {
                id: "grant-live".to_owned(),
                actor: "agent-live".to_owned(),
                repository: "Ordinality-Labs/supremal".to_owned(),
                action_class: "A2".to_owned(),
                created_at_ms: 20,
            })
            .unwrap();
    }

    let db_str = db.to_str().unwrap();
    let mut serve_child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["serve", "--store", db_str, "--grace-ms", "150", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sup serve");

    let stdout = serve_child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader.read_line(&mut ready_line).unwrap();
    let ready_json: serde_json::Value = serde_json::from_str(&ready_line).unwrap();
    assert_eq!(ready_json["schema"], "ordinality.forge.v1");
    assert_eq!(ready_json["command"], "serve");
    assert_eq!(ready_json["ok"], true);
    assert_eq!(ready_json["data"]["status"], "listening");

    let desc = forge_server::read_descriptor(&db)
        .unwrap()
        .expect("descriptor written");
    assert!(
        !ready_line.contains(&desc.token),
        "session token must never appear in serve output"
    );

    let stop_out = run_sup(&[
        "stop",
        "--store",
        db_str,
        "--reason",
        "incident",
        "--idempotency-key",
        "live-idem-1",
        "--json",
    ]);
    assert_eq!(stop_out.status.code(), Some(0));
    let stop_stdout = String::from_utf8(stop_out.stdout).unwrap();
    assert!(!stop_stdout.contains(&desc.token));
    let stop_json: serde_json::Value = serde_json::from_str(&stop_stdout).unwrap();
    assert_eq!(stop_json["schema"], "ordinality.forge.v1");
    assert_eq!(stop_json["command"], "stop");
    assert_eq!(stop_json["ok"], true);
    assert_eq!(stop_json["data"]["mode"], "server");
    assert_eq!(stop_json["data"]["revoked_grants"], 1);
    assert_eq!(stop_json["data"]["idempotent_replay"], false);

    // Repeat with same idempotency key against live server.
    let replay_out = run_sup(&[
        "stop",
        "--store",
        db_str,
        "--idempotency-key",
        "live-idem-1",
        "--json",
    ]);
    assert_eq!(replay_out.status.code(), Some(0));
    let replay_json: serde_json::Value = serde_json::from_slice(&replay_out.stdout).unwrap();
    assert_eq!(replay_json["data"]["id"], stop_json["data"]["id"]);
    assert_eq!(replay_json["data"]["idempotent_replay"], true);

    let _ = serve_child.kill();
    let _ = serve_child.wait();
    cleanup(&db);
}

#[test]
fn stop_exits_with_code_2_when_writer_lock_is_held_by_unresponsive_process() {
    let db = temp_db("hung-lock");
    let _held_store = SqliteStore::open(&db).unwrap();

    // Also simulate a wedged listener that accepts nothing / never replies.
    let wedged_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let wedged_addr = wedged_listener.local_addr().unwrap();
    let _ = write_descriptor(
        &db,
        &ServerDescriptor {
            version: 1,
            pid: std::process::id(),
            addr: wedged_addr.to_string(),
            token: generate_session_token(),
            db_path: db.display().to_string(),
        },
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["stop", "--store", db.to_str().unwrap()])
        .env("SUPREMAL_HTTP_CONNECT_TIMEOUT_MS", "200")
        .env("SUPREMAL_HTTP_TIMEOUT_MS", "200")
        .output()
        .expect("run sup stop");

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("writer lock") && stderr.contains("incomplete"),
        "expected clear diagnostic on stderr, got: {stderr}"
    );

    // JSON mode also exits 2 with structured error.
    let json_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["stop", "--store", db.to_str().unwrap(), "--json"])
        .env("SUPREMAL_HTTP_CONNECT_TIMEOUT_MS", "200")
        .env("SUPREMAL_HTTP_TIMEOUT_MS", "200")
        .output()
        .expect("run sup stop --json");
    assert_eq!(json_out.status.code(), Some(2));
    let parsed: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["schema"], "ordinality.forge.v1");
    assert_eq!(parsed["command"], "stop");
    assert_eq!(parsed["ok"], false);
    assert_eq!(
        parsed["data"]["error_code"],
        "writer_locked_server_unreachable"
    );

    drop(wedged_listener);
    drop(_held_store);
    cleanup(&db);
}
