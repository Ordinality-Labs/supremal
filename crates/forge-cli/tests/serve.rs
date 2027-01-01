use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use forge_store::SqliteStore;
use serde_json::Value;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn serve_and_cli_json_agree_including_store_doctor_warnings() {
    let root = std::env::temp_dir().join(format!("sup-cli-api-{}", std::process::id()));
    let path = root.join("sup.db");
    let mut store = SqliteStore::open(&path).unwrap();
    store
        .record_queue_pause("owner/repo", "incident", 42)
        .unwrap();
    drop(store);

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&path)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["command"], "serve");
    assert_eq!(startup["ok"], true);
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    for (target, args) in [
        ("trunk", &["trunk"][..]),
        ("next", &["next"][..]),
        ("next?limit=1", &["next", "--limit", "1"][..]),
        ("why/owner%2Frepo%2342", &["why", "owner/repo#42"][..]),
        ("incidents", &["incident"][..]),
        ("incidents?limit=1", &["incident"][..]),
        ("doctor", &["doctor"][..]),
        ("report/landing", &["report", "landing"][..]),
    ] {
        let cli = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_STORE_PATH", &path)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(cli.status.success());
        let cli: Value = serde_json::from_slice(&cli.stdout).unwrap();
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            conn,
            "GET /api/v1/{target} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        conn.read_to_string(&mut raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        let http: Value = serde_json::from_str(body).unwrap();
        assert_eq!(http, cli, "{target}");
    }
    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serve_refuses_non_loopback_and_incomplete_arguments() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .arg("serve")
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&["--bind", "0.0.0.0:0", "--json"]);
    assert_eq!(output.status.code(), Some(74));
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["ok"], false);
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("must be loopback")
    );
    for args in [
        &["--bind"][..],
        &["--db", "--json"][..],
        &["--actor", "bot"][..],
    ] {
        assert_eq!(run(args).status.code(), Some(64));
    }
}

#[test]
fn git_mode_starts_with_no_implicit_authorization() {
    let root = std::env::temp_dir().join(format!("sup-cli-git-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let log = root.join("git.jsonl");
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--git", "--repos-dir"])
            .arg(&root)
            .arg("--access-log")
            .arg(&log)
            .args([
                "--max-concurrent-per-user",
                "1",
                "--transfer-timeout-secs",
                "3",
                "--max-memory-mb",
                "4",
                "--json",
            ])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["command"], "serve");
    assert_eq!(startup["ok"], true);
    let address = startup["data"]["address"].as_str().unwrap();
    assert_eq!(startup["data"]["url"], format!("http://{address}"));
    assert!(startup["data"].get("session_token").is_none());
    assert!(log.is_file());
    let mut connection = TcpStream::connect(address).unwrap();
    connection
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        connection,
        "GET /repo.git/info/refs?service=git-upload-pack HTTP/1.1\r\nHost: {address}\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    connection.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 401 "));
    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn git_mode_rejects_malformed_options_and_plaintext_remote_bind() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--git"])
            .args(args)
            .output()
            .unwrap()
    };
    for args in [
        &[][..],
        &["--repos-dir", ".", "--tls-cert", "cert.pem"][..],
        &["--repos-dir", ".", "--max-memory-mb", "0"][..],
        &[
            "--repos-dir",
            ".",
            "--transfer-timeout-secs",
            "18446744073709551615",
        ][..],
        &["--repos-dir", ".", "--db", "store.db"][..],
    ] {
        assert_eq!(run(args).status.code(), Some(64));
    }
    let response = run(&["--repos-dir", ".", "--bind", "0.0.0.0:0", "--json"]);
    assert_eq!(response.status.code(), Some(74));
    let startup: Value = serde_json::from_slice(&response.stdout).unwrap();
    assert_eq!(startup["ok"], false);
    assert!(
        startup["data"]["error"]
            .as_str()
            .unwrap()
            .contains("requires TLS")
    );
}

#[test]
fn mutating_cli_commands_route_through_sup_serve_and_recover_after_sigkill() {
    let root = std::env::temp_dir().join(format!("sup-cli-writes-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let db = root.join("sup.db");

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["ok"], true);
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    // Discovery file must exist beside the DB with 0600 permissions on Unix.
    let discovery_file = forge_server::api::discovery::discovery_path(&db);
    assert!(discovery_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&discovery_file)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Direct SqliteStore::open fails with WriterLocked while sup serve runs.
    assert!(matches!(
        SqliteStore::open(&db),
        Err(forge_store::StoreError::WriterLocked { .. })
    ));

    let run_cli = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_STORE_PATH", &db)
            .args(args)
            .output()
            .unwrap()
    };

    // 1. Reviews draft save & delete via sup serve
    let save = run_cli(&[
        "reviews",
        "draft",
        "save",
        "--store",
        db.to_str().unwrap(),
        "--id",
        "d1",
        "--provider",
        "github",
        "--instance",
        "github.com",
        "--account",
        "alice",
        "--repository",
        "org/repo",
        "--change",
        "42",
        "--revision",
        "rev1",
        "--body",
        "looks good",
        "--json",
    ]);
    assert!(
        save.status.success(),
        "reviews draft save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );
    let save_json: Value = serde_json::from_slice(&save.stdout).unwrap();
    assert_eq!(save_json["ok"], true);
    assert_eq!(save_json["data"]["id"], "d1");

    // Verify the draft is visible through sup serve's HTTP API
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET /api/v1/reviews/drafts HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (_, body) = raw.split_once("\r\n\r\n").unwrap();
    let drafts: Value = serde_json::from_str(body).unwrap();
    assert_eq!(drafts["data"]["items"][0]["id"], "d1");

    let del = run_cli(&[
        "reviews",
        "draft",
        "delete",
        "--store",
        db.to_str().unwrap(),
        "--id",
        "d1",
        "--json",
    ]);
    assert!(del.status.success());

    // 2. Result declare-inputs & reuse-policy mutations via sup serve
    let decl_file = db.parent().unwrap().join("declaration.json");
    std::fs::write(
        &decl_file,
        serde_json::json!({
            "declaration": {
                "check_name": "lint",
                "class": "composable",
                "lockfiles": ["Cargo.lock"]
            },
            "history": []
        })
        .to_string(),
    )
    .unwrap();
    let declare = run_cli(&[
        "result",
        "declare-inputs",
        "--input",
        decl_file.to_str().unwrap(),
        "--store",
        db.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        declare.status.success(),
        "result declare-inputs failed: stdout={} stderr={}",
        String::from_utf8_lossy(&declare.stdout),
        String::from_utf8_lossy(&declare.stderr)
    );
    let policy = run_cli(&[
        "result",
        "reuse-policy",
        "--check",
        "lint",
        "--enable",
        "--store",
        db.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        policy.status.success(),
        "result reuse-policy failed: stdout={} stderr={}",
        String::from_utf8_lossy(&policy.stdout),
        String::from_utf8_lossy(&policy.stderr)
    );
    let policy_json: Value = serde_json::from_slice(&policy.stdout).unwrap();
    assert_eq!(policy_json["data"]["enabled"], true);

    // 3. Runner register & approve via sup serve
    let reg = run_cli(&[
        "runner",
        "register",
        "r1",
        "trusted",
        "linux",
        "x86_64",
        "--store",
        db.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        reg.status.success(),
        "runner register failed: {}",
        String::from_utf8_lossy(&reg.stderr)
    );
    let approve = run_cli(&[
        "runner",
        "approve",
        "r1",
        "--store",
        db.to_str().unwrap(),
        "--json",
    ]);
    assert!(approve.status.success());

    // 4. Budget set via sup serve
    let budget = run_cli(&[
        "budget",
        "set",
        "--day",
        "daily",
        "--money",
        "5000",
        "--store",
        db.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        budget.status.success(),
        "budget set failed: {}",
        String::from_utf8_lossy(&budget.stderr)
    );

    // 5. Claims delegate & claim via sup serve
    let delegate = run_cli(&[
        "delegate",
        "--store",
        db.to_str().unwrap(),
        "--human",
        "owner",
        "--scope",
        "change",
        "--repository",
        "org/repo",
        "--target",
        "pr-1",
        "--delegation-id",
        "del-1",
        "--agent",
        "bot",
        "--ttl-ms",
        "60000",
        "--max-attempts",
        "2",
        "--json",
    ]);
    assert!(
        delegate.status.success(),
        "delegate failed: {}",
        String::from_utf8_lossy(&delegate.stderr)
    );
    let claim = run_cli(&[
        "claim",
        "--store",
        db.to_str().unwrap(),
        "--actor",
        "bot",
        "--scope",
        "change",
        "--repository",
        "org/repo",
        "--target",
        "pr-1",
        "--delegation-id",
        "del-1",
        "--ttl-ms",
        "30000",
        "--json",
    ]);
    assert!(
        claim.status.success(),
        "claim failed: {}",
        String::from_utf8_lossy(&claim.stderr)
    );

    // 6. sup stop via sup serve revokes claims and writes .stopped
    let stop = run_cli(&["stop", "--json", "--reason", "drill"]);
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let stop_json: Value = serde_json::from_slice(&stop.stdout).unwrap();
    assert_eq!(stop_json["data"]["stopped"], true);

    // 7. SIGKILL leaves a stale discovery file; next CLI command detects it,
    // cleans it up, and falls back to direct SQLite cleanly.
    child.0.kill().unwrap();
    let _ = child.0.wait();
    assert!(
        discovery_file.is_file(),
        "SIGKILL should leave stale discovery file"
    );

    let fallback_save = run_cli(&[
        "reviews",
        "draft",
        "save",
        "--store",
        db.to_str().unwrap(),
        "--id",
        "d-after-kill",
        "--provider",
        "github",
        "--instance",
        "github.com",
        "--account",
        "alice",
        "--repository",
        "org/repo",
        "--change",
        "42",
        "--revision",
        "rev2",
        "--body",
        "fallback works",
        "--json",
    ]);
    assert!(
        fallback_save.status.success(),
        "fallback save after SIGKILL failed: {}",
        String::from_utf8_lossy(&fallback_save.stderr)
    );
    assert!(
        !discovery_file.exists(),
        "stale discovery file should be removed after fallback"
    );

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn stop_writes_emergency_marker_even_when_sup_serve_is_unresponsive() {
    let root = std::env::temp_dir().join(format!("sup-cli-stop-hung-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let db = root.join("sup.db");
    drop(SqliteStore::open(&db).unwrap());

    // Bind a loopback socket that accepts no HTTP responses (simulating a hung server).
    let hung = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let hung_addr = hung.local_addr().unwrap();
    let disc_guard =
        forge_server::api::discovery::DiscoveryGuard::write(&db, hung_addr, "hung-token").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["stop", "--json", "--reason", "emergency"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stop failed against hung server: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stopped_marker = db.with_file_name("sup.db.stopped");
    assert!(
        stopped_marker.is_file(),
        "emergency .stopped marker must be written immediately"
    );
    drop(disc_guard);
    drop(hung);
    std::fs::remove_dir_all(root).unwrap();
}
