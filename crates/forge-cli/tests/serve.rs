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

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("sup-cli-serve-{label}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn seed_db_with_due_backup(root: &std::path::Path) -> std::path::PathBuf {
    let db = root.join("sup.db");
    let mut store = SqliteStore::open(&db).unwrap();
    for i in 0..10_i64 {
        let payload = format!(r#"{{"pr":{i}}}"#);
        store
            .append_observation(&forge_store::ObservationInput {
                provider: "github".into(),
                instance: "github.com".into(),
                account: "acct-1".into(),
                native_id: format!("pr/{i}"),
                observed_at_ms: 1_000 + i,
                occurred_at_ms: 1_000 + i,
                payload_digest: forge_store::sha256_hex(payload.as_bytes()),
                payload,
            })
            .unwrap();
    }
    drop(store);

    let backup_dest = root.join("backups");
    std::fs::create_dir_all(&backup_dest).unwrap();
    let backup_state = forge_store::backup::BackupState {
        schedule: Some(forge_store::backup::BackupSchedule {
            interval_secs: 60,
            destination: backup_dest,
            retain: Some(2),
            configured_at_ms: 1,
        }),
        ..Default::default()
    };
    let data_root = forge_store::StorageConfig::data_root(Some(&db));
    backup_state.save(&data_root).unwrap();
    db
}

fn http_get_ok(addr: &str, token: &str, target: &str) -> bool {
    let Ok(mut conn) = TcpStream::connect(addr) else {
        return false;
    };
    let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = conn.set_write_timeout(Some(Duration::from_secs(2)));
    if write!(
        conn,
        "GET /api/v1/{target} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .is_err()
    {
        return false;
    }
    let mut raw = String::new();
    conn.read_to_string(&mut raw).is_ok() && raw.starts_with("HTTP/1.1 200 ")
}

#[cfg(unix)]
#[test]
fn serve_shuts_down_cleanly_on_sigterm_during_requests_and_backup() {
    let root = TempDir::new("sigterm");
    let db = seed_db_with_due_backup(&root.0);

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["ok"], true);
    let addr = startup["data"]["address"].as_str().unwrap().to_owned();
    let token = startup["data"]["session_token"]
        .as_str()
        .unwrap()
        .to_owned();

    assert!(http_get_ok(&addr, &token, "trunk"));

    let stop_traffic = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let traffic_flag = std::sync::Arc::clone(&stop_traffic);
    let traffic_addr = addr.clone();
    let traffic_token = token.clone();
    let traffic = std::thread::spawn(move || {
        while !traffic_flag.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = http_get_ok(&traffic_addr, &traffic_token, "doctor");
        }
    });

    // Give the background backup and HTTP traffic a brief window to overlap before SIGTERM.
    std::thread::park_timeout(Duration::from_millis(50));
    let pid = child.0.id() as libc::pid_t;
    // SAFETY: `pid` is a live child process spawned by this test.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);

    let status = child.0.wait().unwrap();
    stop_traffic.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = traffic.join();

    assert!(
        status.success(),
        "expected clean exit 0 on SIGTERM, got {status}"
    );

    let reopened = SqliteStore::open(&db).unwrap();
    assert!(reopened.integrity_check().unwrap());
    assert_eq!(reopened.observation_count().unwrap(), 10);
}

#[test]
fn serve_recovers_cleanly_after_sigkill_during_requests_and_backup() {
    let root = TempDir::new("sigkill");
    let db = seed_db_with_due_backup(&root.0);

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["ok"], true);
    let addr = startup["data"]["address"].as_str().unwrap().to_owned();
    let token = startup["data"]["session_token"]
        .as_str()
        .unwrap()
        .to_owned();

    assert!(http_get_ok(&addr, &token, "trunk"));

    let stop_traffic = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let traffic_flag = std::sync::Arc::clone(&stop_traffic);
    let traffic_addr = addr.clone();
    let traffic_token = token.clone();
    let traffic = std::thread::spawn(move || {
        while !traffic_flag.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = http_get_ok(&traffic_addr, &traffic_token, "doctor");
        }
    });

    std::thread::park_timeout(Duration::from_millis(50));
    child.0.kill().unwrap();
    let status = child.0.wait().unwrap();
    stop_traffic.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = traffic.join();
    assert!(!status.success());

    let reopened = SqliteStore::open(&db).unwrap();
    assert!(reopened.integrity_check().unwrap());
    assert_eq!(reopened.observation_count().unwrap(), 10);
    drop(reopened);

    // Restarting `sup serve` against the same database succeeds immediately.
    let mut restarted = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut restart_line = String::new();
    BufReader::new(restarted.0.stdout.take().unwrap())
        .read_line(&mut restart_line)
        .unwrap();
    let restart_startup: Value = serde_json::from_str(&restart_line).unwrap();
    assert_eq!(restart_startup["ok"], true);
    let restart_addr = restart_startup["data"]["address"].as_str().unwrap();
    let restart_token = restart_startup["data"]["session_token"].as_str().unwrap();
    assert!(http_get_ok(restart_addr, restart_token, "trunk"));
    assert!(http_get_ok(restart_addr, restart_token, "doctor"));
}
