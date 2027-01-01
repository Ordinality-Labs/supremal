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
fn serve_with_repo_populates_snapshot_for_api_and_cli_next() {
    let root = std::env::temp_dir().join(format!("sup-cli-serve-rehearse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let repo = root.join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    std::fs::write(repo.join("file.txt"), "base\n").unwrap();
    git(&["add", "file.txt"]);
    git(&["commit", "-m", "base"]);
    for (name, body) in [("first", "one\n"), ("second", "two\n")] {
        git(&["checkout", "-b", name, "main"]);
        std::fs::write(repo.join("file.txt"), body).unwrap();
        git(&["add", "file.txt"]);
        git(&["commit", "-m", name]);
    }

    let db = root.join("shared.db");
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&db)
            .arg("--repo")
            .arg(&repo)
            .args(["--rehearsal-poll-ms", "50", "--json"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    let http_get = |path: &str| -> Value {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            conn,
            "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        conn.read_to_string(&mut raw).unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        serde_json::from_str(body).unwrap()
    };

    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let rehearse = loop {
        let body = http_get("/api/v1/rehearse");
        if body["data"]["status"] != "no_snapshot" {
            break body;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for serve rehearsal snapshot"
        );
        std::thread::park_timeout(Duration::from_millis(25));
    };
    assert_eq!(rehearse["data"]["status"], "conflicts");
    assert_eq!(rehearse["data"]["coverage"]["heads_checked"], 2);

    let api_next = http_get("/api/v1/next");
    assert_eq!(api_next["data"]["total"], 2);

    let cli_next = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["next", "--json"])
        .output()
        .unwrap();
    assert!(cli_next.status.success());
    let cli_next: Value = serde_json::from_slice(&cli_next.stdout).unwrap();
    assert_eq!(api_next, cli_next);

    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}
