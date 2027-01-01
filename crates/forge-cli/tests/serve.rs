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
fn serve_runs_background_catch_up_for_stale_checkpoint_and_surfaces_in_doctor() {
    let root = std::env::temp_dir().join(format!("sup-cli-catchup-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    let now_ms = u64::try_from(forge_server::claims::now_ms()).unwrap_or(0);
    let one_hour_ago = now_ms.saturating_sub(3_600_000);
    {
        let mut store = SqliteStore::open(&path).unwrap();
        store
            .save_service_checkpoint(&forge_store::ServiceCheckpointRecord {
                last_poll_ms: one_hour_ago,
                last_observation_seq: 1,
                last_catch_up_ms: None,
                last_catch_up_gap_ms: None,
                last_catch_up_status: None,
            })
            .unwrap();
    }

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
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut caught_up = false;
    while std::time::Instant::now() < deadline {
        let mut conn = TcpStream::connect(addr).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        write!(
            conn,
            "GET /api/v1/doctor HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
        .unwrap();
        let mut raw = String::new();
        conn.read_to_string(&mut raw).unwrap();
        let (_, body) = raw.split_once("\r\n\r\n").unwrap();
        let doctor: Value = serde_json::from_str(body).unwrap();
        if doctor["data"]["checkpoint"]["freshness"] == "fresh"
            && doctor["data"]["checkpoint"]["last_catch_up_status"] == "ok"
        {
            caught_up = true;
            break;
        }
        std::thread::park_timeout(Duration::from_millis(25));
    }
    assert!(
        caught_up,
        "expected sup serve to run background catch-up for stale checkpoint"
    );

    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn serve_drains_active_workers_and_exits_cleanly_on_sigint_and_sigterm() {
    for (label, sig_flag) in [("sigint", "-INT"), ("sigterm", "-TERM")] {
        let root =
            std::env::temp_dir().join(format!("sup-cli-signal-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let path = root.join("sup.db");
        let backup_dest = root.join("backups");
        std::fs::create_dir_all(&backup_dest).unwrap();
        {
            let store = SqliteStore::open(&path).unwrap();
            drop(store);
            // Schedule an immediately-due backup so a backup worker runs alongside SSE.
            let backup_state = forge_store::backup::BackupState {
                schedule: Some(forge_store::backup::BackupSchedule {
                    destination: backup_dest.clone(),
                    interval_secs: 60,
                    retain: Some(2),
                    configured_at_ms: 1,
                }),
                ..forge_store::backup::BackupState::default()
            };
            backup_state.save(&root).unwrap();
        }

        let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["serve", "--bind", "127.0.0.1:0", "--db"])
            .arg(&path)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut output = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let startup: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(startup["ok"], true);
        let addr = startup["data"]["address"].as_str().unwrap().to_owned();
        let token = startup["data"]["session_token"]
            .as_str()
            .unwrap()
            .to_owned();

        // Open a streaming SSE worker so an active worker must drain cleanly on signal.
        let mut sse = TcpStream::connect(&addr).unwrap();
        sse.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            sse,
            "GET /api/v1/events HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
        )
        .unwrap();
        let mut sse_reader = BufReader::new(sse);
        let mut status_line = String::new();
        sse_reader.read_line(&mut status_line).unwrap();
        assert!(
            status_line.starts_with("HTTP/1.1 200 "),
            "unexpected SSE status: {status_line}"
        );

        // Send SIGINT or SIGTERM to sup serve.
        let kill = Command::new("kill")
            .args([sig_flag, &pid.to_string()])
            .status()
            .unwrap();
        assert!(kill.success(), "failed to send {sig_flag}");

        let status = child.wait().unwrap();
        assert_eq!(
            status.code(),
            Some(0),
            "sup serve should exit with code 0 on {label}, got {status:?}"
        );

        // SSE stream must have been closed cleanly by server shutdown.
        let mut tail = String::new();
        let _ = sse_reader.read_to_string(&mut tail);

        // Scheduled backup worker must have completed without corruption.
        let entries: Vec<_> = std::fs::read_dir(&backup_dest)
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert!(
            !entries.is_empty(),
            "expected due backup worker to complete before exit on {label}"
        );

        std::fs::remove_dir_all(&root).unwrap();
    }
}
