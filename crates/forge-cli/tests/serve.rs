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
fn doctor_cli_and_http_report_identical_hosting_health_while_readonly() {
    let root = std::env::temp_dir().join(format!("sup-doctor-hosting-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    let store = SqliteStore::open(&path).unwrap();
    let incoming = forge_core::mirror::MirrorConfig::Incoming {
        source: "https://example.invalid/org/stopped.git".into(),
    };
    let outgoing = forge_core::mirror::MirrorConfig::Outgoing {
        destination: "https://example.invalid/org/fresh.git".into(),
    };
    store
        .create_mirror("org/stopped", &incoming, "/tmp/stopped.git", 60, 1_000)
        .unwrap();
    store
        .record_mirror_stop("org/stopped", 2_000, "remote auth failure", Some(3))
        .unwrap();
    store
        .create_mirror("org/fresh", &outgoing, "/tmp/fresh.git", 60, 1_000)
        .unwrap();

    // Verify `sup doctor --json` succeeds even while another writer holds the lock.
    let while_locked = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &path)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(while_locked.status.success());
    let locked_json: Value = serde_json::from_slice(&while_locked.stdout).unwrap();
    assert_eq!(
        locked_json["data"]["hosting"]["mirrors"]["status"],
        "warning"
    );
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
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    // Insert pending push and stuck/expired hosted_repos rows after server startup
    // so startup reconciliation does not clear them before read-only doctor runs.
    #[cfg(target_os = "linux")]
    {
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute(
            "INSERT INTO push_records (repository, actor, accepted, git_pid) VALUES ('alice/push-repo', 'alice', 0, 1234)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO hosted_repos
                (id, owner, owner_canonical, name, canonical_name, visibility, state,
                 description, size_bytes, created_at_ms, updated_at_ms, deleted_at_ms, purge_after_ms)
             VALUES
                ('00000000000000000000000000000010', 'alice', 'alice', 'stuck-create', 'stuck-create', 'private', 'creating', '', 0, 1000, 1000, NULL, NULL),
                ('00000000000000000000000000000011', 'alice', 'alice', 'expired-del', 'expired-del', 'private', 'deleted', '', 0, 1000, 1000, 1000, 2000)",
            [],
        )
        .unwrap();
    }

    let cli = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &path)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(cli.status.success());
    let cli_json: Value = serde_json::from_slice(&cli.stdout).unwrap();

    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET /api/v1/doctor HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let http_json: Value = serde_json::from_str(body).unwrap();

    assert_eq!(http_json, cli_json);
    let findings = http_json["data"]["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| {
        f["check"] == "hosting_mirror"
            && f["status"] == "warning"
            && f["value"].as_str().unwrap().contains("org/stopped")
            && f["value"].as_str().unwrap().contains("3 refs behind")
    }));
    assert!(findings.iter().any(|f| {
        f["check"] == "hosting_mirror"
            && f["status"] == "warning"
            && f["value"].as_str().unwrap().contains("org/fresh")
            && f["next_step"].as_str().unwrap().contains("sup mirror sync")
    }));

    #[cfg(target_os = "linux")]
    {
        assert!(findings.iter().any(|f| {
            f["check"] == "hosting_pushes"
                && f["status"] == "warning"
                && f["value"].as_str().unwrap().contains("alice/push-repo")
        }));
        assert!(findings.iter().any(|f| {
            f["check"] == "hosting_repo_transitional"
                && f["status"] == "warning"
                && f["value"].as_str().unwrap().contains("alice/stuck-create")
        }));
        assert!(findings.iter().any(|f| {
            f["check"] == "hosting_repo_expired"
                && f["status"] == "warning"
                && f["value"].as_str().unwrap().contains("alice/expired-del")
        }));
    }

    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn serve_starts_and_serves_reads_under_active_writer_lock() {
    let root = std::env::temp_dir().join(format!("sup-serve-locked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    let mut writer = SqliteStore::open(&path).unwrap();
    writer
        .record_queue_pause("owner/repo", "incident", 42)
        .unwrap();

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
    assert_eq!(startup["ok"], true, "{startup}");
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET /api/v1/doctor HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let http: Value = serde_json::from_str(body).unwrap();
    assert_eq!(http["ok"], true);

    drop(child);
    drop(writer);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn readonly_cli_commands_and_serve_succeed_on_readonly_wal_dir() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    struct RestoreDir(PathBuf);
    impl Drop for RestoreDir {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    let root = std::env::temp_dir().join(format!("sup-ro-wal-dir-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let _cleanup = RestoreDir(root.clone());
    let path = root.join("supremal.db");

    {
        let mut store = SqliteStore::open(&path).unwrap();
        store
            .record_queue_pause("owner/repo", "incident", 42)
            .unwrap();
        let outgoing = forge_core::mirror::MirrorConfig::Outgoing {
            destination: "https://example.invalid/org/repo.git".into(),
        };
        store
            .create_mirror("org/repo", &outgoing, "/tmp/ro-repo.git", 60, 1_000)
            .unwrap();
    }

    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o555)).unwrap();

    for args in [
        vec!["mirror", "status", "--db"],
        vec!["budget", "list", "--store"],
        vec!["runner", "list", "--store"],
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env_remove("SUP_DATA_DIR")
            .args(&args)
            .arg(&path)
            .arg("--json")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(parsed["ok"], true, "{args:?}: {parsed}");
    }

    let doctor = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &path)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(
        doctor.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doctor.stderr)
    );
    let doctor_json: Value = serde_json::from_slice(&doctor.stdout).unwrap();
    assert_eq!(doctor_json["ok"], true);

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
    assert_eq!(startup["ok"], true, "{startup}");
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET /api/v1/doctor HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    conn.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    let http: Value = serde_json::from_str(body).unwrap();
    assert_eq!(http, doctor_json);

    drop(child);
}
