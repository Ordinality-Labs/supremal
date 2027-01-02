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
fn doctor_cli_and_http_warn_on_stale_active_mirrors_and_respect_threshold_env() {
    let root = std::env::temp_dir().join(format!(
        "sup-doctor-mirror-freshness-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let path = root.join("sup.db");
    let mut store = SqliteStore::open(&path).unwrap();
    let incoming = forge_core::mirror::MirrorConfig::Incoming {
        source: "https://example.invalid/org/archival.git".into(),
    };
    let now_ms = forge_server::claims::now_ms();
    let three_days_ms = 3 * 86_400 * 1_000;
    store
        .create_mirror(
            "org/archival",
            &incoming,
            "/tmp/archival.git",
            60,
            now_ms - three_days_ms - 10_000,
        )
        .unwrap();
    store
        .record_mirror_success(
            "org/archival",
            now_ms - three_days_ms,
            Some(now_ms - three_days_ms - 5_000),
            &[],
            None,
        )
        .unwrap();
    drop(store);

    let fetch_doctor = |addr: &str, token: &str| -> Value {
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
        serde_json::from_str(body).unwrap()
    };

    // 1. Default 24h threshold: active mirror synced 3 days ago produces warning finding.
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env_remove("SUP_MIRROR_STALE_AFTER_SECS")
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

    let cli_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &path)
        .env_remove("SUP_MIRROR_STALE_AFTER_SECS")
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(cli_out.status.success());
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    let http_json = fetch_doctor(addr, token);

    for (label, doc) in [("cli", &cli_json), ("http", &http_json)] {
        assert_eq!(
            doc["data"]["hosting"]["mirrors"]["status"], "warning",
            "{label}"
        );
        assert_eq!(
            doc["data"]["hosting"]["mirrors"]["stale_after_secs"],
            forge_core::mirror::DEFAULT_STALE_AFTER_SECS,
            "{label}"
        );
        let stale = doc["data"]["hosting"]["mirrors"]["stale"]
            .as_array()
            .unwrap();
        assert_eq!(stale.len(), 1, "{label}");
        assert_eq!(stale[0]["repo_id"], "org/archival", "{label}");
        assert!(
            stale[0]["last_sync_age_secs"].as_u64().unwrap() >= 3 * 86_400,
            "{label}"
        );
        let findings = doc["data"]["findings"].as_array().unwrap();
        let finding = findings
            .iter()
            .find(|f| {
                f["check"] == "hosting_mirror"
                    && f["value"].as_str().unwrap().contains("org/archival")
            })
            .unwrap_or_else(|| panic!("{label}: missing stale hosting_mirror finding"));
        assert_eq!(finding["status"], "warning", "{label}");
        assert!(
            finding["value"].as_str().unwrap().contains("is stale"),
            "{label}"
        );
        assert!(
            finding["value"].as_str().unwrap().contains("3d ago"),
            "{label}"
        );
        assert_eq!(
            finding["next_step"], "run sup mirror sync --repo org/archival",
            "{label}"
        );
    }
    drop(child);

    // 2. Weekly threshold (7 days) via SUP_MIRROR_STALE_AFTER_SECS: mirror is ok with sync age.
    let weekly_secs = (7 * 86_400).to_string();
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_MIRROR_STALE_AFTER_SECS", &weekly_secs)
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

    let cli_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &path)
        .env("SUP_MIRROR_STALE_AFTER_SECS", &weekly_secs)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(cli_out.status.success());
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    let http_json = fetch_doctor(addr, token);

    for (label, doc) in [("cli", &cli_json), ("http", &http_json)] {
        assert_eq!(doc["data"]["hosting"]["mirrors"]["status"], "ok", "{label}");
        assert_eq!(
            doc["data"]["hosting"]["mirrors"]["stale_after_secs"],
            7 * 86_400,
            "{label}"
        );
        assert!(
            doc["data"]["hosting"]["mirrors"]["stale"]
                .as_array()
                .unwrap()
                .is_empty(),
            "{label}"
        );
        let findings = doc["data"]["findings"].as_array().unwrap();
        let finding = findings
            .iter()
            .find(|f| f["check"] == "hosting_mirrors")
            .unwrap_or_else(|| panic!("{label}: missing ok hosting_mirrors finding"));
        assert_eq!(finding["status"], "ok", "{label}");
        assert!(
            finding["value"]
                .as_str()
                .unwrap()
                .contains("1 active (oldest sync 3d ago)"),
            "{label}: {}",
            finding["value"]
        );
    }

    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}
