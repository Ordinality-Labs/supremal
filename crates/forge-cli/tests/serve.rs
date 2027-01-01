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
fn serve_and_cli_return_live_derived_views_from_populated_store() {
    use forge_store::{ObservationInput, sha256_hex};
    use serde_json::json;

    let root = std::env::temp_dir().join(format!("sup-cli-live-views-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join("sup.db");

    let mut store = SqliteStore::open(&path).unwrap();
    let append = |store: &mut SqliteStore, native_id: &str, payload: Value| {
        let text = payload.to_string();
        store
            .append_observation(&ObservationInput {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: "42".to_owned(),
                native_id: native_id.to_owned(),
                observed_at_ms: 1_700_000_000_000,
                occurred_at_ms: 1_700_000_000_000,
                payload_digest: sha256_hex(text.as_bytes()),
                payload: text,
            })
            .unwrap();
    };

    append(
        &mut store,
        "check:ci-test",
        json!({
            "kind": "check",
            "name": "ci/test",
            "conclusion": "failure",
            "commit": "c0ffee2"
        }),
    );
    append(
        &mut store,
        "verdict:c0ffee0",
        json!({
            "kind": "verdict",
            "check": "ci/test",
            "index": 0,
            "commit": "c0ffee0",
            "verdict": "pass"
        }),
    );
    append(
        &mut store,
        "verdict:c0ffee1",
        json!({
            "kind": "verdict",
            "check": "ci/test",
            "index": 1,
            "commit": "c0ffee1",
            "verdict": "fail"
        }),
    );
    append(
        &mut store,
        "verdict:c0ffee2",
        json!({
            "kind": "verdict",
            "check": "ci/test",
            "index": 2,
            "commit": "c0ffee2",
            "verdict": "fail"
        }),
    );
    append(
        &mut store,
        "pull_request:77",
        json!({
            "summary": {
                "kind": "pull_request",
                "provider_id": "pr-77",
                "repository": "owner/repo",
                "number": 77,
                "title": "Add streaming parser",
                "state": "OPEN"
            },
            "raw_provider": {
                "headRefOid": "deadbee",
                "reviewDecision": "REVIEW_REQUIRED"
            }
        }),
    );
    append(
        &mut store,
        "incident:inc-1",
        json!({
            "kind": "incident",
            "id": "inc-1",
            "status": "open",
            "check": "ci/test"
        }),
    );
    append(
        &mut store,
        "landing:pr-70",
        json!({
            "kind": "landing",
            "change": "owner/repo#70",
            "status": "merged",
            "duration_secs": 120,
            "ci_secs": 90,
            "review_secs": 20,
            "queue_secs": 10
        }),
    );
    append(
        &mut store,
        "landing:pr-71",
        json!({
            "kind": "landing",
            "change": "owner/repo#71",
            "status": "merged",
            "duration_secs": 300,
            "ci_secs": 200,
            "review_secs": 60,
            "queue_secs": 40
        }),
    );
    store
        .rebuild_views(
            forge_server::sync::VIEW_VERSION,
            forge_server::sync::project_observation,
        )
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
    let addr = startup["data"]["address"].as_str().unwrap();
    let token = startup["data"]["session_token"].as_str().unwrap();

    let mut responses = std::collections::BTreeMap::new();
    for (target, args) in [
        ("trunk", &["trunk"][..]),
        ("next", &["next"][..]),
        ("why/owner%2Frepo%2377", &["why", "owner/repo#77"][..]),
        ("incidents", &["incident"][..]),
        ("report/landing", &["report", "landing"][..]),
    ] {
        let cli = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_STORE_PATH", &path)
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        assert!(cli.status.success(), "{target}");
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
        responses.insert(target, http);
    }

    assert_eq!(responses["trunk"]["data"]["health"], "broken");
    assert_eq!(responses["trunk"]["data"]["commit"], "c0ffee2");
    assert_eq!(
        responses["next"]["data"]["items"][0]["change"],
        "owner/repo#77"
    );
    assert_eq!(
        responses["why/owner%2Frepo%2377"]["data"]["change"],
        "owner/repo#77"
    );
    assert_eq!(
        responses["incidents"]["data"]["open_incidents"][0]["culprit_commit"],
        "c0ffee1"
    );
    assert_eq!(responses["report/landing"]["data"]["merged"]["count"], 2);
    assert_eq!(responses["report/landing"]["data"]["largest_cause"], "ci");

    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}
