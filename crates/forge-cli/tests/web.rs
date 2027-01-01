use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn ui(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("ui")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn ui_json_is_an_empty_envelope_without_input() {
    let output = ui(&["--json", "--port", "0"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let view: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view["schema"], "ordinality.forge.v1");
    assert_eq!(view["command"], "ui");
    assert_eq!(view["ok"], true);
    assert_eq!(view["data"]["landing"]["data_status"], "empty");
    assert_eq!(view["data"]["trunk"]["data_status"], "empty");
}

#[test]
fn ui_json_reports_both_snapshot_views() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/ui-view.json");
    let output = ui(&["--input", fixture.to_str().unwrap(), "--json"]);
    assert!(output.status.success());
    let view: Value = serde_json::from_slice(&output.stdout).unwrap();
    let expected: Value =
        serde_json::from_str(include_str!("../../../fixtures/ui-view.json")).unwrap();
    assert_eq!(view["data"], expected);
}

#[test]
fn ui_json_redacts_decoded_snapshot_credentials_and_keeps_the_source() {
    let secret = concat!("ghp_", "seededCliUiCredential0123456789");
    let mut snapshot: Value =
        serde_json::from_str(include_str!("../../../fixtures/ui-view.json")).unwrap();
    snapshot["landing"]["groups"][0]["changes"][0]["reason"] = secret.into();
    snapshot["diff"] = serde_json::json!({
        "base_rev": "base", "head_rev": "head", "files": [],
        "comments": [{"body": secret}],
    });
    let path = std::env::temp_dir().join(format!("sup-ui-redaction-{}.json", std::process::id()));
    let raw = snapshot.to_string().replace("ghp_", "\\u0067hp_");
    std::fs::write(&path, &raw).unwrap();
    let out = ui(&["--input", path.to_str().unwrap(), "--json"]);
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains(secret));
    assert!(!String::from_utf8_lossy(&out.stderr).contains(secret));
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        value["data"]["landing"]["groups"][0]["changes"][0]["reason"],
        "[REDACTED]"
    );
    assert_eq!(value["data"]["diff"]["comments"][0]["body"], "[REDACTED]");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), raw);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn ui_rejects_invalid_ports_and_reports_unreadable_snapshots() {
    for args in [
        &["--port"][..],
        &["--port", "65536"],
        &["--port", "1", "--port", "2"],
    ] {
        let output = ui(args);
        assert_eq!(output.status.code(), Some(64));
        assert!(String::from_utf8_lossy(&output.stderr).contains("Usage: sup ui"));
    }
    let output = ui(&["--input", "does-not-exist.json", "--json"]);
    assert_eq!(output.status.code(), Some(74));
    let view: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view["ok"], false);
    assert_eq!(view["data"]["error"], "cannot read view snapshot");
}

#[test]
fn ui_without_input_serves_live_store_views_and_updates_without_restart() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::{Child, Stdio};
    use std::time::Duration;

    use forge_store::{DerivedRecord, ObservationInput, RecordKind, SqliteStore};

    struct Process(Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let root = std::env::temp_dir().join(format!("sup-ui-live-{}", std::process::id()));
    let db_path = root.join("supremal.db");
    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "maintainer".into(),
            native_id: "obs-1".into(),
            observed_at_ms: 1798646400000,
            occurred_at_ms: 1798646400000,
            payload_digest: "digest-1".into(),
            payload: "{}".into(),
        })
        .unwrap();
    store
        .rebuild_views(1, |obs| {
            vec![
                DerivedRecord {
                    kind: RecordKind::Check,
                    id: "ci".into(),
                    source_seq: obs.seq,
                    payload: serde_json::json!({
                        "name": "Integration tests",
                        "branch": "main",
                        "commit": "6d3be48",
                        "verdict": "fail",
                        "age": 1798646400000_i64
                    })
                    .to_string(),
                },
                DerivedRecord {
                    kind: RecordKind::Change,
                    id: "pr-223".into(),
                    source_seq: obs.seq,
                    payload: serde_json::json!({
                        "change": "PR #223",
                        "bucket": "decide",
                        "account": "maintainer",
                        "repository": "example/forge",
                        "reason": "Approve fix",
                        "age": 1798647300000_i64
                    })
                    .to_string(),
                },
            ]
        })
        .unwrap();
    drop(store);

    // --json without --input also reads the live store when --db is provided.
    let json_out = ui(&["--db", db_path.to_str().unwrap(), "--json"]);
    assert!(json_out.status.success());
    let json_view: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(json_view["data"]["landing"]["data_status"], "ready");
    assert_eq!(json_view["data"]["landing"]["trunk"]["verdict"], "broken");

    // Start `sup ui --db <path>` without `--input`.
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["ui", "--db"])
            .arg(&db_path)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdout = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let url = line
        .trim()
        .strip_prefix("Supremal is listening at ")
        .expect("listening url");
    let (origin, token) = url.split_once("/?token=").expect("bootstrap token url");
    let addr = origin.strip_prefix("http://").expect("http origin");

    let send = |raw: &str| {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.write_all(raw.as_bytes()).unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        resp
    };

    // Bootstrap session cookie.
    let redirect = send(&format!(
        "GET /?token={token} HTTP/1.1\r\nHost: {addr}\r\n\r\n"
    ));
    assert!(
        redirect.starts_with("HTTP/1.1 303 See Other\r\n"),
        "{redirect}"
    );
    let cookie_line = redirect
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .expect("Set-Cookie header");
    let cookie_pair = cookie_line.split(';').next().unwrap();

    // Fetch live landing view with session cookie.
    let landing_resp = send(&format!(
        "GET /api/v1/views/landing HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_pair}\r\n\r\n"
    ));
    let (_, body) = landing_resp.split_once("\r\n\r\n").unwrap();
    let landing: Value = serde_json::from_str(body).unwrap();
    assert_eq!(landing["data_status"], "ready");
    assert_eq!(landing["trunk"]["verdict"], "broken");
    assert_eq!(landing["groups"][0]["count"], 1);

    // Append a new observation and rebuild views without restarting `sup ui`.
    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "maintainer".into(),
            native_id: "obs-2".into(),
            observed_at_ms: 1798649000000,
            occurred_at_ms: 1798649000000,
            payload_digest: "digest-2".into(),
            payload: "{}".into(),
        })
        .unwrap();
    store
        .rebuild_views(2, |obs| {
            if obs.native_id != "obs-2" {
                return Vec::new();
            }
            vec![DerivedRecord {
                kind: RecordKind::Check,
                id: "ci".into(),
                source_seq: obs.seq,
                payload: serde_json::json!({
                    "name": "Integration tests",
                    "branch": "main",
                    "commit": "abcdef1",
                    "verdict": "pass",
                    "age": 1798649000000_i64
                })
                .to_string(),
            }]
        })
        .unwrap();
    drop(store);

    // SSE stream emits the new observation event and live view reflects updated state.
    let sse = send(&format!(
        "GET /api/v1/events?once=1&after=1 HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_pair}\r\n\r\n"
    ));
    assert!(sse.starts_with("HTTP/1.1 200 OK\r\n"), "{sse}");
    assert!(sse.contains("event: observation\ndata: "), "{sse}");
    assert!(sse.contains("\"obs-2\""), "{sse}");

    let updated_resp = send(&format!(
        "GET /api/v1/views/landing HTTP/1.1\r\nHost: {addr}\r\nCookie: {cookie_pair}\r\n\r\n"
    ));
    let (_, updated_body) = updated_resp.split_once("\r\n\r\n").unwrap();
    let updated: Value = serde_json::from_str(updated_body).unwrap();
    assert_eq!(updated["data_status"], "ready");
    assert_eq!(updated["trunk"]["verdict"], "working");

    drop(child);
    std::fs::remove_dir_all(root).unwrap();
}
