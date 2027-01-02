use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ui(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("ui")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn ui_snapshot_json_is_an_empty_envelope_without_input() {
    let output = ui(&["--snapshot", "--json", "--port", "0"]);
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
fn ui_snapshot_json_reports_both_snapshot_views() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/ui-view.json");
    let output = ui(&["--input", fixture.to_str().unwrap(), "--snapshot", "--json"]);
    assert!(output.status.success());
    let view: Value = serde_json::from_slice(&output.stdout).unwrap();
    let expected: Value =
        serde_json::from_str(include_str!("../../../fixtures/ui-view.json")).unwrap();
    assert_eq!(view["data"], expected);
}

#[test]
fn ui_snapshot_json_redacts_decoded_snapshot_credentials_and_keeps_the_source() {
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
    let out = ui(&["--input", path.to_str().unwrap(), "--snapshot", "--json"]);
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
fn ui_json_binds_server_emits_startup_metadata_and_serves() {
    let root = std::env::temp_dir().join(format!("sup-ui-live-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let db = root.join("ui.db");
    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["ui", "--port", "0", "--store"])
            .arg(&db)
            .arg("--json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(child.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let startup: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(startup["schema"], "ordinality.forge.v1");
    assert_eq!(startup["command"], "ui");
    assert_eq!(startup["ok"], true);
    let url = startup["data"]["url"].as_str().unwrap();
    let without_scheme = url.strip_prefix("http://").unwrap();
    let (addr, path) = match without_scheme.find('/') {
        Some(idx) => (&without_scheme[..idx], &without_scheme[idx..]),
        None => (without_scheme, "/"),
    };
    assert!(
        startup["data"]["session_token"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
    );
    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(
        conn,
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    conn.read_to_string(&mut response).unwrap();
    assert!(
        response.starts_with("HTTP/1.1 200 ") || response.starts_with("HTTP/1.1 303 "),
        "{response}"
    );
    // Verify the server is still running (did not exit after printing metadata).
    assert!(child.0.try_wait().unwrap().is_none());
    drop(child);
    let _ = std::fs::remove_dir_all(root);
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
    let bad_json = ui(&["--port", "65536", "--json"]);
    assert_eq!(bad_json.status.code(), Some(64));
    assert!(bad_json.stderr.is_empty());
    let err_view: Value = serde_json::from_slice(&bad_json.stdout).unwrap();
    assert_eq!(err_view["schema"], "ordinality.forge.v1");
    assert_eq!(err_view["command"], "ui");
    assert_eq!(err_view["ok"], false);
    assert!(
        err_view["data"]["error"]
            .as_str()
            .unwrap()
            .contains("Usage: sup ui")
    );

    let output = ui(&["--input", "does-not-exist.json", "--json"]);
    assert_eq!(output.status.code(), Some(74));
    assert!(output.stderr.is_empty());
    let view: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(view["ok"], false);
    assert_eq!(view["data"]["error"], "cannot read view snapshot");
}
