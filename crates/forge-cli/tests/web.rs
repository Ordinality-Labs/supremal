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

#[cfg(unix)]
#[test]
fn ui_drains_active_request_and_exits_zero_on_sigterm() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;
    use std::process::Stdio;
    use std::time::Duration;

    let root = std::env::temp_dir().join(format!("sup-cli-ui-sigterm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let store = root.join("sup.db");

    struct Process(std::process::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut child = Process(
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["ui", "--port", "0", "--store"])
            .arg(&store)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );

    let mut line = String::new();
    BufReader::new(child.0.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let url = line
        .trim()
        .strip_prefix("Supremal is listening at ")
        .unwrap_or_else(|| panic!("unexpected ui startup line: {line}"));
    let rest = url.strip_prefix("http://").unwrap();
    let (addr, path_and_query) = rest.split_once('/').unwrap();

    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(conn, "GET /{path_and_query} HTTP/1.1\r\n").unwrap();
    conn.flush().unwrap();
    std::thread::park_timeout(Duration::from_millis(50));

    let pid = child.0.id() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
    std::thread::park_timeout(Duration::from_millis(50));

    write!(conn, "Host: {addr}\r\n\r\n").unwrap();
    conn.flush().unwrap();
    let mut response = String::new();
    conn.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 303 "), "{response}");

    let status = child.0.wait().unwrap();
    assert_eq!(status.code(), Some(0));
    std::fs::remove_dir_all(root).unwrap();
}
