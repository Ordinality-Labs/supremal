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
    assert_eq!(
        view["data"]["landing"]["data_status"],
        expected["landing"]["data_status"]
    );
    assert_eq!(
        view["data"]["trunk"]["data_status"],
        expected["trunk"]["data_status"]
    );
    let change = &view["data"]["landing"]["groups"][0]["changes"][0];
    assert_eq!(change["change"]["trust"], "untrusted");
    assert_eq!(
        change["change"]["text"],
        expected["landing"]["groups"][0]["changes"][0]["change"]
    );
    assert_eq!(change["reason"]["trust"], "untrusted");
    assert_eq!(
        change["reason"]["text"],
        expected["landing"]["groups"][0]["changes"][0]["reason"]
    );
    assert_eq!(
        view["data"]["trunk"]["checks"][0]["name"]["trust"],
        "untrusted"
    );
    assert_eq!(
        view["data"]["trunk"]["checks"][0]["name"]["text"],
        expected["trunk"]["checks"][0]["name"]
    );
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
        value["data"]["landing"]["groups"][0]["changes"][0]["reason"]["trust"],
        "untrusted"
    );
    assert_eq!(
        value["data"]["landing"]["groups"][0]["changes"][0]["reason"]["text"],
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
