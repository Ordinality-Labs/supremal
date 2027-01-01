use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

use forge_store::{IncidentProjector, ObservationInput, SqliteStore, sha256_hex};
use serde_json::{Value, json};

fn obs(native_id: &str, occurred_at_ms: i64, payload: Value) -> ObservationInput {
    let payload = payload.to_string();
    ObservationInput {
        provider: "github".to_owned(),
        instance: "github.com".to_owned(),
        account: "acct-1".to_owned(),
        native_id: native_id.to_owned(),
        observed_at_ms: occurred_at_ms,
        occurred_at_ms,
        payload_digest: sha256_hex(payload.as_bytes()),
        payload,
    }
}

fn assert_matches_incident_item_schema(item: &Value, schema: &Value) {
    let item_def = &schema["$defs"]["incident_item"];
    let obj = item.as_object().expect("incident item must be object");
    let allowed: BTreeSet<&str> = item_def["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let required: BTreeSet<&str> = item_def["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let actual: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    assert_eq!(
        actual, required,
        "incident item keys must match required schema keys"
    );
    assert!(
        actual.is_subset(&allowed),
        "incident item has unexpected additionalProperties"
    );
    assert!(matches!(obj["status"].as_str(), Some("open" | "closed")));
    assert!(matches!(
        obj["attribution"].as_str(),
        Some("infrastructure" | "trunk" | "one_change" | "combination" | "unknown")
    ));
    let sig = obj["signature"].as_object().unwrap();
    let sig_keys: BTreeSet<&str> = sig.keys().map(String::as_str).collect();
    assert_eq!(
        sig_keys,
        BTreeSet::from(["check", "kind", "subject"]),
        "signature keys must match failure_signature schema"
    );
    assert!(!sig["check"].as_str().unwrap().is_empty());
    assert!(!sig["kind"].as_str().unwrap().is_empty());
    assert!(sig["subject"].is_string());
    assert!(obj["affected_batches"].as_u64().is_some());
    assert!(obj["affected_changes"].is_array());
    assert!(obj["opened_at_ms"].as_i64().is_some());
}

#[test]
fn sup_incident_reads_view_incidents_and_validates_against_incident_schema() {
    let root = std::env::temp_dir().join(format!("sup-cli-incidents-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let db = root.join("sup.db");

    let mut store = SqliteStore::open(&db).unwrap();
    store
        .append_observation(&obs(
            "trunk/c1",
            1_000,
            json!({
                "kind": "trunk",
                "commit": "c1",
                "landing_pr": 4568,
                "batch": "batch-4631",
                "batch_ran_check": false,
                "checks": [{
                    "name": "check (linux static)",
                    "verdict": "fail",
                    "text": "ERROR: scripts/experiment-2/selftest-perf.sh: 836 lines exceeds allowlist cap 800"
                }]
            }),
        ))
        .unwrap();
    store
        .append_observation(&obs(
            "batch/4650",
            2_000,
            json!({
                "kind": "queue_batch",
                "number": 4650,
                "members": [4568, 4493],
                "outcome": "failed",
                "jobs_failed": ["check (linux static)"],
                "failure_diagnostics": {
                    "check (linux static)": "ERROR: scripts/experiment-2/selftest-perf.sh: 840 lines exceeds allowlist cap 800"
                }
            }),
        ))
        .unwrap();
    store
        .append_observation(&obs(
            "trunk/c2",
            3_000,
            json!({
                "kind": "trunk",
                "commit": "c2",
                "checks": [{
                    "name": "check (linux static)",
                    "verdict": "pass"
                }]
            }),
        ))
        .unwrap();
    store
        .append_observation(&obs(
            "trunk/c3",
            4_000,
            json!({
                "kind": "trunk",
                "commit": "c3",
                "landing_pr": 4884,
                "checks": [{
                    "name": "check (linux static)",
                    "verdict": "fail",
                    "text": "ERROR: docs/prototypes/app.js: 912 lines exceeds allowlist cap 900"
                }]
            }),
        ))
        .unwrap();
    let mut projector = IncidentProjector::new();
    store
        .rebuild_views(1, |obs| projector.project(obs))
        .unwrap();
    drop(store);

    // 1. Human-readable CLI output lists the open incident and omits the closed one from open list.
    let text_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["incident"])
        .output()
        .unwrap();
    assert!(text_out.status.success());
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("Open incidents (1):"), "{text}");
    assert!(text.contains("inc-000002"), "{text}");
    assert!(text.contains("file-size-ratchet"), "{text}");
    assert!(text.contains("PR #4884"), "{text}");
    assert!(!text.contains("inc-000001"), "{text}");

    // 2. JSON CLI output validates strictly against docs/schemas/incident.schema.json.
    let json_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["incident", "--json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let payload: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    let schema_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/incident.schema.json");
    let schema: Value =
        serde_json::from_str(&std::fs::read_to_string(schema_path).unwrap()).unwrap();

    assert_eq!(payload["schema"], schema["properties"]["schema"]["const"]);
    assert_eq!(payload["command"], schema["properties"]["command"]["const"]);
    assert_eq!(payload["ok"], true);
    let data = &payload["data"];
    for key in schema["properties"]["data"]["required"].as_array().unwrap() {
        assert!(data.get(key.as_str().unwrap()).is_some(), "missing {key}");
    }
    let open = data["open_incidents"].as_array().unwrap();
    let items = data["items"].as_array().unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(items.len(), 2);
    for item in open.iter().chain(items.iter()) {
        assert_matches_incident_item_schema(item, &schema);
    }
    assert_eq!(open[0]["id"], "inc-000002");
    assert_eq!(open[0]["status"], "open");
    assert_eq!(items[0]["id"], "inc-000001");
    assert_eq!(items[0]["status"], "closed");

    std::fs::remove_dir_all(root).unwrap();
}
