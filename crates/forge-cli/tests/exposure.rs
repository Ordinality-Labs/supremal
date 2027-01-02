use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

#[test]
fn trunk_json_matches_trunk_view_and_schema_on_supremal_offline() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let repo_str = repo_root.to_str().unwrap();

    let trunk_out = run(&["trunk", "--repo", repo_str, "--json"]);
    assert!(trunk_out.status.success());
    let trunk_json: Value = serde_json::from_slice(&trunk_out.stdout).unwrap();

    // Validate against docs/schemas/trunk.schema.json contract.
    let schema: Value =
        serde_json::from_str(include_str!("../../../docs/schemas/trunk.schema.json")).unwrap();
    for key in schema["required"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        assert!(trunk_json.get(key).is_some(), "missing top-level key {key}");
    }
    assert_eq!(
        trunk_json["schema"],
        schema["properties"]["schema"]["const"]
    );
    assert_eq!(
        trunk_json["command"],
        schema["properties"]["command"]["const"]
    );
    assert_eq!(trunk_json["ok"], true);

    let data = &trunk_json["data"];
    for key in schema["properties"]["data"]["required"].as_array().unwrap() {
        let key = key.as_str().unwrap();
        assert!(data.get(key).is_some(), "missing data.{key}");
    }
    assert_eq!(data["data_status"], "partial");
    assert_eq!(
        data["missing_sources"],
        serde_json::json!(["rulesets", "historical_checks"])
    );

    let exposure = data["exposure"].as_array().unwrap();
    let names: Vec<_> = exposure
        .iter()
        .map(|entry| entry["check"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["index_python", "index_rust", "publish", "sync"]);

    let item_required = schema["properties"]["data"]["properties"]["exposure"]["items"]["required"]
        .as_array()
        .unwrap();
    for entry in exposure {
        for key in item_required {
            let key = key.as_str().unwrap();
            assert!(entry.get(key).is_some(), "missing exposure.{key}");
        }
        assert_eq!(entry["source"], "static_workflow");
        if entry["check"] == "sync" {
            assert_eq!(entry["skipped_paths"], serde_json::json!([]));
            assert!(
                entry["reason"]
                    .as_str()
                    .unwrap_or("")
                    .contains(".github/workflows/stitch-loop-sync.yml")
            );
        } else {
            let static_paths = entry["static_paths"].as_array().unwrap();
            assert!(static_paths.iter().any(|p| p == "crates/**"));
            assert!(static_paths.iter().any(|p| {
                p.as_str()
                    .unwrap_or("")
                    .contains("needs.gate.outputs.enabled")
            }));
        }
    }

    // Confirm sup trunk --json exposure matches TrunkView.exposure from sup ui --repo.
    let ui_out = run(&["ui", "--repo", repo_str, "--json"]);
    assert!(ui_out.status.success());
    let ui_json: Value = serde_json::from_slice(&ui_out.stdout).unwrap();
    assert_eq!(data["exposure"], ui_json["data"]["trunk"]["exposure"]);
    assert_eq!(
        data["missing_sources"],
        ui_json["data"]["trunk"]["missing_sources"]
    );
    assert_eq!(data["data_status"], ui_json["data"]["trunk"]["data_status"]);

    // Verify human-readable CLI text output surfaces exposed checks and missing sources.
    let text_out = run(&["trunk", "--repo", repo_str]);
    assert!(text_out.status.success());
    let stdout = String::from_utf8(text_out.stdout).unwrap();
    assert!(stdout.contains("missing sources: rulesets, historical_checks"));
    assert!(stdout.contains("index_rust"));
    assert!(stdout.contains("index_python"));
    assert!(stdout.contains("publish"));
    assert!(stdout.contains("sync"));
    assert!(stdout.contains("static_workflow"));
}
