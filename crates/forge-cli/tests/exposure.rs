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
    assert_eq!(names, vec!["index_python", "index_rust", "publish"]);

    let item_required = schema["properties"]["data"]["properties"]["exposure"]["items"]["required"]
        .as_array()
        .unwrap();
    for entry in exposure {
        for key in item_required {
            let key = key.as_str().unwrap();
            assert!(entry.get(key).is_some(), "missing exposure.{key}");
        }
        assert_eq!(entry["source"], "static_workflow");
        let static_paths = entry["static_paths"].as_array().unwrap();
        assert!(static_paths.iter().any(|p| p == "crates/**"));
        assert!(static_paths.iter().any(|p| {
            p.as_str()
                .unwrap_or("")
                .contains("needs.gate.outputs.enabled")
        }));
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
    assert!(stdout.contains("static_workflow"));
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sup-exposure-{prefix}-{}-{}",
            std::process::id(),
            NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_workflow(repo_root: &Path, filename: &str, content: &str) {
    let dir = repo_root.join(".github").join("workflows");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(filename), content).unwrap();
}

#[test]
fn trunk_and_ui_use_supremal_json_trunk_branch_and_required_checks_offline() {
    let temp = TempDir::new("config");
    let repo_root = temp.path();
    let repo_str = repo_root.to_str().unwrap();

    std::fs::write(
        repo_root.join(".supremal.json"),
        r#"{
  "schema_version": 1,
  "policy": {
    "trunk_branch": "trunk",
    "required_checks": ["trunk_check"]
  }
}"#,
    )
    .unwrap();
    write_workflow(
        repo_root,
        "trunk.yml",
        r#"
name: Trunk
on:
  push:
    branches: [trunk]
    paths: ["src/**"]
jobs:
  trunk_check:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"#,
    );

    let trunk_json_out = run(&["trunk", "--repo", repo_str, "--json"]);
    assert!(trunk_json_out.status.success());
    let trunk_json: Value = serde_json::from_slice(&trunk_json_out.stdout).unwrap();
    assert_eq!(trunk_json["ok"], true);
    assert_eq!(
        trunk_json["data"]["missing_sources"],
        serde_json::json!(["rulesets", "historical_checks"])
    );
    let exposure = trunk_json["data"]["exposure"].as_array().unwrap();
    assert_eq!(exposure.len(), 1);
    assert_eq!(exposure[0]["check"], "trunk_check");
    assert_eq!(exposure[0]["source"], "static_workflow+local_config");
    assert!(
        exposure[0]["reason"]
            .as_str()
            .unwrap()
            .contains("required by local .supremal.json policy")
    );

    let trunk_text_out = run(&["trunk", "--repo", repo_str]);
    assert!(trunk_text_out.status.success());
    let text = String::from_utf8(trunk_text_out.stdout).unwrap();
    assert!(text.contains("trunk_check"));
    assert!(text.contains("static_workflow+local_config"));

    let ui_out = run(&["ui", "--repo", repo_str, "--json"]);
    assert!(ui_out.status.success());
    let ui_json: Value = serde_json::from_slice(&ui_out.stdout).unwrap();
    assert_eq!(
        ui_json["data"]["trunk"]["exposure"],
        trunk_json["data"]["exposure"]
    );
    assert_eq!(
        ui_json["data"]["trunk"]["missing_sources"],
        serde_json::json!(["rulesets", "historical_checks"])
    );
}

#[test]
fn trunk_and_ui_detect_git_master_branch_and_support_branch_override() {
    let temp = TempDir::new("git-master");
    let repo_root = temp.path();
    let repo_str = repo_root.to_str().unwrap();

    let status = Command::new("git")
        .current_dir(repo_root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["init", "-b", "master"])
        .status()
        .expect("git init");
    assert!(status.success());

    write_workflow(
        repo_root,
        "master.yml",
        r#"
name: Master
on:
  push:
    branches: [master]
    paths: ["src/**"]
jobs:
  master_check:
    runs-on: ubuntu-latest
    steps:
      - run: echo master
"#,
    );
    write_workflow(
        repo_root,
        "custom.yml",
        r#"
name: Custom
on:
  push:
    branches: [custom]
    paths: ["src/**"]
jobs:
  custom_check:
    runs-on: ubuntu-latest
    steps:
      - run: echo custom
"#,
    );

    // Automatically detects `master` from Git HEAD without .supremal.json.
    let trunk_out = run(&["trunk", "--repo", repo_str, "--json"]);
    assert!(trunk_out.status.success());
    let trunk_json: Value = serde_json::from_slice(&trunk_out.stdout).unwrap();
    assert_eq!(trunk_json["data"]["exposure"][0]["check"], "master_check");

    let ui_out = run(&["ui", "--repo", repo_str, "--json"]);
    assert!(ui_out.status.success());
    let ui_json: Value = serde_json::from_slice(&ui_out.stdout).unwrap();
    assert_eq!(
        ui_json["data"]["trunk"]["exposure"][0]["check"],
        "master_check"
    );

    // Explicit --branch overrides both .supremal.json and Git branch detection.
    std::fs::write(
        repo_root.join(".supremal.json"),
        r#"{"schema_version": 1, "policy": {"trunk_branch": "master"}}"#,
    )
    .unwrap();

    let override_trunk = run(&["trunk", "--repo", repo_str, "--branch", "custom", "--json"]);
    assert!(override_trunk.status.success());
    let override_json: Value = serde_json::from_slice(&override_trunk.stdout).unwrap();
    assert_eq!(
        override_json["data"]["exposure"].as_array().unwrap().len(),
        1
    );
    assert_eq!(
        override_json["data"]["exposure"][0]["check"],
        "custom_check"
    );

    let override_ui = run(&["ui", "--repo", repo_str, "--branch", "custom", "--json"]);
    assert!(override_ui.status.success());
    let override_ui_json: Value = serde_json::from_slice(&override_ui.stdout).unwrap();
    assert_eq!(
        override_ui_json["data"]["trunk"]["exposure"][0]["check"],
        "custom_check"
    );

    // Invalid branch names exit with usage error (64).
    for bad_args in [
        &["trunk", "--repo", repo_str, "--branch", "-bad"][..],
        &["trunk", "--repo", repo_str, "--branch", "bad..name"][..],
        &["trunk", "--repo", repo_str, "--branch"][..],
        &["ui", "--repo", repo_str, "--branch", "-bad"][..],
        &["ui", "--branch", "main"][..],
    ] {
        let out = run(bad_args);
        assert_eq!(
            out.status.code(),
            Some(64),
            "expected exit code 64 for {bad_args:?}"
        );
    }
}

#[test]
fn malformed_supremal_json_surfaces_validation_error_in_trunk_and_ui() {
    let temp = TempDir::new("malformed");
    let repo_root = temp.path();
    let repo_str = repo_root.to_str().unwrap();

    write_workflow(
        repo_root,
        "main.yml",
        r#"
name: Main
on:
  push:
    branches: [main]
    paths: ["src/**"]
jobs:
  main_check:
    runs-on: ubuntu-latest
    steps:
      - run: echo main
"#,
    );
    std::fs::write(
        repo_root.join(".supremal.json"),
        r#"{"policy": {"trunk_branch": "-bad"}}"#,
    )
    .unwrap();

    let trunk_json_out = run(&["trunk", "--repo", repo_str, "--json"]);
    assert_eq!(trunk_json_out.status.code(), Some(1));
    let trunk_json: Value = serde_json::from_slice(&trunk_json_out.stdout).unwrap();
    assert_eq!(trunk_json["ok"], false);
    assert_eq!(trunk_json["data"]["reason"], "invalid_local_config");
    assert_eq!(trunk_json["data"]["exposure"], serde_json::json!([]));
    let missing = trunk_json["data"]["missing_sources"].as_array().unwrap();
    assert!(
        missing
            .iter()
            .any(|s| s.as_str().unwrap_or("").contains("policy.trunk_branch")),
        "expected policy.trunk_branch in missing_sources: {missing:?}"
    );

    let trunk_text_out = run(&["trunk", "--repo", repo_str]);
    assert_eq!(trunk_text_out.status.code(), Some(1));
    let stderr = String::from_utf8(trunk_text_out.stderr).unwrap();
    assert!(stderr.contains("invalid .supremal.json"));
    assert!(stderr.contains("policy.trunk_branch"));

    let ui_out = run(&["ui", "--repo", repo_str, "--json"]);
    assert_eq!(ui_out.status.code(), Some(1));
    let ui_json: Value = serde_json::from_slice(&ui_out.stdout).unwrap();
    assert_eq!(ui_json["ok"], false);
    let err_msg = ui_json["data"]["error"].as_str().unwrap();
    assert!(err_msg.contains("invalid .supremal.json"));
    assert!(err_msg.contains("policy.trunk_branch"));
}
