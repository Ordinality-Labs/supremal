use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

const CONFIG_CLI_SCHEMA: &str = include_str!("../../../docs/schemas/config.schema.json");
const SUPREMAL_CONFIG_SCHEMA: &str =
    include_str!("../../../docs/schemas/supremal-config.schema.json");

fn temp_dir(label: &str) -> PathBuf {
    let id = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-cli-config-{label}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// Assert that a CLI JSON payload conforms to `docs/schemas/config.schema.json`.
fn assert_matches_config_cli_schema(payload: &Value) {
    let obj = payload.as_object().expect("envelope must be an object");
    assert_eq!(obj.len(), 4, "envelope must have exactly 4 keys: {obj:?}");
    assert_eq!(
        obj.get("schema").and_then(Value::as_str),
        Some("ordinality.forge.v1")
    );
    assert_eq!(obj.get("command").and_then(Value::as_str), Some("config"));
    assert!(obj.get("ok").and_then(Value::as_bool).is_some());

    let data = obj
        .get("data")
        .and_then(Value::as_object)
        .expect("data must be an object");

    if let Some(error) = data.get("error") {
        assert_eq!(data.len(), 1, "error data must only contain `error`");
        assert!(error.as_str().is_some_and(|s| !s.is_empty()));
        assert_eq!(obj.get("ok").and_then(Value::as_bool), Some(false));
        return;
    }

    assert_eq!(data.get("action").and_then(Value::as_str), Some("validate"));
    let valid = data
        .get("valid")
        .and_then(Value::as_bool)
        .expect("data.valid must be bool");
    assert_eq!(obj.get("ok").and_then(Value::as_bool), Some(valid));

    let source = data
        .get("source")
        .and_then(Value::as_object)
        .expect("data.source must be an object");
    match source.get("kind").and_then(Value::as_str) {
        Some("file") => {
            assert_eq!(source.len(), 2);
            assert!(
                source
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            );
        }
        Some("trunk") => {
            assert_eq!(source.len(), 3);
            assert!(
                source
                    .get("trunk")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            );
            assert!(
                source
                    .get("path")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            );
        }
        other => panic!("unexpected source.kind: {other:?}"),
    }

    let errors = data
        .get("errors")
        .and_then(Value::as_array)
        .expect("data.errors must be an array");
    for item in errors {
        let err_obj = item.as_object().expect("error item must be an object");
        assert_eq!(err_obj.len(), 2);
        assert!(err_obj.get("path").and_then(Value::as_str).is_some());
        assert!(
            err_obj
                .get("message")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        );
    }

    if valid {
        let summary = data
            .get("summary")
            .and_then(Value::as_object)
            .expect("valid result must include summary");
        assert_eq!(summary.len(), 4);
        assert!(summary.contains_key("schema_version"));
        assert!(
            summary
                .get("derived_files")
                .and_then(Value::as_u64)
                .is_some()
        );
        assert!(
            summary
                .get("trunk_checks")
                .and_then(Value::as_u64)
                .is_some()
        );
        assert!(summary.get("has_policy").and_then(Value::as_bool).is_some());
        assert!(errors.is_empty());
    } else {
        assert!(!errors.is_empty());
    }
}

#[test]
fn published_json_schemas_are_valid_draft_2020_12_and_strict() {
    let cli_schema: Value =
        serde_json::from_str(CONFIG_CLI_SCHEMA).expect("parse config.schema.json");
    assert_eq!(
        cli_schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        cli_schema["properties"]["schema"]["const"],
        "ordinality.forge.v1"
    );
    assert_eq!(cli_schema["properties"]["command"]["const"], "config");

    let repo_schema: Value =
        serde_json::from_str(SUPREMAL_CONFIG_SCHEMA).expect("parse supremal-config.schema.json");
    assert_eq!(
        repo_schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(repo_schema["additionalProperties"], false);
    assert_eq!(
        repo_schema["$defs"]["derived_file"]["additionalProperties"],
        false
    );
    assert_eq!(
        repo_schema["$defs"]["trunk_check"]["additionalProperties"],
        false
    );
    assert_eq!(
        repo_schema["$defs"]["policy"]["additionalProperties"],
        false
    );
    for key in [
        "$schema",
        "schema_version",
        "derived_files",
        "trunk_checks",
        "policy",
    ] {
        assert!(
            repo_schema["properties"].get(key).is_some(),
            "missing top-level property `{key}` in supremal-config.schema.json"
        );
    }
}

#[test]
fn config_validate_exits_0_on_valid_config_and_matches_schema() {
    let dir = temp_dir("valid");
    let config_path = dir.join(".supremal.json");
    let valid = json!({
        "$schema": "docs/schemas/supremal-config.schema.json",
        "schema_version": 1,
        "derived_files": [
            {
                "path": "scripts/file-size-ratchet-baseline.json",
                "rule": "add_differences",
                "format": "file_size_ratchet",
                "check": ["python3", "{tool}/scripts/check-file-size-ratchet.py", "--root", "{tree}"]
            }
        ],
        "trunk_checks": [
            {
                "name": "file-size-ratchet",
                "run": ["python3", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack", "--root", "{subject}"],
                "subject": "{tree}",
                "class": "whole-tree",
                "checker_paths": ["scripts/check-file-size-ratchet.py"],
                "timeout_secs": 30,
                "fast": true
            }
        ],
        "policy": {
            "trunk_branch": "main",
            "required_checks": ["file-size-ratchet"],
            "priority_labels": ["trunk-fix"],
            "batch_size_min": 1,
            "batch_size_max": 4,
            "solo_paths": ["crates/forge-core/"],
            "merge_method": "squash"
        }
    });
    fs::write(&config_path, valid.to_string()).unwrap();

    let out = run_sup(&[
        "config",
        "validate",
        "--path",
        config_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&payload);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["valid"], true);
    assert_eq!(payload["data"]["summary"]["derived_files"], 1);
    assert_eq!(payload["data"]["summary"]["trunk_checks"], 1);
    assert_eq!(payload["data"]["summary"]["has_policy"], true);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_validate_exits_1_on_unknown_keys_and_unsafe_commands() {
    let dir = temp_dir("invalid");
    let config_path = dir.join(".supremal.json");
    let invalid = json!({
        "schema_version": 1,
        "unknown_top": 123,
        "trunk_checks": [
            {
                "name": "evil",
                "run": ["bash", "{tree}/scripts/evil.sh"]
            }
        ],
        "policy": {
            "batch_size_min": 5,
            "batch_size_max": 2
        }
    });
    fs::write(&config_path, invalid.to_string()).unwrap();

    let out = run_sup(&[
        "config",
        "validate",
        "--path",
        config_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let payload: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&payload);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["data"]["valid"], false);
    let paths: Vec<&str> = payload["data"]["errors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"unknown_top"), "paths: {paths:?}");
    assert!(paths.contains(&"trunk_checks[0].run"), "paths: {paths:?}");
    assert!(paths.contains(&"policy.batch_size_min"), "paths: {paths:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_validate_exits_1_when_subject_lacks_explicit_placeholder() {
    let dir = temp_dir("missing-subject-placeholder");
    let config_path = dir.join(".supremal.json");
    let invalid = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "file-size-ratchet",
                "run": ["python3", "{tool}/scripts/check-file-size-ratchet.py", "--check-slack"],
                "subject": "{tree}",
                "class": "whole-tree",
                "checker_paths": ["scripts/check-file-size-ratchet.py"]
            }
        ]
    });
    fs::write(&config_path, invalid.to_string()).unwrap();

    let out = run_sup(&[
        "config",
        "validate",
        "--path",
        config_path.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let payload: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&payload);
    assert_eq!(payload["ok"], false);
    assert_eq!(payload["data"]["valid"], false);
    let errors = payload["data"]["errors"].as_array().unwrap();
    assert!(
        errors.iter().any(|e| {
            e["path"].as_str() == Some("trunk_checks[0].run")
                && e["message"]
                    .as_str()
                    .is_some_and(|m| m.contains("{subject}"))
        }),
        "errors: {errors:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_validate_trunk_reads_pinned_commit_ignoring_working_tree_and_candidate() {
    let dir = temp_dir("trunk");
    git_ok(&dir, &["init", "-b", "main"]);
    git_ok(&dir, &["config", "user.name", "Test"]);
    git_ok(&dir, &["config", "user.email", "test@example.invalid"]);

    let valid = json!({
        "schema_version": 1,
        "trunk_checks": [
            {
                "name": "ratchet",
                "run": ["{tool}/scripts/check", "{tree}"],
                "class": "whole-tree"
            }
        ]
    });
    fs::write(dir.join(".supremal.json"), valid.to_string()).unwrap();
    git_ok(&dir, &["add", ".supremal.json"]);
    git_ok(&dir, &["commit", "-m", "valid trunk config"]);
    let trunk_oid = git_ok(&dir, &["rev-parse", "HEAD"]);

    // Corrupt working tree .supremal.json (uncommitted) — --trunk must still validate trunk_oid!
    fs::write(dir.join(".supremal.json"), r#"{"bad_key": true}"#).unwrap();

    let out = run_sup(&[
        "config",
        "validate",
        "--trunk",
        &trunk_oid,
        "--repo",
        dir.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}",
        String::from_utf8_lossy(&out.stdout)
    );
    let payload: Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&payload);
    assert_eq!(payload["ok"], true);
    assert_eq!(payload["data"]["source"]["kind"], "trunk");
    assert_eq!(payload["data"]["source"]["trunk"], trunk_oid);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_validate_exits_64_on_bad_flags_and_74_on_unreadable_file() {
    // Bad flags -> 64
    let bad = run_sup(&["config", "validate", "--bogus", "--json"]);
    assert_eq!(bad.status.code(), Some(64));
    let bad_payload: Value = serde_json::from_slice(&bad.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&bad_payload);

    let both = run_sup(&[
        "config",
        "validate",
        "--path",
        ".supremal.json",
        "--trunk",
        "HEAD",
        "--json",
    ]);
    assert_eq!(both.status.code(), Some(64));
    let both_payload: Value = serde_json::from_slice(&both.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&both_payload);

    // Unreadable / missing file -> 74
    let dir = temp_dir("missing");
    let missing = dir.join("does-not-exist.json");
    let unreadable = run_sup(&[
        "config",
        "validate",
        "--path",
        missing.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(unreadable.status.code(), Some(74));
    let unreadable_payload: Value = serde_json::from_slice(&unreadable.stdout).expect("valid JSON");
    assert_matches_config_cli_schema(&unreadable_payload);

    let _ = fs::remove_dir_all(&dir);
}
