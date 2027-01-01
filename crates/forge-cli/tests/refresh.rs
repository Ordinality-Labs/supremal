use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use forge_store::profile::Profile;
use forge_store::roles::RecordsStore;
use forge_store::{DerivedRecord, ObservationInput, RecordKind, SqliteStore};
use serde_json::{Value, json};

const REFRESH_SCHEMA_JSON: &str = include_str!("../../../docs/schemas/refresh.schema.json");
const BASELINE: &str = "scripts/file-size-ratchet-baseline.json";
const RATCHET_CHECK_PY: &str = r#"
import json, pathlib, sys
tree = pathlib.Path(sys.argv[1])
data = json.loads((tree / sys.argv[2]).read_text())
limit = data["max_lines"]
counts = {
    p.name: len(p.read_text().splitlines())
    for p in tree.glob("*.txt")
}
assert data["allowlist"] == {p: n for p, n in counts.items() if n > limit}, data
"#;

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-refresh-{label}-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(["-c", "user.name=Test", "-c", "user.email=test@example.com"])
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

fn python_bin() -> &'static str {
    ["python3", "python"]
        .into_iter()
        .find(|prog| {
            Command::new(prog)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        })
        .expect("python3 or python is required for refresh integration tests")
}

fn setup_derived_conflict_repo(root: &Path) -> (PathBuf, String, String) {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    let base: String = (0..1000).map(|i| format!("line {i}\n")).collect();
    fs::write(repo.join("large.txt"), &base).unwrap();
    fs::write(repo.join("check.py"), RATCHET_CHECK_PY).unwrap();
    fs::write(
        repo.join(".supremal.json"),
        json!({
            "derived_files": [{
                "path": BASELINE,
                "rule": "add_differences",
                "format": "file_size_ratchet",
                "check": [python_bin(), "{tool}/check.py", "{tree}", "{path}"]
            }]
        })
        .to_string(),
    )
    .unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let write_baseline = |lines: usize| {
        fs::write(
            repo.join(BASELINE),
            json!({
                "max_lines": 800,
                "allowlist": { "large.txt": lines },
                "test_allowlist": {},
                "inline_test_allowlist": {}
            })
            .to_string(),
        )
        .unwrap();
    };
    write_baseline(1000);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "base"]);

    git(&repo, &["switch", "-c", "change"]);
    fs::write(
        repo.join("large.txt"),
        format!("change 1\nchange 2\n{base}"),
    )
    .unwrap();
    write_baseline(1002);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "change"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);

    git(&repo, &["switch", "main"]);
    fs::write(repo.join("large.txt"), format!("{base}trunk\n")).unwrap();
    write_baseline(1001);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "trunk"]);
    let trunk = git(&repo, &["rev-parse", "HEAD"]);

    (repo, trunk, head)
}

fn setup_source_conflict_repo(root: &Path) -> (PathBuf, String, String) {
    let repo = root.join("src-repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("src.txt"), "base\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "base"]);

    git(&repo, &["switch", "-c", "change"]);
    fs::write(repo.join("src.txt"), "branch\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "change"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);

    git(&repo, &["switch", "main"]);
    fs::write(repo.join("src.txt"), "trunk\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "trunk"]);
    let trunk = git(&repo, &["rev-parse", "HEAD"]);

    (repo, trunk, head)
}

fn run_sup(args: &[&str], env_store: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
    cmd.args(args);
    match env_store {
        Some(path) => {
            cmd.env("SUP_STORE_PATH", path);
        }
        None => {
            cmd.env_remove("SUP_STORE_PATH");
        }
    }
    cmd.output().unwrap()
}

fn parse_and_validate(out: &Output) -> Value {
    let schema: Value =
        serde_json::from_str(REFRESH_SCHEMA_JSON).expect("parse docs/schemas/refresh.schema.json");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    validate_against_schema(&schema, &schema, &body, "$")
        .unwrap_or_else(|err| panic!("schema validation failed: {err}\npayload: {body}"));
    body
}

fn resolve_ref<'a>(root: &'a Value, reference: &str) -> &'a Value {
    let pointer = reference
        .strip_prefix('#')
        .unwrap_or_else(|| panic!("unsupported $ref: {reference}"));
    root.pointer(pointer)
        .unwrap_or_else(|| panic!("unresolved $ref: {reference}"))
}

fn matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        other => panic!("unsupported JSON Schema type: {other}"),
    }
}

fn matches_pattern(pattern: &str, value: &str) -> bool {
    match pattern {
        "^([0-9a-f]{40}|[0-9a-f]{64})$" => {
            (value.len() == 40 || value.len() == 64)
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        "^refs/heads/.+$" => value.starts_with("refs/heads/") && value.len() > "refs/heads/".len(),
        other => panic!("unsupported schema pattern in test validator: {other}"),
    }
}

fn validate_against_schema(
    root: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: schema node must be an object"))?;

    if let Some(reference) = obj.get("$ref").and_then(Value::as_str) {
        return validate_against_schema(root, resolve_ref(root, reference), value, path);
    }
    if let Some(expected_const) = obj.get("const")
        && value != expected_const
    {
        return Err(format!(
            "{path}: expected const {expected_const}, got {value}"
        ));
    }
    if let Some(enum_values) = obj.get("enum").and_then(Value::as_array)
        && !enum_values.contains(value)
    {
        return Err(format!("{path}: value {value} not in enum {enum_values:?}"));
    }
    if let Some(type_spec) = obj.get("type") {
        let valid = match type_spec {
            Value::String(expected) => matches_type(value, expected),
            Value::Array(types) => types
                .iter()
                .filter_map(Value::as_str)
                .any(|expected| matches_type(value, expected)),
            _ => return Err(format!("{path}: invalid type keyword {type_spec}")),
        };
        if !valid {
            return Err(format!("{path}: expected type {type_spec}, got {value}"));
        }
    }
    if let Some(min_len) = obj.get("minLength").and_then(Value::as_u64)
        && let Some(s) = value.as_str()
        && (s.chars().count() as u64) < min_len
    {
        return Err(format!("{path}: string shorter than minLength {min_len}"));
    }
    if let Some(minimum) = obj.get("minimum").and_then(Value::as_i64)
        && let Some(n) = value.as_i64()
        && n < minimum
    {
        return Err(format!("{path}: integer {n} < minimum {minimum}"));
    }
    if let Some(pattern) = obj.get("pattern").and_then(Value::as_str)
        && let Some(s) = value.as_str()
        && !matches_pattern(pattern, s)
    {
        return Err(format!("{path}: string '{s}' did not match /{pattern}/"));
    }
    if let Some(one_of) = obj.get("oneOf").and_then(Value::as_array) {
        let matches = one_of
            .iter()
            .filter(|branch| validate_against_schema(root, branch, value, path).is_ok())
            .count();
        if matches != 1 {
            return Err(format!(
                "{path}: expected exactly 1 oneOf match, got {matches}"
            ));
        }
    }
    if let Some(map) = value.as_object() {
        if let Some(required) = obj.get("required").and_then(Value::as_array) {
            for key in required.iter().filter_map(Value::as_str) {
                if !map.contains_key(key) {
                    return Err(format!("{path}: missing required key '{key}'"));
                }
            }
        }
        let properties = obj.get("properties").and_then(Value::as_object);
        let disallow_additional = obj.get("additionalProperties") == Some(&Value::Bool(false));
        for (key, val) in map {
            if let Some(prop_schema) = properties.and_then(|props| props.get(key)) {
                validate_against_schema(root, prop_schema, val, &format!("{path}.{key}"))?;
            } else if disallow_additional {
                return Err(format!("{path}: unexpected additional property '{key}'"));
            }
        }
    }
    if let Some(arr) = value.as_array()
        && let Some(items_schema) = obj.get("items")
    {
        for (idx, item) in arr.iter().enumerate() {
            validate_against_schema(root, items_schema, item, &format!("{path}[{idx}]"))?;
        }
    }
    Ok(())
}

#[test]
fn startup_pause_warns_on_valid_refresh_and_stays_quiet_on_usage_error() {
    let dir = TempDir::new("pause");
    let (repo, trunk, head) = setup_source_conflict_repo(&dir.0);
    let data_dir = dir.0.join("data");
    let db_path = dir.0.join("supremal.db");

    let mut store = SqliteStore::open(&db_path).unwrap();
    store
        .record_queue_pause("owner/repo", "trunk broken", 1_000)
        .unwrap();
    drop(store);

    // Usage error must NOT emit startup pause warning.
    let bad = run_sup(
        &[
            "refresh",
            repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &trunk,
            &head,
            "near",
        ],
        Some(&db_path),
    );
    assert_eq!(bad.status.code(), Some(64));
    assert!(!String::from_utf8_lossy(&bad.stderr).contains("WARNING:"));

    // Valid invocation emits startup pause warning on stderr and schema-valid JSON on stdout.
    let ok = run_sup(
        &[
            "refresh",
            repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &trunk,
            &head,
            "waiting",
            "no-incident",
            "--json",
        ],
        Some(&db_path),
    );
    assert_eq!(ok.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ok.stderr).contains("WARNING: owner/repo"));
    let body = parse_and_validate(&ok);
    assert_eq!(body["data"]["status"], "avoided");
    assert_eq!(body["data"]["reason"], "not_near_landing");
    assert_eq!(body["data"]["counts"]["avoided_not_near_landing"], 1);
}

#[test]
fn configured_whole_tree_checks_pass_and_reject_failing_candidates() {
    let dir = TempDir::new("checks");
    let (repo, trunk, head) = setup_derived_conflict_repo(&dir.0);
    let data_dir = dir.0.join("data");
    let db_path = dir.0.join("supremal.db");

    // Passing whole-tree check config.
    let pass_cfg = dir.0.join("pass-checks.json");
    fs::write(
        &pass_cfg,
        json!({
            "checks": [{
                "name": "ratchet",
                "program": python_bin(),
                "args": ["{tool}/check.py", "{tree}", BASELINE],
                "checker_paths": ["check.py"],
                "timeout_secs": 15,
                "fast": true,
                "class": "whole-tree"
            }]
        })
        .to_string(),
    )
    .unwrap();

    let passed = run_sup(
        &[
            "refresh",
            repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &trunk,
            &head,
            "near",
            "no-incident",
            "--db",
            db_path.to_str().unwrap(),
            "--checks",
            pass_cfg.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(
        passed.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&passed.stdout),
        String::from_utf8_lossy(&passed.stderr)
    );
    let body = parse_and_validate(&passed);
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["status"], "rehearsed");
    assert_eq!(body["data"]["whole_tree_checks"], json!(["ratchet"]));
    assert_eq!(body["data"]["counts"]["made_rehearsed"], 1);

    // Failing whole-tree check rejects candidate and returns status: "blocked".
    let fail_cfg = dir.0.join("fail-checks.json");
    fs::write(
        &fail_cfg,
        json!([{
            "name": "failing-gate",
            "program": python_bin(),
            "args": ["-c", "raise SystemExit(1)"],
            "timeout_secs": 15
        }])
        .to_string(),
    )
    .unwrap();

    let blocked = run_sup(
        &[
            "refresh",
            repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &trunk,
            &head,
            "near",
            "no-incident",
            "--db",
            db_path.to_str().unwrap(),
            "--checks",
            fail_cfg.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(blocked.status.code(), Some(1));
    let body = parse_and_validate(&blocked);
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["status"], "blocked");
    assert_eq!(body["data"]["reason"], "rehearsal_did_not_pass");
    assert_eq!(body["data"]["counts"]["made_rehearsed"], 1);
    assert_eq!(body["data"]["counts"]["blocked"], 1);
    assert_eq!(body["data"]["counts"]["total"], 2);
}

#[test]
fn execute_mode_refuses_without_a2_grant_and_records_refusal_in_store() {
    let dir = TempDir::new("exec-refuse");
    let (repo, trunk, head) = setup_derived_conflict_repo(&dir.0);
    let data_dir = dir.0.join("data");
    let profile = Profile::new(&dir.0, "ops").unwrap();
    let db_path = profile.database();
    drop(SqliteStore::open(&db_path).unwrap());

    let out = run_sup(
        &[
            "refresh",
            repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &trunk,
            &head,
            "near",
            "no-incident",
            "--db",
            db_path.to_str().unwrap(),
            "--execute",
            "--account",
            "github:github.com:42",
            "--repo-slug",
            "owner/repo",
            "--pull",
            "7",
            "--branch",
            "refs/heads/change",
            "--idempotency-key",
            "refresh-refuse-key",
            "--json",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    let body = parse_and_validate(&out);
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["status"], "blocked");
    assert_eq!(body["data"]["reason"], "action_refused");
    assert_eq!(body["data"]["action_state"], "refused");
    assert_eq!(body["data"]["action_id"], "refresh-refuse-key");
    assert_eq!(body["data"]["counts"]["blocked"], 1);

    let store = SqliteStore::open_readonly(&db_path).unwrap();
    let action = store
        .get_action("refresh-refuse-key")
        .unwrap()
        .expect("refused action must be recorded in SqliteStore");
    assert_eq!(action.state, "refused");
    let log = store.list_action_log("refresh-refuse-key").unwrap();
    assert_eq!(
        log.iter()
            .map(|e| e.entry.state.as_str())
            .collect::<Vec<_>>(),
        ["drafted", "previewed", "refused"]
    );
}

#[test]
fn open_incident_in_store_forces_avoided_and_all_statuses_validate_against_schema() {
    let dir = TempDir::new("all-statuses");
    let (src_repo, src_trunk, src_head) = setup_source_conflict_repo(&dir.0);
    let data_dir = dir.0.join("data");
    let db_path = dir.0.join("supremal.db");

    // 1. Source conflict -> agent_packet
    let packet = run_sup(
        &[
            "refresh",
            src_repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &src_trunk,
            &src_head,
            "near",
            "no-incident",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(packet.status.code(), Some(0));
    let body = parse_and_validate(&packet);
    assert_eq!(body["data"]["status"], "agent_packet");
    assert_eq!(body["data"]["do_not_push"], true);
    assert_eq!(body["data"]["counts"]["agent_packet"], 1);

    // 2. Open incident in SqliteStore forces status: "avoided", reason: "incident_open"
    let mut store = SqliteStore::open(&db_path).unwrap();
    let seq = store
        .append_observation(&ObservationInput {
            provider: "github".into(),
            instance: "github.com".into(),
            account: "acct".into(),
            native_id: "inc-open-1".into(),
            observed_at_ms: 1_000,
            occurred_at_ms: 1_000,
            payload_digest: "digest-inc-1".into(),
            payload: r#"{"id":"inc-open-1","status":"open"}"#.into(),
        })
        .unwrap()
        .unwrap();
    store
        .upsert_view(&DerivedRecord {
            kind: RecordKind::Incident,
            id: "inc-open-1".into(),
            source_seq: seq,
            payload: r#"{"id":"inc-open-1","status":"open","resolved_at_ms":null}"#.into(),
        })
        .unwrap();
    drop(store);

    let avoided = run_sup(
        &[
            "refresh",
            src_repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &src_trunk,
            &src_head,
            "near",
            "no-incident",
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(avoided.status.code(), Some(0));
    let body = parse_and_validate(&avoided);
    assert_eq!(body["data"]["status"], "avoided");
    assert_eq!(body["data"]["reason"], "incident_open");
    assert_eq!(body["data"]["counts"]["avoided_incident_open"], 1);
    assert_eq!(body["data"]["counts"]["agent_packet"], 1);
    assert_eq!(body["data"]["counts"]["total"], 2);

    // 3. Error status (invalid checks config) validates against schema
    let missing_checks = dir.0.join("does-not-exist.json");
    let err_out = run_sup(
        &[
            "refresh",
            src_repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &src_trunk,
            &src_head,
            "near",
            "no-incident",
            "--db",
            db_path.to_str().unwrap(),
            "--checks",
            missing_checks.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert_eq!(err_out.status.code(), Some(1));
    let body = parse_and_validate(&err_out);
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["status"], "error");
    assert_eq!(body["data"]["reason"], "invalid_checks_config");

    // 4. Text output mode
    let text_out = run_sup(
        &[
            "refresh",
            src_repo.to_str().unwrap(),
            data_dir.to_str().unwrap(),
            &src_trunk,
            &src_head,
            "waiting",
            "no-incident",
            "--text",
        ],
        None,
    );
    assert_eq!(text_out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(stdout.contains("Refresh: avoided (not_near_landing)."));

    // 5. Pushed envelope validates against refresh.schema.json
    let schema: Value = serde_json::from_str(REFRESH_SCHEMA_JSON).unwrap();
    let pushed_envelope = json!({
        "schema": "ordinality.forge.v1",
        "command": "refresh",
        "ok": true,
        "data": {
            "status": "pushed",
            "reason": "derived_conflict",
            "trunk": src_trunk,
            "head": src_head,
            "candidate": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "checks": "text_merge_derived_rules_and_whole_tree",
            "whole_tree_checks": ["ratchet"],
            "repository": "owner/repo",
            "pull": 7,
            "branch": "refs/heads/change",
            "action_id": "refresh:owner/repo:pull/7",
            "action_state": "confirmed",
            "counts": {
                "avoided": 1,
                "avoided_incident_open": 1,
                "avoided_not_near_landing": 0,
                "avoided_clean_text_merge": 0,
                "avoided_conflict_not_established": 0,
                "made": 1,
                "made_rehearsed": 0,
                "made_pushed": 1,
                "agent_packet": 1,
                "blocked": 0,
                "total": 3
            }
        }
    });
    validate_against_schema(&schema, &schema, &pushed_envelope, "$")
        .expect("pushed envelope must satisfy docs/schemas/refresh.schema.json");
}
