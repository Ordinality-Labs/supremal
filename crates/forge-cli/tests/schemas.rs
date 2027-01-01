use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use foundation_jsonschema::{Validator, validator_for};
use serde_json::{Value, json};

const REGISTERED_CLI_JSON_COMMANDS: &[&str] = &[
    "budget",
    "claim",
    "claims",
    "classify",
    "delegate",
    "diff",
    "doctor",
    "heartbeat",
    "incident",
    "init",
    "next",
    "packet",
    "profile",
    "refresh",
    "rehearse",
    "release",
    "report-landing",
    "result",
    "reviews",
    "route-sim",
    "stop",
    "suggest-order",
    "takeover",
    "trunk",
    "why",
];

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn schemas_dir() -> PathBuf {
    repo_root().join("docs").join("schemas")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("sup-schema-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn load_validators() -> BTreeMap<String, Validator> {
    let dir = schemas_dir();
    let mut validators = BTreeMap::new();
    for entry in fs::read_dir(&dir).expect("read docs/schemas") {
        let path = entry.expect("dir entry").path();
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(stem) = file_name.strip_suffix(".schema.json") else {
            continue;
        };
        let raw = fs::read_to_string(&path).expect("read schema file");
        let schema: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|err| panic!("invalid JSON in {}: {err}", path.display()));
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema",
            "{} must declare Draft 2020-12",
            path.display()
        );
        let validator = validator_for(&schema)
            .unwrap_or_else(|err| panic!("failed to compile {}: {err}", path.display()));
        validators.insert(stem.to_owned(), validator);
    }
    validators
}

fn assert_valid(
    validators: &BTreeMap<String, Validator>,
    covered: &mut BTreeSet<String>,
    schema_name: &str,
    payload: &Value,
    expected_ok: bool,
    context: &str,
) {
    assert_eq!(
        payload["ok"], expected_ok,
        "{context}: expected ok={expected_ok}, got payload={payload}"
    );
    let validator = validators
        .get(schema_name)
        .unwrap_or_else(|| panic!("missing compiled schema '{schema_name}' for {context}"));
    if let Err(err) = validator.validate(payload) {
        panic!(
            "schema validation failed for '{schema_name}' ({context}):\nerror: {err}\npayload: {payload}"
        );
    }
    covered.insert(schema_name.to_owned());
}

fn sup(args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
    cmd.current_dir(repo_root()).args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn sup")
}

fn parse_stdout_json(output: &Output, context: &str) -> Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "{context}: stdout is not valid JSON ({err})\nstatus: {:?}\nstdout: {stdout}\nstderr: {}",
            output.status.code(),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn git(repo: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(repo)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        status.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

fn make_git_repo(root: &Path) -> PathBuf {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).expect("create repo dir");
    git(&repo, &["init", "-b", "main"]);
    fs::write(repo.join("file.txt"), "base\n").expect("write base");
    git(&repo, &["add", "file.txt"]);
    git(&repo, &["commit", "-m", "base"]);
    git(&repo, &["checkout", "-b", "feature"]);
    fs::write(repo.join("file.txt"), "base\nfeature\n").expect("write feature");
    git(&repo, &["add", "file.txt"]);
    git(&repo, &["commit", "-m", "feature"]);
    git(&repo, &["checkout", "main"]);
    repo
}

fn write_events_fixture(root: &Path) -> PathBuf {
    let path = root.join("events.jsonl");
    let lines = [
        json!({"kind":"revision","number":42,"index":0,"oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","committed_at":1_700_000_000,"timestamp_ms":1_700_000_000_000u64,"sequence":1}),
        json!({"kind":"pr_check","number":42,"index":0,"name":"Gitleaks secret scan","conclusion":"SUCCESS","submitted_at":1_700_000_010,"started_at":1_700_000_015,"completed_at":1_700_000_025,"timestamp_ms":1_700_000_025_000u64,"sequence":2}),
        json!({"kind":"pr_landed","number":42,"timestamp_ms":1_700_000_060_000u64,"sequence":3}),
    ];
    let body = lines
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&path, body).expect("write events fixture");
    path
}

#[test]
fn every_registered_cli_json_command_has_a_published_draft_2020_12_schema() {
    let validators = load_validators();
    for command in REGISTERED_CLI_JSON_COMMANDS {
        assert!(
            validators.contains_key(*command),
            "registered CLI JSON command '{command}' lacks docs/schemas/{command}.schema.json"
        );
    }
}

#[test]
fn schema_validators_reject_missing_ok_and_unmodeled_fields() {
    let validators = load_validators();

    let missing_ok_stop = json!({
        "schema": "ordinality.forge.v1",
        "command": "stop",
        "data": {
            "stopped": true,
            "revoked_grants": 0,
            "revoked_claims": 0,
            "actions": [],
            "paused_queues": [],
            "warnings": []
        }
    });
    assert!(
        validators["stop"].validate(&missing_ok_stop).is_err(),
        "stop.schema.json must reject envelopes missing the required ok field"
    );

    let unmodeled_why = json!({
        "schema": "ordinality.forge.v1",
        "command": "why",
        "ok": true,
        "data": {
            "change": "pr-42",
            "step": "unknown",
            "reason_code": "data_missing_or_stale",
            "do_not_push": false,
            "unexpected_field": 123
        }
    });
    assert!(
        validators["why"].validate(&unmodeled_why).is_err(),
        "why.schema.json must reject unmodeled fields"
    );
}

#[test]
fn all_cli_json_commands_conform_to_published_schemas_on_success_and_error_paths() {
    let validators = load_validators();
    let mut covered = BTreeSet::new();
    let root = temp_dir("cli");
    let store_path = root.join("supremal.db");
    let data_dir = root.join("data");
    fs::create_dir_all(&data_dir).expect("create data dir");
    let store_str = store_path.to_str().unwrap();
    let data_str = data_dir.to_str().unwrap();
    let missing_path = root.join("does-not-exist.json");
    let missing_str = missing_path.to_str().unwrap();
    let repo = make_git_repo(&root);
    let repo_str = repo.to_str().unwrap();
    let events_path = write_events_fixture(&root);
    let events_str = events_path.to_str().unwrap();
    let env_store = [("SUP_STORE_PATH", store_path.as_path())];
    let env_data = [("SUP_DATA_DIR", data_dir.as_path())];

    // 1. init
    let out = sup(&["init", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "init",
        &parse_stdout_json(&out, "init"),
        true,
        "init ok",
    );

    // 2. trunk
    let out = sup(&["trunk", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "trunk",
        &parse_stdout_json(&out, "trunk"),
        true,
        "trunk ok",
    );

    // 3. next (default + --head success + --head error)
    let out = sup(&["next", "--json"], &env_store);
    let next_default = parse_stdout_json(&out, "next default");
    assert!(next_default["data"].get("next_cursor").is_some());
    assert!(next_default["data"].get("has_more").is_some());
    assert_valid(
        &validators,
        &mut covered,
        "next",
        &next_default,
        true,
        "next default",
    );

    let out = sup(
        &["next", "--head", "feature", "--repo", repo_str, "--json"],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "next",
        &parse_stdout_json(&out, "next --head"),
        true,
        "next --head ok",
    );

    let out = sup(
        &["next", "--head", "feature", "--repo", missing_str, "--json"],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "next",
        &parse_stdout_json(&out, "next --head err"),
        false,
        "next --head err",
    );

    // 4. why (default + --events full + usage error + unreadable error)
    let out = sup(&["why", "pr-42", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "why",
        &parse_stdout_json(&out, "why default"),
        true,
        "why default",
    );

    let out = sup(&["why", "42", "--events", events_str, "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "why",
        &parse_stdout_json(&out, "why --events"),
        true,
        "why --events",
    );

    let out = sup(&["why", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "why",
        &parse_stdout_json(&out, "why missing arg"),
        false,
        "why missing arg",
    );

    let out = sup(
        &["why", "42", "--events", missing_str, "--json"],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "why",
        &parse_stdout_json(&out, "why unreadable"),
        false,
        "why unreadable",
    );

    // 5. incident
    let out = sup(&["incident", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "incident",
        &parse_stdout_json(&out, "incident"),
        true,
        "incident ok",
    );

    // 6. doctor
    let out = sup(&["doctor", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "doctor",
        &parse_stdout_json(&out, "doctor"),
        true,
        "doctor ok",
    );

    // 7. packet (ok + unreadable error)
    let out = sup(&["packet", "pr-42", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "packet",
        &parse_stdout_json(&out, "packet ok"),
        true,
        "packet ok",
    );

    let out = sup(
        &["packet", "pr-42", "--input", missing_str, "--json"],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "packet",
        &parse_stdout_json(&out, "packet err"),
        false,
        "packet err",
    );

    // 8. rehearse (default advice + input advice + git rehearsal + error)
    let out = sup(&["rehearse", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "rehearse",
        &parse_stdout_json(&out, "rehearse default"),
        true,
        "rehearse default",
    );

    let rehearsal_fixture = repo_root().join("crates/forge-cli/tests/rehearsal.json");
    let out = sup(
        &[
            "rehearse",
            "--input",
            rehearsal_fixture.to_str().unwrap(),
            "--json",
        ],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "rehearse",
        &parse_stdout_json(&out, "rehearse input"),
        false,
        "rehearse input incomplete",
    );

    let out = sup(
        &[
            "rehearse", "--repo", repo_str, "--head", "feature", "--json",
        ],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "rehearse",
        &parse_stdout_json(&out, "rehearse git"),
        true,
        "rehearse git",
    );

    let out = sup(&["rehearse", "--repo", missing_str, "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "rehearse",
        &parse_stdout_json(&out, "rehearse err"),
        false,
        "rehearse err",
    );

    // 9-14. delegate, claim, claims, heartbeat, takeover, release (success + error paths)
    let claims_db = root.join("claims.db");
    let claims_db_str = claims_db.to_str().unwrap();

    let out = sup(
        &[
            "delegate",
            "--store",
            claims_db_str,
            "--human",
            "alice",
            "--scope",
            "change",
            "--repository",
            "org/repo",
            "--target",
            "pr-1",
            "--delegation-id",
            "del-1",
            "--agent",
            "agent-1",
            "--ttl-ms",
            "60000",
            "--max-attempts",
            "3",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "delegate",
        &parse_stdout_json(&out, "delegate ok"),
        true,
        "delegate ok",
    );

    let out = sup(&["delegate", "--store", claims_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "delegate",
        &parse_stdout_json(&out, "delegate err"),
        false,
        "delegate err",
    );

    let out = sup(
        &[
            "claim",
            "--store",
            claims_db_str,
            "--actor",
            "agent-1",
            "--scope",
            "change",
            "--repository",
            "org/repo",
            "--target",
            "pr-1",
            "--delegation-id",
            "del-1",
            "--ttl-ms",
            "30000",
            "--json",
        ],
        &[],
    );
    let claim_payload = parse_stdout_json(&out, "claim ok");
    let claim_id = claim_payload["data"]["claim_id"]
        .as_i64()
        .unwrap()
        .to_string();
    assert_valid(
        &validators,
        &mut covered,
        "claim",
        &claim_payload,
        true,
        "claim ok",
    );

    let out = sup(&["claim", "--store", claims_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "claim",
        &parse_stdout_json(&out, "claim err"),
        false,
        "claim err",
    );

    let out = sup(&["claims", "--store", claims_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "claims",
        &parse_stdout_json(&out, "claims ok"),
        true,
        "claims ok",
    );

    let out = sup(
        &[
            "claims",
            "--store",
            claims_db_str,
            "--bad-flag",
            "x",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "claims",
        &parse_stdout_json(&out, "claims err"),
        false,
        "claims err",
    );

    let out = sup(
        &[
            "heartbeat",
            "--store",
            claims_db_str,
            "--actor",
            "agent-1",
            "--claim-id",
            &claim_id,
            "--ttl-ms",
            "30000",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "heartbeat",
        &parse_stdout_json(&out, "heartbeat ok"),
        true,
        "heartbeat ok",
    );

    let out = sup(&["heartbeat", "--store", claims_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "heartbeat",
        &parse_stdout_json(&out, "heartbeat err"),
        false,
        "heartbeat err",
    );

    let out = sup(
        &[
            "takeover",
            "--store",
            claims_db_str,
            "--human",
            "alice",
            "--claim-id",
            &claim_id,
            "--ttl-ms",
            "30000",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "takeover",
        &parse_stdout_json(&out, "takeover ok"),
        true,
        "takeover ok",
    );

    let out = sup(&["takeover", "--store", claims_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "takeover",
        &parse_stdout_json(&out, "takeover err"),
        false,
        "takeover err",
    );

    let out = sup(
        &[
            "release",
            "--store",
            claims_db_str,
            "--human",
            "alice",
            "--claim-id",
            &claim_id,
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "release",
        &parse_stdout_json(&out, "release ok"),
        true,
        "release ok",
    );

    let out = sup(&["release", "--store", claims_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "release",
        &parse_stdout_json(&out, "release err"),
        false,
        "release err",
    );

    // 15. stop (success on existing DB + missing DB error + invalid args error)
    let out = sup(
        &["stop", "--json"],
        &[("SUP_STORE_PATH", claims_db.as_path())],
    );
    assert_valid(
        &validators,
        &mut covered,
        "stop",
        &parse_stdout_json(&out, "stop ok"),
        true,
        "stop ok",
    );

    let out = sup(
        &["stop", "--json"],
        &[("SUP_STORE_PATH", missing_path.as_path())],
    );
    assert_valid(
        &validators,
        &mut covered,
        "stop",
        &parse_stdout_json(&out, "stop missing db"),
        false,
        "stop missing db",
    );

    let out = sup(
        &["stop", "--reason", "--json"],
        &[("SUP_STORE_PATH", claims_db.as_path())],
    );
    assert_valid(
        &validators,
        &mut covered,
        "stop",
        &parse_stdout_json(&out, "stop usage err"),
        false,
        "stop usage err",
    );

    // 16. report-landing
    let out = sup(&["report", "landing", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "report-landing",
        &parse_stdout_json(&out, "report landing"),
        true,
        "report landing ok",
    );

    // 17. suggest-order (empty + fixture + error)
    let out = sup(&["suggest", "order", "--json"], &env_store);
    assert_valid(
        &validators,
        &mut covered,
        "suggest-order",
        &parse_stdout_json(&out, "suggest order empty"),
        true,
        "suggest order empty",
    );

    let out = sup(
        &[
            "suggest",
            "order",
            "--input",
            rehearsal_fixture.to_str().unwrap(),
            "--json",
        ],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "suggest-order",
        &parse_stdout_json(&out, "suggest order fixture"),
        true,
        "suggest order fixture",
    );

    let out = sup(
        &["suggest", "order", "--input", missing_str, "--json"],
        &env_store,
    );
    assert_valid(
        &validators,
        &mut covered,
        "suggest-order",
        &parse_stdout_json(&out, "suggest order err"),
        false,
        "suggest order err",
    );

    // 18. refresh (avoided ok + invalid args error + preparation failed error)
    let refresh_dir = root.join("refresh-data");
    let refresh_dir_str = refresh_dir.to_str().unwrap();
    let out = sup(
        &[
            "refresh",
            repo_str,
            refresh_dir_str,
            "main",
            "feature",
            "waiting",
            "no-incident",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "refresh",
        &parse_stdout_json(&out, "refresh avoided"),
        true,
        "refresh avoided",
    );

    let out = sup(&["refresh", "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "refresh",
        &parse_stdout_json(&out, "refresh usage err"),
        false,
        "refresh usage err",
    );

    let out = sup(
        &[
            "refresh",
            missing_str,
            refresh_dir_str,
            "main",
            "feature",
            "near",
            "no-incident",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "refresh",
        &parse_stdout_json(&out, "refresh prep err"),
        false,
        "refresh prep err",
    );

    // 19. diff (unified + split + error)
    let out = sup(
        &[
            "diff", "--repo", repo_str, "--base", "main", "--head", "feature", "--mode", "unified",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "diff",
        &parse_stdout_json(&out, "diff unified"),
        true,
        "diff unified",
    );

    let out = sup(
        &[
            "diff", "--repo", repo_str, "--base", "main", "--head", "feature", "--mode", "split",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "diff",
        &parse_stdout_json(&out, "diff split"),
        true,
        "diff split",
    );

    let out = sup(&["diff", "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "diff",
        &parse_stdout_json(&out, "diff err"),
        false,
        "diff err",
    );

    // 20. classify (ok + usage error + unreadable error)
    let classify_fixture =
        repo_root().join("fixtures/ordinality-2026-12-28/windows-shard-failures.json");
    let out = sup(
        &[
            "classify",
            "--input",
            classify_fixture.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "classify",
        &parse_stdout_json(&out, "classify ok"),
        true,
        "classify ok",
    );

    let out = sup(&["classify", "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "classify",
        &parse_stdout_json(&out, "classify usage err"),
        false,
        "classify usage err",
    );

    let out = sup(&["classify", "--input", missing_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "classify",
        &parse_stdout_json(&out, "classify unreadable"),
        false,
        "classify unreadable",
    );

    // 21. result (reuse-policy + reuse-log + explain ok + explain stale + usage error)
    let result_db = root.join("result.db");
    let result_db_str = result_db.to_str().unwrap();
    let out = sup(
        &[
            "result",
            "reuse-policy",
            "--check",
            "lint",
            "--store",
            result_db_str,
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "result",
        &parse_stdout_json(&out, "result reuse-policy"),
        true,
        "result reuse-policy",
    );

    let out = sup(
        &["result", "reuse-log", "--store", result_db_str, "--json"],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "result",
        &parse_stdout_json(&out, "result reuse-log"),
        true,
        "result reuse-log",
    );

    let explain_ok_path = root.join("explain-ok.json");
    fs::write(
        &explain_ok_path,
        json!({
            "result": {
                "id": "r1", "verdict": "pass", "tree": "t1", "base_commit": "b1",
                "check_name": "lint", "workflow_digest": "w1", "environment": "linux",
                "reporter": "ci", "reporter_trusted": true
            },
            "candidate": {
                "tree": "t1", "base_commit": "b1", "check_name": "lint",
                "workflow_digest": "w1", "environment": "linux", "reporter": "ci",
                "reporter_trusted": true
            }
        })
        .to_string(),
    )
    .unwrap();
    let out = sup(
        &[
            "result",
            "explain",
            "--input",
            explain_ok_path.to_str().unwrap(),
            "--store",
            result_db_str,
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "result",
        &parse_stdout_json(&out, "result explain ok"),
        true,
        "result explain ok",
    );

    let out = sup(&["result", "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "result",
        &parse_stdout_json(&out, "result usage err"),
        false,
        "result usage err",
    );

    // 22. budget (set + list + credit + status err + usage err)
    let budget_db = root.join("budget.db");
    let budget_db_str = budget_db.to_str().unwrap();
    let out = sup(
        &[
            "budget",
            "set",
            "--store",
            budget_db_str,
            "--money",
            "1000",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "budget",
        &parse_stdout_json(&out, "budget set"),
        true,
        "budget set",
    );

    let out = sup(&["budget", "list", "--store", budget_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "budget",
        &parse_stdout_json(&out, "budget list"),
        true,
        "budget list",
    );

    let out = sup(
        &[
            "budget",
            "credit",
            "--store",
            budget_db_str,
            "--provider",
            "gh",
            "--account",
            "acct",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "budget",
        &parse_stdout_json(&out, "budget credit"),
        true,
        "budget credit",
    );

    let out = sup(
        &[
            "budget",
            "status",
            "--store",
            budget_db_str,
            "--id",
            "missing",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "budget",
        &parse_stdout_json(&out, "budget status err"),
        false,
        "budget status err",
    );

    let out = sup(&["budget", "unknown", "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "budget",
        &parse_stdout_json(&out, "budget usage err"),
        false,
        "budget usage err",
    );

    // 23. reviews (save + inbox + list + check current + check stale + delete + usage err)
    let reviews_db = root.join("reviews.db");
    let reviews_db_str = reviews_db.to_str().unwrap();
    let out = sup(
        &[
            "reviews",
            "draft",
            "save",
            "--store",
            reviews_db_str,
            "--id",
            "d1",
            "--provider",
            "github",
            "--instance",
            "github.com",
            "--account",
            "alice",
            "--repository",
            "org/repo",
            "--change",
            "pr-1",
            "--revision",
            "rev1",
            "--body",
            "looks good",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews draft save"),
        true,
        "reviews draft save",
    );

    let out = sup(&["reviews", "--store", reviews_db_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews inbox"),
        true,
        "reviews inbox",
    );

    let out = sup(
        &[
            "reviews",
            "draft",
            "list",
            "--store",
            reviews_db_str,
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews draft list"),
        true,
        "reviews draft list",
    );

    let out = sup(
        &[
            "reviews",
            "draft",
            "check",
            "--store",
            reviews_db_str,
            "--id",
            "d1",
            "--revision",
            "rev1",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews draft check ok"),
        true,
        "reviews draft check ok",
    );

    let out = sup(
        &[
            "reviews",
            "draft",
            "check",
            "--store",
            reviews_db_str,
            "--id",
            "d1",
            "--revision",
            "rev2",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews draft check stale"),
        false,
        "reviews draft check stale",
    );

    let out = sup(
        &[
            "reviews",
            "draft",
            "delete",
            "--store",
            reviews_db_str,
            "--id",
            "d1",
            "--json",
        ],
        &[],
    );
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews draft delete"),
        true,
        "reviews draft delete",
    );

    let out = sup(&["reviews", "--invalid", "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "reviews",
        &parse_stdout_json(&out, "reviews usage err"),
        false,
        "reviews usage err",
    );

    // 24. route-sim (ok + unreadable error)
    let out = sup(&["route-sim", "--events", events_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "route-sim",
        &parse_stdout_json(&out, "route-sim ok"),
        true,
        "route-sim ok",
    );

    let out = sup(&["route-sim", "--events", missing_str, "--json"], &[]);
    assert_valid(
        &validators,
        &mut covered,
        "route-sim",
        &parse_stdout_json(&out, "route-sim err"),
        false,
        "route-sim err",
    );

    // 25. profile (gh-config + bind + search + suggest + open err + usage err)
    let account = forge_core::account::AccountId::new("github", "github.com", "123").unwrap();
    let work_profile = forge_store::profile::Profile::new(&data_dir, "work").unwrap();
    {
        let mut store = forge_store::SqliteStore::open(work_profile.database()).unwrap();
        store.activate_account(&account).unwrap();
    }
    let out = sup(
        &[
            "profile",
            "work",
            "gh-config",
            "github:github.com:123",
            "--json",
        ],
        &env_data,
    );
    assert_valid(
        &validators,
        &mut covered,
        "profile",
        &parse_stdout_json(&out, "profile gh-config"),
        true,
        "profile gh-config",
    );

    let out = sup(
        &[
            "profile",
            "work",
            "bind",
            "org/repo",
            "github:github.com:123",
            "--json",
        ],
        &env_data,
    );
    assert_valid(
        &validators,
        &mut covered,
        "profile",
        &parse_stdout_json(&out, "profile bind"),
        true,
        "profile bind",
    );

    let out = sup(&["profile", "work", "search", "repo", "--json"], &env_data);
    assert_valid(
        &validators,
        &mut covered,
        "profile",
        &parse_stdout_json(&out, "profile search"),
        true,
        "profile search",
    );

    let out = sup(&["profile", "work", "suggest", "repo", "--json"], &env_data);
    assert_valid(
        &validators,
        &mut covered,
        "profile",
        &parse_stdout_json(&out, "profile suggest"),
        true,
        "profile suggest",
    );

    let out = sup(
        &[
            "profile",
            "work",
            "open",
            "github.com",
            "org/missing",
            "--json",
        ],
        &env_data,
    );
    assert_valid(
        &validators,
        &mut covered,
        "profile",
        &parse_stdout_json(&out, "profile open err"),
        false,
        "profile open err",
    );

    let out = sup(&["profile", "--json"], &env_data);
    assert_valid(
        &validators,
        &mut covered,
        "profile",
        &parse_stdout_json(&out, "profile usage err"),
        false,
        "profile usage err",
    );

    // Ensure every registered CLI JSON command was validated.
    for command in REGISTERED_CLI_JSON_COMMANDS {
        assert!(
            covered.contains(*command),
            "integration test did not exercise registered CLI JSON command '{command}'"
        );
    }

    let _ = fs::remove_dir_all(&root);
    let _ = data_str;
    let _ = store_str;
}

#[test]
fn mcp_tools_conform_to_published_schemas_on_success_and_error_paths() {
    let validators = load_validators();
    let mut covered = BTreeSet::new();
    let root = temp_dir("mcp");
    let db_path = root.join("mcp.db");
    let db_str = db_path.to_str().unwrap();
    let events_path = write_events_fixture(&root);
    let events_str = events_path.to_str().unwrap();

    // Pre-issue a delegation so agent MCP calls can claim, heartbeat, and release.
    let del = sup(
        &[
            "delegate",
            "--store",
            db_str,
            "--human",
            "alice",
            "--scope",
            "change",
            "--repository",
            "org/repo",
            "--target",
            "pr-9",
            "--delegation-id",
            "del-mcp",
            "--agent",
            "agent-mcp",
            "--ttl-ms",
            "60000",
            "--max-attempts",
            "3",
            "--json",
        ],
        &[],
    );
    assert!(del.status.success());

    let requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"forge_trunk","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"forge_next","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"forge_why","arguments":{"change":"42"}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"forge_packet","arguments":{"change":"pr-9"}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"forge_rehearse","arguments":{"changes":[{"id":"pr-9","diff_size":10,"rehearsal":{"state":"rehearsed"}}]}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"forge_rehearse","arguments":{"changes":[{"id":"pr-10","diff_size":10,"rehearsal":{"state":"unrehearsed","kind":"timeout","limit_secs":5}}]}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"forge_claims","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"forge_claim","arguments":{"scope":"change","repository":"org/repo","target":"pr-9","delegation_id":"del-mcp","ttl_ms":30000}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"forge_claim","arguments":{"scope":"change","repository":"org/repo","target":"pr-9","delegation_id":"bad-del","ttl_ms":30000}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"forge_heartbeat","arguments":{"claim_id":1,"ttl_ms":30000}}}),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"forge_heartbeat","arguments":{"claim_id":999,"ttl_ms":30000}}}),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"forge_takeover","arguments":{"claim_id":1,"ttl_ms":30000}}}),
        json!({"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"forge_release","arguments":{"claim_id":1}}}),
        json!({"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"forge_release","arguments":{"claim_id":999}}}),
    ];

    let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(repo_root())
        .args([
            "mcp",
            "--actor",
            "agent-mcp",
            "--store",
            db_str,
            "--events",
            events_str,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sup mcp");
    {
        let mut stdin = child.stdin.take().unwrap();
        for req in &requests {
            writeln!(stdin, "{req}").unwrap();
        }
    }
    let output = child.wait_with_output().expect("wait sup mcp");
    assert!(
        output.status.success(),
        "sup mcp failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let responses: Vec<Value> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid JSON-RPC line"))
        .collect();
    assert_eq!(responses.len(), requests.len());

    let listed_tools: BTreeSet<String> = responses[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect();
    for tool in [
        "forge_trunk",
        "forge_next",
        "forge_why",
        "forge_packet",
        "forge_rehearse",
        "forge_claims",
        "forge_claim",
        "forge_heartbeat",
        "forge_release",
        "forge_takeover",
    ] {
        assert!(listed_tools.contains(tool), "tools/list missing {tool}");
    }

    let checks: &[(usize, &str, bool, &str)] = &[
        (2, "trunk", true, "mcp forge_trunk"),
        (3, "next", true, "mcp forge_next"),
        (4, "why", true, "mcp forge_why"),
        (5, "packet", true, "mcp forge_packet"),
        (6, "rehearse", true, "mcp forge_rehearse ok"),
        (7, "rehearse", false, "mcp forge_rehearse incomplete"),
        (8, "claims", true, "mcp forge_claims"),
        (9, "claim", true, "mcp forge_claim ok"),
        (10, "claim", false, "mcp forge_claim err"),
        (11, "heartbeat", true, "mcp forge_heartbeat ok"),
        (12, "heartbeat", false, "mcp forge_heartbeat err"),
        (13, "takeover", false, "mcp forge_takeover agent refused"),
        (14, "release", true, "mcp forge_release ok"),
        (15, "release", false, "mcp forge_release err"),
    ];
    for &(idx, schema_name, expected_ok, label) in checks {
        let text = responses[idx]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{label}: missing text content in {}", responses[idx]));
        let payload: Value = serde_json::from_str(text)
            .unwrap_or_else(|err| panic!("{label}: content is not JSON ({err}): {text}"));
        assert_valid(
            &validators,
            &mut covered,
            schema_name,
            &payload,
            expected_ok,
            label,
        );
    }

    // Also validate forge_takeover success path with a human MCP session.
    let claim_out = sup(
        &[
            "claim",
            "--store",
            db_str,
            "--actor",
            "agent-mcp",
            "--scope",
            "change",
            "--repository",
            "org/repo",
            "--target",
            "pr-9",
            "--delegation-id",
            "del-mcp",
            "--ttl-ms",
            "30000",
            "--json",
        ],
        &[],
    );
    let claim_id = parse_stdout_json(&claim_out, "re-claim")["data"]["claim_id"]
        .as_i64()
        .unwrap();
    let mut human = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(repo_root())
        .args(["mcp", "--human", "alice", "--store", db_str])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn human sup mcp");
    {
        let mut stdin = human.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"forge_takeover","arguments":{"claim_id":claim_id,"ttl_ms":30000}}})
        )
        .unwrap();
    }
    let human_out = human.wait_with_output().expect("wait human sup mcp");
    assert!(human_out.status.success());
    let resp: Value =
        serde_json::from_str(String::from_utf8_lossy(&human_out.stdout).trim()).unwrap();
    let payload: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_valid(
        &validators,
        &mut covered,
        "takeover",
        &payload,
        true,
        "mcp forge_takeover ok",
    );

    let _ = fs::remove_dir_all(&root);
}
