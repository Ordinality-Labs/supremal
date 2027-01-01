use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "sup-refusals-{label}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run sup")
}

fn assert_json_refusal(out: &Output, expected_code: i32, label: &str) -> Value {
    assert_eq!(
        out.status.code(),
        Some(expected_code),
        "{label}: unexpected exit code; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout.clone()).expect("utf8 stdout");
    let body: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "{label}: stdout is not a single valid JSON object ({err}): stdout={stdout:?}, stderr={:?}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(
        body["schema"], "ordinality.forge.v1",
        "{label}: wrong schema in {body}"
    );
    assert_eq!(body["ok"], false, "{label}: expected ok=false in {body}");
    let data = &body["data"];
    assert!(
        data["cause"].as_str().is_some_and(|s| !s.trim().is_empty()),
        "{label}: missing/empty data.cause in {body}"
    );
    assert!(
        data["source"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "{label}: missing/empty data.source in {body}"
    );
    assert!(
        data["next_step"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty()),
        "{label}: missing/empty data.next_step in {body}"
    );
    assert!(
        data["observed_at_ms"].is_u64(),
        "{label}: missing integer data.observed_at_ms in {body}"
    );
    assert!(
        data["age_ms"].is_u64(),
        "{label}: missing integer data.age_ms in {body}"
    );
    body
}

fn assert_human_refusal(out: &Output, expected_code: i32, label: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(expected_code),
        "{label}: unexpected exit code; stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8(out.stderr.clone()).expect("utf8 stderr");
    assert!(
        !stderr.trim().is_empty(),
        "{label}: human refusal stderr must not be empty"
    );
    assert!(
        !stderr.trim_start().starts_with('{'),
        "{label}: human refusal stderr must not be raw JSON: {stderr:?}"
    );
    assert!(
        stderr.contains("source:"),
        "{label}: human refusal stderr missing source: {stderr:?}"
    );
    assert!(
        stderr.contains("age:"),
        "{label}: human refusal stderr missing age: {stderr:?}"
    );
    assert!(
        stderr.contains("next:"),
        "{label}: human refusal stderr missing next: {stderr:?}"
    );
    stderr
}

#[test]
fn all_cli_modules_emit_compliant_usage_refusals_in_human_and_json_modes() {
    let cases: &[(&str, &[&str], &[&str])] = &[
        ("unknown command", &["nope"], &["nope", "--json"]),
        (
            "next unknown flag",
            &["next", "--nope"],
            &["next", "--nope", "--json"],
        ),
        (
            "next bad limit",
            &["next", "--limit", "0"],
            &["next", "--limit", "0", "--json"],
        ),
        (
            "trunk bad fail-on",
            &["trunk", "--fail-on", "nope"],
            &["trunk", "--fail-on", "nope", "--json"],
        ),
        ("auth", &["auth", "--nope"], &["auth", "--nope", "--json"]),
        (
            "browse",
            &["browse", "--nope"],
            &["browse", "--nope", "--json"],
        ),
        (
            "budget",
            &["budget", "--nope"],
            &["budget", "--nope", "--json"],
        ),
        (
            "claim",
            &["claim", "--nope"],
            &["claim", "--nope", "--json"],
        ),
        (
            "claims",
            &["claims", "--nope"],
            &["claims", "--nope", "--json"],
        ),
        (
            "release",
            &["release", "--nope"],
            &["release", "--nope", "--json"],
        ),
        ("classify", &["classify"], &["classify", "--json"]),
        ("diff", &["diff", "--nope"], &["diff", "--nope", "--json"]),
        (
            "export",
            &["export", "--nope"],
            &["export", "--nope", "--json"],
        ),
        (
            "restore",
            &["restore", "--nope"],
            &["restore", "--nope", "--json"],
        ),
        (
            "backup",
            &["backup", "--nope"],
            &["backup", "--nope", "--json"],
        ),
        (
            "fixture",
            &["fixture", "--nope"],
            &["fixture", "--nope", "--json"],
        ),
        (
            "mirror",
            &["mirror", "--nope"],
            &["mirror", "--nope", "--json"],
        ),
        (
            "packet",
            &["packet", "--nope"],
            &["packet", "--nope", "--json"],
        ),
        (
            "profile",
            &["profile", "--nope"],
            &["profile", "--nope", "--json"],
        ),
        (
            "refresh",
            &["refresh", "--nope"],
            &["refresh", "--nope", "--json"],
        ),
        (
            "rehearse",
            &["rehearse", "--nope"],
            &["rehearse", "--nope", "--json"],
        ),
        (
            "rehearse --repo",
            &["rehearse", "--repo"],
            &["rehearse", "--repo", "--json"],
        ),
        ("repo", &["repo", "--nope"], &["repo", "--nope", "--json"]),
        (
            "reproduce",
            &["reproduce", "--nope"],
            &["reproduce", "--nope", "--json"],
        ),
        (
            "results",
            &["results", "--nope"],
            &["results", "--nope", "--json"],
        ),
        (
            "reviews",
            &["reviews", "--nope"],
            &["reviews", "--nope", "--json"],
        ),
        (
            "route-sim",
            &["route-sim", "--nope"],
            &["route-sim", "--nope", "--json"],
        ),
        (
            "runner",
            &["runner", "--nope"],
            &["runner", "--nope", "--json"],
        ),
        (
            "runner report",
            &["runner", "report"],
            &["runner", "report", "--json"],
        ),
        (
            "serve",
            &["serve", "--nope"],
            &["serve", "--nope", "--json"],
        ),
        (
            "serve --git",
            &["serve", "--git", "--nope"],
            &["serve", "--git", "--nope", "--json"],
        ),
        ("stop", &["stop", "--nope"], &["stop", "--nope", "--json"]),
        (
            "resume",
            &["resume", "--nope"],
            &["resume", "--nope", "--json"],
        ),
        (
            "suggest",
            &["suggest", "--nope"],
            &["suggest", "--nope", "--json"],
        ),
        ("ui", &["ui", "--nope"], &["ui", "--nope", "--json"]),
        ("why", &["why"], &["why", "--json"]),
    ];

    for (name, human_args, json_args) in cases {
        let human = run_sup(human_args);
        assert_human_refusal(&human, 64, &format!("{name} (human usage)"));

        let json_out = run_sup(json_args);
        assert_json_refusal(&json_out, 64, &format!("{name} (json usage)"));
    }
}

#[test]
fn runtime_refusals_emit_compliant_envelopes_across_modules() {
    let dir = TempDir::new("runtime");
    let missing = dir.path().join("does-not-exist.json");
    let missing_str = missing.to_str().expect("utf8 path");
    let missing_db = dir.path().join("missing.db");
    let missing_db_str = missing_db.to_str().expect("utf8 path");

    let cases: &[(&str, i32, Vec<&str>)] = &[
        (
            "classify missing input",
            74,
            vec!["classify", "--input", missing_str],
        ),
        (
            "rehearse missing input",
            74,
            vec!["rehearse", "--input", missing_str],
        ),
        (
            "suggest missing input",
            74,
            vec!["suggest", "order", "--input", missing_str],
        ),
        (
            "route-sim missing events",
            74,
            vec!["route-sim", "--events", missing_str],
        ),
        (
            "why missing events",
            74,
            vec!["why", "42", "--events", missing_str],
        ),
        (
            "ui missing snapshot",
            74,
            vec!["ui", "--input", missing_str],
        ),
        (
            "fixture missing file",
            74,
            vec!["fixture", "clean", missing_str],
        ),
        (
            "packet missing input",
            74,
            vec!["packet", "pr-42", "--input", missing_str],
        ),
        (
            "reviews missing store",
            74,
            vec!["reviews", "--store", missing_db_str],
        ),
        (
            "export missing db",
            1,
            vec!["export", "--db", missing_db_str, "--output", missing_str],
        ),
    ];

    for (name, code, base_args) in cases {
        let human = run_sup(base_args);
        assert_human_refusal(&human, *code, &format!("{name} (human)"));

        let mut json_args = base_args.clone();
        json_args.push("--json");
        let json_out = run_sup(&json_args);
        assert_json_refusal(&json_out, *code, &format!("{name} (json)"));
    }
}

#[test]
fn stop_json_includes_ok_and_resume_json_refuses_non_interactive_stdin() {
    let dir = TempDir::new("stop-resume");
    let db_path = dir.path().join("supremal.db");
    let db_str = db_path.to_str().expect("utf8 path");
    drop(forge_store::SqliteStore::open(&db_path).expect("create db"));

    // `sup stop --json` succeeds with ok: true
    let stopped = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(dir.path())
        .env("SUP_STORE_PATH", db_str)
        .args(["stop", "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("run stop --json");
    assert_eq!(stopped.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&stopped.stdout).expect("valid json");
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "stop");
    assert_eq!(body["ok"], true);
    assert!(body["data"].is_object());

    // `sup stop --json` on missing DB fails with ok: false
    let missing_db = dir.path().join("no-such.db");
    let failed = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(dir.path())
        .env("SUP_STORE_PATH", &missing_db)
        .args(["stop", "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("run stop missing db --json");
    assert_json_refusal(&failed, 1, "stop missing db json");

    let failed_human = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(dir.path())
        .env("SUP_STORE_PATH", &missing_db)
        .args(["stop"])
        .stdin(Stdio::null())
        .output()
        .expect("run stop missing db");
    assert_human_refusal(&failed_human, 1, "stop missing db human");

    // `sup resume --json` with non-interactive stdin (Stdio::null) refuses with ok: false
    let resumed_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(dir.path())
        .env("SUP_STORE_PATH", db_str)
        .args(["resume", "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("run resume --json");
    let body = assert_json_refusal(&resumed_json, 64, "resume non-interactive json");
    assert_eq!(body["command"], "resume");

    let resumed_human = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(dir.path())
        .env("SUP_STORE_PATH", db_str)
        .args(["resume"])
        .stdin(Stdio::null())
        .output()
        .expect("run resume");
    assert_human_refusal(&resumed_human, 64, "resume non-interactive human");
}

#[test]
fn why_empty_change_exits_74_with_structured_refusal() {
    let human = run_sup(&["why", ""]);
    let stderr = assert_human_refusal(&human, 74, "why empty change human");
    assert!(
        stderr.to_ascii_lowercase().contains("empty"),
        "expected empty-change explanation in stderr: {stderr:?}"
    );

    let json_out = run_sup(&["why", "", "--json"]);
    let body = assert_json_refusal(&json_out, 74, "why empty change json");
    assert_eq!(body["command"], "why");
    assert!(
        body["data"]["cause"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("empty"),
        "expected empty-change cause in {body}"
    );
}

#[test]
fn claim_surfaces_schema_too_new_and_never_dumps_raw_json_on_human_stderr() {
    let dir = TempDir::new("schema-too-new");
    let db_path = dir.path().join("future.db");
    drop(forge_store::SqliteStore::open(&db_path).expect("create sqlite db"));

    // Patch SQLite header bytes 60..64 (big-endian u32 user_version) to 999.
    let mut bytes = fs::read(&db_path).expect("read sqlite db");
    assert!(bytes.len() >= 100, "valid sqlite header");
    bytes[60..64].copy_from_slice(&999u32.to_be_bytes());
    fs::write(&db_path, bytes).expect("write patched sqlite db");

    let db_str = db_path.to_str().expect("utf8 path");
    let json_out = run_sup(&["claims", "--store", db_str, "--json"]);
    let body = assert_json_refusal(&json_out, 74, "claims schema_too_new json");
    assert_eq!(body["data"]["reason_code"], "schema_too_new");
    assert_eq!(body["data"]["found_schema_version"], 999);
    assert!(body["data"]["supported_schema_version"].is_u64());
    assert!(
        body["data"]["next_step"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .contains("upgrade"),
        "expected upgrade guidance in {body}"
    );

    let human_out = run_sup(&["claims", "--store", db_str]);
    let stderr = assert_human_refusal(&human_out, 74, "claims schema_too_new human");
    assert!(
        stderr.contains("999"),
        "expected found version 999 in human stderr: {stderr:?}"
    );
}

#[test]
fn auth_and_fixture_support_json_envelopes_on_success_and_refusal() {
    let dir = TempDir::new("auth-fixture");

    // `sup auth status --json` succeeds with ordinality.forge.v1 envelope
    let auth_ok = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(dir.path())
        .env("SUP_CREDENTIALS_PATH", dir.path().join("creds.json"))
        .args(["auth", "status", "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("run auth status --json");
    assert_eq!(auth_ok.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&auth_ok.stdout).expect("valid auth json");
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "auth status");
    assert_eq!(body["ok"], true);

    // `sup auth logout --json` without --id emits JSON refusal
    let auth_refusal = run_sup(&["auth", "logout", "--json"]);
    assert_json_refusal(&auth_refusal, 64, "auth logout missing --id json");

    // `sup fixture clean <file> --json` succeeds with ordinality.forge.v1 envelope
    let fixture_file = dir.path().join("sample.jsonl");
    fs::write(&fixture_file, "{\"hello\":\"world\"}\n").expect("write fixture");
    let fixture_ok = run_sup(&["fixture", "clean", fixture_file.to_str().unwrap(), "--json"]);
    assert_eq!(fixture_ok.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&fixture_ok.stdout).expect("valid fixture json");
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "fixture clean");
    assert_eq!(body["ok"], true);
}

#[test]
fn packet_refusals_include_reason_code_cause_and_next_step() {
    let dir = TempDir::new("packet");
    let stale_input = dir.path().join("stale.json");
    fs::write(
        &stale_input,
        serde_json::json!({
            "repo": "org/repo",
            "change_id": "42",
            "requested_revision": "rev-1",
            "current_revision": "rev-2",
            "snapshot_revision": "rev-1",
            "captured_at_ms": 1000,
            "now_ms": 2000
        })
        .to_string(),
    )
    .expect("write stale packet input");

    let json_out = run_sup(&[
        "packet",
        "pr-42",
        "--input",
        stale_input.to_str().unwrap(),
        "--json",
    ]);
    let body = assert_json_refusal(&json_out, 1, "packet stale json");
    assert!(
        body["data"]["reason_code"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "missing reason_code in {body}"
    );

    let human_out = run_sup(&["packet", "pr-42", "--input", stale_input.to_str().unwrap()]);
    assert_human_refusal(&human_out, 1, "packet stale human");
}

#[test]
fn refusals_redact_secrets_in_both_human_and_json_modes() {
    let secret = concat!("ghp_", "0123456789abcdefghijklmnopqrstuvwxyz");

    let human = run_sup(&["route-sim", "--events", secret]);
    let stderr = assert_human_refusal(&human, 74, "secret redaction human");
    assert!(
        !stderr.contains(secret),
        "secret leaked in human refusal: {stderr:?}"
    );
    assert!(
        stderr.contains("[REDACTED]"),
        "expected [REDACTED] in human refusal: {stderr:?}"
    );

    let json_out = run_sup(&["route-sim", "--events", secret, "--json"]);
    let body = assert_json_refusal(&json_out, 74, "secret redaction json");
    let rendered = body.to_string();
    assert!(
        !rendered.contains(secret),
        "secret leaked in json refusal: {rendered}"
    );
    assert!(
        rendered.contains("[REDACTED]"),
        "expected [REDACTED] in json refusal: {rendered}"
    );
}
