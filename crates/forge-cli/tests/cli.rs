use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use forge_core::next_step::NEXT_STEP_TABLE;
use forge_store::{DerivedRecord, ObservationInput, RecordKind, SqliteStore, sha256_hex};
use serde_json::Value;

#[cfg(unix)]
use std::os::unix::ffi::OsStringExt;
#[cfg(windows)]
use std::os::windows::ffi::OsStringExt;

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

#[cfg(target_os = "linux")]
#[test]
fn profile_fetch_upgrades_schema_nine_before_reading_the_credential() {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;

    use forge_core::account::AccountId;
    use forge_store::profile::Profile;
    use forge_store::{CURRENT_SCHEMA_VERSION, SqliteStore};

    let root = std::env::temp_dir().join(format!("sup-profile-upgrade-{}", std::process::id()));
    let account = AccountId::new("github", "github.com", "123").unwrap();
    let profile = Profile::new(&root, "work").unwrap();
    let mut store = SqliteStore::open(profile.database()).unwrap();
    store.activate_account(&account).unwrap();
    drop(store);
    let conn = rusqlite::Connection::open(profile.database()).unwrap();
    conn.execute_batch(
        "DROP TABLE runner_report_deliveries;
         DROP TABLE runner_job_logs;
         DROP TABLE runner_jobs;
         DROP TABLE runners;
         DROP TABLE spending_jobs;
         DROP TABLE spending_credits;
         DROP TABLE spending_budgets;
         DROP TABLE dispatched_runs;
         DROP TABLE result_reuse_log;
         DROP TABLE check_input_declarations;
         DROP TABLE ci_results;
         DROP TABLE review_items;
         DROP TABLE review_drafts;
         DROP TABLE credential_refs;
         ALTER TABLE profile_accounts DROP COLUMN credential_key;
         ALTER TABLE profile_accounts ADD COLUMN credential_owned INTEGER NOT NULL DEFAULT 1;
         DELETE FROM schema_migrations WHERE version > 9;
         PRAGMA user_version = 9;",
    )
    .unwrap();
    drop(conn);
    let bin = root.join("bin");
    fs::create_dir(&bin).unwrap();
    let fixture = |name: &str, body: &str| {
        let path = bin.join(name);
        fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
    };
    fixture(
        "secret-tool",
        r#"test "$1" = lookup
printf 'fixture-token'"#,
    );
    fixture(
        "gh",
        r#"test "$GH_TOKEN" = fixture-token
case "$4" in
  user) printf '{"id":123}';;
  repos/org/private) printf '{"private":true}';;
  *) exit 1;;
esac"#,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_DATA_DIR", &root)
        .env("PATH", &bin)
        .args([
            "profile",
            "work",
            "fetch",
            "github.com",
            "org/private",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["data"]["payload"]["private"], true);
    let store = SqliteStore::open_readonly(profile.database()).unwrap();
    assert_eq!(store.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    drop(store);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn profile_commands_hide_private_rows_counts_and_suggestions() {
    use forge_core::account::AccountId;
    use forge_store::SqliteStore;
    use forge_store::profile::{CachedRepository, Profile};

    let root = std::env::temp_dir().join(format!("sup-profile-cli-{}", std::process::id()));
    let account = AccountId::new("github", "github.com", "123").unwrap();
    let work = Profile::new(&root, "work").unwrap();
    let personal = Profile::new(&root, "personal").unwrap();
    for profile in [&work, &personal] {
        let mut store = SqliteStore::open(profile.database()).unwrap();
        store.activate_account(&account).unwrap();
        if profile.database() == work.database() {
            store
                .cache_repository(&CachedRepository {
                    account: account.clone(),
                    repository: "org/private".into(),
                    payload: r#"{"private":true}"#.into(),
                })
                .unwrap();
        }
    }
    let cli = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_DATA_DIR", &root)
            .arg("profile")
            .args(args)
            .arg("--json")
            .output()
            .unwrap();
        let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        (output.status.success(), data["data"].clone())
    };
    for command in ["search", "suggest"] {
        let (ok, work_data) = cli(&["work", command, "private"]);
        assert!(ok);
        assert_eq!(work_data["count"], 1);
        assert_eq!(work_data["rows"][0]["account"], account.to_string());
        let (ok, personal_data) = cli(&["personal", command, "private"]);
        assert!(ok);
        assert_eq!(personal_data, serde_json::json!({ "count": 0, "rows": [] }));
    }
    assert!(cli(&["work", "open", "github.com", "org/private"]).0);
    assert!(!cli(&["personal", "open", "github.com", "org/private"]).0);
    assert!(cli(&["work", "disconnect", &account.to_string()]).0);
    assert!(!cli(&["work", "open", "github.com", "org/private"]).0);
    assert_eq!(cli(&["work", "search", "private"]).1["count"], 0);
    assert!(
        SqliteStore::open_readonly(personal.database())
            .unwrap()
            .is_account_active(&account)
            .unwrap()
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn auth_reports_an_empty_store_and_requires_an_explicit_logout_reference() {
    let root = std::env::temp_dir().join(format!("sup-empty-auth-cli-{}", std::process::id()));
    let path = root.join("forge.db");
    let path_str = path.to_str().unwrap();
    let output = run(&["auth", "status", "--store", path_str]);
    assert!(output.status.success());
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("No direct sign-ins")
    );
    let output = run(&[
        "auth",
        "status",
        "--id",
        "sensitive-reference-input",
        "--store",
        path_str,
    ]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("No such credential reference"));
    assert!(!stderr.contains("sensitive-reference-input"));
    assert_eq!(
        run(&["auth", "logout", "--store", path_str]).status.code(),
        Some(64)
    );
    assert!(!root.exists());
}

#[test]
fn auth_status_and_logout_accept_prefixed_and_legacy_dash_leading_references() {
    let root = std::env::temp_dir().join(format!("sup-auth-dash-reference-{}", std::process::id()));
    let path = root.join("forge.db");
    let path = path.to_str().unwrap();
    let legacy_id = format!("--{}", "a".repeat(41));
    let id = format!("cred_{legacy_id}");
    for command in ["status", "logout"] {
        for reference in [&id, &legacy_id] {
            let out = run(&["auth", command, "--id", reference, "--store", path]);
            assert_eq!(out.status.code(), Some(1));
            assert!(
                String::from_utf8(out.stderr)
                    .unwrap()
                    .contains("No such credential reference")
            );
        }
        assert_eq!(
            run(&["auth", command, "--id", "--store", "--store", path])
                .status
                .code(),
            Some(64)
        );
    }
    assert!(!root.exists());
}

#[test]
fn stop_reports_persisted_state_and_offers_only_owned_queue_pauses() {
    let root = std::env::temp_dir().join(format!("sup-stop-cli-{}", std::process::id()));
    let path = root.join("forge.db");
    let mut store = forge_store::SqliteStore::open(&path).unwrap();
    for repo in ["owner/confirmed", "owner/pending"] {
        store.record_queue_pause(repo, "incident", 100).unwrap();
    }
    store
        .confirm_queue_pause("owner/confirmed", "host time")
        .unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_STORE_PATH", &path)
            .args(args)
            .output()
            .unwrap()
    };
    let text = run(&["stop", "--reason", "incident"]);
    assert!(text.status.success());
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("Automation stopped."));
    assert!(text.contains("Resume it on the host"));
    assert!(text.contains("pause attempt is unconfirmed"));
    let json = run(&["stop", "--json"]);
    assert!(json.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(json["schema"], "ordinality.forge.v1");
    assert_eq!(json["data"]["stopped"], true);
    assert_eq!(json["data"]["revoked_grants"], 0);
    assert_eq!(json["data"]["revoked_claims"], 0);
    assert_eq!(json["data"]["paused_queues"][0]["offer_resume"], true);
    assert_eq!(json["data"]["paused_queues"][1]["offer_resume"], false);
    assert_eq!(run(&["resume"]).status.code(), Some(64));
    assert_eq!(run(&["stop", "--reason", "--json"]).status.code(), Some(64));
    assert!(store.is_automation_stopped().unwrap());
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn stop_rejects_a_missing_configured_database_without_creating_a_latch() {
    let root = std::env::temp_dir().join(format!("sup-missing-stop-{}", std::process::id()));
    let path = root.join("forge.db");
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &path)
        .args(["stop", "--json"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        json["data"]["error"]
            .as_str()
            .unwrap()
            .contains("does not exist")
    );
    assert!(!root.exists());
}

#[test]
fn stop_rejects_a_missing_default_database_without_creating_it() {
    let root =
        std::env::temp_dir().join(format!("sup-missing-default-stop-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .current_dir(&root)
        .env_remove("SUP_STORE_PATH")
        .args(["stop", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let error = json["data"]["error"].as_str().unwrap();
    assert!(error.contains(".supremal/supremal.db"), "{error}");
    assert!(error.contains("does not exist"), "{error}");
    assert!(!root.join(".supremal").exists());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn startup_and_doctor_warn_about_an_uncleared_pause() {
    let root = std::env::temp_dir().join(format!("sup-doctor-pause-{}", std::process::id()));
    let path = root.join("forge.db");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_STORE_PATH", &path)
            .args(args)
            .output()
            .unwrap()
    };

    assert!(run(&["trunk"]).stderr.is_empty());
    let mut store = forge_store::SqliteStore::open(&path).unwrap();
    assert!(store.queue_pause_warnings().unwrap().is_empty());
    store
        .record_queue_pause("owner/repo", "incident", 100)
        .unwrap();
    let pending = run(&["doctor", "--json"]);
    assert!(String::from_utf8_lossy(&pending.stdout).contains("outcome is unconfirmed"));
    store
        .confirm_queue_pause("owner/repo", "2026-12-30T00:00:00Z")
        .unwrap();
    let startup = run(&["trunk", "--json"]);
    assert!(String::from_utf8_lossy(&startup.stderr).contains("WARNING: owner/repo"));
    let doctor = run(&["doctor", "--json"]);
    assert!(doctor.status.success());
    let doctor: serde_json::Value = serde_json::from_slice(&doctor.stdout).unwrap();
    let findings = doctor["data"]["findings"].as_array().unwrap();
    let warning = findings
        .iter()
        .find(|finding| finding["check"] == "queue_pause")
        .unwrap();
    assert_eq!(warning["status"], "warning");
    assert!(warning["value"].as_str().unwrap().contains("owner/repo"));
    assert!(String::from_utf8_lossy(&run(&["doctor"]).stdout).contains("WARNING: owner/repo"));
    store.clear_queue_pause("owner/repo").unwrap();
    assert!(run(&["trunk"]).stderr.is_empty());
    drop(store);

    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, "not a SQLite store").unwrap();
    let corrupt = run(&["doctor", "--json"]);
    assert!(
        String::from_utf8_lossy(&corrupt.stdout).contains("could not read local queue pause state")
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn rehearsal_commands_warn_on_startup_but_usage_and_version_stay_quiet() {
    let root = std::env::temp_dir().join(format!("sup-rehearse-pause-{}", std::process::id()));
    let path = root.join("forge.db");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_STORE_PATH", &path)
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap()
    };
    let mut store = forge_store::SqliteStore::open(&path).unwrap();
    store
        .record_queue_pause("owner/repo", "incident", 100)
        .unwrap();
    for args in [
        &["rehearse", "--repo", "missing", "--json"][..],
        &["next", "--head", "repair", "--repo", "missing", "--json"][..],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(74));
        assert!(String::from_utf8_lossy(&output.stderr).contains("WARNING: owner/repo"));
        let data: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(data["command"], args[0]);
    }
    for args in [
        &[][..],
        &["--version", "--json"][..],
        &["rehearse", "--invalid"][..],
        &["next", "--head"][..],
    ] {
        assert!(!String::from_utf8_lossy(&run(args).stderr).contains("WARNING:"));
    }
    drop(store);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn refresh_requires_explicit_landing_and_incident_context() {
    let output = run(&["refresh", ".", "unused", "main", "HEAD", "near"]);
    assert_eq!(output.status.code(), Some(64));
    assert!(String::from_utf8_lossy(&output.stderr).contains("Usage: sup refresh"));
}

#[test]
fn all_six_commands_emit_valid_envelope_json_and_text() {
    let cases = [
        (&["init"][..], "init"),
        (&["trunk"][..], "trunk"),
        (&["next"][..], "next"),
        (&["why", "pr-42"][..], "why"),
        (&["incident"][..], "incident"),
        (&["doctor"][..], "doctor"),
    ];

    for (args, command) in cases {
        let text = run(args);
        assert_eq!(text.status.code(), Some(0), "text failed for {command}");
        assert!(!text.stdout.is_empty());

        let mut json_args = args.to_vec();
        json_args.push("--json");
        let out = run(&json_args);
        assert_eq!(out.status.code(), Some(0), "json failed for {command}");
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(body.contains(r#""schema":"ordinality.forge.v1""#));
        assert!(body.contains(&format!(r#""command":"{command}""#)));
        assert!(body.contains(r#""ok":true"#));
        assert!(body.contains(r#""data":{"#));
    }
}

#[test]
fn why_without_change_and_unknown_command_exit_64() {
    let why = run(&["why"]);
    assert_eq!(why.status.code(), Some(64));

    let why_json = run(&["why", "--json"]);
    assert_eq!(why_json.status.code(), Some(64));
    let body = String::from_utf8(why_json.stdout).unwrap();
    assert!(body.contains(r#""ok":false"#));

    let unknown = run(&["nope"]);
    assert_eq!(unknown.status.code(), Some(64));
}

#[test]
fn doctor_reports_required_checks_and_no_telemetry() {
    let out = run(&["doctor", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let body = String::from_utf8(out.stdout).unwrap();
    for key in [
        "stalled_reads",
        "unevaluated_checks",
        "disk_use",
        "api_allowance_left",
        "endpoints_contacted",
        "next_step",
    ] {
        assert!(body.contains(key), "missing {key} in {body}");
    }
    assert!(body.contains(r#""telemetry":false"#));
}

#[test]
fn doctor_reports_storage_roles_and_rejects_invalid_configuration() {
    let root = std::env::temp_dir().join(format!("sup-doctor-storage-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let doctor = |json, config: Option<&std::path::Path>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sup"));
        cmd.arg("doctor")
            .env("SUP_DATA_DIR", &root)
            .env_remove("SUP_STORE_PATH");
        if json {
            cmd.arg("--json");
        }
        if let Some(config) = config {
            cmd.env("SUPREMAL_STORAGE_CONFIG", config);
        } else {
            cmd.env_remove("SUPREMAL_STORAGE_CONFIG");
        }
        cmd.output().unwrap()
    };
    let human = doctor(false, None);
    assert!(human.status.success());
    let human = String::from_utf8(human.stdout).unwrap();
    let json = doctor(true, None);
    assert!(json.status.success());
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let roles = json["data"]["storage"].as_array().unwrap();
    assert_eq!(roles.len(), 6);
    for (role, backend, authoritative) in [
        ("records", "sqlite", true),
        ("git_data", "bare-git", true),
        ("files", "filesystem", true),
        ("relationships", "sqlite-tables", false),
        ("search", "sqlite-fts", false),
        ("secrets", "system-credential-store", true),
    ] {
        let item = roles.iter().find(|item| item["role"] == role).unwrap();
        assert_eq!(item["backend"], backend);
        assert_eq!(item["authoritative"], authoritative);
        assert!(!item["guarantees"].as_array().unwrap().is_empty());
        let check = format!("storage_{role}");
        let authority = if authoritative {
            "authoritative"
        } else {
            "rebuildable"
        };
        let value = format!("{backend} ({authority})");
        assert!(
            json["data"]["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["check"] == check && finding["value"] == value)
        );
        assert!(human.contains(&format!("{check}: ok ({value})")));
    }
    std::fs::write(
        root.join("storage.json"),
        r#"{"files":{"backend":"not-local"}}"#,
    )
    .unwrap();
    let invalid = doctor(true, None);
    assert!(!invalid.status.success());
    let invalid: serde_json::Value = serde_json::from_slice(&invalid.stdout).unwrap();
    assert_eq!(invalid["ok"], false);
    assert!(
        invalid["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["check"] == "storage_config"
                && finding["value"].as_str().unwrap().contains("not-local"))
    );
    let override_file = root.join("override.json");
    std::fs::write(&override_file, r#"{"files":{"backend":"filesystem"}}"#).unwrap();
    assert!(doctor(true, Some(&override_file)).status.success());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn seeded_token_never_appears_in_output() {
    let seeded = "ghp_1234567890abcdefghijklmnopqrstuv";
    let out = run(&["why", seeded, "--json"]);
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stdout.contains(seeded));
    assert!(!stderr.contains(seeded));
    assert!(stdout.contains("[REDACTED]"));
}

#[test]
fn seeded_refresh_token_is_redacted_in_command_errors() {
    let seeded = concat!("ghr_", "mockRefreshToken0123456789");
    let out = run(&["trunk", "--fail-on", seeded]);
    assert_eq!(out.status.code(), Some(64));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap().trim(),
        "Unsupported --fail-on value: [REDACTED]"
    );
}

#[test]
fn forgejo_token_and_bearer_headers_are_redacted_in_command_errors() {
    for raw in [
        "eyJMockHeader.eyJMockPayload.fakeSignature.",
        "Bearer mock-token.",
    ] {
        let out = run(&["trunk", "--fail-on", raw]);
        assert_eq!(out.status.code(), Some(64));
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("[REDACTED]"));
        assert!(!stderr.contains("fakeSignature"));
        assert!(!stderr.contains("mock-token"));
    }
}

#[test]
#[cfg(any(unix, windows))]
fn non_unicode_argument_exits_with_usage_error() {
    #[cfg(unix)]
    let invalid = std::ffi::OsString::from_vec(vec![0xff]);
    #[cfg(windows)]
    let invalid = std::ffi::OsString::from_wide(&[0xd800]);

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .arg("why")
        .arg(invalid)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(64));
    assert!(out.stdout.is_empty());
    assert_eq!(
        String::from_utf8(out.stderr).unwrap().trim(),
        "Invalid argument: arguments must be valid UTF-8"
    );
}

#[test]
fn why_rejects_extra_change_identifiers() {
    let out = run(&["why", "pr-42", "pr-43", "--json"]);
    assert_eq!(out.status.code(), Some(64));
    let body = String::from_utf8(out.stdout).unwrap();
    assert!(body.contains(r#""ok":false"#));
    assert!(body.contains("expected exactly one change identifier"));
}

#[test]
fn why_replays_to_json_and_html_and_reports_unreadable_events() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ordinality-2026-12-28/events.jsonl.gz"
    );
    let json = run(&["why", "#4791", "--events", fixture, "--json"]);
    assert!(json.status.success());
    let data: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(data["data"]["reason_code"], "landed");

    let html = run(&["why", "3879", "--events", fixture, "--html", "-"]);
    assert!(html.status.success());
    assert!(
        String::from_utf8(html.stdout)
            .unwrap()
            .contains("<h1>Change #3879</h1>")
    );

    let missing = run(&["why", "4791", "--events", "not-an-events-file", "--json"]);
    assert_eq!(missing.status.code(), Some(74));
    let data: serde_json::Value = serde_json::from_slice(&missing.stdout).unwrap();
    assert_eq!(data["ok"], false);
    assert_eq!(run(&["why", "4791", "--events"]).status.code(), Some(64));
}

#[test]
fn why_html_export_cannot_overwrite_the_replay() {
    let root = std::env::temp_dir().join(format!("sup-why-html-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let source = root.join("events.jsonl");
    let source_alias = root.join(".").join("events.jsonl");
    let html = root.join("page.html");
    let record = r#"{"kind":"pr_landed","number":42,"timestamp_ms":1,"sequence":0}"#;
    std::fs::write(&source, record).unwrap();
    let events = source.to_str().unwrap();
    let alias = source_alias.to_str().unwrap();
    let output = run(&["why", "42", "--events", events, "--html", alias]);
    assert_eq!(output.status.code(), Some(74));
    assert!(String::from_utf8_lossy(&output.stderr).contains("cannot be the source replay"));
    assert_eq!(std::fs::read_to_string(&source).unwrap(), record);

    let output = run(&[
        "why",
        "42",
        "--events",
        events,
        "--html",
        html.to_str().unwrap(),
    ]);
    assert!(output.status.success());
    assert!(
        std::fs::read_to_string(&html)
            .unwrap()
            .contains("<h1>Change #42</h1>")
    );
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn flags_are_only_accepted_by_their_commands() {
    for (args, message) in [
        (
            ["trunk", "--limit", "1"],
            "--limit is only supported by next",
        ),
        (
            ["next", "--fail-on", "broken"],
            "--fail-on is only supported by trunk",
        ),
    ] {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(64));
        assert!(out.stdout.is_empty());
        assert_eq!(String::from_utf8(out.stderr).unwrap().trim(), message);
    }
    assert_eq!(run(&["next", "--limit", "1"]).status.code(), Some(0));
    assert_eq!(
        run(&["trunk", "--fail-on", "broken"]).status.code(),
        Some(0)
    );
}

#[test]
fn landing_report_uses_the_cli_dispatch_and_envelope() {
    let text = run(&["report", "landing"]);
    assert_eq!(text.status.code(), Some(0));
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("no observations")
    );

    let json = run(&["report", "landing", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let body = String::from_utf8(json.stdout).unwrap();
    assert!(
        body.contains(r#""schema":"ordinality.forge.v1","command":"report landing","ok":true"#)
    );
    assert!(body.contains(r#""merged":{"count":0"#));
    assert!(body.contains(r#""largest_cause":"none""#));

    for args in [
        &["report"][..],
        &["report", "landing", "extra"][..],
        &["report", "landing", "--limit", "1"][..],
    ] {
        assert_eq!(run(args).status.code(), Some(64));
    }
}

#[test]
fn suggest_order_without_observations_is_explicitly_advisory() {
    let text = run(&["suggest", "order"]);
    assert_eq!(text.status.code(), Some(0));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("Advice only. The queue still decides."));
    assert!(text.contains("No rehearsal observations available."));

    let json = run(&["suggest", "order", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(
        body,
        serde_json::json!({
            "schema": "ordinality.forge.v1",
            "command": "suggest order",
            "ok": true,
            "data": {
                "advisory": true,
                "notice": "Advice only. The queue still decides.",
                "ordered": [],
                "combine": [],
                "unrehearsed": [],
            },
        })
    );
}

#[test]
fn suggest_order_renders_rehearsal_evidence_in_text_and_json() {
    let input = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/rehearsal.json");
    let text = run(&["suggest", "order", "--input", input]);
    assert_eq!(text.status.code(), Some(0));
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("1. leaf-a:"));
    assert!(text.contains("3. hub:"));
    assert!(text.contains("Combine hub and leaf-a (worker):"));
    assert!(text.contains("Not rehearsed pending: timed out"));

    let json = run(&["suggest", "order", "--input", input, "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    let data = &body["data"];
    assert_eq!(data["ordered"][0]["id"], "leaf-a");
    assert_eq!(data["ordered"][1]["id"], "leaf-b");
    assert!(
        data["ordered"][1]["reason"]
            .as_str()
            .unwrap()
            .contains("integration")
    );
    assert_eq!(data["ordered"][2]["id"], "hub");
    assert_eq!(
        data["unrehearsed"],
        serde_json::json!([{"id": "pending", "reason": "timed out"}])
    );
    let combine = &data["combine"][0];
    assert_eq!(combine["agent"], "worker");
    let reason = combine["reason"].as_str().unwrap();
    assert!(reason.contains("baseline.json") && reason.contains("rebuild baseline"));
}

#[test]
fn suggest_order_rejects_bad_arguments_and_unreadable_or_invalid_input() {
    for args in [
        &["suggest"][..],
        &["suggest", "order", "extra"][..],
        &["suggest", "order", "--input", "--json"][..],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(64));
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("Usage: sup suggest order")
        );
    }
    let missing = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/nonexistent.json");
    let out = run(&["suggest", "order", "--input", missing, "--json"]);
    assert_eq!(out.status.code(), Some(74));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["error"], "cannot read rehearsal input");

    let malformed = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
    let out = run(&["suggest", "order", "--input", malformed, "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["ok"], false);
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .starts_with("invalid rehearsal input")
    );
}

#[test]
fn next_json_completes_under_200ms() {
    let start = Instant::now();
    let out = run(&["next", "--json"]);
    let elapsed = start.elapsed();
    assert_eq!(out.status.code(), Some(0));
    assert!(
        elapsed.as_millis() < 200,
        "next --json took {}ms (budget 200ms)",
        elapsed.as_millis()
    );
}

static NEXT_TEST_DB_ID: AtomicU64 = AtomicU64::new(0);

fn temp_store_path(label: &str) -> PathBuf {
    let id = NEXT_TEST_DB_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "supremal-cli-next-{label}-{}-{id}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("forge.db")
}

fn cleanup_store(db: &Path) {
    if let Some(parent) = db.parent() {
        let _ = std::fs::remove_dir_all(parent);
    }
}

fn seed_store(path: &Path, entries: &[(RecordKind, &str, i64, &str)]) {
    let mut store = SqliteStore::open(path).unwrap();
    for (idx, (kind, id, observed_at_ms, payload)) in entries.iter().enumerate() {
        let native_id = format!("{}|{id}|{idx}", kind.as_str());
        store
            .append_observation(&ObservationInput {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: "acct-1".to_owned(),
                native_id,
                observed_at_ms: *observed_at_ms,
                occurred_at_ms: *observed_at_ms,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload: (*payload).to_owned(),
            })
            .unwrap();
    }

    store
        .rebuild_views(1, |obs| {
            let mut parts = obs.native_id.splitn(3, '|');
            let kind_str = parts.next().unwrap();
            let id = parts.next().unwrap();
            let kind = RecordKind::parse(kind_str).unwrap();
            vec![DerivedRecord {
                kind,
                id: id.to_owned(),
                source_seq: obs.seq,
                payload: obs.payload.clone(),
            }]
        })
        .unwrap();
}

fn assert_matches_next_schema(doc: &Value) {
    let schema_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/schemas/next.schema.json");
    let schema: Value =
        serde_json::from_str(&std::fs::read_to_string(schema_path).unwrap()).unwrap();

    assert_eq!(schema["title"], "sup next");
    assert_eq!(doc["schema"], schema["properties"]["schema"]["const"]);
    assert_eq!(doc["command"], schema["properties"]["command"]["const"]);
    assert!(doc["ok"].is_boolean());

    let data = doc["data"].as_object().expect("data must be object");
    for req in schema["properties"]["data"]["required"].as_array().unwrap() {
        let key = req.as_str().unwrap();
        assert!(data.contains_key(key), "missing required data field {key}");
    }

    let item_schema = &schema["properties"]["data"]["properties"]["items"]["items"];
    let required_item_keys: HashSet<&str> = item_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let allowed_steps: HashSet<&str> = item_schema["properties"]["step"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let allowed_actors: HashSet<&str> = item_schema["properties"]["actor"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    let items = data["items"].as_array().expect("items must be array");
    assert_eq!(data["shown"].as_u64().unwrap() as usize, items.len());
    for item in items {
        let obj = item.as_object().expect("item must be object");
        let actual_keys: HashSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            actual_keys, required_item_keys,
            "item keys must exactly match schema required keys"
        );
        assert!(obj["change"].is_string());
        assert!(allowed_steps.contains(obj["step"].as_str().unwrap()));
        assert!(obj["reason_code"].is_string());
        assert!(obj["message"].is_string());
        assert!(allowed_actors.contains(obj["actor"].as_str().unwrap()));
        assert!(obj["evidence_age_ms"].as_u64().is_some());
        assert!(obj["do_not_push"].is_boolean());
    }
}

#[test]
fn next_evaluates_all_eight_decision_rules_from_store_and_validates_schema() {
    let db_incident = temp_store_path("all-rules-incident");
    seed_store(
        &db_incident,
        &[
            (
                RecordKind::Verdict,
                "trunk:unit",
                100_000,
                r#"{"scope":"trunk","check":"unit","verdict":"pass","observed_at_ms":100000}"#,
            ),
            (
                RecordKind::Verdict,
                "trunk:ratchet",
                100_000,
                r#"{"scope":"trunk","check":"ratchet","verdict":"fail","observed_at_ms":100000}"#,
            ),
            (
                RecordKind::Incident,
                "inc-ratchet",
                100_000,
                r#"{"state":"open","check":"ratchet","repair_changes":["pr-04-repair"]}"#,
            ),
            // Rule 1: data_missing_or_stale
            (
                RecordKind::Change,
                "pr-01-stale",
                90_000,
                r#"{"state":"open","data_missing_or_stale":true,"evidence_age_ms":15000}"#,
            ),
            // Rule 2: own_check_failed (fails `unit` which passes on trunk)
            (
                RecordKind::Change,
                "pr-02-own-fail",
                95_000,
                r#"{"state":"open","checks":[{"name":"unit","verdict":"fail"}],"queued":true,"evidence_age_ms":5000}"#,
            ),
            // Rule 3: conflicts_with_trunk
            (
                RecordKind::Change,
                "pr-03-conflict",
                96_000,
                r#"{"state":"open","conflicts_with_trunk":true,"evidence_age_ms":4000}"#,
            ),
            // Rule 4: repairs_open_incident (referenced by incident's repair_changes)
            (
                RecordKind::Change,
                "pr-04-repair",
                97_000,
                r#"{"state":"open","evidence_age_ms":3000}"#,
            ),
            // Rule 5: open_incident (queued change failing ratchet which is broken on trunk)
            (
                RecordKind::Change,
                "pr-05-incident-wait",
                98_000,
                r#"{"state":"open","checks":[{"name":"ratchet","verdict":"fail"}],"queued":true,"evidence_age_ms":2000}"#,
            ),
            // Closed change must be excluded
            (
                RecordKind::Change,
                "pr-99-merged",
                99_000,
                r#"{"state":"merged","evidence_age_ms":1000}"#,
            ),
        ],
    );

    let out = run(&["next", "--json", "--store", db_incident.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_matches_next_schema(&doc);
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["total"], 5);
    assert_eq!(doc["data"]["shown"], 5);
    assert_eq!(doc["data"]["partial"], false);

    let items = doc["data"]["items"].as_array().unwrap();
    assert_eq!(items[0]["change"], "pr-01-stale");
    assert_eq!(items[0]["step"], "unknown");
    assert_eq!(items[0]["reason_code"], "data_missing_or_stale");
    assert_eq!(items[0]["actor"], "none");
    assert_eq!(items[0]["evidence_age_ms"], 15_000);
    assert_eq!(items[0]["do_not_push"], false);

    assert_eq!(items[1]["change"], "pr-02-own-fail");
    assert_eq!(items[1]["step"], "repair");
    assert_eq!(items[1]["reason_code"], "own_check_failed");
    assert_eq!(items[1]["actor"], "agent");
    assert_eq!(items[1]["do_not_push"], false);

    assert_eq!(items[2]["change"], "pr-03-conflict");
    assert_eq!(items[2]["step"], "repair");
    assert_eq!(items[2]["reason_code"], "conflicts_with_trunk");
    assert_eq!(items[2]["actor"], "agent");
    assert_eq!(items[2]["do_not_push"], false);

    assert_eq!(items[3]["change"], "pr-04-repair");
    assert_eq!(items[3]["step"], "decide");
    assert_eq!(items[3]["reason_code"], "repairs_open_incident");
    assert_eq!(items[3]["actor"], "maintainer");
    assert_eq!(items[3]["do_not_push"], true);

    assert_eq!(items[4]["change"], "pr-05-incident-wait");
    assert_eq!(items[4]["step"], "wait");
    assert_eq!(items[4]["reason_code"], "open_incident");
    assert_eq!(items[4]["actor"], "none");
    assert_eq!(items[4]["do_not_push"], true);

    // Also verify text output contains all required fields.
    let text_out = run(&["next", "--store", db_incident.to_str().unwrap()]);
    assert_eq!(text_out.status.code(), Some(0));
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("Next steps: 5 of 5 open changes (partial: false)."));
    assert!(text.contains("pr-04-repair: decide (reason: repairs_open_incident, actor: maintainer, age: 3000ms, do_not_push: true)"));
    assert!(text.contains("pr-05-incident-wait: wait (reason: open_incident, actor: none, age: 2000ms, do_not_push: true)"));
    assert!(text.contains("Not caused by this change. Do not push"));

    // Verify --limit truncates and returns exit code 2.
    let limited = run(&[
        "next",
        "--json",
        "--limit",
        "2",
        "--store",
        db_incident.to_str().unwrap(),
    ]);
    assert_eq!(limited.status.code(), Some(2));
    let limited_doc: Value = serde_json::from_slice(&limited.stdout).unwrap();
    assert_matches_next_schema(&limited_doc);
    assert_eq!(limited_doc["ok"], false);
    assert_eq!(limited_doc["data"]["total"], 5);
    assert_eq!(limited_doc["data"]["shown"], 2);
    assert_eq!(limited_doc["data"]["partial"], true);

    // Now test Rules 6, 7, 8 on a healthy trunk with no open incidents.
    let db_healthy = temp_store_path("all-rules-healthy");
    seed_store(
        &db_healthy,
        &[
            (
                RecordKind::Verdict,
                "trunk:unit",
                200_000,
                r#"{"scope":"trunk","check":"unit","verdict":"pass","observed_at_ms":200000}"#,
            ),
            // Rule 6: needs_decision (age derived from observation timestamp vs --now-ms)
            (
                RecordKind::Change,
                "pr-06-decision",
                190_000,
                r#"{"state":"open","needs_decision":true}"#,
            ),
            // Rule 7: queued_sibling_conflict
            (
                RecordKind::Change,
                "pr-07-sibling",
                195_000,
                r#"{"state":"open","conflicts_with_change_ahead":true,"queued":true}"#,
            ),
            // Rule 8: queued_or_running
            (
                RecordKind::Change,
                "pr-08-queued",
                199_000,
                r#"{"state":"open","queued":true}"#,
            ),
        ],
    );

    let healthy_out = run(&[
        "next",
        "--json",
        "--store",
        db_healthy.to_str().unwrap(),
        "--now-ms",
        "200000",
    ]);
    assert_eq!(healthy_out.status.code(), Some(0));
    let healthy_doc: Value = serde_json::from_slice(&healthy_out.stdout).unwrap();
    assert_matches_next_schema(&healthy_doc);
    let healthy_items = healthy_doc["data"]["items"].as_array().unwrap();
    assert_eq!(healthy_items.len(), 3);

    assert_eq!(healthy_items[0]["reason_code"], "needs_decision");
    assert_eq!(healthy_items[0]["step"], "decide");
    assert_eq!(healthy_items[0]["actor"], "maintainer");
    assert_eq!(healthy_items[0]["evidence_age_ms"], 10_000);
    assert_eq!(healthy_items[0]["do_not_push"], false);

    assert_eq!(healthy_items[1]["reason_code"], "queued_sibling_conflict");
    assert_eq!(healthy_items[1]["step"], "wait");
    assert_eq!(healthy_items[1]["actor"], "none");
    assert_eq!(healthy_items[1]["evidence_age_ms"], 5_000);
    assert_eq!(healthy_items[1]["do_not_push"], true);

    assert_eq!(healthy_items[2]["reason_code"], "queued_or_running");
    assert_eq!(healthy_items[2]["step"], "wait");
    assert_eq!(healthy_items[2]["actor"], "none");
    assert_eq!(healthy_items[2]["evidence_age_ms"], 1_000);
    assert_eq!(healthy_items[2]["do_not_push"], true);

    // Confirm all 8 reason codes from NEXT_STEP_TABLE were exercised.
    let mut seen_reasons: HashSet<&str> = HashSet::new();
    for item in items.iter().chain(healthy_items.iter()) {
        seen_reasons.insert(item["reason_code"].as_str().unwrap());
    }
    for rule in NEXT_STEP_TABLE {
        assert!(
            seen_reasons.contains(rule.reason_code),
            "rule {} was not exercised",
            rule.reason_code
        );
    }

    cleanup_store(&db_incident);
    cleanup_store(&db_healthy);
}

#[test]
fn next_never_treats_skipped_or_missing_checks_as_pass_and_redacts_secrets() {
    let db = temp_store_path("skipped-and-secrets");
    let seeded_token = format!("{}{}", "ghp_", "1234567890abcdefghijklmnopqrstuv");
    let seeded_id = format!("pr-{seeded_token}");
    seed_store(
        &db,
        &[
            (
                RecordKind::Verdict,
                "trunk:ratchet",
                50_000,
                r#"{"scope":"trunk","check":"ratchet","verdict":"skipped","observed_at_ms":50000}"#,
            ),
            (
                RecordKind::Change,
                &seeded_id,
                49_000,
                r#"{"state":"open","queued":true,"evidence_age_ms":1000}"#,
            ),
        ],
    );

    let out = run(&["next", "--json", "--store", db.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stdout.contains(&seeded_token));
    assert!(!stderr.contains(&seeded_token));

    let doc: Value = serde_json::from_str(&stdout).unwrap();
    assert_matches_next_schema(&doc);
    let item = &doc["data"]["items"][0];
    assert_eq!(item["change"], "pr-[REDACTED]");
    assert_eq!(item["step"], "unknown");
    assert_eq!(item["reason_code"], "data_missing_or_stale");

    cleanup_store(&db);
}

#[test]
fn rehearse_without_observations_emits_v1_envelope_and_exits_0() {
    let text = run(&["rehearse"]);
    assert_eq!(text.status.code(), Some(0));
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(stdout.contains("Advisory only."));
    assert!(stdout.contains("No rehearsal observations available."));

    let json = run(&["rehearse", "--json"]);
    assert_eq!(json.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "rehearse");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["advisory"], true);
    assert_eq!(body["data"]["incomplete"], false);
    assert_eq!(body["data"]["independent"], serde_json::json!([]));
    assert_eq!(body["data"]["ordered"], serde_json::json!([]));
    assert_eq!(body["data"]["unrehearsed"], serde_json::json!([]));
}

#[test]
fn rehearse_exits_2_when_unrehearsed_changes_exist_and_redacts_secrets() {
    let seeded = concat!("ghp_", "mockRehearseToken0123456789");
    let snapshot = serde_json::json!({
        "changes": [
            {"id": "indep-1", "diff_size": 12, "rehearsal": {"state": "rehearsed"}},
            {"id": "hub", "agent": "bot-a", "diff_size": 40, "rehearsal": {"state": "rehearsed"}},
            {"id": "leaf-a", "agent": "bot-a", "diff_size": 30, "rehearsal": {"state": "rehearsed"}},
            {"id": "leaf-b", "agent": "bot-b", "diff_size": 15, "rehearsal": {"state": "rehearsed"}},
            {"id": format!("skipped-{seeded}"), "diff_size": 10, "rehearsal": {"state": "unrehearsed", "kind": "timeout", "limit_secs": 60}}
        ],
        "conflicts": [
            {"change_a": "hub", "change_b": "leaf-a", "paths": ["scripts/ci-scope.sh"]},
            {"change_a": "hub", "change_b": "leaf-b", "paths": ["scripts/file-size-ratchet-baseline.json"]}
        ],
        "derived_files": [
            {"path": "scripts/file-size-ratchet-baseline.json", "rule": "add_differences"}
        ]
    });

    let path = std::env::temp_dir().join(format!("sup-rehearse-test-{}.json", std::process::id()));
    std::fs::write(&path, snapshot.to_string()).unwrap();
    let path_str = path.to_str().unwrap();

    let json = run(&["rehearse", "--input", path_str, "--json"]);
    let text = run(&["rehearse", "--input", path_str]);
    let _ = std::fs::remove_file(&path);

    assert_eq!(json.status.code(), Some(2));
    assert_eq!(text.status.code(), Some(2));

    let raw_json = String::from_utf8(json.stdout).unwrap();
    assert!(!raw_json.contains(seeded));
    assert!(raw_json.contains("[REDACTED]"));

    let body: serde_json::Value = serde_json::from_str(&raw_json).unwrap();
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "rehearse");
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["advisory"], true);
    assert_eq!(body["data"]["incomplete"], true);
    assert_eq!(body["data"]["independent"][0]["id"], "indep-1");
    assert_eq!(body["data"]["independent"][0]["delay"], 0);
    assert_eq!(body["data"]["ordered"][0]["id"], "leaf-b");
    assert_eq!(body["data"]["ordered"][1]["id"], "leaf-a");
    assert_eq!(body["data"]["ordered"][2]["id"], "hub");
    assert_eq!(
        body["data"]["derived_file_suggestions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        body["data"]["combine_suggestions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(body["data"]["unrehearsed"][0]["reason_code"], "timeout");
}

#[test]
fn rehearse_rejects_bad_arguments_and_unreadable_input() {
    for args in [
        &["rehearse", "extra"][..],
        &["rehearse", "--input", "--json"][..],
        &["rehearse", "--unknown"][..],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(64));
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("Usage: sup rehearse")
        );
    }
    let missing = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/nonexistent.json");
    let out = run(&["rehearse", "--input", missing, "--json"]);
    assert_eq!(out.status.code(), Some(74));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["ok"], false);
}
