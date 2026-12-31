use std::process::{Command, Output};
use std::time::Instant;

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
        "DROP TABLE push_outbox;
         DROP TABLE push_record_refs;
         DROP TABLE push_records;
         DROP TABLE repo_refs;
         DROP TABLE runner_report_deliveries;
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

#[test]
fn landing_report_replays_checked_in_fixture_with_baseline_parity() {
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ordinality-2026-12-28"
    );
    let out = run(&["report", "landing", "--fixture", fixture, "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "report landing");
    assert_eq!(body["ok"], true);

    let data = &body["data"];
    assert_eq!(data["volume"]["landed_prs"], 200);
    assert_eq!(data["volume"]["landings_per_day_window"], 111.4);
    assert_eq!(data["volume"]["landings_per_day_active_span"], 161.5);
    assert_eq!(data["volume"]["queue_batches"], 941);
    assert_eq!(data["volume"]["failed_queue_batches"], 659);
    assert_eq!(data["volume"]["failed_batch_percent"], 70);

    assert_eq!(data["trunk"]["ratchet_broken_percent"], 30);
    assert_eq!(data["trunk"]["linux_gate_red_percent"], 32);
    assert_eq!(data["trunk"]["either_broken_percent"], 44);
    assert_eq!(data["trunk"]["broken_but_not_red_hours"], 5.1);

    let ttvl = &data["time_to_verified_landing"];
    assert_eq!(ttvl["first_green_to_merge"]["count"], 200);
    assert_eq!(ttvl["first_green_to_merge"]["median_minutes"], 203.1);
    assert_eq!(ttvl["first_green_to_merge"]["p90_minutes"], 600.0);
    assert_eq!(ttvl["first_green_to_merge"]["max_minutes"], 2691.0);
    assert_eq!(ttvl["publication_to_merge"]["median_minutes"], 234.1);
    assert_eq!(
        ttvl["publication_to_ratchet_verified"]["median_minutes"],
        235.6
    );
    assert_eq!(
        ttvl["publication_to_strict_verified"]["median_minutes"],
        255.1
    );
    assert_eq!(
        ttvl["first_green_to_ratchet_verified"]["median_minutes"],
        205.8
    );
    assert_eq!(ttvl["unverified_at_end_ratchet"], 6);
    assert_eq!(ttvl["unverified_at_end_strict"], 7);

    assert_eq!(data["d2_evaluation"]["meets_time_target"], false);
    assert_eq!(data["d2_evaluation"]["meets_volume_target"], true);
    assert_eq!(data["d2_evaluation"]["meets_d2"], false);

    // Also verify --from / --to windowing narrows the fixture range.
    let windowed = run(&[
        "report",
        "landing",
        "--fixture",
        fixture,
        "--from",
        "2026-12-30",
        "--to",
        "2026-12-30",
        "--json",
    ]);
    assert_eq!(windowed.status.code(), Some(0));
    let wbody: serde_json::Value = serde_json::from_slice(&windowed.stdout).unwrap();
    let w_landed = wbody["data"]["volume"]["landed_prs"].as_u64().unwrap();
    assert!(w_landed > 0 && w_landed < 200);

    // Verify plain text mode includes D2 status and caveat.
    let text = run(&["report", "landing", "--fixture", fixture]);
    assert_eq!(text.status.code(), Some(0));
    let stdout = String::from_utf8(text.stdout).unwrap();
    assert!(stdout.contains("Landed PRs: 200"));
    assert!(stdout.contains("FAIL"));
    assert!(stdout.contains("must not be read as working hours"));
}

#[test]
fn landing_report_reads_seeded_store_readonly_with_date_windowing() {
    use forge_store::{ObservationInput, SqliteStore, sha256_hex};

    let dir = std::env::temp_dir().join(format!("supremal-cli-report-db-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("forge.db");

    // Hold the writer lock open while `sup report landing --db` reads read-only!
    let mut store = SqliteStore::open(&db_path).unwrap();
    let rows = [
        (
            "pr/1",
            r#"{"state":"merged","opened_at":"2026-12-27T10:00:00Z","first_green_at":"2026-12-27T10:15:00Z","landed_at":"2026-12-27T10:30:00Z","ratchet_verified_at":"2026-12-27T10:35:00Z","strict_verified_at":"2026-12-27T10:40:00Z"}"#,
            1_798_367_400_000_i64,
        ),
        (
            "pr/2",
            r#"{"state":"merged","opened_at":"2026-12-29T10:00:00Z","first_green_at":"2026-12-29T10:10:00Z","landed_at":"2026-12-29T10:40:00Z","ratchet_verified_at":"2026-12-29T10:45:00Z","strict_verified_at":"2026-12-29T10:50:00Z","queue_wall_secs":600}"#,
            1_798_540_800_000_i64,
        ),
        (
            "pr/3",
            r#"{"state":"open","opened_at":"2026-12-29T12:00:00Z"}"#,
            1_798_545_600_000_i64,
        ),
        (
            "pr/4",
            r#"{"state":"abandoned","opened_at":"2026-12-29T08:00:00Z","closed_at":"2026-12-29T09:00:00Z"}"#,
            1_798_534_800_000_i64,
        ),
    ];
    for (id, payload, ts_ms) in rows {
        store
            .append_observation(&ObservationInput {
                provider: "github".to_owned(),
                instance: "github.com".to_owned(),
                account: "acct".to_owned(),
                native_id: id.to_owned(),
                observed_at_ms: ts_ms,
                occurred_at_ms: ts_ms,
                payload_digest: sha256_hex(payload.as_bytes()),
                payload: payload.to_owned(),
            })
            .unwrap();
    }

    let db_str = db_path.to_str().unwrap();
    let out = run(&[
        "report",
        "landing",
        "--db",
        db_str,
        "--from",
        "2026-12-28",
        "--to",
        "2026-12-30",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let data = &body["data"];
    assert_eq!(data["merged"]["count"], 1);
    assert_eq!(data["merged"]["median_minutes"], 40.0);
    assert_eq!(data["open"]["count"], 1);
    assert_eq!(data["abandoned"]["count"], 1);
    assert_eq!(data["abandoned"]["median_minutes"], 60.0);
    assert_eq!(
        data["time_to_verified_landing"]["first_green_to_merge"]["median_minutes"],
        30.0
    );
    assert_eq!(data["largest_cause"], "queue");
    assert_eq!(data["d2_evaluation"]["meets_time_target"], true);
    assert_eq!(data["d2_evaluation"]["meets_volume_target"], false);
    assert_eq!(data["d2_evaluation"]["meets_d2"], false);

    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn landing_report_rejects_bad_flags_dates_and_unreadable_paths_with_redaction() {
    let secret = "ghp_secretToken1234567890abcdef";
    let bad_flag = run(&["report", "landing", &format!("--{secret}")]);
    assert_eq!(bad_flag.status.code(), Some(64));
    let stderr = String::from_utf8(bad_flag.stderr).unwrap();
    assert!(!stderr.contains(secret));
    assert!(stderr.contains("[REDACTED]"));

    let bad_date = run(&["report", "landing", "--from", "not-a-date", "--json"]);
    assert_eq!(bad_date.status.code(), Some(64));

    let inverted = run(&[
        "report",
        "landing",
        "--from",
        "2026-12-30",
        "--to",
        "2026-12-28",
    ]);
    assert_eq!(inverted.status.code(), Some(64));

    let both = run(&[
        "report",
        "landing",
        "--db",
        "/tmp/a.db",
        "--fixture",
        "/tmp/b",
    ]);
    assert_eq!(both.status.code(), Some(64));

    let missing_db = run(&[
        "report",
        "landing",
        "--db",
        "/tmp/nonexistent-supremal-db-99999.sqlite",
        "--json",
    ]);
    assert_eq!(missing_db.status.code(), Some(74));
    let body: serde_json::Value = serde_json::from_slice(&missing_db.stdout).unwrap();
    assert_eq!(body["ok"], false);

    let missing_fixture = run(&[
        "report",
        "landing",
        "--fixture",
        "/tmp/nonexistent-supremal-fixture-99999",
        "--json",
    ]);
    assert_eq!(missing_fixture.status.code(), Some(74));
}

#[test]
fn landing_report_schema_matches_empty_and_populated_json() {
    let schema_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/schemas/report-landing.schema.json"
    );
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(schema_path).unwrap()).unwrap();
    let required_top = schema["required"].as_array().unwrap();
    let required_data = schema["properties"]["data"]["required"].as_array().unwrap();
    let required_summary = schema["$defs"]["group_summary"]["required"]
        .as_array()
        .unwrap();

    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ordinality-2026-12-28"
    );
    for args in [
        &["report", "landing", "--json"][..],
        &["report", "landing", "--fixture", fixture, "--json"][..],
    ] {
        let out = run(args);
        assert_eq!(out.status.code(), Some(0));
        let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        for key in required_top {
            let k = key.as_str().unwrap();
            assert!(body.get(k).is_some(), "missing top-level key {k}");
        }
        assert_eq!(body["schema"], schema["properties"]["schema"]["const"]);
        assert_eq!(body["command"], schema["properties"]["command"]["const"]);
        let data = &body["data"];
        for key in required_data {
            let k = key.as_str().unwrap();
            assert!(data.get(k).is_some(), "missing data key {k}");
        }
        for group_key in ["merged", "open", "abandoned"] {
            for sk in required_summary {
                let s = sk.as_str().unwrap();
                assert!(data[group_key].get(s).is_some(), "missing {group_key}.{s}");
            }
        }
    }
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
