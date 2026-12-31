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

#[test]
fn derived_preview_emits_envelope_for_resolved_noop_and_refused_cases() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_CLI_REPO: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_CLI_REPO.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!(
        "supremal-cli-derived-test-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = Cleanup(root.clone());

    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(&root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    let python = if cfg!(windows) { "python" } else { "python3" };
    let baseline = "scripts/file-size-ratchet-baseline.json";
    let base_text: String = (0..1000).map(|n| format!("line {n}\n")).collect();

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    git(&["config", "core.autocrlf", "false"]);

    fs::create_dir_all(root.join("scripts")).unwrap();
    fs::write(root.join("large.txt"), &base_text).unwrap();
    fs::write(root.join("source.txt"), "original\n").unwrap();
    fs::write(root.join("check.py"), "pass\n").unwrap();
    fs::write(
        root.join("generate_loose.py"),
        "import pathlib, sys\ntree = pathlib.Path(sys.argv[1])\nprint('{\"total\": 99}' if (tree / 'trigger_loose.txt').exists() else '{\"total\": 1}')\n",
    )
    .unwrap();
    fs::write(root.join("counts.json"), r#"{"total": 1}"#).unwrap();
    fs::write(
        root.join(baseline),
        "{\n  \"max_lines\": 800,\n  \"allowlist\": {\n    \"large.txt\": 1000\n  },\n  \"test_allowlist\": {},\n  \"inline_test_allowlist\": {}\n}\n",
    )
    .unwrap();
    fs::write(
        root.join(".supremal.json"),
        serde_json::to_vec(&serde_json::json!({
            "derived_files": [
                {
                    "path": baseline,
                    "rule": "add_differences",
                    "format": "file_size_ratchet",
                    "check": [python, "{tool}/check.py", "{tree}", "{path}"]
                },
                {
                    "path": "counts.json",
                    "rule": "regenerate",
                    "check": [python, "{tool}/check.py", "{tree}", "{path}"],
                    "generate": [python, "{tool}/generate_loose.py", "{tree}"]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "trunk"]);
    let trunk_oid = git(&["rev-parse", "HEAD"]);

    // Left and right both edit large.txt and conflict only in the baseline.
    git(&["switch", "-c", "left"]);
    fs::write(
        root.join("large.txt"),
        format!("left 1\nleft 2\n{base_text}"),
    )
    .unwrap();
    fs::write(
        root.join(baseline),
        "{\n  \"max_lines\": 800,\n  \"allowlist\": {\n    \"large.txt\": 1002\n  },\n  \"test_allowlist\": {},\n  \"inline_test_allowlist\": {}\n}\n",
    )
    .unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "left"]);

    git(&["switch", "-c", "right", "main"]);
    fs::write(root.join("large.txt"), format!("{base_text}right 1\n")).unwrap();
    fs::write(
        root.join(baseline),
        "{\n  \"max_lines\": 800,\n  \"allowlist\": {\n    \"large.txt\": 1001\n  },\n  \"test_allowlist\": {},\n  \"inline_test_allowlist\": {}\n}\n",
    )
    .unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "right"]);

    // Source conflict branches.
    git(&["switch", "-c", "src-a", "main"]);
    fs::write(root.join("source.txt"), "a\n").unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "src-a"]);

    git(&["switch", "-c", "src-b", "main"]);
    fs::write(root.join("source.txt"), "b\n").unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "src-b"]);

    // Looser regenerated cap branch.
    git(&["switch", "-c", "loose", "main"]);
    fs::write(root.join("trigger_loose.txt"), "1\n").unwrap();
    fs::write(root.join("counts.json"), r#"{"total": 2}"#).unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "loose"]);

    // No-op branch (no derived file changed, no trigger).
    git(&["switch", "-c", "clean-noop", "main"]);
    fs::write(root.join("unrelated.txt"), "hello\n").unwrap();
    git(&["add", "--all"]);
    git(&["commit", "-m", "clean-noop"]);

    let repo_arg = root.to_str().unwrap();

    // 1. Order-independent resolved preview.
    let fwd = run(&[
        "derived", "preview", "--repo", repo_arg, "--trunk", "main", "left", "right", "--json",
    ]);
    assert_eq!(fwd.status.code(), Some(0));
    let fwd_json: serde_json::Value = serde_json::from_slice(&fwd.stdout).unwrap();
    assert_eq!(fwd_json["schema"], "ordinality.forge.v1");
    assert_eq!(fwd_json["command"], "derived preview");
    assert_eq!(fwd_json["ok"], true);
    assert_eq!(fwd_json["data"]["read_only"], true);
    assert_eq!(fwd_json["data"]["status"], "resolved");
    assert_eq!(fwd_json["data"]["trunk"], trunk_oid);
    assert_eq!(
        fwd_json["data"]["matched_rules"],
        serde_json::json!([
            {"path": "counts.json", "rule": "regenerate"},
            {"path": baseline, "rule": "add_differences"},
        ])
    );
    assert!(
        fwd_json["data"]["patch"]
            .as_str()
            .unwrap()
            .contains("\"large.txt\": 1003")
    );

    let rev = run(&[
        "derived", "preview", "--repo", repo_arg, "--trunk", "main", "right", "left", "--json",
    ]);
    assert_eq!(rev.status.code(), Some(0));
    let rev_json: serde_json::Value = serde_json::from_slice(&rev.stdout).unwrap();
    assert_eq!(fwd_json, rev_json);

    // Text mode works as well.
    let text = run(&[
        "derived", "preview", "--repo", repo_arg, "--trunk", "main", "left", "right",
    ]);
    assert_eq!(text.status.code(), Some(0));
    let text_out = String::from_utf8(text.stdout).unwrap();
    assert!(text_out.contains("Derived preview (read-only): resolved 2 file(s)"));
    assert!(text_out.contains("add_differences"));

    // No-op when head equals trunk.
    let noop = run(&[
        "derived", "preview", "--repo", repo_arg, "--trunk", "main", "main", "--json",
    ]);
    assert_eq!(noop.status.code(), Some(0));
    let noop_json: serde_json::Value = serde_json::from_slice(&noop.stdout).unwrap();
    assert_eq!(noop_json["ok"], true);
    assert_eq!(noop_json["data"]["status"], "no_changes");

    // 2. Unconfigured source conflict is refused.
    let uncfg = run(&[
        "derived", "preview", "--repo", repo_arg, "--trunk", "main", "src-a", "src-b", "--json",
    ]);
    assert_eq!(uncfg.status.code(), Some(1));
    let uncfg_json: serde_json::Value = serde_json::from_slice(&uncfg.stdout).unwrap();
    assert_eq!(uncfg_json["ok"], false);
    assert_eq!(uncfg_json["data"]["status"], "refused");
    assert_eq!(uncfg_json["data"]["reason_code"], "unconfigured_conflict");
    assert_eq!(uncfg_json["data"]["path"], "source.txt");

    // 3. Loosened limit is refused with structured violations.
    let loose = run(&[
        "derived", "preview", "--repo", repo_arg, "--trunk", "main", "loose", "--json",
    ]);
    assert_eq!(loose.status.code(), Some(1));
    let loose_json: serde_json::Value = serde_json::from_slice(&loose.stdout).unwrap();
    assert_eq!(loose_json["ok"], false);
    assert_eq!(loose_json["data"]["status"], "refused");
    assert_eq!(loose_json["data"]["reason_code"], "loosened_limit");
    assert_eq!(loose_json["data"]["path"], "counts.json");
    assert_eq!(
        loose_json["data"]["violations"],
        serde_json::json!([{"key": ["total"], "allowed": 2, "proposed": 99}])
    );

    // 4. Usage and unreadable repo errors.
    assert_eq!(run(&["derived"]).status.code(), Some(64));
    assert_eq!(run(&["derived", "preview"]).status.code(), Some(64));
    let missing = root.join("does-not-exist");
    let unreadable = run(&[
        "derived",
        "preview",
        "--repo",
        missing.to_str().unwrap(),
        "left",
        "--json",
    ]);
    assert_eq!(unreadable.status.code(), Some(74));

    // Source repository stayed completely read-only.
    assert_eq!(git(&["status", "--porcelain"]), "");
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
