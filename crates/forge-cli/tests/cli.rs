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
        "DROP TABLE IF EXISTS mirror_remote_refs;
         DROP TABLE IF EXISTS mirror_retained_commits;
         DROP TABLE IF EXISTS repository_mirrors;
         DROP TABLE IF EXISTS push_outbox;
         DROP TABLE IF EXISTS push_record_refs;
         DROP TABLE IF EXISTS push_records;
         DROP TABLE IF EXISTS repo_refs;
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
    let root = std::env::temp_dir().join(format!("sup-six-commands-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let run_in_root = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&root)
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUP_DATA_DIR")
            .args(args)
            .output()
            .expect("run sup")
    };
    let cases = [
        (&["init"][..], "init"),
        (&["trunk"][..], "trunk"),
        (&["next"][..], "next"),
        (&["why", "pr-42"][..], "why"),
        (&["incident"][..], "incident"),
        (&["doctor"][..], "doctor"),
    ];

    for (args, command) in cases {
        let text = run_in_root(args);
        assert_eq!(text.status.code(), Some(0), "text failed for {command}");
        assert!(!text.stdout.is_empty());

        let mut json_args = args.to_vec();
        json_args.push("--json");
        let out = run_in_root(&json_args);
        assert_eq!(out.status.code(), Some(0), "json failed for {command}");
        let body = String::from_utf8(out.stdout).unwrap();
        assert!(body.contains(r#""schema":"ordinality.forge.v1""#));
        assert!(body.contains(&format!(r#""command":"{command}""#)));
        assert!(body.contains(r#""ok":true"#));
        assert!(body.contains(r#""data":{"#));
    }
    std::fs::remove_dir_all(root).unwrap();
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

const NEXT_SCHEMA_JSON: &str = include_str!("../../../docs/schemas/next.schema.json");

fn load_next_schema() -> serde_json::Value {
    serde_json::from_str(NEXT_SCHEMA_JSON).expect("parse docs/schemas/next.schema.json")
}

fn resolve_ref<'a>(root: &'a serde_json::Value, reference: &str) -> &'a serde_json::Value {
    let pointer = reference
        .strip_prefix('#')
        .unwrap_or_else(|| panic!("unsupported $ref: {reference}"));
    root.pointer(pointer)
        .unwrap_or_else(|| panic!("unresolved $ref: {reference}"))
}

fn matches_type(value: &serde_json::Value, expected: &str) -> bool {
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

fn validate_against_schema(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    value: &serde_json::Value,
    path: &str,
) -> Result<(), String> {
    let obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: schema node must be an object"))?;

    if let Some(reference) = obj.get("$ref").and_then(serde_json::Value::as_str) {
        let target = resolve_ref(root, reference);
        return validate_against_schema(root, target, value, path);
    }

    if let Some(expected_const) = obj.get("const")
        && value != expected_const
    {
        return Err(format!(
            "{path}: expected const {expected_const}, got {value}"
        ));
    }

    if let Some(enum_values) = obj.get("enum").and_then(serde_json::Value::as_array)
        && !enum_values.contains(value)
    {
        return Err(format!("{path}: value {value} not in enum {enum_values:?}"));
    }

    if let Some(type_spec) = obj.get("type") {
        let valid = match type_spec {
            serde_json::Value::String(expected) => matches_type(value, expected),
            serde_json::Value::Array(types) => types
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|expected| matches_type(value, expected)),
            _ => return Err(format!("{path}: invalid type keyword {type_spec}")),
        };
        if !valid {
            return Err(format!("{path}: expected type {type_spec}, got {value}"));
        }
    }

    if let Some(min_len) = obj.get("minLength").and_then(serde_json::Value::as_u64)
        && let Some(s) = value.as_str()
        && (s.chars().count() as u64) < min_len
    {
        return Err(format!(
            "{path}: string length {} < minLength {min_len}",
            s.chars().count()
        ));
    }

    if let Some(minimum) = obj.get("minimum").and_then(serde_json::Value::as_i64)
        && let Some(n) = value.as_i64()
        && n < minimum
    {
        return Err(format!("{path}: integer {n} < minimum {minimum}"));
    }

    if let Some(maximum) = obj.get("maximum").and_then(serde_json::Value::as_i64)
        && let Some(n) = value.as_i64()
        && n > maximum
    {
        return Err(format!("{path}: integer {n} > maximum {maximum}"));
    }

    if let Some(map) = value.as_object() {
        if let Some(required) = obj.get("required").and_then(serde_json::Value::as_array) {
            for key in required.iter().filter_map(serde_json::Value::as_str) {
                if !map.contains_key(key) {
                    return Err(format!("{path}: missing required property `{key}`"));
                }
            }
        }

        let props = obj.get("properties").and_then(serde_json::Value::as_object);
        let allow_additional = obj
            .get("additionalProperties")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true);

        for (key, prop_val) in map {
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_against_schema(root, prop_schema, prop_val, &format!("{path}.{key}"))?;
            } else if !allow_additional {
                return Err(format!("{path}: unexpected additional property `{key}`"));
            }
        }
    }

    if let Some(items_schema) = obj.get("items")
        && let Some(arr) = value.as_array()
    {
        for (idx, elem) in arr.iter().enumerate() {
            validate_against_schema(root, items_schema, elem, &format!("{path}[{idx}]"))?;
        }
    }

    if let Some(branches) = obj.get("oneOf").and_then(serde_json::Value::as_array) {
        let mut matches = 0_usize;
        let mut errors = Vec::new();
        for branch in branches {
            match validate_against_schema(root, branch, value, path) {
                Ok(()) => matches += 1,
                Err(err) => errors.push(err),
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: expected exactly 1 oneOf branch to match, got {matches} (errors: {errors:?})"
            ));
        }
    }

    Ok(())
}

fn decision_to_json(
    change: &str,
    decision: &forge_core::next_step::NextStepDecision<'_>,
) -> serde_json::Value {
    use forge_core::next_step::{Actor, NextStep, NextStepEvidence};

    let step = match decision.step {
        NextStep::Wait => "wait",
        NextStep::Repair => "repair",
        NextStep::Decide => "decide",
        NextStep::Unknown => "unknown",
    };
    let actor = match decision.actor {
        Actor::Agent => "agent",
        Actor::Maintainer => "maintainer",
        Actor::None => "none",
    };
    let evidence = match decision.evidence {
        NextStepEvidence::MissingOrStale { source, since } => serde_json::json!({
            "kind": "missing_or_stale",
            "source": source,
            "since": since,
        }),
        NextStepEvidence::OwnCheckFailed {
            job,
            failure,
            repro_command,
        } => serde_json::json!({
            "kind": "own_check_failed",
            "job": job,
            "failure": failure,
            "repro_command": repro_command,
        }),
        NextStepEvidence::ConflictsWithTrunk { paths, landing } => serde_json::json!({
            "kind": "conflicts_with_trunk",
            "paths": paths,
            "landing": landing,
        }),
        NextStepEvidence::RepairsOpenIncident { incident_id } => serde_json::json!({
            "kind": "repairs_open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::OpenIncident { incident_id } => serde_json::json!({
            "kind": "open_incident",
            "incident_id": incident_id,
        }),
        NextStepEvidence::NeedsDecision { decision_owner } => serde_json::json!({
            "kind": "needs_decision",
            "decision_owner": decision_owner,
        }),
        NextStepEvidence::QueuedSiblingConflict {
            blocking_change,
            paths,
            repair_needed_when,
        } => serde_json::json!({
            "kind": "queued_sibling_conflict",
            "blocking_change": blocking_change,
            "paths": paths,
            "repair_needed_when": repair_needed_when,
        }),
        NextStepEvidence::QueuedOrRunning {
            queue_position,
            normal_duration_ms,
        } => serde_json::json!({
            "kind": "queued_or_running",
            "queue_position": queue_position,
            "normal_duration_ms": normal_duration_ms,
        }),
    };

    serde_json::json!({
        "change": change,
        "rule_order": decision.rule_order,
        "step": step,
        "reason_code": decision.reason_code,
        "message": decision.message,
        "actor": actor,
        "do_not_push": decision.do_not_push,
        "evidence_age_ms": decision.evidence_age_ms,
        "evidence": evidence,
    })
}

#[test]
fn next_json_empty_output_validates_against_next_schema() {
    let schema = load_next_schema();
    let out = run(&["next", "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let payload: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("parse next --json output");
    validate_against_schema(&schema, &schema, &payload, "$")
        .expect("empty next --json output must satisfy next.schema.json");
}

#[test]
fn next_schema_validates_populated_decisions_for_all_eight_rules() {
    use forge_core::next_step::{ChangeState, decide_next_step};

    let schema = load_next_schema();
    let trunk_paths = ["Cargo.toml", "crates/forge-core/src/next_step.rs"];
    let sibling_paths = ["docs/schemas/next.schema.json"];

    let decisions = [
        (
            "pr-1",
            decide_next_step(&ChangeState {
                data_missing_or_stale: true,
                missing_source: Some("trunk_verdict"),
                missing_since: Some("2026-04-01T11:46:00Z"),
                evidence_age_ms: 900_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-2",
            decide_next_step(&ChangeState {
                own_check_failed_while_trunk_passes: true,
                failing_job: Some("check (linux)"),
                failing_summary: Some("forge-core next_step::tests::case"),
                repro_command: Some("cargo nextest run -p forge-core"),
                evidence_age_ms: 1_200,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-3",
            decide_next_step(&ChangeState {
                conflicts_with_trunk: true,
                trunk_conflict_paths: &trunk_paths,
                trunk_conflict_landing: Some("#4884"),
                evidence_age_ms: 2_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-4",
            decide_next_step(&ChangeState {
                incident_open: true,
                repairs_open_incident: true,
                incident_id: Some("inc-42"),
                evidence_age_ms: 3_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-5",
            decide_next_step(&ChangeState {
                incident_open: true,
                incident_id: Some("inc-42"),
                queued: true,
                evidence_age_ms: 4_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-6",
            decide_next_step(&ChangeState {
                needs_decision: true,
                decision_owner: Some("@maintainers"),
                evidence_age_ms: 5_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-7",
            decide_next_step(&ChangeState {
                conflicts_with_change_ahead: true,
                blocking_change: Some("pr-101"),
                sibling_conflict_paths: &sibling_paths,
                repair_needed_when: Some("after pr-101 lands"),
                evidence_age_ms: 6_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-8",
            decide_next_step(&ChangeState {
                queued: true,
                queue_position: Some(2),
                normal_duration_ms: Some(120_000),
                evidence_age_ms: 7_000,
                ..ChangeState::EMPTY
            }),
        ),
        (
            "pr-8-partial",
            decide_next_step(&ChangeState {
                queued: true,
                evidence_age_ms: 8_000,
                ..ChangeState::EMPTY
            }),
        ),
    ];

    let mut items: Vec<serde_json::Value> = decisions
        .iter()
        .map(|(change, d)| decision_to_json(change, d))
        .collect();

    // Also verify omitted optional evidence fields validate cleanly.
    items.push(serde_json::json!({
        "change": "pr-8-omitted",
        "rule_order": 8,
        "step": "wait",
        "reason_code": "queued_or_running",
        "message": "Checks are running or change is queued. Do not push; pushing loses its place.",
        "actor": "none",
        "do_not_push": true,
        "evidence_age_ms": 9_000,
        "evidence": {
            "kind": "queued_or_running"
        }
    }));

    let count = items.len();
    let payload = serde_json::json!({
        "schema": "ordinality.forge.v1",
        "command": "next",
        "ok": true,
        "data": {
            "items": items,
            "total": count,
            "shown": count,
            "partial": false,
        }
    });

    validate_against_schema(&schema, &schema, &payload, "$")
        .expect("populated next --json payload must satisfy next.schema.json");
}

#[test]
fn next_schema_rejects_malformed_or_incomplete_decision_items() {
    let schema = load_next_schema();
    let valid_item = serde_json::json!({
        "change": "pr-42",
        "rule_order": 5,
        "step": "wait",
        "reason_code": "open_incident",
        "message": "Not caused by this change. Do not push; pushing loses its place in the queue.",
        "actor": "none",
        "do_not_push": true,
        "evidence_age_ms": 1_000,
        "evidence": {
            "kind": "open_incident",
            "incident_id": "inc-1"
        }
    });

    let wrap = |item: serde_json::Value| {
        serde_json::json!({
            "schema": "ordinality.forge.v1",
            "command": "next",
            "ok": true,
            "data": {
                "items": [item],
                "total": 1,
                "shown": 1,
                "partial": false,
            }
        })
    };

    validate_against_schema(&schema, &schema, &wrap(valid_item.clone()), "$")
        .expect("baseline valid item should pass");

    for missing_field in ["step", "reason_code", "evidence", "evidence_age_ms"] {
        let mut item = valid_item.clone();
        item.as_object_mut().unwrap().remove(missing_field);
        let err = validate_against_schema(&schema, &schema, &wrap(item), "$")
            .expect_err(&format!("item missing `{missing_field}` must be rejected"));
        assert!(
            err.contains(missing_field),
            "expected error mentioning `{missing_field}`, got: {err}"
        );
    }

    let mut extra_item_field = valid_item.clone();
    extra_item_field
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_owned(), serde_json::json!(true));
    assert!(
        validate_against_schema(&schema, &schema, &wrap(extra_item_field), "$").is_err(),
        "item with unknown property must be rejected"
    );

    let mut extra_evidence_field = valid_item.clone();
    extra_evidence_field["evidence"]
        .as_object_mut()
        .unwrap()
        .insert("unexpected".to_owned(), serde_json::json!("bad"));
    assert!(
        validate_against_schema(&schema, &schema, &wrap(extra_evidence_field), "$").is_err(),
        "evidence with unknown property must be rejected"
    );

    let mut invalid_evidence_kind = valid_item.clone();
    invalid_evidence_kind["evidence"] = serde_json::json!({ "kind": "unknown_kind" });
    assert!(
        validate_against_schema(&schema, &schema, &wrap(invalid_evidence_kind), "$").is_err(),
        "evidence with unknown kind must be rejected"
    );

    let mut invalid_queue_position = valid_item.clone();
    invalid_queue_position["rule_order"] = serde_json::json!(8);
    invalid_queue_position["reason_code"] = serde_json::json!("queued_or_running");
    invalid_queue_position["evidence"] = serde_json::json!({
        "kind": "queued_or_running",
        "queue_position": 0,
        "normal_duration_ms": 1000
    });
    assert!(
        validate_against_schema(&schema, &schema, &wrap(invalid_queue_position), "$").is_err(),
        "queue_position < 1 must be rejected"
    );

    let mut negative_age = valid_item;
    negative_age["evidence_age_ms"] = serde_json::json!(-1);
    assert!(
        validate_against_schema(&schema, &schema, &wrap(negative_age), "$").is_err(),
        "negative evidence_age_ms must be rejected"
    );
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

#[test]
fn init_creates_sqlite_store_stays_idempotent_and_validates_flags() {
    let root = std::env::temp_dir().join(format!("sup-init-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let run_in = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&root)
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUP_DATA_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    // First run creates .supremal/supremal.db and exits 0.
    let first = run_in(&["init"]);
    assert_eq!(first.status.code(), Some(0));
    let default_db = root.join(".supremal").join("supremal.db");
    assert!(
        default_db.exists(),
        "expected .supremal/supremal.db to be created"
    );
    let store = forge_store::SqliteStore::open_readonly(&default_db).unwrap();
    assert_eq!(store.count_hosted_repos().unwrap(), 0);
    drop(store);

    // Second run is idempotent and preserves JSON envelope.
    let second = run_in(&["init", "--json"]);
    assert_eq!(second.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(body["schema"], "ordinality.forge.v1");
    assert_eq!(body["command"], "init");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["status"], "ready");
    assert_eq!(body["data"]["store"], "sqlite");
    assert_eq!(body["data"]["telemetry"], false);
    assert_eq!(body["data"]["created"], false);

    // Custom --store and --repo flags work and stay idempotent.
    let custom_db = root.join("custom").join("workspace.db");
    let custom_str = custom_db.to_str().unwrap();
    for expected_created in [true, false] {
        let out = run_in(&[
            "init", "--store", custom_str, "--repo", "acme/app", "--json",
        ]);
        assert_eq!(out.status.code(), Some(0));
        let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["created"], expected_created);
        assert_eq!(body["data"]["repository"], "acme/app");
    }
    let custom_store = forge_store::SqliteStore::open_readonly(&custom_db).unwrap();
    assert_eq!(custom_store.count_hosted_repos().unwrap(), 1);
    drop(custom_store);

    // Invalid flags print sup init usage and exit 64 (not version usage with exit 1).
    for bad_args in [
        &["init", "--bad-flag"][..],
        &["init", "--repo", "."][..],
        &["init", "--store"][..],
        &["init", "extra"][..],
    ] {
        let out = run_in(bad_args);
        assert_eq!(out.status.code(), Some(64), "expected 64 for {bad_args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("Usage: sup init"),
            "unexpected stderr: {stderr}"
        );
        assert!(
            !stderr.contains("--version"),
            "should not print version usage: {stderr}"
        );
    }

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn doctor_reflects_live_store_repos_and_accounts_without_init_loop() {
    use forge_core::account::AccountId;
    use forge_core::auth::{CredentialRef, CredentialStatus, Provider};
    use forge_store::SqliteStore;
    use forge_store::profile::Profile;

    let root = std::env::temp_dir().join(format!("sup-doctor-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let run_in = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&root)
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUP_DATA_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    // Before sup init: local_store is not_initialized and suggests sup init.
    let before = run_in(&["doctor", "--json"]);
    assert_eq!(before.status.code(), Some(0));
    let before_json: serde_json::Value = serde_json::from_slice(&before.stdout).unwrap();
    let before_findings = before_json["data"]["findings"].as_array().unwrap();
    let local_before = before_findings
        .iter()
        .find(|f| f["check"] == "local_store")
        .unwrap();
    assert_eq!(local_before["status"], "unknown");
    assert_eq!(local_before["value"], "not_initialized");
    assert!(
        local_before["next_step"]
            .as_str()
            .unwrap()
            .contains("sup init")
    );

    // After sup init: local_store is ok and NO finding suggests sup init again.
    assert_eq!(run_in(&["init"]).status.code(), Some(0));
    let after = run_in(&["doctor", "--json"]);
    assert_eq!(after.status.code(), Some(0));
    let after_json: serde_json::Value = serde_json::from_slice(&after.stdout).unwrap();
    let after_findings = after_json["data"]["findings"].as_array().unwrap();
    let local_after = after_findings
        .iter()
        .find(|f| f["check"] == "local_store")
        .unwrap();
    assert_eq!(local_after["status"], "ok");
    assert!(
        local_after["value"]
            .as_str()
            .unwrap()
            .contains("0 repositories")
    );
    for finding in after_findings {
        let next = finding["next_step"].as_str().unwrap();
        assert!(
            !next.contains("sup init"),
            "doctor should not loop back to sup init after initialization: {finding}"
        );
    }

    // After registering a repo, direct OAuth account, and profile account:
    assert_eq!(
        run_in(&["init", "--repo", "acme/app"]).status.code(),
        Some(0)
    );
    let mut store = SqliteStore::open(root.join(".supremal").join("supremal.db")).unwrap();
    store
        .save_credential_ref(&CredentialRef {
            id: "cred-1".into(),
            provider: Provider::GitHub,
            instance: "https://github.com".into(),
            provider_user_id: "42".into(),
            login: "alice".into(),
            scopes: "read:user".into(),
            store_backend: "os".into(),
            status: CredentialStatus::Active,
            expires_at_ms: None,
            created_at_ms: 1,
            updated_at_ms: 1,
        })
        .unwrap();
    drop(store);

    let profile = Profile::new(&root.join(".supremal"), "work").unwrap();
    let mut profile_store = SqliteStore::open(profile.database()).unwrap();
    profile_store
        .activate_account(&AccountId::new("github", "github.com", "123").unwrap())
        .unwrap();
    drop(profile_store);

    let connected = run_in(&["doctor", "--json"]);
    assert_eq!(connected.status.code(), Some(0));
    let connected_json: serde_json::Value = serde_json::from_slice(&connected.stdout).unwrap();
    let connected_findings = connected_json["data"]["findings"].as_array().unwrap();
    let local_connected = connected_findings
        .iter()
        .find(|f| f["check"] == "local_store")
        .unwrap();
    assert_eq!(local_connected["status"], "ok");
    assert_eq!(local_connected["value"], "ready (1 repository configured)");
    assert_eq!(local_connected["next_step"], "none");

    let api_finding = connected_findings
        .iter()
        .find(|f| f["check"] == "api_allowance_left")
        .unwrap();
    assert_eq!(api_finding["status"], "ok");
    let api_val = api_finding["value"].as_str().unwrap();
    assert!(api_val.contains("1 auth account"), "{api_val}");
    assert!(api_val.contains("1 profile account"), "{api_val}");
    assert_eq!(api_finding["next_step"], "none");

    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn readonly_review_and_profile_commands_succeed_or_guide_in_uninitialized_dir() {
    let root = std::env::temp_dir().join(format!("sup-readonly-guards-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();

    let run_in = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&root)
            .env_remove("SUP_STORE_PATH")
            .env_remove("SUP_DATA_DIR")
            .args(args)
            .output()
            .unwrap()
    };

    // sup reviews (plain & JSON) -> exit 0, empty items.
    assert_eq!(run_in(&["reviews"]).status.code(), Some(0));
    let reviews_json = run_in(&["reviews", "--json"]);
    assert_eq!(reviews_json.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&reviews_json.stdout).unwrap();
    assert_eq!(body["command"], "reviews");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["items"], serde_json::json!([]));

    // sup reviews draft list (plain & JSON) -> exit 0, empty items.
    assert_eq!(run_in(&["reviews", "draft", "list"]).status.code(), Some(0));
    let drafts_json = run_in(&["reviews", "draft", "list", "--json"]);
    assert_eq!(drafts_json.status.code(), Some(0));
    let body: serde_json::Value = serde_json::from_slice(&drafts_json.stdout).unwrap();
    assert_eq!(body["command"], "reviews draft list");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["items"], serde_json::json!([]));

    // sup reviews draft check -> exit 1 (unknown review draft), not exit 74.
    let check_json = run_in(&[
        "reviews",
        "draft",
        "check",
        "--id",
        "missing",
        "--revision",
        "abc",
        "--json",
    ]);
    assert_eq!(check_json.status.code(), Some(1));
    let body: serde_json::Value = serde_json::from_slice(&check_json.stdout).unwrap();
    assert_eq!(body["ok"], false);
    assert_eq!(body["data"]["error"], "unknown review draft");

    // sup profile work search / suggest -> exit 0, count 0, rows [].
    assert_eq!(
        run_in(&["profile", "work", "search", "repo"]).status.code(),
        Some(0)
    );
    for action in ["search", "suggest"] {
        let out = run_in(&["profile", "work", action, "repo", "--json"]);
        assert_eq!(out.status.code(), Some(0));
        let body: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["count"], 0);
        assert_eq!(body["data"]["rows"], serde_json::json!([]));
    }

    // sup profile work open / fetch -> actionable errors instead of raw SQLite open errors.
    let open = run_in(&[
        "profile",
        "work",
        "open",
        "github.com",
        "owner/repo",
        "--json",
    ]);
    assert_eq!(open.status.code(), Some(1));
    let open_body: serde_json::Value = serde_json::from_slice(&open.stdout).unwrap();
    assert_eq!(
        open_body["data"]["error"],
        "repository is not cached in this profile"
    );

    let fetch = run_in(&[
        "profile",
        "work",
        "fetch",
        "github.com",
        "owner/repo",
        "--json",
    ]);
    assert_eq!(fetch.status.code(), Some(1));
    let fetch_body: serde_json::Value = serde_json::from_slice(&fetch.stdout).unwrap();
    assert!(
        fetch_body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("sup profile work connect")
    );

    // None of the read-only commands should create .supremal/.
    assert!(!root.join(".supremal").exists());

    std::fs::remove_dir_all(root).unwrap();
}
