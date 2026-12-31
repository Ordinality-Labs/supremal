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
fn trunk_and_incident_evaluate_local_repo_and_report_repair_candidate() {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let root =
        std::env::temp_dir().join(format!("supremal-cli-repair-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let source = root.join("source");
    fs::create_dir_all(&source).unwrap();

    let py = ["python3", "python"]
        .into_iter()
        .find(|exe| {
            Command::new(exe)
                .arg("--version")
                .output()
                .is_ok_and(|o| o.status.success())
        })
        .expect("python3 or python required");

    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(&source)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.invalid"]);
    fs::create_dir_all(source.join("scripts")).unwrap();
    fs::write(
        source.join("supremal.toml"),
        format!(
            "[[trunk_check]]\nname = \"file-size-ratchet\"\nrun = [\"{py}\", \"{{tool}}/scripts/check.py\"]\nsubject = \"{{tree}}\"\nclass = \"whole-tree\"\ntimeout = \"30s\"\n"
        ),
    )
    .unwrap();
    fs::write(
        source.join("scripts/check.py"),
        "import pathlib, sys\np = pathlib.Path(sys.argv[1]) / 'app.txt'\nif len(p.read_text().splitlines()) > 2:\n    sys.exit(1)\n",
    )
    .unwrap();
    fs::write(source.join("app.txt"), "ok\n").unwrap();
    git(&["add", "."]);
    git(&["commit", "-m", "trusted trunk"]);
    let trusted = git(&["rev-parse", "HEAD"]);

    fs::write(source.join("app.txt"), "1\n2\n3\n4\n").unwrap();
    git(&["add", "app.txt"]);
    git(&["commit", "-m", "break trunk"]);
    let broken = git(&["rev-parse", "HEAD"]);

    git(&["checkout", "-b", "pr-5092", &broken]);
    fs::write(source.join("app.txt"), "1\n").unwrap();
    git(&["add", "app.txt"]);
    git(&["commit", "-m", "fix app"]);
    let fix_rev = git(&["rev-parse", "HEAD"]);

    let repo_arg = source.to_string_lossy().into_owned();
    let cand_arg = format!("5092:{fix_rev}:200");

    // sup trunk --repo ... --json reports broken trunk and Found repair PR #5092, exiting 0.
    let trunk_out = run(&[
        "trunk",
        "--repo",
        &repo_arg,
        "--trusted-trunk",
        &trusted,
        "--trunk",
        &broken,
        "--failing-file",
        "app.txt",
        "--candidate",
        &cand_arg,
        "--json",
    ]);
    assert_eq!(trunk_out.status.code(), Some(0));
    let trunk_json: serde_json::Value = serde_json::from_slice(&trunk_out.stdout).unwrap();
    assert_eq!(trunk_json["schema"], "ordinality.forge.v1");
    assert_eq!(trunk_json["command"], "trunk");
    assert_eq!(trunk_json["ok"], true);
    assert_eq!(trunk_json["data"]["health"], "broken");
    assert_eq!(trunk_json["data"]["repairs"][0]["status"], "found");
    assert_eq!(trunk_json["data"]["repairs"][0]["pr_number"], 5092);
    assert_eq!(trunk_json["data"]["repairs"][0]["revision"], fix_rev);

    // sup trunk --fail-on broken exits 1 when trunk is broken.
    let fail_out = run(&[
        "trunk",
        "--repo",
        &repo_arg,
        "--trusted-trunk",
        &trusted,
        "--trunk",
        &broken,
        "--fail-on",
        "broken",
    ]);
    assert_eq!(fail_out.status.code(), Some(1));

    // sup incident --repo ... --json reports the open incident and repair candidate.
    let inc_out = run(&[
        "incident",
        "--repo",
        &repo_arg,
        "--trusted-trunk",
        &trusted,
        "--trunk",
        &broken,
        "--failing-file",
        "app.txt",
        "--candidate",
        &cand_arg,
        "--json",
    ]);
    assert_eq!(inc_out.status.code(), Some(0));
    let inc_json: serde_json::Value = serde_json::from_slice(&inc_out.stdout).unwrap();
    assert_eq!(inc_json["command"], "incident");
    assert_eq!(inc_json["ok"], true);
    assert_eq!(
        inc_json["data"]["open_incidents"][0]["check"],
        "file-size-ratchet"
    );
    assert_eq!(
        inc_json["data"]["open_incidents"][0]["repair"]["status"],
        "found"
    );
    assert_eq!(
        inc_json["data"]["open_incidents"][0]["repair"]["pr_number"],
        5092
    );

    let _ = fs::remove_dir_all(&root);
}
