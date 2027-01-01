use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::Value;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

fn temp_store_path(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "sup-clap-test-{}-{}-{}.db",
        label,
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

const ALL_TOP_LEVEL_COMMANDS: &[&str] = &[
    "auth",
    "browse",
    "budget",
    "classify",
    "fixture",
    "mirror",
    "profile",
    "stop",
    "resume",
    "result",
    "repo",
    "reproduce",
    "reviews",
    "route-sim",
    "runner",
    "serve",
    "claim",
    "claims",
    "delegate",
    "heartbeat",
    "release",
    "takeover",
    "mcp",
    "packet",
    "diff",
    "export",
    "restore",
    "backup",
    "refresh",
    "ui",
    "init",
    "trunk",
    "next",
    "why",
    "rehearse",
    "suggest",
    "incident",
    "doctor",
    "report",
    "completions",
];

#[test]
fn top_level_help_and_bare_invocation_list_commands_and_global_flags() {
    for args in [&[][..], &["--help"][..], &["-h"][..]] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(0), "args: {args:?}");
        assert!(output.stderr.is_empty(), "args: {args:?}");
        let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
        assert!(stdout.contains("Usage: sup"), "args: {args:?}\n{stdout}");
        assert!(stdout.contains("--json"), "args: {args:?}\n{stdout}");
        assert!(stdout.contains("--store"), "args: {args:?}\n{stdout}");
        assert!(stdout.contains("--db"), "args: {args:?}\n{stdout}");
        assert!(stdout.contains("--data-dir"), "args: {args:?}\n{stdout}");
        for cmd in ALL_TOP_LEVEL_COMMANDS {
            assert!(
                stdout.contains(cmd),
                "top-level help for {args:?} missing command '{cmd}'"
            );
        }
    }
}

#[test]
fn every_top_level_and_nested_subcommand_supports_help_flags() {
    for cmd in ALL_TOP_LEVEL_COMMANDS {
        for flag in ["--help", "-h"] {
            let output = run(&[cmd, flag]);
            assert_eq!(output.status.code(), Some(0), "command: sup {cmd} {flag}");
            assert!(
                output.stderr.is_empty(),
                "command: sup {cmd} {flag}, stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
            assert!(
                stdout.contains(&format!("Usage: sup {cmd}")),
                "command: sup {cmd} {flag}\n{stdout}"
            );
        }
    }

    let nested: &[&[&str]] = &[
        &["auth", "login"],
        &["auth", "status"],
        &["auth", "logout"],
        &["browse", "tree"],
        &["browse", "file"],
        &["browse", "history"],
        &["browse", "blame"],
        &["budget", "set"],
        &["budget", "list"],
        &["budget", "credit"],
        &["budget", "reserve"],
        &["budget", "status"],
        &["budget", "approve"],
        &["budget", "deny"],
        &["budget", "cancel"],
        &["budget", "settle"],
        &["fixture", "clean"],
        &["fixture", "record"],
        &["fixture", "record", "github"],
        &["fixture", "record", "mergify"],
        &["mirror", "add"],
        &["mirror", "sync"],
        &["mirror", "status"],
        &["mirror", "push-check"],
        &["mirror", "prune-retained"],
        &["result", "explain"],
        &["result", "declare-inputs"],
        &["result", "reuse-policy"],
        &["result", "reuse-log"],
        &["repo", "create"],
        &["repo", "list"],
        &["repo", "show"],
        &["repo", "rename"],
        &["repo", "archive"],
        &["repo", "unarchive"],
        &["repo", "delete"],
        &["repo", "restore"],
        &["reviews", "draft"],
        &["reviews", "draft", "list"],
        &["reviews", "draft", "save"],
        &["reviews", "draft", "check"],
        &["reviews", "draft", "delete"],
        &["runner", "register"],
        &["runner", "approve"],
        &["runner", "drain"],
        &["runner", "revoke"],
        &["runner", "list"],
        &["runner", "enqueue"],
        &["runner", "lease"],
        &["runner", "renew"],
        &["runner", "log"],
        &["runner", "result"],
        &["runner", "status"],
        &["runner", "report"],
        &["backup", "schedule"],
        &["backup", "run"],
        &["backup", "test-restore"],
        &["backup", "status"],
        &["suggest", "order"],
        &["report", "landing"],
    ];

    for path in nested {
        for flag in ["--help", "-h"] {
            let mut argv: Vec<&str> = path.to_vec();
            argv.push(flag);
            let output = run(&argv);
            assert_eq!(output.status.code(), Some(0), "argv: {argv:?}");
            assert!(output.stderr.is_empty(), "argv: {argv:?}");
            let stdout = String::from_utf8(output.stdout).expect("utf-8 stdout");
            let expected = format!("Usage: sup {}", path.join(" "));
            assert!(stdout.contains(&expected), "argv: {argv:?}\n{stdout}");
        }
    }
}

#[test]
fn global_json_and_store_flags_work_in_any_position_for_auth_and_profile() {
    let store = temp_store_path("global-flags");
    let store_str = store.to_str().expect("utf-8 temp path");

    // Test auth status with --json and --store / --db before and after subcommand.
    for args in [
        vec!["--json", "--store", store_str, "auth", "status"],
        vec!["auth", "status", "--json", "--store", store_str],
        vec!["--db", store_str, "auth", "--json", "status"],
    ] {
        let output = run(&args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "args: {args:?}, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(body["command"], "auth status");
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["accounts"], serde_json::json!([]));
    }

    // Test SUP_STORE_PATH env var with --json before subcommand.
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["--json", "auth", "status"])
        .env("SUP_STORE_PATH", store_str)
        .output()
        .expect("run sup");
    assert_eq!(output.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
    assert_eq!(body["command"], "auth status");
    assert_eq!(body["ok"], true);

    // Test profile gh-config with --json and --data-dir in global position before and after subcommand.
    let data_dir = std::env::temp_dir().join(format!(
        "sup-clap-profile-test-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let data_dir_str = data_dir.to_str().expect("utf-8 temp dir");
    for args in [
        vec![
            "--json",
            "--data-dir",
            data_dir_str,
            "profile",
            "work",
            "gh-config",
            "github:github.com:42",
        ],
        vec![
            "profile",
            "work",
            "gh-config",
            "github:github.com:42",
            "--json",
            "--data-dir",
            data_dir_str,
        ],
    ] {
        let output = run(&args);
        assert_eq!(
            output.status.code(),
            Some(0),
            "args: {args:?}, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let body: Value = serde_json::from_slice(&output.stdout).expect("valid JSON");
        assert_eq!(body["command"], "profile gh-config");
        assert_eq!(body["ok"], true);
        assert_eq!(body["data"]["account"], "github:github.com:42");
    }

    let _ = std::fs::remove_file(&store);
    let _ = std::fs::remove_dir_all(&data_dir);
}

#[test]
fn completions_generate_scripts_for_bash_zsh_and_fish() {
    for shell in ["bash", "zsh", "fish"] {
        let output = run(&["completions", shell]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "shell: {shell}, stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty(), "shell: {shell}");
        let script = String::from_utf8(output.stdout).expect("utf-8 completion script");
        assert!(script.contains("sup"), "shell: {shell}");
        for expected in ["completions", "doctor", "rehearse", "runner", "auth"] {
            assert!(
                script.contains(expected),
                "shell {shell} completion script missing '{expected}'"
            );
        }
    }
}

#[test]
fn unknown_commands_and_invalid_flags_exit_64_and_redact_secrets() {
    let token = concat!("gh", "p_1234567890abcdefghijklmnopqrstuvwxyz");
    let flag = format!("--{token}");

    for args in [
        vec!["nonexistent-subcommand"],
        vec!["doctor", "--totally-unknown-flag"],
        vec!["doctor", &flag],
    ] {
        let output = run(&args);
        assert_eq!(output.status.code(), Some(64), "args: {args:?}");
        assert!(output.stdout.is_empty(), "args: {args:?}");
        let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
        assert!(!stderr.trim().is_empty(), "args: {args:?}");
        assert!(
            !stderr.contains(token),
            "token leaked in stderr for {args:?}: {stderr}"
        );
    }
}
