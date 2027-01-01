use std::process::{Command, Output};

const ALL_COMMANDS: &[&str] = &[
    "auth",
    "backup",
    "browse",
    "budget",
    "claim",
    "claims",
    "classify",
    "delegate",
    "diff",
    "doctor",
    "export",
    "fixture",
    "heartbeat",
    "incident",
    "init",
    "mcp",
    "mirror",
    "next",
    "packet",
    "profile",
    "refresh",
    "rehearse",
    "release",
    "repo",
    "report",
    "reproduce",
    "restore",
    "result",
    "resume",
    "reviews",
    "route-sim",
    "runner",
    "serve",
    "stop",
    "suggest",
    "takeover",
    "trunk",
    "ui",
    "why",
];

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

#[test]
fn top_level_help_variants_list_every_command() {
    let expected = run(&[]);
    assert!(expected.status.success());
    assert!(expected.stderr.is_empty());
    let overview = String::from_utf8(expected.stdout.clone()).expect("utf-8 overview");
    assert!(overview.contains("Usage: sup <command> [options]"));
    assert!(overview.contains("--help"));
    assert!(overview.contains("-h"));
    assert!(overview.contains("--version"));

    for cmd in ALL_COMMANDS {
        assert!(
            overview.contains(&format!("  {cmd}")),
            "top-level help missing command `{cmd}`:\n{overview}"
        );
    }

    for args in [&["--help"][..], &["-h"][..], &["help"][..]] {
        let output = run(args);
        assert!(output.status.success(), "args {args:?} failed");
        assert!(output.stderr.is_empty(), "args {args:?} wrote to stderr");
        assert_eq!(
            output.stdout, expected.stdout,
            "args {args:?} differed from empty-arg overview"
        );
    }
}

#[test]
fn every_command_supports_long_short_and_help_subcommand() {
    for &cmd in ALL_COMMANDS {
        let long = run(&[cmd, "--help"]);
        let short = run(&[cmd, "-h"]);
        let via_help = run(&["help", cmd]);

        for (label, output) in [("--help", &long), ("-h", &short), ("help <cmd>", &via_help)] {
            assert!(
                output.status.success(),
                "`sup {cmd}` ({label}) exited with {:?}",
                output.status.code()
            );
            assert!(
                output.stderr.is_empty(),
                "`sup {cmd}` ({label}) wrote to stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert!(
                !output.stdout.is_empty(),
                "`sup {cmd}` ({label}) printed empty stdout"
            );
        }

        let stdout = String::from_utf8(long.stdout.clone()).expect("utf-8 stdout");
        assert!(
            stdout.contains(&format!("Usage: sup {cmd}")),
            "`sup {cmd} --help` missing usage header:\n{stdout}"
        );
        assert_eq!(
            short.stdout, long.stdout,
            "`sup {cmd} -h` differed from `sup {cmd} --help`"
        );
        assert_eq!(
            via_help.stdout, long.stdout,
            "`sup help {cmd}` differed from `sup {cmd} --help`"
        );
    }
}

#[test]
fn help_unknown_command_exits_usage() {
    let output = run(&["help", "does-not-exist"]);
    assert_eq!(output.status.code(), Some(64));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
    assert!(stderr.contains("Unknown command: does-not-exist"));
}

#[test]
fn inline_commands_report_command_usage_on_unknown_flag() {
    for cmd in [
        "init", "doctor", "trunk", "next", "incident", "why", "report",
    ] {
        let output = run(&[cmd, "--bad-flag"]);
        assert_eq!(
            output.status.code(),
            Some(64),
            "`sup {cmd} --bad-flag` should exit 64"
        );
        assert!(
            output.stdout.is_empty(),
            "`sup {cmd} --bad-flag` should not write to stdout"
        );
        let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
        assert!(
            stderr.contains(&format!("Usage: sup {cmd}")),
            "`sup {cmd} --bad-flag` stderr missing command usage:\n{stderr}"
        );
        assert!(
            !stderr.contains("Usage: sup --version"),
            "`sup {cmd} --bad-flag` should not print legacy version usage"
        );
    }
}

#[test]
fn help_does_not_open_store_or_emit_startup_warnings() {
    let root = std::env::temp_dir().join(format!("sup-help-no-store-{}", std::process::id()));
    let store_path = root.join("supremal.db");
    let _ = std::fs::remove_dir_all(&root);

    for args in [
        &["--help"][..],
        &["trunk", "--help"][..],
        &["rehearse", "--help"][..],
        &["claim", "--help"][..],
        &["help", "budget"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_sup"))
            .env("SUP_DATA_DIR", &root)
            .env("SUP_STORE_PATH", &store_path)
            .args(args)
            .output()
            .expect("run sup");
        assert!(output.status.success(), "args {args:?} failed");
        assert!(
            output.stderr.is_empty(),
            "args {args:?} emitted stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    assert!(
        !root.exists(),
        "help invocations should not create store directory"
    );
}

#[test]
fn help_interception_respects_double_dash_separator() {
    let output = run(&["runner", "log", "--", "--help"]);
    assert_eq!(output.status.code(), Some(64));
    assert!(output.stdout.is_empty());
}
