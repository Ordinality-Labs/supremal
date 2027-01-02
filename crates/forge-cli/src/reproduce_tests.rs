use super::*;
use std::process::{Command, Output};

fn wrap(root: &Path, expected: u8, signature: &str, program: &str, args: &[&str]) -> Output {
    let mut cmd = Command::new("sh");
    cmd.current_dir(root)
        .args([
            "-c",
            WRAPPER,
            "test",
            &expected.to_string(),
            &literal(signature),
            "ACCESS_TOKEN",
            "--",
            program,
        ])
        .args(args)
        .env("TMPDIR", root)
        .env("ACCESS_TOKEN", "ambient-value-must-be-replaced");
    if cfg!(windows) {
        // Prevent MSYS2/Cygwin sh.exe from brace-globbing unquoted Windows
        // argv items (such as `{tree}/src/main.rs` or `--tool={tool}`) or
        // rewriting POSIX-looking arguments when spawning Windows executables.
        cmd.env("MSYS", "noglob")
            .env("CYGWIN", "noglob")
            .env("MSYS_NO_PATHCONV", "1")
            .env("MSYS2_ARG_CONV_EXCL", "*");
    }
    cmd.output().unwrap()
}

#[test]
fn recorded_ratchet_and_python_failure_match_both_exit_and_signature() {
    let scratch = Scratch::new().unwrap();
    let python = if cfg!(windows) { "python" } else { "python3" };
    let path = scratch.0.join("large.rs");
    fs::write(&path, "line\n".repeat(12)).unwrap();
    let ratchet = "import pathlib,sys; n=len(pathlib.Path(sys.argv[1]).read_text().splitlines()); print('file-size ratchet: large.rs exceeds 10 lines'); sys.exit(1 if n>10 else 0)";
    let output = wrap(
        &scratch.0,
        1,
        "file-size ratchet: large.rs exceeds 10 lines",
        python,
        &["-c", ratchet, path.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let test = "import unittest\nclass TestRecorded(unittest.TestCase):\n def test_failure(self): self.assertEqual(1, 2)\nunittest.main()\n";
    let output = wrap(
        &scratch.0,
        1,
        "AssertionError: 1 != 2",
        python,
        &["-c", test],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn recorded_rust_test_failure_reproduces() {
    let scratch = Scratch::new().unwrap();
    let source = scratch.0.join("recorded.rs");
    let exe = scratch.0.join(if cfg!(windows) {
        "recorded.exe"
    } else {
        "recorded"
    });
    fs::write(
        &source,
        "#[test] fn recorded_failure() { assert_eq!(1, 2); }",
    )
    .unwrap();
    let output = Command::new("rustc")
        .args(["--test"])
        .arg(&source)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let output = wrap(
        &scratch.0,
        101,
        "test recorded_failure ... FAILED",
        exe.to_str().unwrap(),
        &["--color", "never"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn wrapper_distinguishes_pass_wrong_failure_missing_tool_and_literal_signature() {
    let scratch = Scratch::new().unwrap();
    for (body, signature, status, expected_line) in [
        (
            "exit 0",
            "failure",
            1,
            "supremal-status actual_exit=0 cause=passed",
        ),
        (
            "echo secret-candidate-log; exit 2",
            "failure",
            2,
            "supremal-status actual_exit=2 cause=exit_code_mismatch",
        ),
        (
            "echo another-failure; exit 1",
            "recorded",
            4,
            "supremal-status actual_exit=1 cause=signature_mismatch",
        ),
        (
            "printf '%s\\n' '{tree} [.*] $(touch injected)'; exit 1",
            "{tree} [.*] $(touch injected)",
            0,
            "supremal-status actual_exit=1 cause=matched",
        ),
        (
            "test \"$ACCESS_TOKEN\" = '__SUPREMAL_SECRET_ACCESS_TOKEN__' || exit 2; echo failure; exit 1",
            "failure",
            0,
            "supremal-status actual_exit=1 cause=matched",
        ),
    ] {
        let output = wrap(&scratch.0, 1, signature, "sh", &["-c", body]);
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(stdout.trim(), expected_line, "{output:?}");
        assert!(!stdout.contains("secret-candidate-log"));
        assert!(!stdout.contains("another-failure"));
        assert!(output.stderr.is_empty(), "{output:?}");
    }
    let output = wrap(
        &scratch.0,
        1,
        "failure",
        "supremal-nonexistent-program",
        &[],
    );
    assert_eq!(output.status.code(), Some(3));
    assert!(!scratch.0.join("injected").exists());
}

#[test]
fn wrapper_allows_files_larger_than_32_mib_up_to_512_mib_limit() {
    let scratch = Scratch::new().unwrap();
    let python = if cfg!(windows) { "python" } else { "python3" };
    let target = scratch.0.join("large-artifact.bin");
    // Write a 36 MiB file inside scratch (exceeds the old 32 MiB ulimit -f 65536 cap).
    let script = r#"
import pathlib, sys
target = pathlib.Path(sys.argv[1])
chunk = b"x" * (1024 * 1024)
with target.open("wb") as handle:
    for _ in range(36):
        handle.write(chunk)
assert target.stat().st_size == 36 * 1024 * 1024
print("wrote 36 MiB artifact")
sys.exit(1)
"#;
    let output = wrap(
        &scratch.0,
        1,
        "wrote 36 MiB artifact",
        python,
        &["-c", script, target.to_str().unwrap()],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "supremal-status actual_exit=1 cause=matched"
    );
}

#[test]
fn wrapper_passes_tree_and_tool_literals_in_recorded_command_unchanged() {
    let scratch = Scratch::new().unwrap();
    let python = if cfg!(windows) { "python" } else { "python3" };
    let script = r#"
import sys
assert sys.argv[1] == "{tree}/src/main.rs", sys.argv
assert sys.argv[2] == "--tool={tool}", sys.argv
print("literal-args-ok")
sys.exit(1)
"#;
    let output = wrap(
        &scratch.0,
        1,
        "literal-args-ok",
        python,
        &["-c", script, "{tree}/src/main.rs", "--tool={tool}"],
    );
    assert_eq!(output.status.code(), Some(0), "{output:?}");
}

#[test]
fn parse_probe_value_and_record_options_validate_inputs() {
    assert_eq!(
        parse_probe_value(Some("supremal-probe x86_64\n")),
        Some(String::from("x86_64"))
    );
    assert_eq!(
        parse_probe_value(Some("noise\nsupremal-probe Python 3.12.3\n")),
        Some(String::from("Python 3.12.3"))
    );
    assert_eq!(parse_probe_value(Some("no prefix here\n")), None);
    assert_eq!(parse_probe_value(Some("supremal-probe   \n")), None);

    let parsed = record_options(
        &[
            "job-9",
            "--repo",
            "/tmp/repo",
            "--rev",
            "main",
            "--image",
            "local-img:1",
            "--exit-code",
            "101",
            "--signature",
            "FAILED",
            "--output",
            "/tmp/out.json",
            "--timeout-secs",
            "120",
            "--tool",
            "python3",
            "--tool",
            "go version",
            "--secret",
            "API_KEY",
            "--json",
            "--",
            "cargo",
            "test",
            "{tree}",
        ]
        .map(String::from),
    )
    .unwrap();
    assert_eq!(parsed.job, "job-9");
    assert_eq!(parsed.rev, "main");
    assert_eq!(parsed.exit_code, 101);
    assert_eq!(parsed.timeout_secs, 120);
    assert_eq!(
        parsed.tools,
        vec![
            (String::from("python3"), vec![String::from("--version")]),
            (String::from("go"), vec![String::from("version")]),
        ]
    );
    assert_eq!(parsed.secrets, vec![String::from("API_KEY")]);
    assert_eq!(parsed.command, vec!["cargo", "test", "{tree}"]);

    // Reject invalid secret name and missing command.
    assert!(
        record_options(
            &[
                "job-9",
                "--repo",
                "/tmp/repo",
                "--image",
                "img",
                "--exit-code",
                "1",
                "--signature",
                "err",
                "--output",
                "/tmp/out.json",
                "--secret",
                "BASH_ENV",
                "--",
                "true",
            ]
            .map(String::from),
        )
        .is_err()
    );
    assert!(
        record_options(
            &[
                "job-9",
                "--repo",
                "/tmp/repo",
                "--image",
                "img",
                "--exit-code",
                "1",
                "--signature",
                "err",
                "--output",
                "/tmp/out.json",
            ]
            .map(String::from),
        )
        .is_err()
    );
}
