use super::*;
use std::process::{Command, Output};

fn wrap(root: &Path, expected: u8, signature: &str, program: &str, args: &[&str]) -> Output {
    Command::new("sh")
        .current_dir(root)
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
        .env("ACCESS_TOKEN", "ambient-value-must-be-replaced")
        .output()
        .unwrap()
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
    for (body, signature, status) in [
        ("exit 0", "failure", 1),
        ("echo failure; exit 2", "failure", 2),
        ("echo another-failure; exit 1", "recorded", 2),
        (
            "printf '%s\\n' '{tree} [.*] $(touch injected)'; exit 1",
            "{tree} [.*] $(touch injected)",
            0,
        ),
        (
            "test \"$ACCESS_TOKEN\" = '__SUPREMAL_SECRET_ACCESS_TOKEN__' || exit 2; echo failure; exit 1",
            "failure",
            0,
        ),
    ] {
        let output = wrap(&scratch.0, 1, signature, "sh", &["-c", body]);
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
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
