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

#[test]
fn batch_version_probe_handles_mixed_statuses_and_shell_metacharacters() {
    let scratch = Scratch::new().unwrap();
    let tricky = "{tree} {tool} [.*] $(touch injected) `touch injected` ; | ' \"";
    let args = vec![
        "3".to_owned(),
        literal("v1.0.0"),
        "sh".to_owned(),
        "-c".to_owned(),
        "printf 'v1.0.0\\n'".to_owned(),
        "3".to_owned(),
        literal("v1.0.0"),
        "sh".to_owned(),
        "-c".to_owned(),
        "printf 'v2.0.0\\n'".to_owned(),
        "1".to_owned(),
        literal("1.0"),
        "supremal-nonexistent-program".to_owned(),
        "3".to_owned(),
        literal("noisy"),
        "sh".to_owned(),
        "-c".to_owned(),
        "echo noisy stdout; echo noisy stderr >&2; exit 2".to_owned(),
        "5".to_owned(),
        literal(tricky),
        "sh".to_owned(),
        "-c".to_owned(),
        "printf '%s\\n' \"$1\"".to_owned(),
        "_".to_owned(),
        tricky.to_owned(),
    ];
    let output = Command::new("sh")
        .current_dir(&scratch.0)
        .args(["-c", BATCH_VERSION_PROBE, "test"])
        .args(&args)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout, "0\n1\n3\n3\n0\n");
    assert_eq!(
        parse_batch_probe_output(Some(0), Some(&stdout), 5),
        vec![Some(0), Some(1), Some(3), Some(3), Some(0)]
    );
    assert!(!scratch.0.join("injected").exists());
}

#[test]
fn parse_batch_probe_output_handles_truncated_malformed_and_failed_runs() {
    assert_eq!(
        parse_batch_probe_output(Some(0), Some("0\n1\n3\n"), 3),
        vec![Some(0), Some(1), Some(3)]
    );
    assert_eq!(
        parse_batch_probe_output(Some(0), Some("0\n"), 3),
        vec![Some(0), None, None]
    );
    assert_eq!(
        parse_batch_probe_output(Some(0), Some("0\n1"), 2),
        vec![Some(0), None]
    );
    assert_eq!(
        parse_batch_probe_output(Some(0), Some(""), 2),
        vec![None, None]
    );
    assert_eq!(
        parse_batch_probe_output(Some(0), Some("0\n1\n0\n"), 2),
        vec![None, None]
    );
    assert_eq!(
        parse_batch_probe_output(Some(0), Some("0\n2\nfoo\n"), 3),
        vec![Some(0), None, None]
    );
    assert_eq!(
        parse_batch_probe_output(Some(1), Some("0\n1\n"), 2),
        vec![None, None]
    );
    assert_eq!(
        parse_batch_probe_output(None, Some("0\n1\n"), 2),
        vec![None, None]
    );
    assert_eq!(parse_batch_probe_output(Some(0), None, 2), vec![None, None]);
}

#[test]
fn build_batch_probe_args_encodes_arch_and_tools() {
    let recording = Recording {
        commit: "a".repeat(40),
        tree: "b".repeat(40),
        command: vec!["true".into()],
        signature: "err".into(),
        expected_exit: 1,
        timeout: 10,
        platform: "linux".into(),
        arch: "x86_64".into(),
        image: "img".into(),
        tools: vec![
            (
                "python3".into(),
                vec!["--version".into()],
                "Python 3.12".into(),
            ),
            ("tool-no-args".into(), vec![], "1.0".into()),
        ],
        services: vec![],
        secrets: vec![],
    };
    assert_eq!(
        build_batch_probe_args(&recording),
        vec![
            "2".to_owned(),
            literal("x86_64"),
            "uname".to_owned(),
            "-m".to_owned(),
            "2".to_owned(),
            literal("Python 3.12"),
            "python3".to_owned(),
            "--version".to_owned(),
            "1".to_owned(),
            literal("1.0"),
            "tool-no-args".to_owned(),
        ]
    );
}
