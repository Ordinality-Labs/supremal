use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .expect("run sup")
}

#[test]
fn version_as_json() {
    let output = run(&["--version", "--json"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        concat!(
            r#"{"name":"sup","version":""#,
            env!("CARGO_PKG_VERSION"),
            "\"}\n"
        )
        .as_bytes(),
    );
}

#[test]
fn version_as_text() {
    let output = run(&["--version"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        concat!("sup ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
    );
}

#[test]
fn no_arguments_show_usage() {
    let output = run(&[]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let stdout = String::from_utf8(output.stdout).expect("utf-8 help output");
    assert!(stdout.contains("Usage: sup"), "stdout was: {stdout}");
    assert!(stdout.contains("Commands:"), "stdout was: {stdout}");
    assert!(stdout.contains("completions"), "stdout was: {stdout}");
}

#[test]
fn invalid_arguments_do_not_emit_a_version() {
    for args in [
        &["--json"][..],
        &["--version", "--other"][..],
        &["--version", "--version"][..],
    ] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(64), "args: {args:?}");
        assert!(output.stdout.is_empty(), "args: {args:?}");
        let stderr = String::from_utf8(output.stderr).expect("utf-8 stderr");
        assert!(
            !stderr.trim().is_empty() && !stderr.contains(env!("CARGO_PKG_VERSION")),
            "args: {args:?}, stderr: {stderr}"
        );
    }
}
