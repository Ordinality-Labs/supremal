use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ord-forge"))
        .args(args)
        .output()
        .expect("run ord-forge")
}

#[test]
fn version_as_json() {
    let output = run(&["--version", "--json"]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        concat!(
            r#"{"name":"ord-forge","version":""#,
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
        concat!("ord-forge ", env!("CARGO_PKG_VERSION"), "\n").as_bytes(),
    );
}

#[test]
fn no_arguments_show_usage() {
    let output = run(&[]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, b"Usage: ord-forge --version [--json]\n");
}

#[test]
fn invalid_arguments_do_not_emit_a_version() {
    for args in [
        &["--json"][..],
        &["--version", "--other"][..],
        &["--version", "--version"][..],
    ] {
        let output = run(args);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert_eq!(output.stderr, b"Usage: ord-forge --version [--json]\n");
    }
}
