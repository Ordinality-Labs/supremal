use std::fs;
use std::process::Command;

use serde_json::json;

#[test]
fn fixture_clean_handles_stdout_output_path_and_invalid_json() {
    let root = std::env::temp_dir().join(format!("sup-fixture-cli-{}", std::process::id()));
    fs::create_dir(&root).unwrap();
    let source =
        json!({"id":"TEST", "state":"unknown", "log":"github_pat_example", "unknown":[42]});
    let expected = json!({"id":"TEST", "state":"unknown", "log":"[REDACTED]", "unknown":[42]});
    fs::write(root.join("input.json"), source.to_string()).unwrap();

    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .current_dir(&root)
            .args(args)
            .env_remove("SUP_MERGIFY_READ_KEY")
            .env("SUP_DATA_DIR", root.join("profiles"))
            .output()
            .unwrap()
    };
    let stdout = run(&["fixture", "clean", "input.json"]);
    assert!(stdout.status.success());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&stdout.stdout).unwrap(),
        expected
    );
    let output = run(&["fixture", "clean", "input.json", "--output", "cleaned.json"]);
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(root.join("cleaned.json")).unwrap(), stdout.stdout);

    fs::write(root.join("input.json"), r#"{"token":"ghp_fake""#).unwrap();
    let invalid = run(&["fixture", "clean", "input.json", "--output", "bad.json"]);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&invalid.stderr).contains("ghp_"));
    assert!(!root.join("bad.json").exists());
    assert_eq!(
        run(&["fixture", "record", "unknown", "example/repo"])
            .status
            .code(),
        Some(64)
    );
    assert!(
        !run(&["fixture", "record", "mergify", "example/repo"])
            .status
            .success()
    );
    assert_eq!(
        run(&["fixture", "record", "github", "example/repo"])
            .status
            .code(),
        Some(64)
    );
    let missing_profile = run(&[
        "fixture",
        "record",
        "github",
        "example/repo",
        "--profile",
        "work",
    ]);
    assert!(!missing_profile.status.success());
    assert!(missing_profile.stdout.is_empty());

    assert_eq!(
        run(&["fixture", "record", "forgejo", "example/repo"])
            .status
            .code(),
        Some(64)
    );
    let bad_gitlab = run(&["fixture", "record", "gitlab", "example/.."]);
    assert!(!bad_gitlab.status.success());
    assert!(bad_gitlab.stdout.is_empty());
    let bad_azure = run(&["fixture", "record", "azure-devops", "only/two"]);
    assert!(!bad_azure.status.success());
    assert!(bad_azure.stdout.is_empty());
    let bad_forgejo = run(&[
        "fixture",
        "record",
        "forgejo",
        "example/..",
        "--host",
        "codeberg.example",
    ]);
    assert!(!bad_forgejo.status.success());
    assert!(bad_forgejo.stdout.is_empty());
    fs::remove_dir_all(root).unwrap();
}
