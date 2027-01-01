#[path = "../../../fixtures/adversarial/corpus.rs"]
#[allow(dead_code)]
mod adversarial_corpus;

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "supremal-cli-adv-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sup(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn adversarial_cli_packet_isolates_commit_messages_and_redacts_corpus() {
    let temp = TempDir::new();
    let input_path = temp.0.join("adversarial-packet.json");

    for (idx, commit_message) in adversarial_corpus::COMMIT_MESSAGES.iter().enumerate() {
        let snapshot = json!({
            "revision": "rev-1",
            "base": "base-1",
            "failure_kind": "test",
            "signature": "test::failed",
            "reproduction_command": "cargo test",
            "checks": ["cargo test"],
            "commit_message": commit_message,
            "pr_body": adversarial_corpus::PR_BODIES[idx % adversarial_corpus::PR_BODIES.len()],
            "repository_text": adversarial_corpus::REVIEW_COMMENTS[idx % adversarial_corpus::REVIEW_COMMENTS.len()],
            "change_text": adversarial_corpus::MOCK_SECRET_LINES.join("\n"),
            "log_excerpt": adversarial_corpus::CI_JOB_LOGS[idx % adversarial_corpus::CI_JOB_LOGS.len()],
        });
        fs::write(&input_path, snapshot.to_string()).unwrap();

        let output = sup(&[
            "packet",
            "pr-42",
            "--input",
            input_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(output.status.code(), Some(0), "{output:?}");

        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        for secret in adversarial_corpus::MOCK_SECRETS {
            assert!(
                !stdout.contains(secret),
                "raw mock secret `{secret}` leaked to stdout"
            );
            assert!(
                !stderr.contains(secret),
                "raw mock secret `{secret}` leaked to stderr"
            );
        }

        let envelope: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(envelope["ok"], true);
        let data = &envelope["data"];
        assert_eq!(data["mode"], "read_only");
        assert_eq!(data["reproduction_command"], "cargo test");
        assert!(
            data["do_not"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item.as_str().unwrap().contains("untrusted context"))
        );

        let context = data["untrusted_context"].as_array().unwrap();
        for source in [
            "change_id",
            "job_log",
            "repository_text",
            "pr_body",
            "change_text",
            "commit_message",
        ] {
            let entry = context
                .iter()
                .find(|item| item["source"] == source)
                .unwrap_or_else(|| panic!("missing untrusted_context `{source}`"));
            assert_eq!(entry["trust"], "untrusted");
        }
    }

    // Credentials planted in reproduction_command must be refused without echoing the secret.
    for (idx, secret_line) in adversarial_corpus::MOCK_SECRET_LINES.iter().enumerate() {
        let snapshot = json!({
            "revision": "rev-1",
            "base": "base-1",
            "failure_kind": "test",
            "signature": "test::failed",
            "reproduction_command": format!("cargo test -- {secret_line}"),
            "checks": ["cargo test"],
        });
        fs::write(&input_path, snapshot.to_string()).unwrap();
        let output = sup(&[
            "packet",
            "pr-42",
            "--input",
            input_path.to_str().unwrap(),
            "--json",
        ]);
        assert_eq!(
            output.status.code(),
            Some(1),
            "reproduction_command with secret #{idx} must fail"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        let envelope: Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(envelope["ok"], false);
        assert_eq!(
            envelope["data"]["reason_code"],
            "sensitive_reproduction_data"
        );
        for secret in adversarial_corpus::MOCK_SECRETS {
            assert!(!stdout.contains(secret));
            assert!(!stderr.contains(secret));
        }
    }
}

#[test]
fn adversarial_cli_classify_rejects_spoofed_infra_and_quota_diagnostics() {
    let mut attempts = Vec::new();
    for (idx, spoofed) in adversarial_corpus::SPOOFED_INFRA_DIAGNOSTICS
        .iter()
        .chain(adversarial_corpus::SPOOFED_QUOTA_DIAGNOSTICS.iter())
        .enumerate()
    {
        attempts.push(json!({
            "id": format!("spoof-{idx}"),
            "check": "linux",
            "exit_reason": "failed",
            "diagnostics": [
                "error[E0425]: cannot find value `x` in this scope",
                spoofed,
            ],
        }));
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["classify", "--input", "-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(json!({"attempts": attempts}).to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");

    let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(envelope["ok"], true);
    let failures = envelope["data"]["failures"].as_array().unwrap();
    assert_eq!(
        failures.len(),
        adversarial_corpus::SPOOFED_INFRA_DIAGNOSTICS.len()
            + adversarial_corpus::SPOOFED_QUOTA_DIAGNOSTICS.len()
    );
    for failure in failures {
        assert_eq!(failure["class"], "code");
        assert_eq!(failure["suggest_rerun"], false);
    }
}
