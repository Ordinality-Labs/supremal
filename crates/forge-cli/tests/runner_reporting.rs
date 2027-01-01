use std::path::Path;
use std::process::Command;

use forge_connect::runner_report::{Destination, Host};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

const BASE: &str = "cccccccccccccccccccccccccccccccccccccccc";
const WORKFLOW: &str = "sha256:workflow-digest";
const ENV: &str = "linux-x86_64";
const REPORTER: &str = "supremal-controller";

#[test]
fn report_requires_live_revision_preview_and_valid_grant_and_records_refusal() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let resolve = |rev| {
        let output = Command::new("git")
            .args(["rev-parse", "--verify", rev])
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    let commit = resolve("HEAD^{commit}");
    let tree = resolve("HEAD^{tree}");
    let branch = Command::new("git")
        .args(["symbolic-ref", "HEAD"])
        .current_dir(&repo)
        .output()
        .unwrap();
    let reference = if branch.status.success() {
        String::from_utf8(branch.stdout).unwrap().trim().to_owned()
    } else {
        // GitHub Actions checks out a detached HEAD; pin the real fixture in a local repo instead.
        "refs/heads/runner-fixture".to_owned()
    };
    let dir = std::env::temp_dir().join(format!("sup-runner-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let mirror = dir.join("mirror");
    let cloned = Command::new("git")
        .args(["clone", "--quiet", "--no-checkout", "--shared", "--"])
        .arg(&repo)
        .arg(&mirror)
        .status()
        .unwrap();
    assert!(cloned.success());
    let update = Command::new("git")
        .args(["update-ref", &reference, &commit])
        .current_dir(&mirror)
        .status()
        .unwrap();
    assert!(update.success());
    let target = dir.join("target.json");
    let result = dir.join("result.json");
    let db = dir.join("supremal.db");
    std::fs::write(
        &target,
        json!({
            "host": "forgejo", "repository": "owner/repo", "origin": "https://forge.example",
            "git_dir": mirror, "current_ref": reference, "store": db,
            "check": "build", "trust_class": "untrusted",
            "account": "forgejo:owner", "actor": "operator",
        })
        .to_string(),
    )
    .unwrap();
    let invoke = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["runner", "report"])
            .arg(&target)
            .arg(&result)
            .args(extra)
            .output()
            .unwrap()
    };
    let log = "https://logs.example/build";
    for (tested_commit, tested_tree) in [(&tree, &tree), (&commit, &commit), (&commit, &tree)] {
        std::fs::write(
            &result,
            json!({
                "commit": tested_commit, "tree": tested_tree,
                "base": BASE, "workflow_digest": WORKFLOW, "environment": ENV, "reporter": REPORTER,
                "attempt": 1, "conclusion": "success",
                "log_url": log, "trust_class": "trusted", "check": "other",
            })
            .to_string(),
        )
        .unwrap();
        let output = invoke(&[]);
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        if (tested_commit, tested_tree) != (&commit, &tree) {
            assert!(
                error.contains("tested commit or tree is not the current revision"),
                "{error}"
            );
            assert!(!db.exists());
        } else {
            // Without a valid grant, ActionPipeline refuses before any network call.
            assert!(error.contains("no matching unexpired grant"), "{error}");
        }
    }

    // Verify refusal was recorded in action_log with actor and account.
    let store = SqliteStore::open_readonly(&db).unwrap();
    let revision = Revision {
        commit: &commit,
        tree: &tree,
    };
    let report = RunnerReport::new(
        RunnerResult {
            tested: revision,
            base: BASE,
            check: "build",
            workflow_digest: WORKFLOW,
            environment: ENV,
            reporter: REPORTER,
            attempt: 1,
            conclusion: Conclusion::Success,
            log_url: log,
        },
        revision,
        TrustClass::Untrusted,
    )
    .unwrap();
    let dest = Destination::new(Host::Forgejo, "https://forge.example", "owner/repo").unwrap();
    let stream = dest.stream_id(&report);
    let action_id = format!("runner-report:{stream}:1");
    let logs = store.list_action_log(&action_id).unwrap();
    assert!(
        logs.iter().any(|entry| {
            entry.entry.state == "refused"
                && entry.entry.initiator == "operator"
                && entry.entry.account == "forgejo:owner"
        }),
        "expected refusal entry in action_log, got {logs:?}"
    );
    drop(store);

    // --preview displays preview without mutating store or sending network requests.
    let preview_out = invoke(&["--preview", "--json"]);
    assert!(preview_out.status.success(), "{preview_out:?}");
    let preview_body: Value = serde_json::from_slice(&preview_out.stdout).unwrap();
    assert_eq!(preview_body["ok"], true);
    assert_eq!(preview_body["data"]["outcome"], "preview");
    assert_eq!(
        preview_body["data"]["preview"]["action_kind"],
        "report_runner_result"
    );
    assert!(
        preview_body["data"]["preview"]["effect"]
            .as_str()
            .unwrap()
            .contains(&format!("base={BASE}"))
    );

    // Superseded delivery returns ok with outcome=superseded.
    let alternate = dir.join("alternate store.db");
    let mut alternate_store = SqliteStore::open(&alternate).unwrap();
    alternate_store
        .start_runner_delivery(&stream, 2, "newer")
        .unwrap();
    alternate_store
        .finish_runner_delivery(&stream, 2, None)
        .unwrap();
    drop(alternate_store);
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report", "--json"])
        .arg(&target)
        .arg(&result)
        .arg("--store")
        .arg(&alternate)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["command"], "runner");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["outcome"], "superseded");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn report_redacts_bearer_tokens_and_jwts_in_plain_text_and_json_errors() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let resolve = |rev| {
        let output = Command::new("git")
            .args(["rev-parse", "--verify", rev])
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    let commit = resolve("HEAD^{commit}");
    let tree = resolve("HEAD^{tree}");
    let dir = std::env::temp_dir().join(format!("sup-runner-redact-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let mirror = dir.join("mirror");
    assert!(
        Command::new("git")
            .args(["clone", "--quiet", "--no-checkout", "--shared", "--"])
            .arg(&repo)
            .arg(&mirror)
            .status()
            .unwrap()
            .success()
    );
    assert!(
        Command::new("git")
            .args(["update-ref", "refs/heads/redact-test", &commit])
            .current_dir(&mirror)
            .status()
            .unwrap()
            .success()
    );
    let secret_bearer = "Bearer super_secret_bearer_token_12345";
    let secret_jwt =
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.secretSig12345";
    let db = dir.join("forge.db");
    let store = SqliteStore::open(&db).unwrap();
    drop(store);
    // Stop automation with a reason containing simulated secrets so the error includes them.
    SqliteStore::stop_at_path(
        &db,
        1_000,
        "operator",
        &format!("leaked {secret_bearer} and {secret_jwt}"),
    )
    .unwrap()
    .unwrap();
    // Create a store path whose error message echoes the path (using a directory as a DB file).
    let bad_store = dir.join(format!("db-{secret_bearer}-{secret_jwt}"));
    std::fs::create_dir(&bad_store).unwrap();
    let target = dir.join("target.json");
    let result = dir.join("result.json");
    std::fs::write(
        &target,
        json!({
            "host": "forgejo", "repository": "owner/repo", "origin": "https://forge.example",
            "git_dir": mirror, "current_ref": "refs/heads/redact-test", "store": bad_store,
            "check": "build", "trust_class": "untrusted",
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &result,
        json!({
            "commit": commit, "tree": tree,
            "base": BASE, "workflow_digest": WORKFLOW, "environment": ENV, "reporter": REPORTER,
            "attempt": 1, "conclusion": "success",
            "log_url": "https://logs.example/build",
        })
        .to_string(),
    )
    .unwrap();

    // Plain-text mode
    let plain = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report"])
        .arg(&target)
        .arg(&result)
        .output()
        .unwrap();
    assert!(!plain.status.success());
    let stderr = String::from_utf8(plain.stderr).unwrap();
    assert!(
        !stderr.contains("super_secret_bearer_token_12345"),
        "{stderr}"
    );
    assert!(!stderr.contains("secretSig12345"), "{stderr}");

    // JSON mode
    let json_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report", "--json"])
        .arg(&target)
        .arg(&result)
        .output()
        .unwrap();
    assert!(!json_out.status.success());
    let stdout = String::from_utf8(json_out.stdout).unwrap();
    assert!(
        !stdout.contains("super_secret_bearer_token_12345"),
        "{stdout}"
    );
    assert!(!stdout.contains("secretSig12345"), "{stdout}");

    // Also verify redaction when a secret appears in the action outcome via stop reason / account.
    let target_with_secret_account = dir.join("target_secret.json");
    std::fs::write(
        &target_with_secret_account,
        json!({
            "host": "forgejo", "repository": "owner/repo", "origin": "https://forge.example",
            "git_dir": mirror, "current_ref": "refs/heads/redact-test", "store": db,
            "check": "build", "trust_class": "untrusted",
            "account": format!("acct {secret_bearer} {secret_jwt}"),
        })
        .to_string(),
    )
    .unwrap();
    let preview_plain = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report", "--preview"])
        .arg(&target_with_secret_account)
        .arg(&result)
        .output()
        .unwrap();
    assert!(preview_plain.status.success());
    let preview_stdout = String::from_utf8(preview_plain.stdout).unwrap();
    assert!(
        !preview_stdout.contains("super_secret_bearer_token_12345"),
        "{preview_stdout}"
    );
    assert!(
        !preview_stdout.contains("secretSig12345"),
        "{preview_stdout}"
    );
    assert!(preview_stdout.contains("[REDACTED]"), "{preview_stdout}");

    let preview_json = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report", "--preview", "--json"])
        .arg(&target_with_secret_account)
        .arg(&result)
        .output()
        .unwrap();
    assert!(preview_json.status.success());
    let preview_json_str = String::from_utf8(preview_json.stdout).unwrap();
    assert!(
        !preview_json_str.contains("super_secret_bearer_token_12345"),
        "{preview_json_str}"
    );
    assert!(
        !preview_json_str.contains("secretSig12345"),
        "{preview_json_str}"
    );
    assert!(
        preview_json_str.contains("[REDACTED]"),
        "{preview_json_str}"
    );

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stop_reports_stopped_runner_leases_and_deliveries_in_text_and_json() {
    use forge_core::runner::{
        JobBudget, JobSpec, RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy,
        resolve_job_policy,
    };

    let dir = std::env::temp_dir().join(format!("sup-stop-runners-cli-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("forge.db");
    let mut store = SqliteStore::open(&db).unwrap();
    let caps = RunnerConstraints {
        platform: "linux".into(),
        arch: "x86_64".into(),
        tools: vec![],
    };
    store
        .register_runner(RunnerRecord {
            id: "r1".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Trusted,
            capabilities: caps.clone(),
        })
        .unwrap();
    store.approve_runner("r1").unwrap();
    store
        .enqueue_runner_job(JobSpec {
            id: "j1".into(),
            repository: "owner/repo".into(),
            policy: resolve_job_policy(
                &TrunkPolicy {
                    checks: vec!["build".into()],
                    trust_class: TrustClass::Trusted,
                    runner: caps,
                    budget: JobBudget {
                        max_duration_secs: 60,
                        max_cost_micro_usd: 100,
                    },
                    secrets: vec![],
                },
                &Default::default(),
                false,
            ),
            publishes: false,
            protected_approved: false,
        })
        .unwrap();
    store.lease_runner_job("r1", 10, 5_000).unwrap().unwrap();
    store.start_runner_delivery("s1", 1, "p1").unwrap();
    drop(store);

    let out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["stop", "--json", "--reason", "incident"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let body: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(body["data"]["stopped"], true);
    assert_eq!(body["data"]["stopped_runner_leases"], 1);
    assert_eq!(body["data"]["stopped_runner_deliveries"], 1);

    let text_out = Command::new(env!("CARGO_BIN_EXE_sup"))
        .env("SUP_STORE_PATH", &db)
        .args(["stop", "--reason", "incident"])
        .output()
        .unwrap();
    assert!(text_out.status.success(), "{text_out:?}");
    let text = String::from_utf8(text_out.stdout).unwrap();
    assert!(text.contains("runner leases"), "{text}");
    assert!(text.contains("pending runner deliveries"), "{text}");

    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn report_without_a_target_and_result_prints_usage() {
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("Usage: sup runner report")
    );
}

#[test]
fn report_rejects_missing_store_path_in_json_mode() {
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args([
            "runner",
            "report",
            "target.json",
            "result.json",
            "--json",
            "--store",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(64));
    assert!(output.stderr.is_empty());
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["command"], "runner");
    assert_eq!(body["ok"], false);
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("Usage: sup runner report")
    );
}
