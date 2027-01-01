use std::path::Path;
use std::process::Command;

use forge_connect::runner_report::{Destination, Host};
use forge_core::routing::TrustClass;
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

#[test]
fn report_requires_the_live_commit_and_tree_and_uses_controller_supplied_class() {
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
        })
        .to_string(),
    )
    .unwrap();
    let invoke = || {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["runner", "report"])
            .arg(&target)
            .arg(&result)
            .env_remove("SUP_FORGEJO_REPORT_TOKEN")
            .output()
            .unwrap()
    };
    let log = "https://logs.example/build";
    for (tested_commit, tested_tree) in [(&tree, &tree), (&commit, &commit), (&commit, &tree)] {
        std::fs::write(
            &result,
            json!({
                "commit": tested_commit, "tree": tested_tree, "attempt": 1, "conclusion": "success",
                "log_url": log, "trust_class": "trusted", "check": "other",
            })
            .to_string(),
        )
        .unwrap();
        let output = invoke();
        assert!(!output.status.success());
        let error = String::from_utf8(output.stderr).unwrap();
        if (tested_commit, tested_tree) != (&commit, &tree) {
            assert!(
                error.contains("tested commit or tree is not the current revision"),
                "{error}"
            );
            assert!(!db.exists());
        } else {
            assert!(error.contains("invalid credentials"), "{error}");
        }
    }
    let store = SqliteStore::open_readonly(&db).unwrap();
    let revision = Revision {
        commit: &commit,
        tree: &tree,
    };
    let report = RunnerReport::new(
        RunnerResult {
            tested: revision,
            check: "build",
            attempt: 1,
            conclusion: Conclusion::Success,
            log_url: log,
        },
        revision,
        TrustClass::Untrusted,
    )
    .unwrap();
    let dest = Destination::new(Host::Forgejo, "https://forge.example", "owner/repo").unwrap();
    let state = store
        .latest_runner_delivery(&dest.stream_id(&report))
        .unwrap()
        .unwrap();
    assert_eq!(state.tries, 1);
    assert!(!state.delivered);
    drop(store);

    let alternate = dir.join("alternate store.db");
    let mut alternate_store = SqliteStore::open(&alternate).unwrap();
    let stream = dest.stream_id(&report);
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
        .env_remove("SUP_FORGEJO_REPORT_TOKEN")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty());
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(body["command"], "runner");
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["outcome"], "superseded");
    let store = SqliteStore::open_readonly(&db).unwrap();
    assert_eq!(
        store.latest_runner_delivery(&stream).unwrap().unwrap(),
        state
    );
    drop(store);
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

#[test]
fn job_backed_report_verifies_ephemeral_batch_tree_without_git_ref_and_rejects_mismatches() {
    use std::collections::BTreeMap;

    use forge_core::runner::{
        CandidateBinding, ChangeRequest, JobBudget, JobOutcome, JobResultSubmission, JobSpec,
        RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
    };

    let dir = std::env::temp_dir().join(format!("sup-runner-job-report-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let db = dir.join("supremal.db");
    let target = dir.join("target.json");
    let result = dir.join("result.json");

    let commit = "1".repeat(40);
    let tree = "2".repeat(40);
    let base = "3".repeat(40);

    let mut store = SqliteStore::open(&db).unwrap();
    let constraints = RunnerConstraints {
        platform: "linux".into(),
        arch: "x86_64".into(),
        tools: vec!["cargo".into()],
    };
    store
        .register_runner(RunnerRecord {
            id: "runner-1".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Trusted,
            capabilities: constraints.clone(),
        })
        .unwrap();
    store.approve_runner("runner-1").unwrap();

    let trunk = TrunkPolicy {
        checks: vec!["whole-tree-check".into()],
        check_classes: BTreeMap::new(),
        trust_class: TrustClass::Trusted,
        runner: constraints,
        budget: JobBudget {
            max_duration_secs: 60,
            max_cost_micro_usd: 100,
        },
        secrets: vec![],
    };
    let candidate = CandidateBinding {
        commit: commit.clone(),
        tree: tree.clone(),
        base,
        workflow_digest: "sha256:batch-wf".into(),
        batch_id: Some("batch-ephemeral-1".into()),
        included_changes: vec!["pr-7".into(), "pr-8".into()],
    };
    store
        .enqueue_runner_job(JobSpec {
            id: "job-ephemeral".into(),
            repository: "owner/repo".into(),
            policy: resolve_job_policy(&trunk, &ChangeRequest::default(), false),
            publishes: false,
            protected_approved: false,
            candidate: Some(candidate),
        })
        .unwrap();
    let lease = store
        .lease_runner_job("runner-1", 10, 1_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();

    let invoke = || {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["runner", "report", "--json"])
            .arg(&target)
            .arg(&result)
            .arg("--store")
            .arg(&db)
            .output()
            .unwrap()
    };

    // Unfinished job is rejected.
    std::fs::write(
        &target,
        json!({
            "job_id": "job-ephemeral",
            "check": "whole-tree-check",
            "trust_class": "trusted",
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &result,
        json!({
            "commit": commit,
            "tree": tree,
            "attempt": 1,
            "conclusion": "success",
            "log_url": "https://logs.example/job-ephemeral/1",
        })
        .to_string(),
    )
    .unwrap();
    let unfinished = invoke();
    assert!(!unfinished.status.success());
    let body: Value = serde_json::from_slice(&unfinished.stdout).unwrap();
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("runner job is not finished")
    );

    // Finish the job in the store.
    store
        .submit_runner_result(
            (&lease).into(),
            20,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
            },
        )
        .unwrap();
    drop(store);

    // Matching payload succeeds locally without any Git ref or git_dir.
    let ok = invoke();
    assert!(ok.status.success(), "{ok:?}");
    let body: Value = serde_json::from_slice(&ok.stdout).unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["data"]["outcome"], "verified");

    // ReplacedRevision: mismatched commit or tree is rejected by RunnerReport::new.
    for (bad_commit, bad_tree) in [(&tree, &tree), (&commit, &commit)] {
        std::fs::write(
            &result,
            json!({
                "commit": bad_commit,
                "tree": bad_tree,
                "attempt": 1,
                "conclusion": "success",
                "log_url": "https://logs.example/job-ephemeral/1",
            })
            .to_string(),
        )
        .unwrap();
        let out = invoke();
        assert!(!out.status.success());
        let body: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(
            body["data"]["error"]
                .as_str()
                .unwrap()
                .contains("tested commit or tree is not the current revision"),
            "{body}"
        );
    }

    // Forged attempt, forged conclusion, and forged trust_class are rejected.
    std::fs::write(
        &result,
        json!({
            "commit": commit,
            "tree": tree,
            "attempt": 2,
            "conclusion": "success",
            "log_url": "https://logs.example/job-ephemeral/2",
        })
        .to_string(),
    )
    .unwrap();
    let bad_attempt = invoke();
    assert!(!bad_attempt.status.success());
    let body: Value = serde_json::from_slice(&bad_attempt.stdout).unwrap();
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("attempt does not match runner job fence"),
        "{body}"
    );

    std::fs::write(
        &result,
        json!({
            "commit": commit,
            "tree": tree,
            "attempt": 1,
            "conclusion": "failure",
            "log_url": "https://logs.example/job-ephemeral/1",
        })
        .to_string(),
    )
    .unwrap();
    let bad_conclusion = invoke();
    assert!(!bad_conclusion.status.success());
    let body: Value = serde_json::from_slice(&bad_conclusion.stdout).unwrap();
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("conclusion does not match runner job outcome"),
        "{body}"
    );

    std::fs::write(
        &target,
        json!({
            "job_id": "job-ephemeral",
            "check": "whole-tree-check",
            "trust_class": "protected",
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &result,
        json!({
            "commit": commit,
            "tree": tree,
            "attempt": 1,
            "conclusion": "success",
            "log_url": "https://logs.example/job-ephemeral/1",
        })
        .to_string(),
    )
    .unwrap();
    let bad_trust = invoke();
    assert!(!bad_trust.status.success());
    let body: Value = serde_json::from_slice(&bad_trust.stdout).unwrap();
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("trust_class does not match runner job"),
        "{body}"
    );

    std::fs::remove_dir_all(dir).unwrap();
}
