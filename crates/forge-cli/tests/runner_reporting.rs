use std::path::Path;
use std::process::Command;

use forge_connect::runner_report::{Destination, Host};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    ChangeRequest, DEFAULT_MAX_ATTEMPTS, JobBinding, JobBudget, JobOutcome, JobResultSubmission,
    JobSpec, RunnerConstraints, RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

fn seed_verified_job(store: &mut SqliteStore, commit: &str, tree: &str, trust_class: TrustClass) {
    store
        .register_runner(RunnerRecord {
            id: "report-runner".into(),
            status: RunnerStatus::Pending,
            trust_class,
            capabilities: RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec![],
            },
            credential_digest: None,
        })
        .unwrap();
    store.approve_runner("report-runner").unwrap();
    let trunk = TrunkPolicy {
        checks: vec!["build".into()],
        trust_class,
        runner: RunnerConstraints {
            platform: "linux".into(),
            arch: "x86_64".into(),
            tools: vec![],
        },
        budget: JobBudget {
            max_duration_secs: 60,
            max_cost_micro_usd: 100,
        },
        secrets: vec![],
    };
    store
        .enqueue_runner_job(JobSpec {
            id: "verified-build".into(),
            repository: "owner/repo".into(),
            policy: resolve_job_policy(&trunk, &ChangeRequest::default(), false),
            publishes: false,
            protected_approved: false,
            binding: JobBinding {
                provider: Some("supremal".into()),
                instance: Some("local".into()),
                commit: commit.into(),
                tree: tree.into(),
                base: commit.into(),
                workflow_digest: "sha256:report-wf".into(),
                environment: "linux/x86_64".into(),
            },
            command: None,
            max_attempts: DEFAULT_MAX_ATTEMPTS,
        })
        .unwrap();
    let leased = store
        .lease_runner_job("report-runner", 10, 30_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .submit_runner_result(
            (&leased).into(),
            20,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                spent_cost_micro_usd: 1,
            },
        )
        .unwrap();
}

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

    // Arbitrary disk JSON without a verified store job is rejected BEFORE any host API call.
    std::fs::write(
        &result,
        json!({
            "commit": &commit, "tree": &tree, "attempt": 1, "conclusion": "success",
            "log_url": log, "trust_class": "trusted", "check": "other",
        })
        .to_string(),
    )
    .unwrap();
    let unverified = invoke();
    assert!(!unverified.status.success());
    let unverified_err = String::from_utf8(unverified.stderr).unwrap();
    assert!(
        unverified_err.contains("no verified runner job and trusted CI evidence found in store"),
        "{unverified_err}"
    );

    // Seed verified store job and trusted CI evidence, then verify revision checks & publishing.
    {
        let mut store = SqliteStore::open(&db).unwrap();
        seed_verified_job(&mut store, &commit, &tree, TrustClass::Untrusted);
    }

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
    seed_verified_job(&mut alternate_store, &commit, &tree, TrustClass::Untrusted);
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
