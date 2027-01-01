use std::path::{Path, PathBuf};
use std::process::Command;

use forge_connect::runner_report::{Destination, Host};
use forge_core::routing::TrustClass;
use forge_core::runner::{
    ChangeRequest, JobBudget, JobOutcome, JobResultSubmission, JobSpec, RunnerConstraints,
    RunnerRecord, RunnerStatus, TrunkPolicy, resolve_job_policy,
};
use forge_core::runner_report::{Conclusion, Revision, RunnerReport, RunnerResult};
use forge_store::SqliteStore;
use serde_json::{Value, json};

fn seed_verified_job(
    db: &Path,
    job_id: &str,
    commit: &str,
    tree: &str,
    trust_class: TrustClass,
    check: &str,
    log_url: &str,
) -> u64 {
    let mut store = SqliteStore::open(db).unwrap();
    let runner_id = "cli-runner";
    if store.get_runner(runner_id).unwrap().is_none() {
        store
            .register_runner(RunnerRecord {
                id: runner_id.into(),
                status: RunnerStatus::Pending,
                trust_class,
                capabilities: RunnerConstraints {
                    platform: "linux".into(),
                    arch: "x86_64".into(),
                    tools: vec!["cargo".into()],
                },
            })
            .unwrap();
        store.approve_runner(runner_id).unwrap();
    }
    let policy = TrunkPolicy {
        checks: vec![check.into()],
        trust_class,
        runner: RunnerConstraints {
            platform: "linux".into(),
            arch: "x86_64".into(),
            tools: vec!["cargo".into()],
        },
        budget: JobBudget {
            max_duration_secs: 600,
            max_cost_micro_usd: 1_000,
        },
        secrets: vec![],
    };
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: job_id.into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: trust_class == TrustClass::Protected,
                commit_oid: Some(commit.into()),
                tree_oid: Some(tree.into()),
                base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                workflow_digest: Some("wf-cli".into()),
                budget_job_id: None,
            },
            100,
        )
        .unwrap();
    let lease = store
        .lease_runner_job(runner_id, 200, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .submit_runner_result(
            (&lease).into(),
            300,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: Some(50),
                actual_net_micro_usd: Some(50),
                log_url: Some(log_url.into()),
            },
        )
        .unwrap();
    lease.fence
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
        if (tested_commit, tested_tree) == (&commit, &tree) {
            seed_verified_job(
                &db,
                "cli-job-1",
                &commit,
                &tree,
                TrustClass::Untrusted,
                "build",
                log,
            );
        }
        std::fs::write(
            &result,
            json!({
                "job_id": "cli-job-1", "fence": 1,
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
    seed_verified_job(
        &alternate,
        "cli-job-1",
        &commit,
        &tree,
        TrustClass::Untrusted,
        "build",
        log,
    );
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

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("sup-runner-cli-{label}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn init_repo_with_commit(path: &Path, content: &str, reference: &str) -> (String, String) {
    let status = Command::new("git")
        .args(["init", "--quiet"])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
    std::fs::write(path.join("file.txt"), content).unwrap();
    let status = Command::new("git")
        .current_dir(path)
        .args(["add", "file.txt"])
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new("git")
        .current_dir(path)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "-m",
            "initial",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new("git")
        .current_dir(path)
        .args(["update-ref", reference, "HEAD"])
        .status()
        .unwrap();
    assert!(status.success());
    let resolve = |rev| {
        let output = Command::new("git")
            .current_dir(path)
            .args(["rev-parse", "--verify", rev])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    };
    (resolve("HEAD^{commit}"), resolve("HEAD^{tree}"))
}

fn write_target_and_result(
    dir: &Path,
    git_dir: &Path,
    reference: &str,
    commit: &str,
    tree: &str,
) -> (PathBuf, PathBuf, PathBuf) {
    let target = dir.join("target.json");
    let result = dir.join("result.json");
    let db = dir.join("supremal.db");
    std::fs::write(
        &target,
        json!({
            "host": "forgejo",
            "repository": "owner/repo",
            "origin": "https://forge.example",
            "git_dir": git_dir,
            "current_ref": reference,
            "store": db,
            "check": "build",
            "trust_class": "untrusted",
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        &result,
        json!({
            "job_id": "cli-job-1",
            "fence": 1,
            "commit": commit,
            "tree": tree,
            "attempt": 1,
            "conclusion": "success",
            "log_url": "https://logs.example/build",
        })
        .to_string(),
    )
    .unwrap();
    (target, result, db)
}

#[test]
fn report_ignores_inherited_git_dir_pointing_at_another_repository() {
    let temp = TempDir::new("git-dir-isolation");
    let reference = "refs/heads/proposal";
    let trusted = temp.path().join("trusted");
    let attacker = temp.path().join("attacker");
    let (trusted_commit, trusted_tree) = init_repo_with_commit(&trusted, "trusted\n", reference);
    let (attacker_commit, attacker_tree) =
        init_repo_with_commit(&attacker, "attacker\n", reference);
    assert_ne!(trusted_commit, attacker_commit);
    assert_ne!(trusted_tree, attacker_tree);

    let (target, result, db) = write_target_and_result(
        temp.path(),
        &trusted,
        reference,
        &attacker_commit,
        &attacker_tree,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report"])
        .arg(&target)
        .arg(&result)
        .env("GIT_DIR", attacker.join(".git"))
        .env_remove("SUP_FORGEJO_REPORT_TOKEN")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("tested commit or tree is not the current revision"),
        "{stderr}"
    );
    assert!(!db.exists());

    let (target, result, db) = write_target_and_result(
        temp.path(),
        &trusted,
        reference,
        &trusted_commit,
        &trusted_tree,
    );
    seed_verified_job(
        &db,
        "cli-job-1",
        &trusted_commit,
        &trusted_tree,
        TrustClass::Untrusted,
        "build",
        "https://logs.example/build",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report"])
        .arg(&target)
        .arg(&result)
        .env("GIT_DIR", attacker.join(".git"))
        .env_remove("SUP_FORGEJO_REPORT_TOKEN")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("invalid credentials"), "{stderr}");
}

#[test]
fn report_ignores_malformed_git_config_global() {
    let temp = TempDir::new("malformed-git-config");
    let reference = "refs/heads/proposal";
    let repo = temp.path().join("repo");
    let (commit, tree) = init_repo_with_commit(&repo, "config-test\n", reference);
    let bad_config = temp.path().join("malformed.gitconfig");
    std::fs::write(&bad_config, "[broken\n").unwrap();

    let (target, result, db) =
        write_target_and_result(temp.path(), &repo, reference, &commit, &tree);
    seed_verified_job(
        &db,
        "cli-job-1",
        &commit,
        &tree,
        TrustClass::Untrusted,
        "build",
        "https://logs.example/build",
    );
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report"])
        .arg(&target)
        .arg(&result)
        .env("GIT_CONFIG_GLOBAL", &bad_config)
        .env_remove("SUP_FORGEJO_REPORT_TOKEN")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("invalid credentials"), "{stderr}");
}

#[test]
fn report_does_not_lazy_fetch_in_partial_clone() {
    let temp = TempDir::new("partial-clone");
    let reference = "refs/heads/proposal";
    let origin = temp.path().join("origin");
    let (commit, tree) = init_repo_with_commit(&origin, "partial-clone\n", reference);

    let status = Command::new("git")
        .current_dir(&origin)
        .args(["config", "uploadpack.allowFilter", "true"])
        .status()
        .unwrap();
    assert!(status.success());

    let partial = temp.path().join("partial");
    let status = Command::new("git")
        .args([
            "clone",
            "--quiet",
            "--no-local",
            "--no-checkout",
            "--filter=tree:0",
            "--",
        ])
        .arg(&origin)
        .arg(&partial)
        .status()
        .unwrap();
    assert!(status.success());
    let status = Command::new("git")
        .current_dir(&partial)
        .args(["update-ref", reference, &commit])
        .status()
        .unwrap();
    assert!(status.success());

    let pack_entries = || {
        let mut entries: Vec<_> = std::fs::read_dir(partial.join(".git/objects/pack"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        entries.sort();
        entries
    };
    let packs_before = pack_entries();
    assert!(!packs_before.is_empty());

    let (target, result, db) =
        write_target_and_result(temp.path(), &partial, reference, &commit, &tree);
    let output = Command::new(env!("CARGO_BIN_EXE_sup"))
        .args(["runner", "report"])
        .arg(&target)
        .arg(&result)
        .env_remove("SUP_FORGEJO_REPORT_TOKEN")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("could not resolve the current Git revision or tree"),
        "{stderr}"
    );
    assert!(!db.exists());
    assert_eq!(pack_entries(), packs_before);
}

#[test]
fn report_verifies_completed_job_and_rejects_unfinished_wrong_fence_or_mismatched_revision() {
    let temp = TempDir::new("verify-runner-job");
    let reference = "refs/heads/proposal";
    let repo = temp.path().join("repo");
    let (commit, tree) = init_repo_with_commit(&repo, "verified-job\n", reference);
    let db = temp.path().join("supremal.db");
    let target = temp.path().join("target.json");
    std::fs::write(
        &target,
        json!({
            "host": "forgejo",
            "repository": "owner/repo",
            "origin": "https://forge.example",
            "git_dir": repo,
            "current_ref": reference,
            "store": db,
        })
        .to_string(),
    )
    .unwrap();

    let mut store = SqliteStore::open(&db).unwrap();
    store
        .register_runner(RunnerRecord {
            id: "r1".into(),
            status: RunnerStatus::Pending,
            trust_class: TrustClass::Trusted,
            capabilities: RunnerConstraints {
                platform: "linux".into(),
                arch: "x86_64".into(),
                tools: vec!["cargo".into()],
            },
        })
        .unwrap();
    store.approve_runner("r1").unwrap();
    let policy = TrunkPolicy {
        checks: vec!["build".into()],
        trust_class: TrustClass::Trusted,
        runner: RunnerConstraints {
            platform: "linux".into(),
            arch: "x86_64".into(),
            tools: vec!["cargo".into()],
        },
        budget: JobBudget {
            max_duration_secs: 600,
            max_cost_micro_usd: 1_000,
        },
        secrets: vec![],
    };

    // 1. Unfinished job is rejected.
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: "job-unfinished".into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: false,
                commit_oid: Some(commit.clone()),
                tree_oid: Some(tree.clone()),
                base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                workflow_digest: Some("wf".into()),
                budget_job_id: None,
            },
            10,
        )
        .unwrap();
    let _ = store.lease_runner_job("r1", 20, 10_000).unwrap().unwrap();

    // 2. Completed job without revision binding is rejected.
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: "job-unbound".into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: false,
                commit_oid: None,
                tree_oid: None,
                base_oid: None,
                workflow_digest: None,
                budget_job_id: None,
            },
            30,
        )
        .unwrap();
    let unbound_lease = store
        .lease_runner_job("r1", 40, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .submit_runner_result(
            (&unbound_lease).into(),
            50,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: None,
                actual_net_micro_usd: None,
                log_url: Some("https://logs.example/unbound".into()),
            },
        )
        .unwrap();

    // 3. Completed job with mismatched revision is rejected.
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: "job-stale".into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: false,
                commit_oid: Some("dddddddddddddddddddddddddddddddddddddddd".into()),
                tree_oid: Some(tree.clone()),
                base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                workflow_digest: Some("wf".into()),
                budget_job_id: None,
            },
            60,
        )
        .unwrap();
    let stale_lease = store
        .lease_runner_job("r1", 70, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .submit_runner_result(
            (&stale_lease).into(),
            80,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: None,
                actual_net_micro_usd: None,
                log_url: Some("https://logs.example/stale".into()),
            },
        )
        .unwrap();

    // 4. Valid completed job with verified revision binding.
    store
        .enqueue_runner_job_at(
            JobSpec {
                id: "job-valid".into(),
                repository: "owner/repo".into(),
                policy: resolve_job_policy(&policy, &ChangeRequest::default(), false),
                publishes: false,
                protected_approved: false,
                commit_oid: Some(commit.clone()),
                tree_oid: Some(tree.clone()),
                base_oid: Some("cccccccccccccccccccccccccccccccccccccccc".into()),
                workflow_digest: Some("wf".into()),
                budget_job_id: None,
            },
            90,
        )
        .unwrap();
    let valid_lease = store
        .lease_runner_job("r1", 100, 10_000)
        .unwrap()
        .unwrap()
        .lease
        .unwrap();
    store
        .submit_runner_result(
            (&valid_lease).into(),
            110,
            JobResultSubmission {
                outcome: JobOutcome::Passed,
                artifacts: vec![],
                actual_cost_micro_usd: Some(25),
                actual_net_micro_usd: Some(25),
                log_url: Some("https://logs.example/valid".into()),
            },
        )
        .unwrap();
    drop(store);

    let invoke = |job_id: &str, fence: &str| {
        Command::new(env!("CARGO_BIN_EXE_sup"))
            .args(["runner", "report", "--json"])
            .arg(&target)
            .args([job_id, fence])
            .env_remove("SUP_FORGEJO_REPORT_TOKEN")
            .output()
            .unwrap()
    };

    for (job_id, fence, expected_err) in [
        ("job-unfinished", "1", "runner job is not finished"),
        ("job-unbound", "1", "lacks verified revision binding"),
        (
            "job-stale",
            "1",
            "tested commit or tree is not the current revision",
        ),
        ("job-valid", "2", "runner job fence does not match"),
    ] {
        let output = invoke(job_id, fence);
        assert!(!output.status.success(), "{job_id} should fail");
        let body: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(body["ok"], false);
        assert!(
            body["data"]["error"]
                .as_str()
                .unwrap()
                .contains(expected_err),
            "job={job_id}, got={body}"
        );
    }

    // Valid completed job passes verification and proceeds to delivery (fails on missing token,
    // recording the delivery attempt under the policy-derived trust class "trusted").
    let output = invoke("job-valid", "1");
    assert!(!output.status.success());
    let body: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        body["data"]["error"]
            .as_str()
            .unwrap()
            .contains("invalid credentials"),
        "{body}"
    );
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
            log_url: "https://logs.example/valid",
        },
        revision,
        TrustClass::Trusted,
    )
    .unwrap();
    let dest = Destination::new(Host::Forgejo, "https://forge.example", "owner/repo").unwrap();
    let delivery = store
        .latest_runner_delivery(&dest.stream_id(&report))
        .unwrap()
        .unwrap();
    assert_eq!(delivery.attempt, 1);
    assert_eq!(delivery.tries, 1);
}
